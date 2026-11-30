#!/usr/bin/env node
/**
 * cognium CLI - AI-powered static analysis for security vulnerabilities
 */

import { readFileSync, existsSync, writeFileSync } from 'fs';
import { stat, readdir, realpath } from 'fs/promises';
import { join, dirname, extname, resolve, relative, basename, sep } from 'path';
import { createRequire } from 'module';
import { getHeapStatistics } from 'v8';
import {
  initAnalyzer, analyze, analyzeProject, AnalysisTimeoutError,
  setLogLevel, type LogLevel,
  setFindingsInstrumentation,
  type SinkType, type SastFinding, type SupportedLanguage, type TaintPath,
  type MetricValue, type FileMetrics,
  type PassOptions,
  type ProjectProfile,
  type AnalyzerOptions as CircleAnalyzerOptions,
  type CircleIR,
  javaProjectOpensResponseStream,
  jsOrmEvidence,
  pythonProjectOwnedModels,
  TOOL_ARGUMENTS_TAG,
  parseNpmDependencies, parseNpmLockDependencies,
  parsePnpmLockDependencies, parseYarnLockDependencies, pnpmLockImporters,
  parsePypiDependencies, parsePyprojectDependencies, parsePoetryLockDependencies,
  parseMavenDependencies, parseTychoTargetDependencies, parseGradleDependencies,
  parseMavenResolvedDependencies, parseGradleLockfile,
  parseCargoDependencies, parseCargoLockDependencies, parseGoDependencies,
  toCycloneDx, toSpdx,
  licenseFromPackageJson, applyLicenses,
  type Dependency, type SbomMetadata, type LicenseMap,
} from 'circle-ir';
import {
  detectProjectProfiles,
  type ProfileOverrides,
  type ResolvedModule,
} from '@cognium/project-profile-detect';
import {
  formatResults, formatJSON, formatSARIF,
  scanNotifications,
  SINK_SEVERITY,
  flowVulnerability, passFindingVulnerability, termSafe, unsupportedFilesText, unsupportedFileTotal,
  type ScanResult, type CrossFileData, type ProjectProfileSummary,
} from './formatters.js';
import { spinnerFileLabel } from './utils/term-safe.js';
import { version } from './version.js';
import { buildInfo } from './build-info.js';
import { parseArgs, showHelp, showVersion, unknownOptions } from './utils/args.js';
import { computeRecheck, parseRecheckOptions, recheckExitCode } from './recheck.js';
import { startFileWatchdog, type FileWatchdog } from './file-watchdog.js';
import { ScanPool, scanPoolSize, serveScanWorker, decodeScanError } from './scan-pool.js';
import { isMainThread, workerData } from 'worker_threads';
import { UsageError, EXIT_ERROR, parseFormat, parseSeverity, parseWholeNumber, parseProfile, exitAfterFlush, writeStdout } from './utils/options.js';
import { writeJson } from './utils/json-stream.js';
import { spinner, type Spinner } from './utils/spinner.js';
import { SCAN_SKIPPED_DIRECTORIES, isScanSkippedDirectory, isStructureSkippedDirectory } from './utils/skip-dirs.js';
import { colors } from './utils/colors.js';
import {
  computeDeadCode,
  computeEntries,
  computeReach,
  deadCodeSarif,
  deadCodeText,
  entriesText,
  parseDeadCodeOptions,
  parseDepCallsOptions,
  computeDepCalls,
  deadCodeJsonValue,
  reachJsonValue,
  depCallsText,
  parseEntriesOptions,
  parseReachOptions,
  reachSarif,
  reachText,
} from './graph-facts.js';

// =============================================================================
// Configuration Types
// =============================================================================

/**
 * Suppression entry to exclude specific findings.
 */
export interface Suppression {
  /** Pass name to suppress (e.g., 'naming-convention', 'unbounded-collection') */
  pass: string;
  /** File path (relative or absolute) — if omitted, applies to all files */
  file?: string;
  /**
   * Specific line number — if omitted, applies to all lines in the file.
   * When `snippet` is set, the line is only a hint: a finding whose own
   * line text contains the snippet is suppressed even if it has moved.
   */
  line?: number;
  /**
   * Source text that identifies the finding. Whitespace is collapsed.
   * The finding's own line must contain this text. A line number, if
   * present, does not have to match.
   */
  snippet?: string;
  /** Reason for suppression (for documentation) */
  reason?: string;
}

/** Optional line reader and the set of suppression indexes that matched. */
export interface SuppressionMatch {
  lineAt?: (file: string, line: number) => string | undefined;
  matched?: Set<number>;
}

function collapseWs(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

function fileMatches(suppFile: string, findingFile: string, basePath: string): boolean {
  const wanted = suppFile.replace(/^\.\//, '');
  const relativeFile = relative(basePath, findingFile) || findingFile;
  return wanted === relativeFile || wanted === findingFile;
}

function findingMatchesSuppression(
  supp: Suppression,
  finding: { pass: string; alsoPass?: string; file: string; line: number; lineText?: string },
  basePath: string,
  lineAt?: (file: string, line: number) => string | undefined,
): boolean {
  if (supp.pass !== finding.pass && supp.pass !== finding.alsoPass) return false;
  if (supp.file && !fileMatches(supp.file, finding.file, basePath)) return false;
  const snippet = supp.snippet ? collapseWs(supp.snippet) : '';
  if (snippet) {
    const fromFile = lineAt?.(finding.file, finding.line);
    const text = fromFile !== undefined ? fromFile : finding.lineText;
    return text !== undefined && collapseWs(text).includes(snippet);
  }
  if (supp.line !== undefined && supp.line !== finding.line) return false;
  return true;
}

/**
 * Suppressions that matched no finding. The caller warns; the scan still succeeds.
 */
export function staleSuppressions(suppressions: Suppression[], matched: Set<number>): Suppression[] {
  return suppressions.filter((_, i) => !matched.has(i));
}

export function reportStaleSuppressions(suppressions: Suppression[], matched: Set<number>): void {
  for (const supp of staleSuppressions(suppressions, matched)) {
    const where = [supp.file, supp.snippet ? 'snippet' : '', supp.line !== undefined && !supp.snippet ? `line ${supp.line}` : '']
      .filter(Boolean)
      .join(' ');
    console.error(colors.dim(
      `Suppression for ${supp.pass}${where ? ` (${where})` : ''} matched no finding`,
    ));
  }
}

/**
 * cognium.config.json schema
 */
export interface CogniumConfig {
  /** Config version for future compatibility */
  version?: string;
  /** Glob patterns to include */
  include?: string[];
  /** Glob patterns to exclude */
  exclude?: string[];
  /** Pass-specific options (passed to circle-ir) */
  passes?: {
    [passName: string]: boolean | {
      enabled?: boolean;
      threshold?: number;
      skipPatterns?: string[];
      [key: string]: unknown;
    };
  };
  /** Findings to suppress */
  suppressions?: Suppression[];
  /** Minimum severity filter */
  severity?: string;
  /** Category filter */
  categories?: string[];
  /**
   * Force project profile (`shape/env`) for the entire scan. Disables
   * auto-detection. Glob entries under `profileOverrides` still take
   * precedence per-file. Added in 3.106.0 (#169).
   */
  profile?: ProjectProfile;
  /**
   * Glob → profile overrides. Evaluated in declaration order; the first
   * matching glob wins. Use `'unknown'` to explicitly opt a directory out
   * of any profile-conditional severity transform.
   */
  profileOverrides?: ProfileOverrides;
}

/**
 * Load configuration from cognium.config.json or a custom profile path.
 */
export function loadConfig(profilePath?: string): CogniumConfig | null {
  const configPath = profilePath || 'cognium.config.json';

  if (!existsSync(configPath)) {
    return null;
  }

  try {
    const content = readFileSync(configPath, 'utf-8');
    return JSON.parse(content) as CogniumConfig;
  } catch (err) {
    // #434 — a malformed config is a user error, not a silent no-op: fail
    // closed so the scan does not run with unintended defaults. Callers let
    // this propagate to the top-level handler, which exits non-zero.
    throw new Error(
      `Failed to parse ${configPath}: ${err instanceof Error ? err.message : String(err)}. ` +
      'Fix the JSON or remove the file.',
      { cause: err },
    );
  }
}

/**
 * Convert config passes to circle-ir PassOptions and disabledPasses.
 */
export function convertConfigToPassOptions(config: CogniumConfig): {
  passOptions: PassOptions;
  disabledPasses: string[];
} {
  const passOptions: PassOptions = {};
  const disabledPasses: string[] = [];

  if (!config.passes) {
    return { passOptions, disabledPasses };
  }

  for (const [passName, passConfig] of Object.entries(config.passes)) {
    // Boolean false = disabled
    if (passConfig === false) {
      disabledPasses.push(passName);
      continue;
    }

    // Boolean true = enabled with defaults
    if (passConfig === true) {
      continue;
    }

    // Object config
    if (typeof passConfig === 'object') {
      if (passConfig.enabled === false) {
        disabledPasses.push(passName);
        continue;
      }

      // Map pass-specific options
      switch (passName) {
        case 'dependency-fan-out':
          if (passConfig.threshold !== undefined) {
            passOptions.dependencyFanOut = { threshold: passConfig.threshold };
          }
          break;
        case 'unbounded-collection':
          if (passConfig.skipPatterns !== undefined) {
            passOptions.unboundedCollection = { skipPatterns: passConfig.skipPatterns as string[] };
          }
          break;
        case 'naming-convention':
          if (passConfig.enforceIPrefix !== undefined) {
            passOptions.namingConvention = { enforceIPrefix: passConfig.enforceIPrefix as boolean };
          }
          break;
      }
    }
  }

  return { passOptions, disabledPasses };
}

/**
 * Apply suppressions to filter out findings.
 */
export function applySuppressionsToResults(
  results: ScanResult[],
  suppressions: Suppression[],
  basePath: string,
  match?: SuppressionMatch,
): ScanResult[] {
  if (suppressions.length === 0) return results;

  return results.map(result => {
    const filteredVulns = result.vulnerabilities.filter(vuln => {
      for (let i = 0; i < suppressions.length; i++) {
        if (!findingMatchesSuppression(
          suppressions[i],
          { pass: vuln.type, file: result.file, line: vuln.line },
          basePath,
          match?.lineAt,
        )) continue;
        match?.matched?.add(i);
        return false;
      }
      return true;
    });

    return { ...result, vulnerabilities: filteredVulns };
  });
}

/**
 * Apply the same suppressions to cross-file taint paths.
 *
 * Per-file findings and cross-file paths are two surfaces of the same
 * sink. Severity / CWE / category filters already cover both; suppressions
 * only covered the per-file list, so a fully-suppressed scan still exited 1
 * and SARIF still emitted `cross-file-*` results (#412).
 *
 * A path is suppressed when `pass` matches the sink type (or the
 * `cross-file-<type>` SARIF rule id) and optional file/line match the sink.
 */
export function applySuppressionsToTaintPaths(
  paths: TaintPath[],
  suppressions: Suppression[],
  basePath: string,
  match?: SuppressionMatch,
): TaintPath[] {
  if (suppressions.length === 0) return paths;

  return paths.filter(path => {
    for (let i = 0; i < suppressions.length; i++) {
      if (!findingMatchesSuppression(
        suppressions[i],
        {
          pass: path.sink.type,
          alsoPass: `cross-file-${path.sink.type}`,
          file: path.sink.file,
          line: path.sink.line,
          lineText: path.sink.code,
        },
        basePath,
        match?.lineAt,
      )) continue;
      match?.matched?.add(i);
      return false;
    }
    return true;
  });
}

// Test file/directory patterns to exclude
const TEST_PATTERNS = [
  /[\/\\]test[\/\\]/i,
  /[\/\\]tests[\/\\]/i,
  /[\/\\]__tests__[\/\\]/i,
  /[\/\\]spec[\/\\]/i,
  /[\/\\]__mocks__[\/\\]/i,
  /\.test\.[jt]sx?$/i,
  /\.spec\.[jt]sx?$/i,
  /Test\.java$/,
  /Tests\.java$/,
  /IT\.java$/,           // Integration tests
  /_test\.py$/,
  /_tests\.py$/,
  /test_.*\.py$/,
  /_test\.rs$/,
  /_test\.go$/,
  /Tests?\.cs$/,         // .NET: FooTest.cs / FooTests.cs
  /[\/\\][^\/\\]+\.(?:Unit|Integration)?Tests?[\/\\]/, // .NET test projects: MyApp.Tests/, MyApp.UnitTests/
];

export function isTestFile(filePath: string): boolean {
  return TEST_PATTERNS.some(pattern => pattern.test(filePath));
}

// Language detection by extension. Mirrors circle-ir's detectLanguage (#1390).
const LANG_MAP: Record<string, string> = {
  '.java': 'java',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.py': 'python',
  '.go': 'go',
  '.cs': 'csharp',
  '.rs': 'rust',
  '.sh': 'bash',
  '.bash': 'bash',
  '.html': 'html',
  '.htm': 'html',
  '.vue': 'vue',
};

interface ScanOptions {
  language?: string;
  format: 'text' | 'json' | 'sarif';
  threads: number;
  /** `--file-timeout-ms`: skip (and report) a file whose analysis passes this (#1007). */
  fileTimeoutMs?: number;
  severity?: string;
  category?: string;
  output?: string;
  quiet?: boolean;
  verbose?: boolean;
  excludeTests?: boolean;
  excludeCwe?: string;
  /** Path to config file (default: cognium.config.json) */
  profile?: string;
  /** Comma-separated list of pass names to disable */
  disablePass?: string;
  /**
   * Wall-time budget (ms) for the entire cross-file phase. Forwarded to
   * circle-ir `AnalyzerOptions.crossFileBudgetMs`. Default: library default
   * (300_000 / 5 min). 0 = unlimited. On exceed: partial taint paths kept,
   * `cross_file_budget_exceeded: true` surfaced on the result, remaining
   * cross-file phases skipped. See circle-ir 3.89.0 CHANGELOG.
   */
  crossFileBudgetMs?: number;

  /**
   * circle-ir `AnalyzerOptions.maxProjectSourceChars` (#424). Caps the
   * per-file phase by total source characters so a project large enough to
   * exhaust the V8 heap returns partial results with a warning instead of
   * aborting the process. Defaults to `defaultMaxProjectSourceChars()`, which
   * scales with this process's V8 heap limit; `0` disables the cap.
   */
  maxProjectSourceChars?: number;
  /**
   * Force project profile (shape/env) for the entire scan. Disables
   * auto-detection. Sourced from `--project-profile=<shape>/<env>` CLI
   * flag (overrides any value in `cognium.config.json`). Added in 3.106.0.
   */
  projectProfile?: ProjectProfile;
  /**
   * `--no-project-profile`: disable auto-detection entirely. Every file
   * resolves to `'unknown'` (preserves 3.105.0 behavior). Added in 3.106.0.
   */
  noProjectProfile?: boolean;
  /**
   * `--project-profile-explain`: print per-module resolution table to
   * stderr and exit before running analysis. Added in 3.106.0.
   */
  projectProfileExplain?: boolean;
  /**
   * `--include-speculative`: circle-ir `AnalyzerOptions.includeSpeculative`.
   * Also reports the speculative rules' findings (`confidence: 'medium'` /
   * `'low'` pass findings, flows tagged `speculative` such as Flask IDOR).
   */
  includeSpeculative?: boolean;
}

interface MetricsOptions {
  format: 'text' | 'json';
  category?: string;   // comma-separated: complexity,size,coupling,inheritance,cohesion,documentation,duplication
  output?: string;
  quiet?: boolean;
  language?: string;
  excludeTests?: boolean;
  /** Path to config file (default: cognium.config.json) */
  profile?: string;
}

// ScanResult, CrossFileData, SINK_SEVERITY, SINK_CWE imported from formatters.ts

/**
 * cognium-dev #284 (defect 3) — collapse duplicate security vulnerabilities.
 *
 * `taint.flows` can hold more than one flow to the same sink when the same
 * tainted value reaches it via different provenance (the flow-dedup key carries
 * `source_line`), e.g. `res.redirect('/x?q=' + req.query.next)` yields a flow
 * from the request-parameter line AND from the concatenation line. Mapping
 * flows 1:1 to vulnerabilities then reports the same defect at the same line
 * twice. Collapse by `(type, line)`, keeping the highest-severity entry and
 * preserving order. Pure dedup: never drops the last entry for a key, so it
 * cannot hide a finding.
 *
 * At equal severity an entry not from the tool's own arguments wins over one
 * that is, so a sink reads "input from the tool's own arguments" only when
 * every flow into it does.
 */
const VULN_SEVERITY_RANK: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 };
export function dedupeVulnerabilities(
  vulns: ScanResult['vulnerabilities'],
): ScanResult['vulnerabilities'] {
  const best = new Map<string, ScanResult['vulnerabilities'][number]>();
  const order: string[] = [];
  const fromToolArguments = (v: ScanResult['vulnerabilities'][number]) => v.tags?.includes(TOOL_ARGUMENTS_TAG) === true;
  for (const v of vulns) {
    const key = `${v.type}:${v.line}`;
    const current = best.get(key);
    if (current === undefined) {
      best.set(key, v);
      order.push(key);
    } else {
      const rank = VULN_SEVERITY_RANK[v.severity] ?? -1;
      const currentRank = VULN_SEVERITY_RANK[current.severity] ?? -1;
      if (rank > currentRank || (rank === currentRank && fromToolArguments(current) && !fromToolArguments(v))) {
        best.set(key, v);
      }
    }
  }
  return order.map(k => best.get(k)!);
}

export function detectLanguage(filePath: string): string | null {
  const ext = extname(filePath).toLowerCase();
  return LANG_MAP[ext] || null;
}

/** Canonical language names accepted by `--language` / `-l`. */
export const SUPPORTED_SCAN_LANGUAGES: readonly string[] = [
  ...new Set(Object.values(LANG_MAP)),
].sort();

function normalizeLanguage(language: string): string {
  return language.trim().toLowerCase();
}

/**
 * Validate `--language` / `-l`. Unknown values previously matched no files
 * and the scan exited 0, which looks like a clean result (cognium-dev#443).
 */
export function resolveScanLanguage(raw: string | undefined): string | undefined {
  if (raw === undefined || raw === '') return undefined;
  const normalized = normalizeLanguage(String(raw));
  if (!SUPPORTED_SCAN_LANGUAGES.includes(normalized)) {
    throw new Error(
      `Invalid language: ${normalized}\nValid options: ${SUPPORTED_SCAN_LANGUAGES.join(', ')}`,
    );
  }
  return normalized;
}

function languageFromCliOptions(options: { language?: unknown; l?: unknown }): string | undefined {
  try {
    return resolveScanLanguage((options.language || options.l) as string | undefined);
  } catch (err) {
    console.error(colors.red(`Error: ${(err as Error).message}`));
    process.exit(EXIT_ERROR);
  }
}

function fileMatchesLanguage(filePath: string, language?: string): boolean {
  const detected = detectLanguage(filePath);
  if (!detected) return false;
  if (!language) return true;
  return detected === normalizeLanguage(language);
}

/**
 * Simple glob pattern matching for include/exclude patterns.
 * Supports: ** (any path), * (any segment), ? (any single char)
 */
export function matchesGlob(filePath: string, pattern: string): boolean {
  // Normalize separators
  const normalizedPath = filePath.replace(/\\/g, '/');
  let normalizedPattern = pattern.replace(/\\/g, '/');

  // #432 — collapse redundant globstars BEFORE building the regex. `**/**` is
  // semantically `**`, so a run of them (`'**/'`×15 took 32s pre-fix) becomes a
  // single globstar.
  normalizedPattern = normalizedPattern
    .replace(/\*{3,}/g, '**')          // *** or more -> **
    .replace(/(?:\*\*\/)+/g, '**/')    // **/**/**/ -> **/
    .replace(/(?:\/\*\*)+/g, '/**');   // /**/**    -> /**

  // #432 — every `**` compiles to a `*`-quantified group, and several such
  // groups in one pattern are mutually ambiguous, so a NON-matching path
  // backtracks super-linearly regardless of how each group is written
  // (`**/a`×12 + a failing literal took ~1s here; ×16 ~110s). Only `**` spans
  // segment boundaries and causes this — single `*`/`?` are `/`-anchored and
  // stay linear. A real include/exclude has at most two or three `**`; a
  // pattern with more is a mistake, so treat it as no-match rather than let it
  // stall `collectFiles` (which tests every pattern against every file).
  const globstarCount = (normalizedPattern.match(/\*\*/g) ?? []).length;
  if (globstarCount > 4) return false;

  // Convert glob to regex
  let regex = normalizedPattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')  // Escape special regex chars (except * and ?)
    .replace(/\*\*/g, '{{GLOBSTAR}}')       // Temporarily replace **
    .replace(/\*/g, '[^/]*')                // * matches anything except /
    .replace(/\?/g, '.');                   // ? matches any single char

  // Handle ** (globstar) — matches zero or more path segments. Each iteration
  // consumes exactly one segment ending in `/` (`[^/]+/`), so adjacent
  // quantifiers cannot overlap across a `/` — that is what makes the match
  // linear instead of exponential (contrast the old `(?:.+/)?`, whose `.+`
  // spans slashes and backtracks).
  regex = regex
    .replace(/\{\{GLOBSTAR\}\}\//g, '(?:[^/]+/)*')   // **/ → zero or more dirs
    .replace(/\/\{\{GLOBSTAR\}\}/g, '(?:/[^/]+)*')    // /** at end → zero or more trailing segs
    .replace(/\{\{GLOBSTAR\}\}/g, '[^]*');            // bare ** fallback

  return new RegExp('^' + regex + '$').test(normalizedPath);
}

/**
 * Check if a file path matches any pattern in a list.
 */
function matchesAnyPattern(filePath: string, patterns: string[]): boolean {
  return patterns.some(pattern => matchesGlob(filePath, pattern));
}

interface CollectFilesOptions {
  language?: string;
  excludeTests?: boolean;
  includePatterns?: string[];
  excludePatterns?: string[];
  basePath?: string;
  /**
   * #1025: the walk is inside a skipped directory the user asked for (the scan
   * path itself, or one an `include` pattern names), so the default skip list
   * no longer applies.
   */
  optedIn?: boolean;
  /**
   * S4: paths the walk left out and why (a broken or looping symlink, a link
   * out of the scan root, a link to a path the walk already covers, an
   * unreadable directory). The walk appends; the caller reports them.
   */
  skipped?: SkippedPath[];
  /** S4: the scan root's real path, set by the top-level call. */
  rootReal?: string;
  /**
   * Files the walk found but no analyser handles, counted by lower-case
   * extension (`(none)` for a file without one). The walk adds to it; the
   * caller reports the counts. A file left out by `--language`, an
   * include/exclude pattern, `--exclude-tests` or the dot-file rule is not
   * counted, nor is a resource file the analysis reads (`*.properties`,
   * `*.plist`).
   */
  unsupported?: Map<string, number>;
}

/** Resource files the analysis reads although they are not source code (#591, #1311). */
const RESOURCE_FILE_RE = /\.(?:properties|plist)$/i;

/** The key a file is counted under in `CollectFilesOptions.unsupported`. */
export function unsupportedExtensionKey(filePath: string): string {
  return extname(filePath).toLowerCase() || '(none)';
}

/** `CollectFilesOptions.unsupported` as a plain object, extensions in name order. */
export function unsupportedCounts(unsupported: ReadonlyMap<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const ext of [...unsupported.keys()].sort()) out[ext] = unsupported.get(ext) as number;
  return out;
}

export interface SkippedPath {
  path: string;
  reason: 'broken symlink' | 'symlink loop' | 'symlink leaves the scan root' | 'symlink inside the scan root' | 'unreadable';
}

/**
 * S4: what to do with a symlink found in the walk. It is never followed: a
 * target inside the scan root is walked at its real path anyway (so a linked
 * directory is counted once), a target outside it is not the scan's, and a
 * broken or looping link is reported instead of aborting the scan.
 */
async function classifySymlink(fullPath: string, rootReal: string): Promise<SkippedPath['reason']> {
  let target: string;
  try {
    target = await realpath(fullPath);
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'ELOOP' ? 'symlink loop' : 'broken symlink';
  }
  return target === rootReal || target.startsWith(rootReal.endsWith(sep) ? rootReal : rootReal + sep)
    ? 'symlink inside the scan root'
    : 'symlink leaves the scan root';
}

/**
 * #1025: how a config `include` reaches a default-skipped directory at `relDir`
 * (relative to the scan root).
 *
 * - `'names'`: a pattern names this directory — one of its literal segments is
 *   the directory's name and the pattern up to that segment matches `relDir`
 *   (`coverage/**`, `**\/vendor/**`, `packages/*\/coverage/*.js`). The walk
 *   enters it and the default skip list no longer applies below it.
 * - `'above'`: a pattern names a skipped directory that may lie below this one
 *   (`**\/lcov-report/**` reaching `coverage/`). The walk enters it, but
 *   other skipped directories below it stay skipped.
 * - `'none'`: the directory stays skipped.
 */
export function includeReach(
  relDir: string,
  includePatterns: readonly string[] | undefined,
): 'names' | 'above' | 'none' {
  if (!includePatterns || includePatterns.length === 0) return 'none';
  const dir = relDir.replace(/\\/g, '/');
  const name = dir.slice(dir.lastIndexOf('/') + 1);
  let reach: 'above' | 'none' = 'none';
  for (const pattern of includePatterns) {
    const segments = pattern.replace(/\\/g, '/').replace(/^\.\//, '').split('/');
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i];
      if (/[*?]/.test(seg) || !isScanSkippedDirectory(seg)) continue;
      if (seg === name && matchesGlob(dir, segments.slice(0, i + 1).join('/'))) return 'names';
      for (let j = 0; j < i && reach === 'none'; j++) {
        if (matchesGlob(dir, segments.slice(0, j + 1).join('/'))) reach = 'above';
      }
    }
  }
  return reach;
}

export async function collectFiles(targetPath: string, options: CollectFilesOptions = {}): Promise<string[]> {
  const { language, excludeTests = false, includePatterns, excludePatterns, basePath } = options;
  const files: string[] = [];
  const pathStat = await stat(targetPath);

  if (pathStat.isFile()) {
    // Skip test files if excludeTests is enabled
    if (excludeTests && isTestFile(targetPath)) {
      return files;
    }
    const relativePath = basePath ? relative(basePath, targetPath) : targetPath;
    const patternsAllow = (): boolean =>
      !(includePatterns && includePatterns.length > 0 && !matchesAnyPattern(relativePath, includePatterns))
      && !(excludePatterns && matchesAnyPattern(relativePath, excludePatterns));
    if (fileMatchesLanguage(targetPath, language)) {
      // Apply include/exclude patterns
      if (patternsAllow()) files.push(targetPath);
    } else if (options.unsupported && detectLanguage(targetPath) === null && !RESOURCE_FILE_RE.test(targetPath) && patternsAllow()) {
      const ext = unsupportedExtensionKey(targetPath);
      options.unsupported.set(ext, (options.unsupported.get(ext) ?? 0) + 1);
    }
  } else if (pathStat.isDirectory()) {
    // #1025: a scan path that is itself a skipped directory (`scan ./coverage`)
    // is read in full.
    const optedIn = options.optedIn
      || ((!basePath || basePath === targetPath) && SCAN_SKIPPED_DIRECTORIES.includes(basename(targetPath)));
    const rootReal = options.rootReal ?? await realpath(targetPath);
    // #1032: name order, not the filesystem's, so the file set and the point
    // where a size ceiling stops reading are the same on every machine.
    let dirents;
    try {
      dirents = await readdir(targetPath, { withFileTypes: true });
    } catch (e) {
      // S4: an unreadable directory below the root is reported, not fatal.
      if (options.rootReal === undefined) throw e;
      options.skipped?.push({ path: targetPath, reason: 'unreadable' });
      return files;
    }
    const entries = dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      // Skip test directories if excludeTests is enabled
      if (excludeTests && /^(test|tests|__tests__|spec|__mocks__)$/i.test(entry.name)) continue;

      const fullPath = join(targetPath, entry.name);
      const relativePath = basePath ? relative(basePath, fullPath) : fullPath;
      // #1025: dot-files are skipped. Dependencies, generated reports and
      // dot-directories are skipped unless the user asked for them (see
      // `includeReach`). A symlink is checked by name like a directory.
      let childOptedIn = optedIn;
      if (entry.isFile()) {
        if (entry.name.startsWith('.')) continue;
      } else if (!optedIn && isScanSkippedDirectory(entry.name)) {
        const reach = includeReach(relativePath, includePatterns);
        if (reach === 'none') continue;
        childOptedIn = reach === 'names';
      }
      // S4: a symlink is never followed (see classifySymlink).
      if (entry.isSymbolicLink()) {
        if (!entry.name.startsWith('.')) options.skipped?.push({ path: fullPath, reason: await classifySymlink(fullPath, rootReal) });
        continue;
      }

      // Check if directory matches exclude patterns (e.g., dist/**)
      if (excludePatterns && entry.isDirectory()) {
        // Check if the directory itself should be excluded
        const dirPattern = relativePath + '/';
        if (excludePatterns.some(p => matchesGlob(dirPattern, p) || matchesGlob(relativePath, p))) {
          continue;
        }
      }

      files.push(...await collectFiles(fullPath, { ...options, basePath: basePath || targetPath, optedIn: childOptedIn, rootReal }));
    }
  }

  return files;
}

/**
 * #591: project resource files that analysis passes may read (`*.properties`),
 * and `*.plist` property lists, scanned for credentials (#1311). Collected from a directory scan with the same skip rules as `collectFiles`
 * (dot-directories, `SCAN_SKIPPED_DIRECTORIES`, `--exclude-tests`, config
 * `exclude`). Keys
 * are the file paths as found; a file over 1 MB is ignored.
 */
export async function collectResourceFiles(
  targetPath: string,
  options: { excludeTests?: boolean; excludePatterns?: string[]; basePath?: string } = {},
): Promise<Map<string, string>> {
  const { excludeTests = false, excludePatterns, basePath } = options;
  const out = new Map<string, string>();
  const pathStat = await stat(targetPath);
  if (pathStat.isFile()) {
    if (!/\.(?:properties|plist)$/i.test(targetPath) || pathStat.size > 1_000_000) return out;
    if (excludeTests && isTestFile(targetPath)) return out;
    const relativePath = basePath ? relative(basePath, targetPath) : targetPath;
    if (excludePatterns && matchesAnyPattern(relativePath, excludePatterns)) return out;
    out.set(targetPath, readFileSync(targetPath, 'utf-8'));
    return out;
  }
  if (!pathStat.isDirectory()) return out;
  const entries = (await readdir(targetPath, { withFileTypes: true }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    if (entry.name.startsWith('.') || (!entry.isFile() && isScanSkippedDirectory(entry.name))) continue;
    if (excludeTests && /^(test|tests|__tests__|spec|__mocks__)$/i.test(entry.name)) continue;
    const fullPath = join(targetPath, entry.name);
    const relativePath = basePath ? relative(basePath, fullPath) : fullPath;
    if (excludePatterns && entry.isDirectory()) {
      const dirPattern = relativePath + '/';
      if (excludePatterns.some(p => matchesGlob(dirPattern, p) || matchesGlob(relativePath, p))) continue;
    }
    if (!entry.isDirectory() && !entry.isFile()) continue;
    for (const [k, v] of await collectResourceFiles(fullPath, { ...options, basePath: basePath || targetPath })) {
      out.set(k, v);
    }
  }
  return out;
}

interface AnalyzeOptions {
  passOptions?: PassOptions;
  disabledPasses?: string[];
  /** `--include-speculative`, circle-ir `includeSpeculative`. */
  includeSpeculative?: boolean;
  /** Per-file analysis time limit (ms), circle-ir `fileTimeoutMs` (#1007). 0/absent = off. */
  fileTimeoutMs?: number;
  /** S3: the hard bound behind `fileTimeoutMs`; its hooks go to circle-ir `onFileStart` / `onFileEnd`. */
  watchdog?: FileWatchdog;
  /**
   * Per-file project profile resolved by the CLI's
   * `detectProjectProfiles()` (or a forced single profile from
   * `--project-profile`). Forwarded verbatim to circle-ir
   * `AnalyzerOptions.projectProfile`. Added in 3.106.0 (#169).
   */
  projectProfile?: ProjectProfile | Map<string, ProjectProfile>;
  /**
   * `*.properties` and `*.plist` files from the scan set, forwarded to
   * circle-ir `AnalyzerOptions.resources` (#591, #1311). Directory scans only.
   */
  resources?: ReadonlyMap<string, string>;
  /**
   * The npm manifest and lockfile nearest the scan target, forwarded to
   * circle-ir `AnalyzerOptions.dependencyContext.js` (the js-yaml
   * deserialization gate reads the installed major from it).
   */
  dependencyContext?: { js: { packageJson?: string; packageLock?: string } };
}

/**
 * The nearest `package.json` at or above `start`, and the nearest
 * `package-lock.json` / `npm-shrinkwrap.json` at or above that (an npm
 * workspace keeps its one lockfile at the root). Stops at a `.git` directory
 * or the filesystem root. Undefined when neither is found.
 */
export function nearestNpmManifests(start: string): AnalyzeOptions['dependencyContext'] {
  const read = (f: string): string | undefined => { try { return readFileSync(f, 'utf-8'); } catch { return undefined; } };
  let dir = start;
  let packageJson: string | undefined;
  let packageLock: string | undefined;
  for (let i = 0; i < 20; i++) {
    packageJson ??= read(join(dir, 'package.json'));
    if (packageJson !== undefined) packageLock ??= read(join(dir, 'package-lock.json')) ?? read(join(dir, 'npm-shrinkwrap.json'));
    if (packageLock !== undefined || existsSync(join(dir, '.git'))) break;
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return packageJson !== undefined || packageLock !== undefined ? { js: { packageJson, packageLock } } : undefined;
}

/**
 * Syntax errors the parser recovered from (circle-ir `parse_status`). The
 * file was analysed only as far as the parser could read it, so it must not
 * be reported as cleanly scanned.
 */
export function parseErrorsOf(ir: {
  parse_status?: { success: boolean; error_count: number; error_locations: Array<{ line: number }> };
}): ScanResult['parseErrors'] {
  const ps = ir.parse_status;
  if (!ps || ps.success !== false) return undefined;
  const lines = [...new Set(ps.error_locations.map(l => l.line))].sort((a, b) => a - b);
  return { count: Math.max(ps.error_count, lines.length), lines };
}

async function scanFile(filePath: string, language: string, analyzeOpts?: AnalyzeOptions): Promise<ScanResult> {
  try {
    const code = readFileSync(filePath, 'utf-8');
    const result = await analyze(code, filePath, language as SupportedLanguage, {
      passOptions: analyzeOpts?.passOptions,
      disabledPasses: analyzeOpts?.disabledPasses,
      ...(analyzeOpts?.includeSpeculative ? { includeSpeculative: true } : {}),
      ...(analyzeOpts?.projectProfile !== undefined ? { projectProfile: analyzeOpts.projectProfile } : {}),
      ...(analyzeOpts?.fileTimeoutMs ? { fileTimeoutMs: analyzeOpts.fileTimeoutMs } : {}),
      ...(analyzeOpts?.watchdog ? { onFileStart: analyzeOpts.watchdog.onFileStart, onFileEnd: analyzeOpts.watchdog.onFileEnd } : {}),
      ...(analyzeOpts?.dependencyContext ? { dependencyContext: analyzeOpts.dependencyContext } : {}),
    });

    // Security findings from taint flows
    const vulnerabilities: ScanResult['vulnerabilities'] = (result.taint.flows || []).map(flow => flowVulnerability(flow, filePath));

    // Quality findings from analysis passes (dead-code, missing-await, n-plus-one, etc.)
    for (const finding of (result.findings ?? []) as SastFinding[]) {
      vulnerabilities.push(passFindingVulnerability(finding));
    }

    const parseErrors = parseErrorsOf(result);
    return { file: filePath, vulnerabilities: dedupeVulnerabilities(vulnerabilities), ...(parseErrors ? { parseErrors } : {}) };
  } catch (error) {
    return {
      file: filePath,
      vulnerabilities: [],
      error: error instanceof Error ? error.message : 'Unknown error',
      ...(error instanceof AnalysisTimeoutError ? { errorKind: 'timeout' as const } : {}),
    };
  }
}

/**
 * #424 — default source-size ceiling for a project scan, in characters.
 * `0` disables it. Override with `--max-project-source-chars`.
 *
 * Derived from the process's actual V8 heap limit rather than hard-coded,
 * because the binding constraint IS the heap: `analyzeProject` retains every
 * file's full IR for the whole run, so the same character count that is safe
 * under `--max-old-space-size=12288` aborts the process at Node's default.
 *
 * Measured on NIST Juliet Java (40,845 files, ~216M chars) at a 4,192 MB
 * default heap limit:
 *
 *   cap 16M -> completes (2,721 files)
 *   cap 32M -> completes (5,190 files, 9,822 security findings, 54s)
 *   cap 48M -> FATAL ERROR: Ineffective mark-compacts, SIGABRT
 *   cap 64M -> FATAL ERROR: Ineffective mark-compacts, SIGABRT
 *
 * So ~32M chars is safe per 4,192 MB, i.e. ~7,600 chars per MB of heap. The
 * factor below is rounded down to 7,000 for margin, since Juliet's ~5.3 KB
 * average file is denser than typical source and per-file IR size varies by
 * language. A caller that raises `--max-old-space-size` automatically gets a
 * proportionally larger cap; one that needs the whole project regardless
 * passes `--max-project-source-chars 0`.
 *
 * Node-only by design. circle-ir itself must run in the browser, which is why
 * the library option defaults to off and the heap-aware default lives here.
 */
const CHARS_PER_MB_OF_HEAP = 7_000;

/**
 * The default for a runtime with no fixed heap limit (#1032). Bun runs on
 * JavaScriptCore, whose `node:v8` `heap_size_limit` is the *current* heap
 * size (~190 MB, different on every run), so deriving the ceiling from it
 * cut scans at a different file each run. 32M chars is the value measured
 * safe for a default 4 GB Node heap (see above).
 */
export const FIXED_MAX_PROJECT_SOURCE_CHARS = 32_000_000;

export function defaultMaxProjectSourceChars(
  runtime: { bun?: string } = process.versions as { bun?: string },
  heapSizeLimit: () => number = () => getHeapStatistics().heap_size_limit,
): number {
  if (runtime.bun) return FIXED_MAX_PROJECT_SOURCE_CHARS;
  try {
    const heapMb = heapSizeLimit() / (1024 * 1024);
    if (!Number.isFinite(heapMb) || heapMb <= 0) return FIXED_MAX_PROJECT_SOURCE_CHARS;
    return Math.floor(heapMb * CHARS_PER_MB_OF_HEAP);
  } catch {
    // v8 module unavailable for any reason — fall back to the measured-safe
    // value for a default heap rather than to "unlimited".
    return FIXED_MAX_PROJECT_SOURCE_CHARS;
  }
}

// ─── #1324: per-file phase on worker threads ────────────────────────────────

const SCAN_WORKER_KIND = 'cognium-dev-scan-worker';

interface ScanWorkerData {
  kind: typeof SCAN_WORKER_KIND;
  init: CircleAnalyzerOptions;
  logLevel?: LogLevel;
  instrumentFindings: boolean;
  /** `analyze()` options, without the function-valued ones. */
  fileOpts: CircleAnalyzerOptions;
}

interface ScanWorkerTask {
  code: string;
  filePath: string;
  language: SupportedLanguage;
}

/**
 * Start every file's per-file analysis on a pool of `--threads` workers, and
 * return the `analyzeFile` hook that hands `analyzeProject` each file's
 * pending result in its own order. `null` when the scan runs in-process: one
 * thread, one file, or the analyzer was not started from known grammar paths.
 */
function startScanPool(
  files: ReadonlyArray<ScanWorkerTask>,
  projectOpts: CircleAnalyzerOptions,
  threads: number,
): { analyzeFile: NonNullable<CircleAnalyzerOptions['analyzeFile']>; close: () => void } | null {
  const size = scanPoolSize(threads, files.length);
  if (size <= 1 || !analyzerInitOptions) return null;
  const { onFileStart: _s, onFileEnd: _e, analyzeFile: _a, ...fileOpts } = projectOpts;
  const data: ScanWorkerData = {
    kind: SCAN_WORKER_KIND,
    init: analyzerInitOptions,
    ...(appliedLogLevel ? { logLevel: appliedLogLevel } : {}),
    instrumentFindings: process.env.CIRCLE_IR_INSTRUMENT_FINDINGS === '1',
    fileOpts,
  };
  const inProcess = (t: ScanWorkerTask): Promise<CircleIR> => analyze(t.code, t.filePath, t.language, projectOpts);
  const pool = new ScanPool<ScanWorkerTask, CircleIR>({
    size,
    script: new URL(import.meta.url),
    workerData: data,
    runInProcess: inProcess,
    decodeError: decodeScanError,
  });
  const pending = new Map<string, Array<Promise<CircleIR>>>();
  for (const f of files) {
    const p = pool.run({ code: f.code, filePath: f.filePath, language: f.language });
    // Awaited by `analyzeProject` in order; a run that ends early leaves the
    // rest unawaited, which must not surface as unhandled rejections.
    p.catch(() => {});
    const list = pending.get(f.filePath);
    if (list) list.push(p); else pending.set(f.filePath, [p]);
  }
  return {
    analyzeFile: (code, filePath, language) =>
      pending.get(filePath)?.shift() ?? inProcess({ code, filePath, language }),
    close: () => pool.close(),
  };
}

/** Worker-thread entry: analyse the files the main thread sends. */
function runScanWorker(data: ScanWorkerData): void {
  // The listener is attached before the first await: Bun drops a message that
  // reaches a worker with no `message` listener yet. Tasks wait for startup.
  const ready = (async (): Promise<CircleAnalyzerOptions> => {
    if (data.logLevel) setLogLevel(data.logLevel);
    if (data.instrumentFindings) setFindingsInstrumentation(true);
    await initAnalyzer(data.init);
    // S3: the hard bound watches this thread, which is the one a stuck step blocks.
    const watchdog = startFileWatchdog(data.fileOpts.fileTimeoutMs ?? 0);
    return watchdog
      ? { ...data.fileOpts, onFileStart: watchdog.onFileStart, onFileEnd: watchdog.onFileEnd }
      : data.fileOpts;
  })();
  ready.catch((error: unknown) => {
    // Startup failed: the pool sees the thread exit and runs its files in-process.
    console.error(colors.red('Scan worker failed to start:'), error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
  serveScanWorker<ScanWorkerTask, CircleIR>(async (t) => analyze(t.code, t.filePath, t.language, await ready));
}

async function scanProject(
  files: string[],
  language: string | undefined,
  analyzeOpts?: AnalyzeOptions,
  crossFileBudgetMs?: number,
  maxProjectSourceChars?: number,
  threads = 1,
): Promise<{ results: ScanResult[]; crossFileData: CrossFileData }> {
  // #424: the ceiling has to be applied HERE, not only inside analyzeProject.
  // Reading every file up front materialises the whole project's source before
  // analysis starts — on Juliet Java that is ~216M chars (~432 MB as UTF-16)
  // carried for the rest of the run, which is part of the peak the library
  // ceiling is trying to stay under. Files past the budget are never read.
  const sourceCap = maxProjectSourceChars ?? defaultMaxProjectSourceChars();
  const filesWithCode: Array<{ code: string; filePath: string; language: SupportedLanguage }> = [];
  let sourceChars = 0;
  let readTruncated = false;
  // #1306: a file that cannot be read (EACCES, removed since the walk) is
  // reported as not analysed; it no longer ends the scan with no report.
  const unreadable: ScanResult[] = [];
  for (const f of files) {
    let code: string;
    try {
      code = readFileSync(f, 'utf-8');
    } catch (e) {
      const why = (e as NodeJS.ErrnoException).code ?? (e instanceof Error ? e.message : String(e));
      unreadable.push({ file: f, vulnerabilities: [], error: `could not read the file (${why}); file skipped` });
      continue;
    }
    // A first file that alone exceeds the cap is KEPT, so a scan is never
    // silently empty. `maxProjectSourceChars` is therefore not passed to
    // `analyzeProject` below: its own check has no such exemption and would
    // drop that file again, analysing zero files while later files were never
    // read. The cap is enforced here, once.
    if (sourceCap > 0 && sourceChars + code.length > sourceCap && filesWithCode.length > 0) {
      readTruncated = true;
      break;
    }
    sourceChars += code.length;
    filesWithCode.push({
      code,
      filePath: f,
      language: (language || detectLanguage(f)) as SupportedLanguage,
    });
  }

  const projectOpts: CircleAnalyzerOptions = {
    passOptions: analyzeOpts?.passOptions,
    disabledPasses: analyzeOpts?.disabledPasses,
    // 3.89.2 (cli): surface the circle-ir cross-file budget via CLI flag /
    // env. Omitted → library default (300_000 ms / 5 min) applies. 0 →
    // unlimited (legacy pre-3.89.0 behaviour).
    ...(crossFileBudgetMs !== undefined ? { crossFileBudgetMs } : {}),
    // 3.106.0 (#169): per-file project-profile map (from detector or forced).
    ...(analyzeOpts?.projectProfile !== undefined ? { projectProfile: analyzeOpts.projectProfile } : {}),
    // #591: `*.properties` from the scan set, for passes that resolve config-held values;
    // #1311: `*.plist`, scanned for credentials.
    ...(analyzeOpts?.resources !== undefined && analyzeOpts.resources.size > 0 ? { resources: analyzeOpts.resources } : {}),
    ...(analyzeOpts?.fileTimeoutMs ? { fileTimeoutMs: analyzeOpts.fileTimeoutMs } : {}),
    ...(analyzeOpts?.watchdog ? { onFileStart: analyzeOpts.watchdog.onFileStart, onFileEnd: analyzeOpts.watchdog.onFileEnd } : {}),
    ...(analyzeOpts?.dependencyContext ? { dependencyContext: analyzeOpts.dependencyContext } : {}),
    // A Java helper can print to a response-backed PrintStream opened in
    // another file. `analyzeProject` decides this for its own per-file loop;
    // the worker pool below analyses each file without it, so pass it here.
    ...(javaProjectOpensResponseStream(filesWithCode) ? { javaOpensResponseStream: true } : {}),
    // The same for what a JS/TS module defines as an ORM model or repository.
    jsOrmEvidence: jsOrmEvidence(filesWithCode),
    // The speculative Flask IDOR rule needs the models the project gives an
    // owner, usually declared in another module; worked out here for the same reason.
    ...(analyzeOpts?.includeSpeculative
      ? { includeSpeculative: true, pythonOwnedModels: pythonProjectOwnedModels(filesWithCode) }
      : {}),
  };
  // #1324: with more than one thread, the per-file phase runs on a worker pool.
  // At one thread this is the in-process loop, unchanged.
  const pool = startScanPool(filesWithCode, projectOpts, threads);
  let projectResult;
  try {
    projectResult = await analyzeProject(filesWithCode, pool ? { ...projectOpts, analyzeFile: pool.analyzeFile } : projectOpts);
  } finally {
    pool?.close();
  }

  const results: ScanResult[] = projectResult.files.map(({ file, analysis }) => {
    const vulnerabilities: ScanResult['vulnerabilities'] = (analysis.taint.flows || []).map(flow => flowVulnerability(flow, file));
    for (const finding of (analysis.findings ?? []) as SastFinding[]) {
      vulnerabilities.push(passFindingVulnerability(finding));
    }
    const parseErrors = parseErrorsOf(analysis);
    return { file, vulnerabilities: dedupeVulnerabilities(vulnerabilities), ...(parseErrors ? { parseErrors } : {}) };
  });
  results.push(...unreadable);
  // #1311: findings in resource files (`*.plist`), which have no per-file analysis.
  const resourceResults = new Map<string, ScanResult>();
  for (const finding of projectResult.resource_findings ?? []) {
    let r = resourceResults.get(finding.file);
    if (r === undefined) {
      r = { file: finding.file, vulnerabilities: [] };
      resourceResults.set(finding.file, r);
      results.push(r);
    }
    r.vulnerabilities.push({
      type: finding.rule_id,
      severity: finding.severity,
      message: finding.message,
      line: finding.line,
      cwe: finding.cwe,
      fix: finding.fix,
      category: finding.category,
    });
  }
  // #1007: a file skipped by --file-timeout-ms is reported as an error, never as clean.
  for (const t of projectResult.timed_out_files ?? []) {
    results.push({
      file: t.file,
      vulnerabilities: [],
      error: `analysis timed out after ${t.elapsed_ms}ms (at ${t.phase}); file skipped`,
      errorKind: 'timeout',
    });
  }
  for (const f of projectResult.failed_files ?? []) {
    results.push({
      file: f.file,
      vulnerabilities: [],
      error: `analysis failed: ${f.message}; file skipped`,
    });
  }

  // #1306: every file asked for and given no result above is named, never left to read as clean:
  // past the ceiling it was never read; read but in none of analyzeProject's lists, it has no result.
  const covered = new Set(results.map(r => r.file));
  const read = new Set(filesWithCode.map(f => f.filePath));
  const unanalysedFiles = files
    .filter(f => !covered.has(f))
    .map(file => ({
      file,
      reason: (!read.has(file) || projectResult.project_size_budget_exceeded === true ? 'project-size-ceiling' : 'no-result') as
        'project-size-ceiling' | 'no-result',
    }));

  return {
    results,
    crossFileData: {
      ...(unanalysedFiles.length > 0 ? { unanalysedFiles } : {}),
      taintPaths: projectResult.taint_paths,
      crossFileCalls: projectResult.cross_file_calls,
      // 3.89.0 (#141): forward the partial-result marker so formatters can
      // warn the user and downstream tooling can treat the path list as a floor.
      budgetExceeded: projectResult.cross_file_budget_exceeded === true,
      // #424: the per-file phase stopped at the size ceiling, so `results`
      // covers only part of the project.
      projectSizeBudgetExceeded: readTruncated || projectResult.project_size_budget_exceeded === true,
      filesAnalysed: projectResult.files.length,
      filesTotal: files.length,
      entryPathDropped: projectResult.entry_path_dropped ?? 0,
    },
  };
}

/** Write a scan report to the `-o` file, or to stdout. */
function writeReport(output: string, outputFile: string | undefined): void {
  if (outputFile) {
    writeFileSync(outputFile, output);
    // 3.89.2: status to stderr — keeps stdout consistent across with/without --output.
    console.error(colors.green(`Results written to ${outputFile}`));
  } else if (output.trim()) {
    writeStdout(output + '\n');
  }
}

// ─── Shared WASM initialization ──────────────────────────────────────────────

/** #1324: the grammar paths the analyzer was started with, for scan workers. */
let analyzerInitOptions: CircleAnalyzerOptions | undefined;

async function initAnalyzerRecorded(opts: CircleAnalyzerOptions): Promise<void> {
  await initAnalyzer(opts);
  analyzerInitOptions = opts;
}

async function initWasm(spin: Spinner | null): Promise<void> {
  const isStandalone = import.meta.url.includes('/$bunfs/');

  if (isStandalone) {
    const { dirname, join } = await import('path');
    const binaryDir = dirname(process.execPath);
    const cwd = process.cwd();

    let scriptDir: string | null = null;
    if (!import.meta.url.includes('/$bunfs/')) {
      try {
        const { fileURLToPath } = await import('url');
        scriptDir = dirname(fileURLToPath(import.meta.url));
      } catch { /* not a file:// URL */ }
    }

    const wasmLocations = [
      join(binaryDir, 'wasm'),
      join(cwd, 'wasm'),
      join(binaryDir, '..', 'wasm'),
      ...(scriptDir ? [
        join(scriptDir, 'wasm'),
        join(scriptDir, '..', 'wasm'),
        join(scriptDir, '..', 'node_modules', 'circle-ir', 'dist', 'wasm'),
      ] : []),
    ];

    let wasmDir: string | null = null;
    for (const location of wasmLocations) {
      if (existsSync(location) && existsSync(join(location, 'web-tree-sitter.wasm'))) {
        wasmDir = location;
        break;
      }
    }

    if (wasmDir) {
      await initAnalyzerRecorded({
        wasmPath: join(wasmDir, 'web-tree-sitter.wasm'),
        languagePaths: {
          bash: join(wasmDir, 'tree-sitter-bash.wasm'),
          go: join(wasmDir, 'tree-sitter-go.wasm'),
          java: join(wasmDir, 'tree-sitter-java.wasm'),
          javascript: join(wasmDir, 'tree-sitter-javascript.wasm'),
          typescript: join(wasmDir, 'tree-sitter-typescript.wasm'),
          python: join(wasmDir, 'tree-sitter-python.wasm'),
          rust: join(wasmDir, 'tree-sitter-rust.wasm'),
          html: join(wasmDir, 'tree-sitter-html.wasm'),
          csharp: join(wasmDir, 'tree-sitter-csharp.wasm'),
          tsx: join(wasmDir, 'tree-sitter-tsx.wasm'),
        }
      });
    } else {
      if (spin) spin.fail('WASM files not found');
      console.error(colors.red('\nError: WASM files not found'));
      console.error('The cognium binary requires WASM files to be present in a "wasm/" directory.');
      console.error('\nExpected locations (searched in order):');
      for (const loc of wasmLocations) {
        console.error(`  - ${loc}`);
      }
      console.error('\nPlease ensure the wasm/ directory is located next to the binary or in your current directory.');
      console.error('Download from: https://github.com/cogniumhq/cognium/releases');
      process.exit(2);
    }
  } else {
    // Use createRequire to locate circle-ir's actual package directory.
    // This works regardless of npm hoisting structure (unlike import.meta.url
    // relative paths, which break when bun bundles the code).
    const require = createRequire(import.meta.url);
    const circleIrPkg = require.resolve('circle-ir/package.json');
    const wasmBasePath = join(dirname(circleIrPkg), 'dist', 'wasm') + '/';
    // `typescript` must load the TypeScript grammar (both branches). With the
    // JavaScript grammar, TS-only syntax parses as error-recovered garbage —
    // an interface method signature `query(sql: string): Promise<T>;` became
    // a `query(...)` call, reported as sql_injection + missing-await (#409).
    // circle-ir itself switched grammars in 3.24.0 (#5); this explicit map
    // silently overrode that.
    await initAnalyzerRecorded({
      wasmPath: wasmBasePath + 'web-tree-sitter.wasm',
      languagePaths: {
        bash: wasmBasePath + 'tree-sitter-bash.wasm',
        go: wasmBasePath + 'tree-sitter-go.wasm',
        java: wasmBasePath + 'tree-sitter-java.wasm',
        javascript: wasmBasePath + 'tree-sitter-javascript.wasm',
        typescript: wasmBasePath + 'tree-sitter-typescript.wasm',
        python: wasmBasePath + 'tree-sitter-python.wasm',
        rust: wasmBasePath + 'tree-sitter-rust.wasm',
        html: wasmBasePath + 'tree-sitter-html.wasm',
        csharp: wasmBasePath + 'tree-sitter-csharp.wasm',
        tsx: wasmBasePath + 'tree-sitter-tsx.wasm',
      }
    });
  }
}

// ─── Project profile helpers (3.106.0, #169) ────────────────────────────────

/**
 * Build the output-side `ProjectProfileSummary` from the detector's
 * `ResolvedModule[]` and the per-file profile map. Returns `undefined`
 * when detection was disabled or yielded zero modules (so formatters can
 * omit the field cleanly).
 */
function buildProfileSummary(
  scanRoot: string,
  modules: ResolvedModule[],
  resolvedProfiles: Map<string, ProjectProfile> | undefined,
): ProjectProfileSummary | undefined {
  if (!resolvedProfiles) return undefined;
  if (modules.length === 0 && resolvedProfiles.size === 0) return undefined;

  let unknownFileCount = 0;
  for (const p of resolvedProfiles.values()) {
    if (p === 'unknown') unknownFileCount++;
  }

  return {
    scanRoot,
    modules: modules.map(m => ({
      root: relative(scanRoot, m.module.root) || '.',
      profile: m.profile,
      reasons: m.reasons,
      buildSystem: m.module.buildSystem,
    })),
    unknownFileCount,
  };
}

/**
 * One-line summary of detected modules for the spinner status line.
 * Lists distinct profile strings + module count.
 */
function summarizeModules(modules: ResolvedModule[]): string {
  if (modules.length === 0) return 'no build files detected';
  const counts = new Map<string, number>();
  for (const m of modules) {
    counts.set(m.profile, (counts.get(m.profile) ?? 0) + 1);
  }
  const parts = [...counts.entries()]
    .map(([profile, count]) => `${profile}×${count}`)
    .sort();
  return `${modules.length} module(s): ${parts.join(', ')}`;
}

/**
 * Print per-module resolution table to stderr for `--project-profile-explain`.
 * Format: one line per module showing relative path, resolved profile, and
 * the reason chain that produced it.
 */
function printProfileExplain(
  scanRoot: string,
  detection: { modules: ResolvedModule[]; unknownFiles: string[] },
): void {
  const out: string[] = [];
  out.push(colors.bold('Project profile detection'));
  out.push(`  Scan root: ${scanRoot}`);
  out.push(`  Modules:   ${detection.modules.length}`);
  out.push(`  Unknown files (no enclosing module): ${detection.unknownFiles.length}`);
  out.push('');

  if (detection.modules.length === 0) {
    out.push('  (no pom.xml, build.gradle, or build.gradle.kts found)');
  } else {
    for (const r of detection.modules) {
      const rel = relative(scanRoot, r.module.root) || '.';
      out.push(`  ${colors.cyan(termSafe(rel || '.'))}  →  ${colors.bold(r.profile)}`);
      out.push(`     build: ${r.module.buildSystem}  (${termSafe(relative(scanRoot, r.module.buildFile))})`);
      if (r.module.artifactId) {
        out.push(`     coords: ${r.module.groupId ?? '?'}:${r.module.artifactId}:${r.module.version ?? '?'}`);
      }
      out.push(`     reasons: ${r.reasons.join(' → ')}`);
      out.push('');
    }
  }
  process.stderr.write(out.join('\n') + '\n');
}

// ─── Scan command ────────────────────────────────────────────────────────────

async function runScan(targetPath: string, options: ScanOptions): Promise<void> {
  const spin = options.quiet ? null : spinner('Initializing analyzer...').start();

  // Load configuration from profile or default cognium.config.json
  const config = loadConfig(options.profile);
  let passOptions: PassOptions = {};
  let disabledPasses: string[] = [];
  let suppressions: Suppression[] = [];

  if (config) {
    const converted = convertConfigToPassOptions(config);
    passOptions = converted.passOptions;
    disabledPasses = converted.disabledPasses;
    suppressions = config.suppressions ?? [];

    if (!options.quiet) {
      // 3.89.2: status to stderr so --format json|sarif stdout stays clean.
      console.error(colors.dim(`Loaded config: ${options.profile || 'cognium.config.json'}`));
    }
  }

  // Merge CLI --disable-pass with config-based disabled passes
  if (options.disablePass) {
    const cliDisabled = options.disablePass.split(',').map(p => p.trim()).filter(Boolean);
    for (const p of cliDisabled) {
      if (!disabledPasses.includes(p)) {
        disabledPasses.push(p);
      }
    }
  }

  // Apply config-level severity/category defaults (CLI flags override)
  if (!options.severity && config?.severity) {
    // #1006: validate the config's value too, before any file is read.
    options.severity = parseSeverity(config.severity);
  }
  if (!options.category && config?.categories?.length) {
    options.category = config.categories.join(',');
  }

  try {
    await initWasm(spin);

    if (spin) spin.text = 'Collecting files...';

    const absPath = resolve(targetPath);
    if (!existsSync(absPath)) {
      if (spin) spin.fail(`Path not found: ${absPath}`);
      process.exit(2);
    }

    const skippedPaths: SkippedPath[] = [];
    const unsupported = new Map<string, number>();
    const files = await collectFiles(absPath, {
      language: options.language,
      excludeTests: options.excludeTests,
      includePatterns: config?.include,
      excludePatterns: config?.exclude,
      basePath: absPath,
      skipped: skippedPaths,
      unsupported,
    });
    for (const p of skippedPaths) {
      if (p.reason !== 'symlink inside the scan root') console.error(colors.yellow(`⚠ Not scanned: ${termSafe(relative(absPath, p.path) || p.path)} (${p.reason})`));
    }
    const unsupportedFiles = unsupportedCounts(unsupported);
    const unsupportedTotal = unsupportedFileTotal(unsupportedFiles);

    if (files.length === 0) {
      if (spin) spin.warn('No supported files found');
      if (!options.quiet && unsupportedTotal > 0) {
        console.error(colors.dim(`${unsupportedTotal} file(s) skipped: no analyser for their type (${termSafe(unsupportedFilesText(unsupportedFiles))})`));
      }
      // A JSON or SARIF report, and any -o file, is still written: a CI step
      // that uploads it must get a valid empty run, not a missing file. It
      // names the files that were skipped.
      if (options.format !== 'text' || options.output) {
        const skipped: CrossFileData | undefined = unsupportedTotal > 0
          ? { taintPaths: [], crossFileCalls: [], filesTotal: 0, filesAnalysed: 0, unsupportedFiles }
          : undefined;
        const empty = options.format === 'json' ? formatJSON([], skipped) : options.format === 'sarif' ? formatSARIF([], skipped) : formatResults([], undefined, skipped);
        writeReport(empty, options.output);
      }
      await exitAfterFlush(0);
      return;
    }

    let results: ScanResult[];
    let crossFileData: CrossFileData | undefined;

    // 3.106.0 (#169): resolve per-file project profile. CLI flag wins over
    // config; `--no-project-profile` disables auto-detection entirely.
    // Detection is skipped when scanning a single file (no module concept).
    const forcedProfile = options.projectProfile ?? config?.profile;
    const profileOverrides = config?.profileOverrides;
    const detectionEnabled =
      !options.noProjectProfile &&
      (await stat(absPath)).isDirectory();

    let resolvedProfiles: Map<string, ProjectProfile> | undefined;
    let detectedModules: ResolvedModule[] = [];
    if (detectionEnabled) {
      if (spin) spin.text = 'Detecting project profile...';
      const detection = await detectProjectProfiles(absPath, {
        forcedProfile,
        overrides: profileOverrides,
      });
      resolvedProfiles = detection.profileByFile;
      detectedModules = detection.modules;

      if (options.projectProfileExplain) {
        if (spin) spin.stop();
        printProfileExplain(absPath, detection);
        return;
      }

      if (!options.quiet && detectedModules.length > 0) {
        const summary = summarizeModules(detectedModules);
        console.error(colors.dim(`Project profile: ${summary}`));
      }
    } else if (forcedProfile && !options.noProjectProfile) {
      // Single-file scan + forced profile → wrap as a single-string profile.
      resolvedProfiles = undefined;
    }

    // Prepare analyze options from config
    const analyzeOpts: AnalyzeOptions = {
      passOptions,
      disabledPasses,
      ...(options.includeSpeculative ? { includeSpeculative: true } : {}),
      ...(options.fileTimeoutMs ? { fileTimeoutMs: options.fileTimeoutMs } : {}),
      ...(resolvedProfiles
        ? { projectProfile: resolvedProfiles }
        : forcedProfile && !options.noProjectProfile
          ? { projectProfile: forcedProfile }
          : {}),
    };
    const isDir = (await stat(absPath)).isDirectory();
    const npm = nearestNpmManifests(isDir ? absPath : dirname(absPath));
    if (npm) analyzeOpts.dependencyContext = npm;
    // S3: `--file-timeout-ms` is checked between phases; the watchdog bounds a
    // step that never yields (see file-watchdog.ts).
    const watchdog = startFileWatchdog(options.fileTimeoutMs ?? 0);
    if (watchdog) analyzeOpts.watchdog = watchdog;

    if (isDir) {
      if (spin) spin.text = `Running project analysis on ${files.length} file(s)...`;
      analyzeOpts.resources = await collectResourceFiles(absPath, {
        excludeTests: options.excludeTests,
        excludePatterns: config?.exclude,
        basePath: absPath,
      });
      const projectScan = await scanProject(files, options.language, analyzeOpts, options.crossFileBudgetMs, options.maxProjectSourceChars, options.threads);
      results = projectScan.results;
      crossFileData = projectScan.crossFileData;
      if (skippedPaths.length > 0) crossFileData = { ...crossFileData, skippedPaths: skippedPaths.map(p => ({ path: relative(absPath, p.path) || p.path, reason: p.reason })) };
      if (unsupportedTotal > 0) crossFileData = { ...crossFileData, unsupportedFiles };
    } else {
      if (spin) spin.text = `Scanning ${files.length} file(s)...`;

      results = [];
      let processed = 0;

      const formatCurrentFile = (file: string): string => {
        // Escaped, then shortened to keep the spinner line readable (#1305 R1).
        return spinnerFileLabel(relative(absPath, file) || file);
      };

      // Process files with concurrency
      const concurrency = options.threads;
      for (let i = 0; i < files.length; i += concurrency) {
        const batch = files.slice(i, i + concurrency);
        const batchResults = await Promise.all(
          batch.map(async (file) => {
            const lang = options.language || detectLanguage(file);
            if (!lang) return null;
            if (spin) spin.text = `Scanning ${formatCurrentFile(file)}... (${processed}/${files.length})`;
            return scanFile(file, lang, analyzeOpts);
          })
        );

        for (const result of batchResults) {
          if (result) results.push(result);
        }

        processed += batch.length;
        if (spin) spin.text = `Scanning... (${processed}/${files.length})`;
      }
    }
    watchdog?.stop();

    // Files not analysed (errors, timeouts) and files only partly parsed are
    // counted on the status line too, so JSON and SARIF runs show them.
    const notAnalysed = results.filter(r => r.error).length;
    const partlyParsed = results.filter(r => !r.error && r.parseErrors).length;

    // #424 — on a truncated run this said `Scanned <discovered> file(s)`,
    // overstating what was actually analysed.
    if (spin) {
      const analysed = crossFileData?.projectSizeBudgetExceeded
        ? (crossFileData.filesAnalysed ?? files.length)
        : files.length;
      const line = analysed === files.length
        ? `Scanned ${files.length} file(s)`
        : `Scanned ${analysed} of ${files.length} file(s) — stopped at the project size ceiling`;
      const problems = [
        notAnalysed > 0 ? `${notAnalysed} not analysed` : '',
        partlyParsed > 0 ? `${partlyParsed} with syntax errors` : '',
      ].filter(Boolean).join(', ');
      if (problems) spin.warn(`${line} (${problems})`);
      else spin.succeed(line);
    }

    // Apply suppressions from config
    // Use cwd as base path since suppression files are relative to project root
    if (suppressions.length > 0) {
      const beforeCount = results.reduce((sum, r) => sum + r.vulnerabilities.length, 0)
        + (crossFileData?.taintPaths.length ?? 0);
      const matched = new Set<number>();
      const needsLines = suppressions.some(s => s.snippet && collapseWs(s.snippet).length > 0);
      const lineCache = new Map<string, string[] | null>();
      const lineAt = needsLines
        ? (file: string, line: number): string | undefined => {
            let lines = lineCache.get(file);
            if (lines === undefined) {
              try {
                lines = readFileSync(file, 'utf-8').split('\n');
              } catch {
                lines = null;
              }
              lineCache.set(file, lines);
            }
            if (!lines || line < 1) return undefined;
            return lines[line - 1];
          }
        : undefined;
      const match: SuppressionMatch = { lineAt, matched };
      results = applySuppressionsToResults(results, suppressions, process.cwd(), match);
      if (crossFileData) {
        crossFileData.taintPaths = applySuppressionsToTaintPaths(
          crossFileData.taintPaths,
          suppressions,
          process.cwd(),
          match,
        );
      }
      const afterCount = results.reduce((sum, r) => sum + r.vulnerabilities.length, 0)
        + (crossFileData?.taintPaths.length ?? 0);
      if (!options.quiet && beforeCount !== afterCount) {
        // 3.89.2: status to stderr (stdout reserved for payload).
        console.error(colors.dim(`Suppressed ${beforeCount - afterCount} finding(s) via config`));
      }
      if (!options.quiet) reportStaleSuppressions(suppressions, matched);
    }

    // Filter by severity if specified
    const severityOrder = ['low', 'medium', 'high', 'critical'];

    if (options.severity) {
      if (typeof options.severity !== 'string') {
        throw new Error('--severity requires a value. Valid levels: low, medium, high, critical');
      }
      // Check if multiple severities are specified (comma-separated)
      if (options.severity.includes(',')) {
        const allowedSeverities = options.severity.split(',').map(s => s.trim().toLowerCase());
        for (const result of results) {
          result.vulnerabilities = result.vulnerabilities.filter(v =>
            allowedSeverities.includes(v.severity.toLowerCase())
          );
        }
        if (crossFileData) {
          crossFileData.taintPaths = crossFileData.taintPaths.filter(p =>
            allowedSeverities.includes((SINK_SEVERITY[p.sink.type as SinkType] ?? 'high').toLowerCase())
          );
        }
      } else {
        // Single severity: treat as minimum level
        const minSeverityIndex = severityOrder.indexOf(options.severity.toLowerCase());
        if (minSeverityIndex === -1) {
          throw new Error(`Invalid severity level: ${options.severity}. Must be one of: low, medium, high, critical`);
        }
        for (const result of results) {
          result.vulnerabilities = result.vulnerabilities.filter(v =>
            severityOrder.indexOf(v.severity) >= minSeverityIndex
          );
        }
        if (crossFileData) {
          crossFileData.taintPaths = crossFileData.taintPaths.filter(p => {
            const sev = SINK_SEVERITY[p.sink.type as SinkType] ?? 'high';
            return severityOrder.indexOf(sev) >= minSeverityIndex;
          });
        }
      }
    }

    // Filter by excluded CWEs if specified
    if (options.excludeCwe) {
      if (typeof options.excludeCwe !== 'string') {
        throw new Error('--exclude-cwe requires a value. Example: --exclude-cwe CWE-330,CWE-327');
      }
      const excludedCwes = options.excludeCwe.split(',').map(c => c.trim().toUpperCase());
      for (const result of results) {
        result.vulnerabilities = result.vulnerabilities.filter(v => {
          if (!v.cwe) return true; // Keep vulnerabilities without CWE
          const cweNumber = v.cwe.toUpperCase();
          return !excludedCwes.includes(cweNumber);
        });
      }
      if (crossFileData) {
        crossFileData.taintPaths = crossFileData.taintPaths.filter(p =>
          !excludedCwes.includes(p.sink.cwe.toUpperCase())
        );
      }
    }

    // Filter by category if specified
    if (options.category) {
      if (typeof options.category !== 'string') {
        throw new Error('--category requires a value. Valid categories: security, reliability, performance, maintainability, architecture');
      }
      const allowedCategories = options.category.split(',').map(c => c.trim().toLowerCase());
      for (const result of results) {
        result.vulnerabilities = result.vulnerabilities.filter(v =>
          allowedCategories.includes(v.category.toLowerCase())
        );
      }
      // Cross-file taint paths are always security findings; exclude them when security isn't requested
      if (crossFileData && !allowedCategories.includes('security')) {
        crossFileData.taintPaths = [];
        crossFileData.entryPathDropped = 0;
      }
    }

    // Count findings by category
    const allVulns = results.reduce((acc: ScanResult['vulnerabilities'], r) => acc.concat(r.vulnerabilities), []);
    const totalVulns = allVulns.length;
    const securityCount = allVulns.filter(v => v.category === 'security').length + (crossFileData?.taintPaths.length ?? 0);
    const qualityCount = allVulns.filter(v => v.category !== 'security').length;
    const errors = results.filter(r => r.error).length;

    const crossFilePaths = crossFileData?.taintPaths.length ?? 0;

    // Only output if there are findings, errors, or verbose/output file requested
    // Always output for JSON/SARIF formats (structured output expected)
    // #424 — a truncated scan must never be silent. Without the last clause,
    // a project stopped at the size ceiling whose analysed subset happens to
    // have no findings skips BOTH the ceiling warning and the
    // `N of M file(s) analysed` summary, and exits 0 — which is precisely the
    // clean-scan claim over unread files this change exists to prevent.
    // Likewise a file not fully analysed, a budget cut or a gate drop (`notices`).
    const notices = scanNotifications(results, crossFileData);
    const truncated = crossFileData?.projectSizeBudgetExceeded === true;
    const shouldOutput = totalVulns > 0 || crossFilePaths > 0 || errors > 0 || options.verbose || options.output || options.format !== 'text' || truncated || notices.length > 0;

    // 3.106.0 (#169) — assemble the project-profile summary for output and
    // tag each vulnerability with its file's resolved profile.
    const profileSummary = buildProfileSummary(absPath, detectedModules, resolvedProfiles);
    if (resolvedProfiles) {
      for (const r of results) {
        const p = resolvedProfiles.get(r.file);
        if (!p || p === 'unknown') continue;
        for (const v of r.vulnerabilities) v.profile = p;
      }
    }

    if (shouldOutput) {
      // Output results
      let output: string;
      switch (options.format) {
        case 'json':
          output = formatJSON(results, crossFileData, profileSummary);
          break;
        case 'sarif':
          output = formatSARIF(results, crossFileData, profileSummary);
          break;
        default:
          output = formatResults(results, options.verbose, crossFileData, profileSummary);
      }

      writeReport(output, options.output);

      // Summary
      if (!options.quiet && options.format === 'text') {
        writeStdout('\n');
        // #424: when the size ceiling truncated the scan, `files` is what was
        // DISCOVERED, not what was analysed. Reporting the discovered count
        // here would state a clean scan of files that were never opened —
        // exactly the confusion `project_size_budget_exceeded` exists to stop.
        const scanned = crossFileData?.projectSizeBudgetExceeded
          ? (crossFileData.filesAnalysed ?? files.length)
          : files.length;
        const scannedLabel = crossFileData?.projectSizeBudgetExceeded
          ? `${scanned} of ${crossFileData.filesTotal ?? files.length} file(s) analysed`
          : `${scanned} file(s)`;
        if (securityCount > 0) {
          writeStdout(colors.red(`Found ${securityCount} security finding(s) in ${scannedLabel}`) + '\n');
        }
        if (qualityCount > 0) {
          const label = securityCount > 0 ? 'Also found' : 'Found';
          writeStdout(colors.yellow(`${label} ${qualityCount} code quality finding(s) in ${scannedLabel}`) + '\n');
        }
        if (securityCount === 0 && qualityCount === 0 && options.verbose) {
          writeStdout(colors.green(`No findings in ${scannedLabel}`) + '\n');
        }
        if (errors > 0) {
          writeStdout(colors.yellow(`${errors} file(s) had errors during analysis and were not analysed`) + '\n');
        }
        if (partlyParsed > 0) {
          writeStdout(colors.yellow(`${partlyParsed} file(s) had syntax errors; findings in them may be incomplete`) + '\n');
        }
        if (options.verbose && unsupportedTotal > 0) {
          writeStdout(colors.dim(`${unsupportedTotal} file(s) skipped: no analyser for their type (${termSafe(unsupportedFilesText(unsupportedFiles))})`) + '\n');
        }
      }
    }

    // Exit code: 1 for security findings, 0 for quality-only or clean
    await exitAfterFlush(securityCount > 0 ? 1 : 0);

  } catch (error) {
    if (spin) spin.fail('Analysis failed');
    console.error(colors.red(error instanceof Error ? error.message : 'Unknown error'));
    await exitAfterFlush(EXIT_ERROR);
  }
}

// ─── Metrics command ─────────────────────────────────────────────────────────

/**
 * Format a metric name for display: replace underscores with spaces, pad to 28 chars.
 */
function fmtMetricName(name: string): string {
  return name.replace(/_/g, ' ').padEnd(28);
}

/**
 * Format a metric value for display: right-align the numeric value and append unit.
 */
function fmtMetricValue(value: number, unit?: string): string {
  const num = Number.isInteger(value)
    ? value.toString()
    : value.toFixed(2);
  return unit ? `${num} ${unit}` : num;
}

async function runMetrics(targetPath: string, options: MetricsOptions): Promise<void> {
  const spin = options.quiet ? null : spinner('Initializing analyzer...').start();

  // Load config for include/exclude patterns and pass options
  const config = loadConfig(options.profile);
  let passOptions: PassOptions = {};
  let disabledPasses: string[] = [];

  if (config) {
    const converted = convertConfigToPassOptions(config);
    passOptions = converted.passOptions;
    disabledPasses = converted.disabledPasses;

    if (!options.quiet) {
      // 3.89.2: status to stderr so --format json stdout stays clean.
      console.error(colors.dim(`Loaded config: ${options.profile || 'cognium.config.json'}`));
    }
  }

  try {
    await initWasm(spin);

    if (spin) spin.text = 'Collecting files...';

    const absPath = resolve(targetPath);
    if (!existsSync(absPath)) {
      if (spin) spin.fail(`Path not found: ${absPath}`);
      process.exit(2);
    }

    const skippedPaths: SkippedPath[] = [];
    const files = await collectFiles(absPath, {
      language: options.language,
      excludeTests: options.excludeTests,
      includePatterns: config?.include,
      excludePatterns: config?.exclude,
      basePath: absPath,
      skipped: skippedPaths,
    });
    for (const p of skippedPaths) {
      if (p.reason !== 'symlink inside the scan root') console.error(colors.yellow(`⚠ Not scanned: ${termSafe(relative(absPath, p.path) || p.path)} (${p.reason})`));
    }

    if (files.length === 0) {
      if (spin) spin.warn('No supported files found');
      return;
    }

    // Collect metrics per file
    const fileMetricsList: FileMetrics[] = [];
    let processed = 0;
    const totalFiles = files.length;

    for (const file of files) {
      const lang = options.language || detectLanguage(file);
      if (!lang) { processed++; continue; }

      if (spin) {
        const label = spinnerFileLabel(relative(absPath, file) || file);
        spin.text = `Analyzing ${label}... (${processed}/${totalFiles})`;
      }

      try {
        const code = readFileSync(file, 'utf-8');
        const result = await analyze(code, file, lang as SupportedLanguage, {
          passOptions,
          disabledPasses,
        });
        if (result.metrics) {
          fileMetricsList.push(result.metrics);
        }
      } catch {
        // Skip files that fail to parse
      }
      processed++;
    }

    if (spin) spin.succeed(`Analyzed ${files.length} file(s)`);

    // Filter by category if specified
    let allowedCategories: string[] | null = null;
    if (options.category) {
      allowedCategories = options.category.split(',').map(c => c.trim().toLowerCase());
    }

    const filtered = fileMetricsList.map(fm => ({
      file: fm.file,
      metrics: allowedCategories
        ? fm.metrics.filter(m => allowedCategories!.includes(m.category))
        : fm.metrics,
    })).filter(fm => fm.metrics.length > 0);

    const totalMetrics = filtered.reduce((sum, fm) => sum + fm.metrics.length, 0);

    // Format output
    let output: string;
    if (options.format === 'json') {
      output = JSON.stringify({
        version,
        timestamp: new Date().toISOString(),
        files: filtered.map(fm => ({
          file: fm.file,
          metrics: fm.metrics,
        })),
        summary: {
          files: filtered.length,
          total_metrics: totalMetrics,
        },
      }, null, 2);
    } else {
      // Text format: grouped by category
      const lines: string[] = [];
      for (const fm of filtered) {
        const rel = relative(absPath, fm.file) || fm.file;
        lines.push(termSafe(rel));

        // Group metrics by category
        const byCategory = new Map<string, MetricValue[]>();
        for (const m of fm.metrics) {
          const cat = m.category;
          const list = byCategory.get(cat) ?? [];
          list.push(m);
          byCategory.set(cat, list);
        }

        for (const [cat, metrics] of byCategory.entries()) {
          lines.push(`  ${cat}`);
          for (const m of metrics) {
            lines.push(`    ${fmtMetricName(m.name)}${fmtMetricValue(m.value, m.unit)}`);
          }
        }
        lines.push('');
      }

      if (filtered.length === 0) {
        lines.push('No metrics available for the scanned files.');
      } else {
        lines.push(`Summary: ${totalMetrics} metric(s) across ${filtered.length} file(s)`);
      }

      output = lines.join('\n');
    }

    if (options.output) {
      const { writeFileSync } = await import('fs');
      writeFileSync(options.output, output);
      // 3.89.2: status to stderr (stdout reserved for payload).
      console.error(colors.green(`Results written to ${options.output}`));
    } else {
      writeStdout(output + '\n');
    }

    await exitAfterFlush(0);

  } catch (error) {
    if (spin) spin.fail('Metrics analysis failed');
    console.error(colors.red(error instanceof Error ? error.message : 'Unknown error'));
    process.exit(2);
  }
}

// ─── Pass registry for introspection ─────────────────────────────────────────

interface PassInfo {
  rule_id: string;
  category: string;
  cwe?: string;
  severity: string;
  description: string;
}

export const PASS_REGISTRY: PassInfo[] = [
  // Security (core taint passes)
  { rule_id: 'taint-matcher', category: 'security', severity: '-', description: 'Config-based taint source/sink extraction' },
  { rule_id: 'constant-propagation', category: 'security', severity: '-', description: 'Constant propagation and dead-code detection' },
  { rule_id: 'language-sources', category: 'security', severity: '-', description: 'Language-specific taint sources and sinks' },
  { rule_id: 'sink-filter', category: 'security', severity: '-', description: 'Four-stage false-positive elimination' },
  { rule_id: 'taint-propagation', category: 'security', severity: '-', description: 'DFG-based taint flow verification' },
  { rule_id: 'interprocedural', category: 'security', severity: '-', description: 'Cross-method taint propagation' },
  // Reliability
  { rule_id: 'dead-code', category: 'reliability', cwe: 'CWE-561', severity: 'low', description: 'CFG block unreachable from entry' },
  { rule_id: 'missing-await', category: 'reliability', cwe: 'CWE-252', severity: 'medium', description: 'Async call without await, Promise discarded' },
  { rule_id: 'null-deref', category: 'reliability', cwe: 'CWE-476', severity: 'high', description: 'Nullable source dereferenced without null guard' },
  { rule_id: 'resource-leak', category: 'reliability', cwe: 'CWE-772', severity: 'high', description: 'Resource opened, not closed on exception path' },
  { rule_id: 'unchecked-return', category: 'reliability', cwe: 'CWE-252', severity: 'medium', description: 'Return value ignored; majority of callers check it' },
  { rule_id: 'infinite-loop', category: 'reliability', cwe: 'CWE-835', severity: 'high', description: 'CFG cycle with no exit edge' },
  { rule_id: 'double-close', category: 'reliability', cwe: 'CWE-675', severity: 'medium', description: 'Resource close() reachable on 2+ paths' },
  { rule_id: 'use-after-close', category: 'reliability', cwe: 'CWE-672', severity: 'high', description: 'Read of variable after resource was released' },
  { rule_id: 'unhandled-exception', category: 'reliability', cwe: 'CWE-390', severity: 'medium', description: 'Throw/raise not covered by any try/catch' },
  { rule_id: 'broad-catch', category: 'reliability', cwe: 'CWE-396', severity: 'low', description: 'catch(Exception) or bare except' },
  { rule_id: 'swallowed-exception', category: 'reliability', cwe: 'CWE-390', severity: 'medium', description: 'Catch block: no re-throw, no log, no error return' },
  { rule_id: 'missing-guard-dom', category: 'reliability', cwe: 'CWE-285', severity: 'high', description: 'Auth check doesn\'t dominate sensitive operation' },
  { rule_id: 'cleanup-verify', category: 'reliability', cwe: 'CWE-772', severity: 'medium', description: 'Resource cleanup doesn\'t post-dominate acquisition' },
  // Performance
  { rule_id: 'n-plus-one', category: 'performance', cwe: 'CWE-1049', severity: 'medium', description: 'DB/API call inside loop body' },
  { rule_id: 'sync-io-async', category: 'performance', cwe: 'CWE-1050', severity: 'medium', description: 'Blocking I/O inside async function' },
  { rule_id: 'string-concat-loop', category: 'performance', cwe: 'CWE-1046', severity: 'low', description: 'String += inside loop (O(n^2) allocations)' },
  { rule_id: 'redundant-loop-computation', category: 'performance', cwe: 'CWE-1050', severity: 'low', description: 'Loop-invariant .length/.size()/Math.* recomputed' },
  { rule_id: 'unbounded-collection', category: 'performance', cwe: 'CWE-770', severity: 'medium', description: 'Collection grows in loop with no size check' },
  { rule_id: 'serial-await', category: 'performance', severity: 'low', description: 'Sequential awaits with no data dependency' },
  { rule_id: 'react-inline-jsx', category: 'performance', severity: 'low', description: 'Inline object/function in JSX props' },
  { rule_id: 'blocking-main-thread', category: 'performance', cwe: 'CWE-1050', severity: 'medium', description: 'Blocking crypto/Sync calls in request handlers' },
  { rule_id: 'excessive-allocation', category: 'performance', cwe: 'CWE-770', severity: 'low', description: 'Object/collection allocation inside loop body' },
  { rule_id: 'missing-stream', category: 'performance', severity: 'low', description: 'Whole-file read without streaming' },
  // Maintainability
  { rule_id: 'missing-public-doc', category: 'maintainability', severity: 'low', description: 'Exported function/type with no doc block' },
  { rule_id: 'todo-in-prod', category: 'maintainability', severity: 'low', description: 'TODO/FIXME/HACK in non-test file' },
  { rule_id: 'stale-doc-ref', category: 'maintainability', severity: 'low', description: 'Doc comment references symbol not in scope' },
  { rule_id: 'variable-shadowing', category: 'maintainability', cwe: 'CWE-1109', severity: 'medium', description: 'Inner scope re-declares outer name' },
  { rule_id: 'leaked-global', category: 'maintainability', cwe: 'CWE-1109', severity: 'medium', description: 'Assignment without declaration (JS accidental global)' },
  { rule_id: 'unused-variable', category: 'maintainability', cwe: 'CWE-561', severity: 'low', description: 'Declared variable, no reads on any reachable path' },
  { rule_id: 'naming-convention', category: 'maintainability', severity: 'low', description: 'Name violates language naming convention' },
  // Architecture
  { rule_id: 'dependency-fan-out', category: 'architecture', severity: 'low', description: 'Module imports 20+ other modules' },
  { rule_id: 'circular-dependency', category: 'architecture', cwe: 'CWE-1047', severity: 'medium', description: 'Cycle in module import graph' },
  { rule_id: 'orphan-module', category: 'architecture', severity: 'low', description: 'JS/TS file with no incoming imports, not an entry point' },
  { rule_id: 'deep-inheritance', category: 'architecture', cwe: 'CWE-1086', severity: 'low', description: 'Inheritance depth > 5 levels' },
  { rule_id: 'missing-override', category: 'architecture', severity: 'low', description: 'Method matches supertype signature, lacks @Override' },
  { rule_id: 'unused-interface-method', category: 'architecture', severity: 'low', description: 'Interface method never called through that interface' },
  { rule_id: 'god-class', category: 'architecture', cwe: 'CWE-1060', severity: 'medium', description: 'Class with high WMC/low LCOM/high CBO' },
];

function handleListPasses(filterCategory?: string): void {
  const categories = ['security', 'reliability', 'performance', 'maintainability', 'architecture'];
  const filtered = filterCategory
    ? PASS_REGISTRY.filter(p => p.category === filterCategory.toLowerCase())
    : PASS_REGISTRY;

  if (filtered.length === 0) {
    console.log(colors.yellow(`No passes found for category: ${filterCategory}`));
    console.log(`Valid categories: ${categories.join(', ')}`);
    return;
  }

  // Group by category
  const byCategory = new Map<string, PassInfo[]>();
  for (const pass of filtered) {
    const list = byCategory.get(pass.category) ?? [];
    list.push(pass);
    byCategory.set(pass.category, list);
  }

  for (const cat of categories) {
    const passes = byCategory.get(cat);
    if (!passes) continue;
    console.log(colors.bold(`\n${cat.toUpperCase()} (${passes.length} passes)`));
    for (const p of passes) {
      const cwe = p.cwe ? colors.dim(` [${p.cwe}]`) : '';
      const sev = p.severity !== '-' ? ` (${p.severity})` : '';
      console.log(`  ${p.rule_id.padEnd(28)}${sev}${cwe}`);
      console.log(colors.dim(`    ${p.description}`));
    }
  }
  console.log(`\nTotal: ${filtered.length} passes`);
}

// Init command handler
async function handleInit(): Promise<void> {
  const configPath = 'cognium.config.json';
  if (existsSync(configPath)) {
    console.log(colors.yellow('Configuration file already exists'));
    return;
  }

  const config: CogniumConfig = {
    version: '1.0',
    include: ['src/**/*.java', 'src/**/*.ts', 'src/**/*.js', 'src/**/*.py', 'src/**/*.go', 'src/**/*.cs'],
    exclude: ['**/test/**', '**/tests/**', '**/node_modules/**', '**/dist/**'],
    passes: {
      'naming-convention': false,
      'missing-public-doc': false,
      'todo-in-prod': false,
      'dependency-fan-out': { threshold: 20 },
    },
    suppressions: [],
    severity: 'low',
    categories: ['security', 'reliability', 'performance', 'maintainability', 'architecture'],
  };

  const { writeFileSync } = await import('fs');
  writeFileSync(configPath, JSON.stringify(config, null, 2));
  console.log(colors.green(`Created ${configPath}`));
}

// Main entry point
/**
 * Resolve the circle-ir log level from CLI flag / env var.
 * Precedence: --log-level flag > COGNIUM_LOG_LEVEL env var > default (silent).
 * Invalid values are ignored with a warning on stderr.
 */
function applyLogLevel(cliValue: unknown): void {
  const raw = typeof cliValue === 'string' && cliValue.length > 0
    ? cliValue
    : process.env.COGNIUM_LOG_LEVEL;
  if (!raw) return;
  const valid: ReadonlyArray<LogLevel> = ['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'silent'];
  const normalized = raw.toLowerCase() as LogLevel;
  if (!valid.includes(normalized)) {
    console.error(colors.yellow(`Warning: invalid log level "${raw}" (expected one of: ${valid.join(', ')}); ignoring`));
    return;
  }
  setLogLevel(normalized);
  appliedLogLevel = normalized;
}

/** #1324: the level set by `applyLogLevel`, for scan workers. */
let appliedLogLevel: LogLevel | undefined;

/**
 * Resolve the #145 PR B instrumentation flag from env. Enabled when
 * `CIRCLE_IR_INSTRUMENT_FINDINGS=1`. Any other value (including empty,
 * `0`, `false`, missing) keeps it off. Browser-incompatible env access
 * is intentionally CLI-side only — circle-ir itself ships the setter.
 */
function applyFindingsInstrumentation(): void {
  if (process.env.CIRCLE_IR_INSTRUMENT_FINDINGS === '1') {
    setFindingsInstrumentation(true);
  }
}

/**
 * Validate the `--project-profile=<shape>/<env>` flag and return a typed
 * `ProjectProfile`. Returns `undefined` for missing flag, `'unknown'` for
 * the literal string `"unknown"`. Bad shape/env values emit a warning and
 * return `undefined` so detection falls back to auto.
 */
function parseProjectProfileArg(raw: unknown): ProjectProfile | undefined {
  if (raw === undefined || raw === true || raw === '') return undefined;
  const s = String(raw).toLowerCase();
  if (s === 'unknown') return 'unknown';
  const m = /^(library|application|cli|server|plugin)\/(production|dev|sample|benchmark|test)$/.exec(s);
  if (!m) {
    console.error(colors.yellow(
      `Warning: invalid --project-profile "${s}" — expected one of:\n` +
      `  {library,application,cli,server,plugin}/{production,dev,sample,benchmark,test}\n` +
      `  or "unknown". Falling back to auto-detection.`,
    ));
    return undefined;
  }
  return s as ProjectProfile;
}

/**
 * Parse the --cross-file-budget-ms flag value. Accepts a non-negative integer
 * (0 = unlimited). Returns undefined when the flag is absent → library default
 * (300_000 ms / 5 min) applies. Invalid input → warning on stderr + undefined
 * (library default).
 */
function parseCrossFileBudgetMs(raw: unknown): number | undefined {
  if (raw === undefined || raw === true || raw === '') return undefined;
  const s = String(raw);
  const n = Number.parseInt(s, 10);
  if (!Number.isFinite(n) || n < 0 || String(n) !== s) {
    console.error(colors.yellow(
      `Warning: invalid --cross-file-budget-ms "${s}" (expected non-negative integer in ms, 0 = unlimited); ignoring`,
    ));
    return undefined;
  }
  return n;
}

/**
 * #424 — `--max-project-source-chars <n>`. Same shape as
 * `parseCrossFileBudgetMs`: `0` means unlimited, an invalid value warns and
 * falls back to the default rather than failing the scan.
 */
function parseMaxProjectSourceChars(raw: unknown): number | undefined {
  if (raw === undefined || raw === true || raw === '') return undefined;
  const s = String(raw);
  const n = Number.parseInt(s, 10);
  if (!Number.isFinite(n) || n < 0 || String(n) !== s) {
    console.error(colors.yellow(
      `Warning: invalid --max-project-source-chars "${s}" (expected non-negative integer, 0 = unlimited); ignoring`,
    ));
    return undefined;
  }
  return n;
}

// ─── SBOM command ────────────────────────────────────────────────────────────

/** Manifest basename → the circle-ir parser that turns its text into deps. */
// The second argument, where a parser takes it, receives notes about input it read
// in a best-effort way (e.g. an unterminated XML comment); `sbom` prints them to stderr.
const SBOM_MANIFESTS: Record<string, (content: string, warn?: (message: string) => void) => Dependency[]> = {
  'package.json': parseNpmDependencies,
  'package-lock.json': parseNpmLockDependencies,
  'npm-shrinkwrap.json': parseNpmLockDependencies,
  'pnpm-lock.yaml': parsePnpmLockDependencies,
  // yarn.lock reads its sibling package.json for the roots (see the loop below).
  'yarn.lock': (c) => parseYarnLockDependencies(c),
  'requirements.txt': parsePypiDependencies,
  'pyproject.toml': parsePyprojectDependencies,
  'poetry.lock': parsePoetryLockDependencies,
  'pom.xml': parseMavenDependencies,
  'build.gradle': parseGradleDependencies,
  'build.gradle.kts': parseGradleDependencies,
  // Resolved Java sets (DT4: resolved > lockfile > declared). A build run
  // writes these; the CLI never runs Maven or Gradle itself.
  'dependency-tree.txt': parseMavenResolvedDependencies,
  'dependency-list.txt': parseMavenResolvedDependencies,
  'gradle.lockfile': (c) => parseGradleLockfile(c),
  'Cargo.toml': parseCargoDependencies,
  'Cargo.lock': parseCargoLockDependencies,
  'go.mod': parseGoDependencies,
};

/** Lockfile / resolved-set basename → the manifests it supersedes (exact + transitive wins). */
const SBOM_SUPERSEDES: Record<string, string[]> = {
  'package-lock.json': ['package.json'],
  'npm-shrinkwrap.json': ['package.json'],
  // DT4: resolved npm sets supersede the declared manifest; pnpm wins over
  // the others when more than one lockfile sits in a directory.
  'pnpm-lock.yaml': ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock'],
  'yarn.lock': ['package.json'],
  'poetry.lock': ['pyproject.toml'],
  'Cargo.lock': ['Cargo.toml'],
  'dependency-tree.txt': ['pom.xml', 'dependency-list.txt'],
  'dependency-list.txt': ['pom.xml'],
  'gradle.lockfile': ['build.gradle', 'build.gradle.kts'],
};

/** Maven resolved output only counts beside the `pom.xml` it was produced for. */
const SBOM_NEEDS_SIBLING: Record<string, string> = {
  'dependency-tree.txt': 'pom.xml',
  'dependency-list.txt': 'pom.xml',
};

/**
 * Gradle's older per-configuration lock layout:
 * `<project>/gradle/dependency-locks/<configuration>.lockfile`.
 * Returns the project directory, or null.
 */
function gradleLockDirProject(file: string): string | null {
  if (!file.endsWith('.lockfile')) return null;
  const locks = dirname(file);
  if (basename(locks) !== 'dependency-locks') return null;
  const gradleDir = dirname(locks);
  if (basename(gradleDir) !== 'gradle') return null;
  return dirname(gradleDir);
}

/** An Eclipse PDE / Tycho target-platform file (#1077). */
const isTychoTarget = (file: string): boolean => file.endsWith('.target') && basename(file) !== '.target';

const isSbomInput = (file: string): boolean =>
  Boolean(SBOM_MANIFESTS[basename(file)]) || gradleLockDirProject(file) !== null || isTychoTarget(file);

/**
 * Recursively find recognised manifest files under a path (or the path itself if it is one).
 * #1388: config `exclude` patterns apply as in `collectFiles`, relative to the path. `include`
 * does not: it names source files (`src/**\/*.ts`), which would leave out every manifest.
 */
export async function collectManifestFiles(
  targetPath: string,
  options: { excludePatterns?: string[] } = {},
): Promise<string[]> {
  const { excludePatterns } = options;
  const found: string[] = [];
  const pathStat = await stat(targetPath);
  if (pathStat.isFile()) {
    if (isSbomInput(targetPath)) found.push(targetPath);
    return found;
  }
  const walk = async (dir: string): Promise<void> => {
    for (const e of await readdir(dir, { withFileTypes: true })) {
      if (e.name.startsWith('.')) continue;
      const fullPath = join(dir, e.name);
      const relativePath = relative(targetPath, fullPath);
      if (e.isDirectory()) {
        if (isStructureSkippedDirectory(e.name)) continue;
        if (excludePatterns?.some(p => matchesGlob(relativePath + '/', p) || matchesGlob(relativePath, p))) continue;
        await walk(fullPath);
      } else if (isSbomInput(fullPath) && !(excludePatterns && matchesAnyPattern(relativePath, excludePatterns))) {
        found.push(fullPath);
      }
    }
  };
  await walk(targetPath);
  return found;
}

interface SbomOptions {
  format: 'cyclonedx' | 'spdx';
  output?: string;
  name?: string;
  prodOnly?: boolean;
  deterministic?: boolean;
  /** JSON file `{ "name@version" | "name": "<SPDX>" }`, applied after node_modules. */
  licenseMap?: string;
  /** Config file (default `cognium.config.json`) whose `exclude` applies (#1388). */
  profile?: string;
}

/**
 * npm licences from installed packages, read offline: pnpm's store layout
 * (`node_modules/.pnpm/<name>@<version>/node_modules/<name>`) first, then a
 * hoisted `node_modules/<name>` whose version matches exactly. Returns the
 * number of dependencies that gained a licence.
 */
export function npmLicensesFromNodeModules(deps: Dependency[], roots: string[]): number {
  let filled = 0;
  for (const d of deps) {
    if (d.ecosystem !== 'npm' || d.license) continue;
    for (const root of roots) {
      const pnpmDir = `${d.name.replace(/\//g, '+')}@${d.version}`;
      const candidates = [
        join(root, 'node_modules', '.pnpm', pnpmDir, 'node_modules', d.name, 'package.json'),
        join(root, 'node_modules', d.name, 'package.json'),
      ];
      let lic: string | undefined;
      for (const [i, c] of candidates.entries()) {
        if (!existsSync(c)) continue;
        const text = readFileSync(c, 'utf-8');
        if (i === 1) {
          try {
            if ((JSON.parse(text) as { version?: unknown }).version !== d.version) continue;
          } catch { continue; }
        }
        lic = licenseFromPackageJson(text);
        if (lic) break;
      }
      if (lic) { d.license = lic; filled++; break; }
    }
  }
  return filled;
}

function readLicenseMap(file: string): LicenseMap {
  let parsed: unknown;
  try { parsed = JSON.parse(readFileSync(file, 'utf-8')); } catch (e) {
    throw new UsageError(`--license-map: cannot read ${file} as JSON (${(e as Error).message})`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new UsageError('--license-map: expected a JSON object of "name@version" or "name" to licence');
  }
  const map: LicenseMap = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof v !== 'string' || !v.trim()) throw new UsageError(`--license-map: value for '${k}' must be a non-empty string`);
    map[k] = v.trim();
  }
  return map;
}

async function runSbom(targetPath: string, options: SbomOptions): Promise<void> {
  const absPath = resolve(targetPath);
  if (!existsSync(absPath)) {
    console.error(colors.red(`Error: path not found: ${targetPath}`));
    process.exit(2);
  }

  // #1388: only the config's `exclude` applies. `include` is deliberately not applied: for
  // scan it lists source files (`src/**/*.ts`), not manifests, so it would empty the SBOM.
  // A malformed config throws, and the top-level handler exits 2.
  const config = loadConfig(options.profile);
  const manifests = await collectManifestFiles(absPath, { excludePatterns: config?.exclude });
  if (manifests.length === 0) {
    console.error(colors.red('Error: no supported manifests found (package.json/-lock, requirements.txt, pyproject.toml, poetry.lock, pom.xml with dependency-tree.txt/-list.txt, build.gradle, gradle.lockfile, Cargo.toml/.lock, go.mod, *.target)'));
    process.exit(EXIT_ERROR);
  }

  // A lockfile supersedes its sibling manifest — it pins exact + transitive
  // versions, so parsing both would double-list every package (a range and an
  // exact). Per directory: for each lockfile found, drop the manifest it
  // supersedes from the same directory.
  // Maven resolved output without its pom.xml beside it is ignored (it could
  // be any text file of that name).
  const present = new Set(manifests.map((m) => `${dirname(m)}\0${basename(m)}`));
  const usable = manifests.filter((m) => {
    const sibling = SBOM_NEEDS_SIBLING[basename(m)];
    return !sibling || present.has(`${dirname(m)}\0${sibling}`);
  });
  const supersededInDir = new Set<string>(); // `${dir}\0${manifestBasename}`
  for (const m of usable) {
    for (const superseded of SBOM_SUPERSEDES[basename(m)] ?? []) {
      supersededInDir.add(`${dirname(m)}\0${superseded}`);
    }
    // A pnpm workspace lockfile resolves every importer's package.json.
    if (basename(m) === 'pnpm-lock.yaml') {
      for (const importer of pnpmLockImporters(readFileSync(m, 'utf-8'))) {
        const dir = join(dirname(m), importer);
        for (const superseded of SBOM_SUPERSEDES['pnpm-lock.yaml']) supersededInDir.add(`${dir}\0${superseded}`);
      }
    }
    const project = gradleLockDirProject(m);
    if (project) {
      supersededInDir.add(`${project}\0build.gradle`);
      supersededInDir.add(`${project}\0build.gradle.kts`);
    }
  }
  const effective = usable.filter((m) => !supersededInDir.has(`${dirname(m)}\0${basename(m)}`));
  if (effective.length === 0) {
    console.error(colors.red('Error: no supported manifests found (Maven resolved output needs its pom.xml beside it)'));
    process.exit(EXIT_ERROR);
  }

  let projectName = options.name;
  let projectLicense: string | undefined;
  // Project name + license from any package.json (even one superseded for deps).
  {
    const pkg = manifests.find((m) => basename(m) === 'package.json');
    if (pkg) {
      try {
        const parsed = JSON.parse(readFileSync(pkg, 'utf-8')) as { name?: unknown; license?: unknown };
        if (!projectName && typeof parsed.name === 'string' && parsed.name) projectName = parsed.name;
        if (typeof parsed.license === 'string' && parsed.license) projectLicense = parsed.license;
      } catch { /* ignore malformed manifest */ }
    }
  }

  let deps: Dependency[] = [];
  for (const m of effective) {
    const text = readFileSync(m, 'utf-8');
    if (basename(m) === 'yarn.lock') {
      const pkg = join(dirname(m), 'package.json');
      deps.push(...parseYarnLockDependencies(text, existsSync(pkg) ? readFileSync(pkg, 'utf-8') : undefined));
      continue;
    }
    const parse = SBOM_MANIFESTS[basename(m)] ?? (isTychoTarget(m) ? parseTychoTargetDependencies : undefined);
    const warn = (message: string): void => { console.error(colors.yellow(`Warning: ${termSafe(relative(absPath, m) || m)}: ${message}`)); };
    deps.push(...(parse ? parse(text, warn) : parseGradleLockfile(text)));
  }

  // De-dup across manifests (same key the library uses within one).
  const seen = new Set<string>();
  deps = deps.filter((d) => {
    const key = `${d.ecosystem}|${d.name}|${d.version}|${d.scope}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (options.prodOnly) deps = deps.filter((d) => d.scope !== 'dev');

  // Licences, offline: installed node_modules first, then the caller's map.
  const roots = [...new Set([absPath, ...effective.map((m) => dirname(m))])];
  npmLicensesFromNodeModules(deps, roots);
  if (options.licenseMap) deps = applyLicenses(deps, readLicenseMap(options.licenseMap));
  const licensed = deps.filter((d) => d.license).length;

  if (!projectName) projectName = basename(absPath) || 'project';

  const meta: SbomMetadata = { name: projectName, tool: 'cognium-dev' };
  if (projectLicense) meta.license = projectLicense;
  if (!options.deterministic) {
    meta.timestamp = new Date().toISOString();
    const { randomUUID } = await import('crypto');
    meta.serialNumber = `urn:uuid:${randomUUID()}`;
    meta.namespace = `https://cognium.dev/spdxdocs/${projectName}-${randomUUID()}`;
  }

  const doc = options.format === 'spdx' ? toSpdx(deps, meta) : toCycloneDx(deps, meta);
  const out = JSON.stringify(doc, null, 2);

  if (options.output) {
    writeFileSync(options.output, out);
    // stdout is reserved for payload; status goes to stderr (3.89.2).
    console.error(colors.green(`SBOM written to ${options.output} — ${deps.length} dependencies from ${effective.length} manifest(s); licences: ${licensed} known, ${deps.length - licensed} unknown`));
  } else {
    writeStdout(out + '\n');
    console.error(colors.green(`SBOM: ${deps.length} dependencies from ${effective.length} manifest(s); licences: ${licensed} known, ${deps.length - licensed} unknown`));
  }
  await exitAfterFlush(0);
}

async function main(): Promise<void> {
  const { command, args, options } = parseArgs(process.argv.slice(2));

  // Logger level: --log-level <level> > COGNIUM_LOG_LEVEL env > silent (default).
  // Applied before any circle-ir call so phase markers / warnings are routed correctly.
  applyLogLevel(options['log-level']);

  // #145 PR B — opt-in findings instrumentation via CIRCLE_IR_INSTRUMENT_FINDINGS=1.
  // Off by default; applied before any analyze() so per-file emissions are captured.
  applyFindingsInstrumentation();

  // Handle help flag
  if (options.help || options.h) {
    showHelp();
    return;
  }

  // An option the command does not take is a usage error, never ignored.
  const unknown = unknownOptions(command, options);
  if (unknown.length > 0) {
    throw new UsageError(
      `unknown option${unknown.length > 1 ? 's' : ''} ${unknown.map(o => `'${o}'`).join(', ')}${command ? ` for '${command}'` : ''}`,
    );
  }

  // Handle version command or flag
  if (command === 'version' || options.version || options.V) {
    showVersion(version, buildInfo);
    return;
  }

  // Handle init command
  if (command === 'init') {
    await handleInit();
    return;
  }

  // Handle list-passes command
  if (command === 'list-passes') {
    handleListPasses(args[0]);
    return;
  }

  // Handle metrics command
  if (command === 'metrics') {
    if (args.length === 0) {
      console.error(colors.red('Error: metrics command requires a path argument'));
      console.error('\nUsage: cognium-dev metrics <path> [options]');
      process.exit(EXIT_ERROR);
    }

    const targetPath = args[0];
    const metricsOptions: MetricsOptions = {
      format: parseFormat(options.format ?? options.f, ['text', 'json'] as const, 'text'),
      category: (options.category) as string | undefined,
      output: (options.output || options.o) as string | undefined,
      quiet: options.quiet === true || options.q === true,
      language: languageFromCliOptions(options),
      excludeTests: options['exclude-tests'] === true,
      profile: parseProfile(options.profile ?? options.p),
    };

    await runMetrics(targetPath, metricsOptions);
    return;
  }

  // Handle sbom command
  if (command === 'sbom') {
    if (args.length === 0) {
      console.error(colors.red('Error: sbom command requires a path argument'));
      console.error('\nUsage: cognium-dev sbom <path> [--format cyclonedx|spdx] [--profile <file>] [--output <file>]');
      process.exit(EXIT_ERROR);
    }
    const rawFormat = ((options.format || options.f || 'cyclonedx') as string).toLowerCase();
    if (rawFormat !== 'cyclonedx' && rawFormat !== 'spdx') {
      console.error(colors.red(`Error: unknown SBOM format '${rawFormat}' (expected 'cyclonedx' or 'spdx')`));
      process.exit(EXIT_ERROR);
    }
    if (options['license-map'] === true) {
      console.error(colors.red('Error: --license-map needs a file path'));
      process.exit(EXIT_ERROR);
    }
    const sbomOptions: SbomOptions = {
      format: rawFormat as 'cyclonedx' | 'spdx',
      output: (options.output || options.o) as string | undefined,
      name: options.name as string | undefined,
      prodOnly: options['prod-only'] === true || options.prod === true,
      deterministic: options.deterministic === true,
      licenseMap: options['license-map'] as string | undefined,
      profile: parseProfile(options.profile ?? options.p),
    };
    try {
      await runSbom(args[0], sbomOptions);
    } catch (e) {
      if (e instanceof UsageError) { console.error(colors.red(`Error: ${e.message}`)); process.exit(EXIT_ERROR); }
      throw e;
    }
    return;
  }

  // Graph facts: dead code, removal reach, entry points. Options are refused
  // before any file is read (#1006); stdout drains before exit (#1001).
  if (command === 'deadcode' || command === 'reach' || command === 'entries' || command === 'depcalls') {
    const target = args[0] ?? '.';
    try {
      // JSON reports are streamed (#1079): one JSON.stringify of a large report passed
      // V8's string limit. Text and SARIF stay single strings.
      let payload: string | undefined;
      let json: unknown;
      let outputFile: string | undefined;
      if (command === 'deadcode') {
        const opts = parseDeadCodeOptions(options);
        outputFile = opts.output;
        await initWasm(null);
        const report = await computeDeadCode(target, opts);
        if (opts.format === 'json') json = deadCodeJsonValue(report);
        else payload = opts.format === 'sarif' ? deadCodeSarif(report) : deadCodeText(report);
      } else if (command === 'reach') {
        const opts = parseReachOptions(options);
        outputFile = opts.output;
        await initWasm(null);
        const report = await computeReach(target, opts);
        if (opts.format === 'json') json = reachJsonValue(report);
        else payload = opts.format === 'sarif' ? reachSarif(report) : reachText(report);
      } else if (command === 'depcalls') {
        const opts = parseDepCallsOptions(options);
        outputFile = opts.output;
        await initWasm(null);
        const report = await computeDepCalls(target, opts);
        if (opts.format === 'json') json = report; else payload = depCallsText(report);
      } else {
        const opts = parseEntriesOptions(options);
        outputFile = opts.output;
        await initWasm(null);
        const report = await computeEntries(target, opts);
        if (opts.format === 'json') json = report; else payload = entriesText(report);
      }
      if (payload === undefined) writeJson(json, outputFile);
      else if (outputFile) writeFileSync(outputFile, payload + '\n');
      else writeStdout(payload + '\n');
      if (outputFile) console.error(`Wrote ${outputFile}`);
    } catch (e) {
      if (e instanceof UsageError) { console.error(colors.red(`Error: ${e.message}`)); process.exit(EXIT_ERROR); }
      throw e;
    }
    await exitAfterFlush(0);
    return;
  }

  // E20/engine: the deterministic re-check of a code-fix change.
  // Always JSON; exit 1 when the no-new-high rule or --expect-gone fails,
  // 3 when a verdict is unknown (partial parse, file not analysed).
  if (command === 'recheck') {
    const target = args[0] ?? '.';
    try {
      const opts = parseRecheckOptions(options);
      await initWasm(null);
      const report = await computeRecheck(target, opts);
      const payload = JSON.stringify(report, null, 2);
      if (opts.output) {
        writeFileSync(opts.output, payload + '\n');
        console.error(`Wrote ${opts.output}`);
      } else {
        writeStdout(payload + '\n');
      }
      await exitAfterFlush(recheckExitCode(report));
    } catch (e) {
      if (e instanceof UsageError) { console.error(colors.red(`Error: ${e.message}`)); process.exit(2); }
      throw e;
    }
    return;
  }

  // Handle scan command
  if (command === 'scan') {
    if (args.length === 0) {
      console.error(colors.red('Error: scan command requires a path argument'));
      console.error('\nUsage: cognium-dev scan <path> [options]');
      process.exit(EXIT_ERROR);
    }

    const targetPath = args[0];
    const scanOptions: ScanOptions = {
      language: languageFromCliOptions(options),
      format: parseFormat(options.format ?? options.f, ['text', 'json', 'sarif'] as const, 'text'),
      threads: parseWholeNumber('threads', options.threads, 4, 1),
      fileTimeoutMs: parseWholeNumber('file-timeout-ms', options['file-timeout-ms'], 0, 0),
      severity: parseSeverity(options.severity),
      category: (options.category) as string | undefined,
      output: (options.output || options.o) as string | undefined,
      quiet: options.quiet === true || options.q === true,
      verbose: options.verbose === true || options.v === true,
      excludeTests: options['exclude-tests'] === true,
      excludeCwe: (options['exclude-cwe']) as string | undefined,
      profile: parseProfile(options.profile ?? options.p),
      disablePass: (options['disable-pass']) as string | undefined,
      crossFileBudgetMs: parseCrossFileBudgetMs(options['cross-file-budget-ms']),
      maxProjectSourceChars: parseMaxProjectSourceChars(options['max-project-source-chars']),
      projectProfile: parseProjectProfileArg(options['project-profile']),
      noProjectProfile: options['no-project-profile'] === true,
      projectProfileExplain: options['project-profile-explain'] === true,
      includeSpeculative: options['include-speculative'] === true,
    };

    await runScan(targetPath, scanOptions);
    return;
  }

  // No command or unknown command
  if (!command) {
    showHelp();
  } else {
    console.error(colors.red(`Error: Unknown command '${command}'`));
    console.error('\nRun \'cognium-dev --help\' for usage information');
    process.exit(EXIT_ERROR);
  }
}

const scanWorker = !isMainThread && (workerData as { kind?: unknown } | null)?.kind === SCAN_WORKER_KIND;

// Run the CLI (or, on a #1324 scan worker thread, serve the main thread).
if (scanWorker) {
  runScanWorker(workerData as ScanWorkerData);
} else main().catch((error) => {
  // #1006: a bad option is a usage error (exit 2), reported before any scan work.
  if (error instanceof UsageError) {
    console.error(colors.red(`Error: ${error.message}`));
    console.error('\nRun \'cognium-dev --help\' for usage information');
    process.exit(EXIT_ERROR);
  }
  console.error(colors.red('Fatal error:'), error.message);
  process.exit(2);
});
