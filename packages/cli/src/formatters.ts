/**
 * Output formatters for CLI results
 */

import { colors } from './utils/colors.js';
import { termSafe } from './utils/term-safe.js';
import { version } from './version.js';
import { ruleTitle, REACT_BLOCKS_JAVASCRIPT_URL_NOTE, REACT_BLOCKS_JAVASCRIPT_URL_TAG, TOOL_ARGUMENTS_NOTE, TOOL_ARGUMENTS_TAG, type TaintPath, type CrossFileCall, type SinkType, type SastFinding } from 'circle-ir';

// ─── Shared types (canonical definitions, imported by cli.ts) ────────────────

export interface Vulnerability {
  type: string;
  severity: string;
  message: string;
  line: number;
  cwe?: string;
  /** Instance-specific fix forwarded from SastFinding.fix; takes precedence over VULNERABILITY_HELP */
  fix?: string;
  /** ISO 25010 category: security | reliability | performance | maintainability | architecture */
  category: string;
  /**
   * Where the tainted value comes from, for a finding built from a taint
   * flow. `file` is the finding's own file unless the flow is a cross-file
   * path reported at its sink.
   */
  source?: { file: string; line: number };
  /**
   * Places between `source` and the finding's line that the value passes
   * through, in order: the assignments that carry a taint flow's value and the
   * call that hands it to another file (`TaintFlowInfo.steps`), or what a pass
   * that follows the value itself records (`SastFinding.steps`). SARIF
   * `codeFlows` lists them between source and sink.
   */
  steps?: Array<{ file: string; line: number; note: string }>;
  /**
   * Optional metadata tags forwarded from `TaintFlowInfo.tags` /
   * `SastFinding.tags` (added in 3.105.0). Used to render a CLI badge
   * (e.g. `[library-api-surface]`) and to include `properties.tags` in
   * SARIF output. The library applies any severity downgrades before
   * tags reach the CLI; tags here are presentational only.
   */
  tags?: string[];
  /**
   * Resolved `ProjectProfile` (e.g. `"library/production"`) for the file
   * the finding came from. Populated by the CLI when project-profile
   * detection is enabled (3.106.0, #169). Surfaced in JSON output and as
   * SARIF `properties.profile` for downstream tooling.
   */
  profile?: string;
}

/**
 * Per-module summary surfaced on the CLI text header, in JSON
 * (`project_profile.modules`), and in SARIF (`run.properties.projectProfile`).
 * Mirrors the detector's `ResolvedModule` minus the parser-internal fields.
 * Added in 3.106.0 (#169).
 */
export interface ProjectProfileSummary {
  /** Absolute scan root used by the detector. */
  scanRoot: string;
  /** One entry per detected build module. */
  modules: Array<{
    /** Module root path, relative to `scanRoot`. */
    root: string;
    /** Resolved `ProjectProfile` string (`"library/production"`, `"unknown"`, …). */
    profile: string;
    /** Short reason chain for `--project-profile-explain`. */
    reasons: string[];
    /** Build system that produced this module. */
    buildSystem: 'maven' | 'gradle' | 'gradle-kts';
  }>;
  /** Number of files that resolved to `'unknown'` (no enclosing module). */
  unknownFileCount: number;
}

/**
 * Tag string indicating a finding sits at a library API surface where
 * trust responsibility belongs to the caller (e.g. JEXL.evaluate,
 * Handlebars.compile, SPI Class.forName, JSR ClassLoader overrides).
 * Mirrors `LIBRARY_API_SURFACE_TAG` in `circle-ir`.
 */
export const LIBRARY_API_SURFACE_TAG = 'library-api-surface:caller-responsibility';

/**
 * Tag for a command_injection flow into a spawn-family call with an argument
 * array and no shell: argument injection at most. Mirrors `ARGV_NO_SHELL_TAG`
 * in `circle-ir`.
 */
export const ARGV_NO_SHELL_TAG = 'argv-no-shell:argument-injection';

/**
 * Apply policy-driven severity downgrade for taint flows tagged at a
 * library API surface or as argv-only (to `medium`), or as a JSX `href` in a
 * project on React 19 or later, which blocks `javascript:` URLs there (to
 * `low`). Returns a new severity string; non-tagged inputs pass through
 * unchanged. The circle-ir post-processing pipeline also downgrades
 * SastFinding-based emissions; this helper covers the parallel TaintFlow →
 * Vulnerability path that bypasses that pipeline.
 */
export function applyTagSeverityDowngrade(severity: string, tags: string[] | undefined): string {
  if (!tags) return severity;
  if (tags.includes(REACT_BLOCKS_JAVASCRIPT_URL_TAG)) return 'low';
  if (!(tags.includes(LIBRARY_API_SURFACE_TAG) || tags.includes(ARGV_NO_SHELL_TAG))) return severity;
  if (severity === 'critical' || severity === 'high') return 'medium';
  return severity;
}

/**
 * The message of a finding built from a taint flow. A flow whose source is
 * the tool's own arguments (`tool-arguments:local-input`), or into a JSX
 * `href` that React 19 guards, says so.
 */
export function taintFlowMessage(flow: { sink_type: string; source_line: number; sink_line: number; tags?: string[] }): string {
  const message = `${flow.sink_type} vulnerability: tainted data flows from line ${flow.source_line} to line ${flow.sink_line}`;
  if (flow.tags?.includes(TOOL_ARGUMENTS_TAG)) return `${message} — ${TOOL_ARGUMENTS_NOTE}`;
  if (flow.tags?.includes(REACT_BLOCKS_JAVASCRIPT_URL_TAG)) return `${message} — ${REACT_BLOCKS_JAVASCRIPT_URL_NOTE}`;
  return message;
}

/** The finding for one taint flow reported in `file`. */
export function flowVulnerability(
  flow: {
    sink_type: SinkType;
    source_line: number;
    source_file?: string;
    sink_line: number;
    tags?: string[];
    steps?: Array<{ file: string; line: number; note: string }>;
  },
  file: string,
): Vulnerability {
  return {
    type: flow.sink_type,
    severity: applyTagSeverityDowngrade(SINK_SEVERITY[flow.sink_type] ?? 'high', flow.tags),
    message: taintFlowMessage(flow),
    line: flow.sink_line,
    cwe: SINK_CWE[flow.sink_type],
    category: 'security',
    source: { file: flow.source_file ?? file, line: flow.source_line },
    ...(flow.steps && flow.steps.length > 0
      ? { steps: flow.steps.map(st => ({ file: st.file, line: st.line, note: st.note })) }
      : {}),
    ...(flow.tags && flow.tags.length > 0 ? { tags: [...flow.tags] } : {}),
  };
}

/** The finding for one `SastFinding` reported in its file, with the trace its pass recorded. */
export function passFindingVulnerability(finding: SastFinding): Vulnerability {
  return {
    type: finding.rule_id,
    severity: finding.severity,
    message: finding.message,
    line: finding.line,
    cwe: finding.cwe,
    fix: finding.fix,
    category: finding.category ?? 'reliability',
    ...(finding.source ? { source: { file: finding.source.file, line: finding.source.line } } : {}),
    ...(finding.steps && finding.steps.length > 0
      ? { steps: finding.steps.map(st => ({ file: st.file, line: st.line, note: st.note })) }
      : {}),
    ...(finding.tags && finding.tags.length > 0 ? { tags: [...finding.tags] } : {}),
  };
}

export interface ScanResult {
  file: string;
  vulnerabilities: Vulnerability[];
  /** Set when the file was not analysed; it has no findings because it was skipped. */
  error?: string;
  /** `'timeout'` when `--file-timeout-ms` skipped the file; otherwise analysis failed. */
  errorKind?: 'timeout';
  /**
   * The parser recovered from syntax errors in this file (circle-ir
   * `parse_status.success === false`), so its findings may be incomplete.
   * `lines` are the distinct error lines, sorted.
   */
  parseErrors?: { count: number; lines: number[] };
}

/**
 * Something the scan ran into that the findings alone do not show: a file
 * that was not analysed or only partly parsed, or a budget that cut the
 * analysis short. SARIF carries these as
 * `invocations[0].toolExecutionNotifications`.
 */
export interface ScanNotification {
  level: 'error' | 'warning' | 'note';
  /** Stable reason id, emitted as SARIF `properties.reason`. */
  reason: 'analysis-error' | 'file-timeout' | 'parse-error' | 'cross-file-budget' | 'project-size-ceiling' | 'entry-path-gate' | 'no-files' | 'unsupported-files';
  message: string;
  file?: string;
  line?: number;
  /** Extra SARIF `properties`, beside `reason`. */
  properties?: Record<string, unknown>;
}

/**
 * Reasons that mean part of the requested analysis did not run, so the
 * results are not a complete scan. A parse error does not count: the file
 * was analysed as far as the parser could read it, and is reported on its own.
 */
const INCOMPLETE_REASONS: ReadonlySet<ScanNotification['reason']> = new Set([
  'analysis-error', 'file-timeout', 'cross-file-budget', 'project-size-ceiling',
]);

/** Re-exported: the one helper every text path uses (`./utils/term-safe.ts`). */
export { termSafe };

export function parseErrorText(p: NonNullable<ScanResult['parseErrors']>): string {
  const at = p.lines.length > 0 ? ` (first at line ${p.lines[0]})` : '';
  return `${p.count} syntax error(s)${at}; the parser could not read the code around them, so findings in this file may be incomplete`;
}

export function entryPathDroppedText(n: number): string {
  return `${n} high/critical security finding(s) dropped by require-entry-path: no entry point reaches them. `
    + 'Rerun with --disable-pass require-entry-path to report them.';
}

/** `.md: 2, .svelte: 1` */
export function unsupportedFilesText(byExtension: Readonly<Record<string, number>>): string {
  return Object.entries(byExtension).map(([ext, n]) => `${ext}: ${n}`).join(', ');
}

/** Number of files counted in `CrossFileData.unsupportedFiles`. */
export function unsupportedFileTotal(byExtension: Readonly<Record<string, number>> | undefined): number {
  return Object.values(byExtension ?? {}).reduce((sum, n) => sum + n, 0);
}

/** Every notification for a scan, run-level conditions first, then per file in result order. */
export function scanNotifications(results: ScanResult[], crossFileData?: CrossFileData): ScanNotification[] {
  const out: ScanNotification[] = [];
  // An empty run says why it is empty. Cross-file data exists only when files
  // were read, or, with `filesTotal: 0`, to carry the files that were skipped.
  if (results.length === 0 && (!crossFileData || crossFileData.filesTotal === 0)) {
    out.push({ level: 'warning', reason: 'no-files', message: 'No supported files found; nothing was analysed.' });
  }
  const unsupported = unsupportedFileTotal(crossFileData?.unsupportedFiles);
  if (unsupported > 0) {
    out.push({
      level: 'note',
      reason: 'unsupported-files',
      message: `${unsupported} file(s) not analysed: no analyser for their type (${unsupportedFilesText(crossFileData?.unsupportedFiles ?? {})}).`,
      properties: { unsupportedFilesByExtension: crossFileData?.unsupportedFiles },
    });
  }
  if (crossFileData?.projectSizeBudgetExceeded) {
    out.push({
      level: 'warning',
      reason: 'project-size-ceiling',
      message: `Project size ceiling reached — analysed ${crossFileData.filesAnalysed ?? '?'} of ${crossFileData.filesTotal ?? '?'} files.`,
    });
  }
  if (crossFileData?.budgetExceeded) {
    out.push({
      level: 'warning',
      reason: 'cross-file-budget',
      message: 'Cross-file budget exceeded — some cross-file taint paths may be missing. Raise it with --cross-file-budget-ms <n> (0 = unlimited).',
    });
  }
  // A design choice, not a failure: a note, and the run is still complete.
  if (crossFileData?.entryPathDropped) {
    out.push({ level: 'note', reason: 'entry-path-gate', message: entryPathDroppedText(crossFileData.entryPathDropped) });
  }
  for (const r of results) {
    if (r.error) {
      out.push({
        level: 'error',
        reason: r.errorKind === 'timeout' ? 'file-timeout' : 'analysis-error',
        message: `File not analysed: ${r.error}`,
        file: r.file,
      });
    } else if (r.parseErrors) {
      out.push({
        level: 'warning',
        reason: 'parse-error',
        message: parseErrorText(r.parseErrors),
        file: r.file,
        line: r.parseErrors.lines[0],
      });
    }
  }
  // #1306: a file with no result is otherwise absent from the report, which reads as clean.
  for (const u of crossFileData?.unanalysedFiles ?? []) {
    out.push(
      u.reason === 'project-size-ceiling'
        ? {
            level: 'warning',
            reason: 'project-size-ceiling',
            message: 'File not analysed: the project size ceiling was reached before it was read. Raise it with --max-project-source-chars <n> (0 = unlimited).',
            file: u.file,
          }
        : { level: 'error', reason: 'analysis-error', message: 'File not analysed: the analyser returned no result for it.', file: u.file },
    );
  }
  return out;
}

/** False when any notification means the requested analysis did not complete. */
export function executionSuccessful(notifications: readonly ScanNotification[]): boolean {
  return !notifications.some(n => INCOMPLETE_REASONS.has(n.reason));
}

export interface CrossFileData {
  taintPaths: TaintPath[];
  crossFileCalls: CrossFileCall[];
  /**
   * Set when the analyzer's cross-file budget (`crossFileBudgetMs`,
   * default 300_000ms) was exceeded mid-phase in 3.89.0+ (#141). When
   * `true`, `taintPaths` may be incomplete — formatters surface a warning
   * line in text output and a JSON field so downstream tooling can detect
   * partial results.
   */
  budgetExceeded?: boolean;
  /**
   * #424 — set when `analyzeProject` stopped at the source-size ceiling
   * (`maxProjectSourceChars`). Unlike `budgetExceeded`, which means all files
   * were analysed but cross-file walks were cut short, this means **files
   * were skipped entirely**: every result is over the analysed subset only
   * and must not be reported as a clean scan.
   */
  projectSizeBudgetExceeded?: boolean;
  /** #424 — files actually analysed, when the ceiling truncated the scan. */
  filesAnalysed?: number;
  /** #424 — files the scan was asked to cover. */
  filesTotal?: number;
  /**
   * S4 — paths the file walk left out: a broken or looping symlink, a link out
   * of the scan root, a link to a path the walk already covers (counted once,
   * at its real path), an unreadable directory. Never fatal; reported in every
   * format.
   */
  skippedPaths?: Array<{ path: string; reason: string }>;
  /**
   * #1306 — files the scan was asked to cover that have no result at all, so
   * nothing else in a report names them: past the project size ceiling (never
   * read), or read but returned by `analyzeProject` in none of its lists
   * (`no-result`). Each becomes its own notification, never a clean file.
   */
  unanalysedFiles?: Array<{ file: string; reason: 'project-size-ceiling' | 'no-result' }>;
  /**
   * High/critical security findings and taint flows the `require-entry-path`
   * gate removed (circle-ir `entry_path_dropped`). Reported, never silent.
   */
  entryPathDropped?: number;
  /**
   * Files the walk found and left out because no analyser handles their
   * type, counted by extension (`{ ".svelte": 1 }`). JSON `summary` and a SARIF
   * note report them, so a skipped file never reads as a clean one.
   */
  unsupportedFiles?: Record<string, number>;
}

export const SINK_SEVERITY: Record<SinkType, string> = {
  sql_injection: 'critical',
  nosql_injection: 'high',
  command_injection: 'critical',
  path_traversal: 'high',
  xss: 'high',
  xxe: 'critical',
  deserialization: 'critical',
  ldap_injection: 'high',
  xpath_injection: 'high',
  ssrf: 'high',
  open_redirect: 'medium',
  code_injection: 'critical',
  template_injection: 'critical',
  log_injection: 'medium',
  weak_random: 'low',
  weak_hash: 'low',
  weak_crypto: 'low',
  insecure_cookie: 'low',
  trust_boundary: 'medium',
  cache_poisoning: 'high',
  external_taint_escape: 'medium',
  mybatis_mapper_call: 'medium',
  redos: 'medium',
  format_string: 'high',
  crlf: 'medium',
  mass_assignment: 'high',
  idor: 'medium',
  prompt_injection: 'high',
  insecure_storage: 'medium',
  prototype_pollution: 'high',
  regex_dos: 'high',
  unsafe_memory: 'high',
  improper_type_validation: 'low',
};

export const SINK_CWE: Record<SinkType, string> = {
  sql_injection: 'CWE-89',
  nosql_injection: 'CWE-943',
  command_injection: 'CWE-78',
  path_traversal: 'CWE-22',
  xss: 'CWE-79',
  xxe: 'CWE-611',
  deserialization: 'CWE-502',
  ldap_injection: 'CWE-90',
  xpath_injection: 'CWE-643',
  ssrf: 'CWE-918',
  open_redirect: 'CWE-601',
  code_injection: 'CWE-94',
  template_injection: 'CWE-1336',
  log_injection: 'CWE-117',
  weak_random: 'CWE-330',
  weak_hash: 'CWE-328',    // Use of Weak Hash (MD5, SHA-1, etc.)
  weak_crypto: 'CWE-327',  // Use of Broken/Risky Cryptographic Algorithm
  insecure_cookie: 'CWE-614',
  trust_boundary: 'CWE-501',
  cache_poisoning: 'CWE-524',
  external_taint_escape: 'CWE-20',
  mybatis_mapper_call: 'CWE-89',
  redos: 'CWE-1333',
  format_string: 'CWE-134',
  crlf: 'CWE-113',
  mass_assignment: 'CWE-915',
  idor: 'CWE-639',
  prompt_injection: 'CWE-1427',
  insecure_storage: 'CWE-922',
  prototype_pollution: 'CWE-1321',
  regex_dos: 'CWE-1333',
  unsafe_memory: 'CWE-119',
  improper_type_validation: 'CWE-1287',
};

// Help text for each vulnerability type
const VULNERABILITY_HELP: Record<string, { description: string; fix: string }> = {
  sql_injection: {
    description: 'User input is used in SQL query without sanitization',
    fix: 'Use PreparedStatement with parameterized queries instead of string concatenation'
  },
  nosql_injection: {
    description: 'User input is used in NoSQL query without sanitization',
    fix: 'Use parameterized queries or properly escape user input before using in queries'
  },
  command_injection: {
    description: 'User input is used in system command without sanitization',
    fix: 'Avoid Runtime.exec() with user input. Use ProcessBuilder with argument arrays instead'
  },
  path_traversal: {
    description: 'User input is used in file path without validation',
    fix: 'Validate file paths against allowlist, use canonical paths, and check for ".." sequences'
  },
  xss: {
    description: 'User input is rendered in HTML without proper encoding',
    fix: 'Use HTML encoding/escaping functions before rendering user input in web pages'
  },
  xxe: {
    description: 'XML parser may process external entities from untrusted input',
    fix: 'Disable external entity processing in XML parsers (setFeature("external-general-entities", false))'
  },
  deserialization: {
    description: 'Untrusted data is deserialized which can lead to remote code execution',
    fix: 'Avoid deserializing untrusted data. Use safe formats like JSON instead of Java serialization'
  },
  ldap_injection: {
    description: 'User input is used in LDAP query without sanitization',
    fix: 'Escape LDAP special characters or use parameterized LDAP queries'
  },
  xpath_injection: {
    description: 'User input is used in XPath query without sanitization',
    fix: 'Use parameterized XPath queries or properly escape user input'
  },
  ssrf: {
    description: 'Server-Side Request Forgery: user controls URL in server-side request',
    fix: 'Validate URLs against allowlist of domains, block internal IPs, use URL parsing libraries'
  },
  open_redirect: {
    description: 'User input controls redirect destination which can be abused for phishing',
    fix: 'Validate redirect URLs against allowlist or use relative paths only'
  },
  code_injection: {
    description: 'User input is evaluated as code (eval, script execution, etc.)',
    fix: 'Never execute user input as code. Use safe alternatives like JSON parsing'
  },
  template_injection: {
    description: 'User input is used as the source text of a server-side template, so template directives in it run in the template engine',
    fix: 'Load templates from fixed files or constants and pass user input only as data to the rendering context'
  },
  log_injection: {
    description: 'User input in logs can inject fake log entries or exploit log viewers',
    fix: 'Sanitize newlines and special characters from user input before logging'
  },
  weak_random: {
    description: 'Cryptographically weak random number generator used for security purposes',
    fix: 'Use SecureRandom instead of Random for security-sensitive operations'
  },
  weak_hash: {
    description: 'Weak hashing algorithm (MD5, SHA1) used for security purposes',
    fix: 'Use SHA-256 or stronger hashing algorithms for security-sensitive operations'
  },
  weak_crypto: {
    description: 'Weak cryptographic algorithm or configuration',
    fix: 'Use strong encryption algorithms (AES-256) and secure configurations'
  },
  insecure_cookie: {
    description: 'Cookie without Secure or HttpOnly flags exposes it to attacks',
    fix: 'Set Secure and HttpOnly flags on sensitive cookies'
  },
  trust_boundary: {
    description: 'Data crosses trust boundary without validation',
    fix: 'Validate and sanitize data when crossing trust boundaries'
  },
  idor: {
    description: 'A record named by a URL parameter is deleted or changed without checking that the user may act on it',
    fix: 'Scope the query to the current user or compare the record owner and return 403; or require a role or permission for the route'
  },
  cache_poisoning: {
    description: 'Untrusted data is stored in a shared in-memory cache keyed by attacker-influenced input',
    fix: 'Do not use request-derived host or path as cache keys for security-sensitive entries; validate issuer URLs and isolate per-tenant caches'
  },
  external_taint_escape: {
    description: 'External input reaches a sensitive sink without proper validation',
    fix: 'Validate, sanitize, or escape external input before use in sensitive operations'
  },
  mybatis_mapper_call: {
    description: 'Tainted argument passed to a MyBatis mapper interface method — actual SQL lives in the mapper XML/annotation binding, so exploitability depends on whether ${...} string interpolation is used',
    fix: 'Audit the mapper XML/annotations: use #{...} parameter binding (PreparedStatement-backed) for any user-controlled value. Reject from SQL-injection reports unless ${...} interpolation is confirmed'
  },
  prompt_injection: {
    description: 'User input flows into a generative-model prompt-construction call — attacker text can override system instructions or induce unintended tool/agent actions downstream',
    fix: 'Keep untrusted text confined to user-role message content; do not concatenate it into system-role or template-controlled sections. Prefer schema-validated tool arguments (JSON-mode / structured outputs). Validate model output before it drives tool execution or code eval.'
  },
  improper_type_validation: {
    description: 'A query value is used as a string without a type check — Express parses `?x[]=a` into an array and `?x[k]=v` into an object, so string checks such as `.includes()` answer for the wrong shape',
    fix: 'Check `typeof x === "string"` before using the value, convert it with `String(x)`, or parse the query with a schema (zod, joi, yup) and use the parsed result'
  },

  // Reliability & performance findings from analysis passes
  'dead-code': {
    description: 'Unreachable code block has no execution path from any entry point',
    fix: 'Remove the unreachable block or fix the control flow that precedes it'
  },
  'missing-await': {
    description: 'Promise-returning async function called without await — errors are silently discarded and execution continues without the result',
    fix: 'Add await before the call, or assign the Promise and handle rejection with .catch()'
  },
  'n-plus-one': {
    description: 'Database or HTTP call executes inside a loop — produces N round-trips instead of one batched operation',
    fix: 'Move the call outside the loop and batch using findMany(), executeIn(), or a bulk API'
  },

  // Maintainability findings
  'missing-public-doc': {
    description: 'Public API member has no JSDoc/Javadoc comment — hinders IDE tooling, code review, and onboarding',
    fix: 'Add a /** ... */ doc comment above the declaration describing purpose, params, and return value'
  },
  'todo-in-prod': {
    description: 'Deferred-work marker left in production code signals unresolved technical debt',
    fix: 'Resolve the issue and remove the marker, or open a tracked ticket and delete the comment'
  },

  // Reliability — Group 2 passes (v3.9.2)
  'null-deref': {
    description: 'Variable explicitly assigned null/None/undefined is dereferenced without a prior null check',
    fix: 'Add a null check before dereferencing: `if (x != null) { ... }` or use Optional/optional chaining'
  },
  'resource-leak': {
    description: 'Resource (file, socket, stream) is opened but not guaranteed to be closed on all exit paths',
    fix: 'Use try-with-resources (Java 7+): `try (FileInputStream fis = ...) { ... }`, or Python `with open(...) as f:`'
  },
  'unchecked-return': {
    description: 'Return value of a critical operation (delete, mkdir, tryLock) is silently discarded — failures go undetected',
    fix: 'Check the return value: `if (!file.delete()) { throw new IOException("failed to delete " + file); }`'
  },

  // Performance — Group 2 passes (v3.9.2)
  'sync-io-async': {
    description: 'Blocking I/O call inside an async function blocks the event loop and degrades throughput under load',
    fix: 'Replace *Sync calls with their async equivalents and await the result: `await fs.promises.readFile(...)`'
  },
  'string-concat-loop': {
    description: 'String concatenation with += inside a loop produces O(n²) allocations as strings are immutable',
    fix: 'Accumulate parts in an array and join() after the loop, or use StringBuilder (Java)'
  },

  // Reliability — Group 3 passes (v3.9.3)
  'variable-shadowing': {
    description: 'Inner scope declares a variable with the same name as an outer-scope variable or parameter, hiding the outer binding',
    fix: 'Rename the inner variable to avoid hiding the outer binding and make the intent explicit'
  },
  'leaked-global': {
    description: 'Assignment without let/const/var inside a function creates an accidental global property in non-strict mode JS',
    fix: 'Add let, const, or var before the first assignment to explicitly declare the variable'
  },
  'unused-variable': {
    description: 'A local variable is declared and assigned but its value is never read — the computation is dead',
    fix: 'Remove the assignment, use the value, or prefix the variable with _ if intentionally unused'
  },
  'dependency-fan-out': {
    description: 'This module imports 20 or more other modules, indicating high efferent coupling that makes it harder to test and modify independently',
    fix: 'Extract related logic into smaller focused modules, apply the Interface Segregation Principle, or introduce a facade layer to hide dependencies'
  },
  'stale-doc-ref': {
    description: 'A doc comment references a class or symbol (via {@link} or @see) that cannot be found in the file\'s type declarations or imports',
    fix: 'Update the reference to point to the correct current symbol, add a missing import, or remove the stale reference entirely'
  },
  'circular-dependency': {
    description: 'A cycle exists in the module import graph — module A imports B which (directly or transitively) imports A — creating tight coupling and potential initialization-order bugs',
    fix: 'Extract the shared code into a third module that both A and B can import without creating a cycle, or invert a dependency using dependency injection'
  },
  'orphan-module': {
    description: 'This module has no incoming import edges and is not a recognized entry point (index, main, app, server, or mod) — it may be dead code or accidentally disconnected',
    fix: 'Either import the module where its functionality is needed, mark it as an entry point, or delete it if it is truly unused'
  },

  // Reliability — dominator + exception flow passes (v3.9.8 / v3.9.9)
  'infinite-loop': {
    description: 'A CFG cycle has no reachable exit edge — the loop can never terminate and will hang the process',
    fix: 'Add a guaranteed exit condition (break, return, or a counter-based bound) on every back-edge path'
  },
  'double-close': {
    description: 'A resource is closed twice — both close() calls are reachable on at least one execution path, which typically throws an exception',
    fix: 'Track whether the resource is already closed with a boolean flag, or use try-with-resources / context managers that prevent double-close'
  },
  'use-after-close': {
    description: 'A method is called on a resource after close() has been invoked — the resource is in an undefined state and calls will throw',
    fix: 'Move all resource usage before the close() call, or null-check and re-open the resource if reuse is intended'
  },
  'unhandled-exception': {
    description: 'A throw/raise statement has no enclosing try/catch in the same function — the exception will propagate unchecked to callers',
    fix: 'Wrap the throw in a try/catch block, declare the exception in the method signature (Java checked), or document that callers must handle it'
  },
  'broad-catch': {
    description: 'catch(Exception) or a bare except catches more exception types than intended, masking unexpected errors and making debugging harder',
    fix: 'Catch only the specific exception types you can handle; let unexpected exceptions propagate or log-and-rethrow'
  },
  'swallowed-exception': {
    description: 'A catch block neither re-throws, logs, nor returns an error value — the exception is silently discarded and the failure goes undetected',
    fix: 'At minimum log the exception; preferably re-throw, wrap in a runtime exception, or propagate as an error return value'
  },

  // Performance — v3.9.8 passes
  'redundant-loop-computation': {
    description: 'A loop-invariant expression (.length, .size(), Math.*) is recomputed on every iteration, performing unnecessary work',
    fix: 'Hoist the invariant computation into a variable before the loop: `const len = arr.length; for (let i = 0; i < len; i++)`'
  },
  'unbounded-collection': {
    description: 'A collection grows inside a loop with no size check or clear() call — can cause unbounded memory growth under high load',
    fix: 'Add a size cap (if (list.size() >= MAX) break), batch-flush the collection inside the loop, or switch to a bounded data structure'
  },
  'serial-await': {
    description: 'Sequential await calls with no data dependency between them run operations serially when they could run concurrently',
    fix: 'Replace sequential awaits with Promise.all([...]) to run independent async operations in parallel'
  },
  'react-inline-jsx': {
    description: 'An inline object literal or arrow function in JSX props creates a new reference on every render, defeating React.memo and causing unnecessary re-renders',
    fix: 'Move the object/function outside the component or wrap it with useMemo/useCallback to stabilize the reference'
  },

  // Architecture — v3.9.8 passes
  'deep-inheritance': {
    description: 'The inheritance chain exceeds 5 levels — deep hierarchies increase coupling, make behaviour hard to reason about, and complicate testing',
    fix: 'Prefer composition over inheritance; flatten the hierarchy by extracting shared behaviour into collaborating objects or mixins'
  },

  // Reliability — v3.11.0 passes
  'missing-guard-dom': {
    description: 'A sensitive operation (delete, drop, executeUpdate, grantRole, etc.) is not dominated by an authentication or authorization check on all CFG paths — unauthenticated callers may reach it',
    fix: 'Add an authentication/authorization check that dominates all paths to the sensitive operation; throw or redirect immediately on failure'
  },
  'cleanup-verify': {
    description: 'Resource cleanup (close(), disconnect(), release()) does not post-dominate the acquisition — on at least one execution path the resource is left open',
    fix: 'Use try-with-resources (Java) or a finally block to guarantee cleanup on all paths, including exception paths'
  },

  // Architecture — v3.11.0 passes
  'missing-override': {
    description: 'A method matches a parent class method signature but lacks the @Override annotation — the intent to override is unclear and typos in the method name go undetected',
    fix: 'Add @Override to make the intent explicit; the compiler will then catch signature mismatches'
  },
  'unused-interface-method': {
    description: 'An interface method is never called anywhere in this file — it may be dead API surface that inflates the public contract',
    fix: 'Remove the method if it is truly unused, or verify that it is called from other files; reduce interface surface to the minimum needed'
  },

  // Performance — v3.14.0 passes
  'blocking-main-thread': {
    description: 'A blocking call (crypto.pbkdf2Sync, readFileSync, etc.) runs inside a request handler — it stalls the event loop and degrades throughput for all concurrent requests',
    fix: 'Replace with the async variant (crypto.pbkdf2, fs.promises.readFile) and await the result'
  },
  'excessive-allocation': {
    description: 'A new object or collection is allocated on every iteration of a loop — causes GC pressure and O(n) heap growth',
    fix: 'Hoist the allocation before the loop and reuse/clear it on each iteration, or use an object pool'
  },
  'missing-stream': {
    description: 'An entire file or response body is read into memory at once (readFile, Buffer.concat) instead of being streamed — risks OOM on large inputs',
    fix: 'Use createReadStream/pipeline or process data in chunks instead of buffering the whole content'
  },

  // Architecture — v3.14.0 passes
  'god-class': {
    description: 'A class has excessively high WMC, low cohesion (LCOM), and/or high coupling (CBO) — it does too much and is hard to test, understand, and maintain',
    fix: 'Extract cohesive subsets of methods and fields into smaller focused classes using the Single Responsibility Principle'
  },

  // Maintainability — v3.14.0 passes
  'naming-convention': {
    description: 'A class, method, or variable name violates the language\'s standard naming convention (e.g., camelCase for JS methods, PascalCase for Java classes)',
    fix: 'Rename to follow the language\'s established convention — consistency aids readability and tool integration'
  },
};

const SEVERITY_COLORS: Record<string, (text: string) => string> = {
  critical: colors.red,
  high: colors.red,
  medium: colors.yellow,
  low: colors.cyan,
};

const SEVERITY_ICONS: Record<string, string> = {
  critical: '!!!',
  high: '!!',
  medium: '!',
  low: 'i',
};

function formatCrossFilePaths(taintPaths: TaintPath[]): string {
  if (taintPaths.length === 0) return '';
  const lines: string[] = [];
  lines.push(colors.bold(`Cross-file taint paths (${taintPaths.length} found)`));
  lines.push('');

  for (const p of taintPaths) {
    const severity = SINK_SEVERITY[p.sink.type] ?? 'high';
    const colorFn = SEVERITY_COLORS[severity] || ((t: string) => t);
    const icon = SEVERITY_ICONS[severity] || '?';
    const cweTag = p.sink.cwe ? ` [${p.sink.cwe}]` : '';
    const severityUpper = severity.charAt(0).toUpperCase() + severity.slice(1);

    lines.push(`  ${colorFn(`[${icon}]`)} ${colorFn(p.sink.type)} (${severityUpper})${cweTag}`);

    // Hop chain: source → ... → sink
    const hopChain = p.hops.length > 0
      ? p.hops.map(h => `${termSafe(h.file)}:${h.line}`).join(' → ')
      : `${termSafe(p.source.file)}:${p.source.line} → ${termSafe(p.sink.file)}:${p.sink.line}`;
    lines.push(`      ${hopChain}`);
    lines.push(`      Source: ${p.source.type} at ${termSafe(p.source.file)}:${p.source.line}`);
    lines.push(`      Sink:   ${p.sink.type} at ${termSafe(p.sink.file)}:${p.sink.line}`);
    lines.push(`      Confidence: ${p.confidence.toFixed(2)}`);
    if (p.tags?.includes(TOOL_ARGUMENTS_TAG)) lines.push(`      Note: ${TOOL_ARGUMENTS_NOTE}`);

    const help = VULNERABILITY_HELP[p.sink.type];
    if (help?.fix) {
      lines.push(colors.cyan(`      → Fix: ${help.fix}`));
    }
    lines.push('');
  }
  return lines.join('\n');
}

export function formatResults(
  results: ScanResult[],
  verbose?: boolean,
  crossFileData?: CrossFileData,
  profileSummary?: ProjectProfileSummary,
): string {
  const lines: string[] = [];

  // 3.106.0 (#169) — project-profile header. Compact one-block summary at
  // the top of text output so users can immediately see which shape/env
  // was assigned to each module. Verbose mode includes the reason chain.
  if (profileSummary && profileSummary.modules.length > 0) {
    lines.push(colors.bold('Project profile'));
    for (const m of profileSummary.modules) {
      const tag = m.root === '' || m.root === '.' ? '.' : termSafe(m.root);
      lines.push(`  ${colors.cyan(tag)}  →  ${colors.bold(m.profile)}`);
      if (verbose) {
        lines.push(`     reasons: ${m.reasons.join(' → ')}`);
      }
    }
    if (profileSummary.unknownFileCount > 0) {
      lines.push(colors.dim(`  ${profileSummary.unknownFileCount} file(s) outside any module → unknown`));
    }
    lines.push('');
  }

  for (const result of results) {
    if (result.error) {
      lines.push(colors.red(`[ERROR] ${termSafe(result.file)}: ${termSafe(result.error)}`));
      continue;
    }

    if (result.parseErrors) {
      lines.push(colors.yellow(`[PARTIAL] ${termSafe(result.file)}: ${parseErrorText(result.parseErrors)}`));
    }

    if (result.vulnerabilities.length === 0) {
      if (verbose) {
        lines.push(colors.green(`[OK] ${termSafe(result.file)}`));
      }
      continue;
    }

    lines.push(colors.bold(termSafe(result.file)));

    for (const vuln of result.vulnerabilities) {
      const colorFn = SEVERITY_COLORS[vuln.severity] || ((text: string) => text);
      const icon = SEVERITY_ICONS[vuln.severity] || '?';
      const cweTag = vuln.cwe ? ` [${vuln.cwe}]` : '';
      const severityUpper = vuln.severity.charAt(0).toUpperCase() + vuln.severity.slice(1);

      // Main finding line with severity, type, CWE, and category for non-security findings
      const categoryTag = vuln.category && vuln.category !== 'security' ? ` [${vuln.category}]` : '';
      // 3.105.0 — render the `library-api-surface:caller-responsibility` tag as
      // a cyan `[library-api-surface]` badge so users can see *why* a finding
      // was downgraded from CRITICAL/HIGH to MEDIUM (e.g. JEXL.evaluate sits at
      // a caller-trust boundary). Tag string is generic and Pillar I safe.
      const libraryApiTag = vuln.tags?.includes(LIBRARY_API_SURFACE_TAG)
        ? ` ${colors.cyan('[library-api-surface]')}`
        : '';
      // A quality finding leads with its rule's title in plain words; the rule
      // id stays beside it, as JSON and SARIF give it.
      const label = vuln.category && vuln.category !== 'security'
        ? `${ruleTitle(vuln.type)} [${ruleIdOf(vuln.type)}]`
        : vuln.type;
      lines.push(
        `  ${colorFn(`[${icon}]`)} ${colorFn(label)} (${severityUpper})${cweTag}${categoryTag}${libraryApiTag}`
      );

      // Line number and taint flow message (escaped: it can quote a file name or scanned text)
      lines.push(`      Line ${vuln.line}: ${termSafe(vuln.message)}`);

      // Add help text for the vulnerability
      const help = VULNERABILITY_HELP[vuln.type];
      const fixText = vuln.fix ?? help?.fix;
      if (help) {
        lines.push(`      ${help.description}`);
      }
      if (fixText) {
        lines.push(colors.cyan(`      → Fix: ${fixText}`));
      }
    }

    lines.push('');
  }

  if (crossFileData?.taintPaths.length) {
    lines.push('');
    lines.push(formatCrossFilePaths(crossFileData.taintPaths));
  }

  // 3.89.0 (#141): warn when the cross-file budget was hit. Partial taint
  // paths are still emitted; downstream tooling should treat them as a
  // floor, not an exhaustive list.
  // #424: files were skipped outright — a stronger statement than the
  // cross-file budget warning below, so it goes first.
  if (crossFileData?.skippedPaths?.length) {
    lines.push('');
    lines.push(colors.yellow(`⚠ ${crossFileData.skippedPaths.length} path(s) not scanned:`));
    for (const p of crossFileData.skippedPaths) lines.push(colors.yellow(`  ${termSafe(p.path)} (${p.reason})`));
  }
  if (crossFileData?.projectSizeBudgetExceeded) {
    lines.push('');
    lines.push(colors.yellow(
      `⚠ Project size ceiling reached — analysed ${crossFileData.filesAnalysed ?? '?'} of ${crossFileData.filesTotal ?? '?'} files.`,
    ));
    lines.push(colors.yellow(
      '  Results cover the analysed files only; this is NOT a clean scan of the project.',
    ));
    lines.push(colors.yellow(
      '  Raise or disable the cap with --max-project-source-chars <n> (0 = unlimited).',
    ));
  }

  if (crossFileData?.entryPathDropped) {
    lines.push('');
    lines.push(colors.dim(`ℹ ${entryPathDroppedText(crossFileData.entryPathDropped)}`));
  }

  if (crossFileData?.budgetExceeded) {
    lines.push('');
    lines.push(colors.yellow(
      '⚠ Cross-file budget exceeded — some cross-file taint paths may be missing.',
    ));
    lines.push(colors.yellow(
      '  Raise the limit with --cross-file-budget-ms <n> (default 300000, 0 = unlimited).',
    ));
  }

  return lines.join('\n');
}

/**
 * The rule id of a finding: its `type` as the SARIF `ruleId` writes it. For
 * a taint flow that is the sink type (`sql_injection`), for a pass finding
 * circle-ir's `rule_id` (`variable-shadowing`).
 */
function ruleIdOf(type: string): string {
  return type.replace(/\s+/g, '-').toLowerCase();
}

export function formatJSON(
  results: ScanResult[],
  crossFileData?: CrossFileData,
  profileSummary?: ProjectProfileSummary,
): string {
  const output = {
    version,
    timestamp: new Date().toISOString(),
    results: results.map(r => ({
      file: r.file,
      // Each finding names its rule (`rule_id`, the SARIF ruleId) and the
      // rule's short title, so a consumer can group findings by rule.
      vulnerabilities: r.vulnerabilities.map(v => ({ ...v, rule_id: ruleIdOf(v.type), rule_title: ruleTitle(v.type) })),
      error: r.error,
      ...(r.parseErrors ? { parse_errors: r.parseErrors } : {}),
    })),
    cross_file_taint_paths: (crossFileData?.taintPaths ?? []).map(p => ({
      ...p,
      rule_id: `cross-file-${p.sink.type}`,
      rule_title: ruleTitle(`cross-file-${p.sink.type}`),
    })),
    cross_file_calls: crossFileData?.crossFileCalls ?? [],
    // 3.89.0 (#141): partial-result marker for cross-file phase. `true` →
    // budget exceeded mid-phase, paths above may be incomplete.
    cross_file_budget_exceeded: crossFileData?.budgetExceeded ?? false,
    project_size_budget_exceeded: crossFileData?.projectSizeBudgetExceeded ?? false,
    // S4: paths the file walk left out (symlinks, unreadable directories).
    ...(crossFileData?.skippedPaths?.length ? { skipped_paths: crossFileData.skippedPaths } : {}),
    // 3.106.0 (#169): project-profile detection summary. Omitted when
    // detection was disabled (`--no-project-profile`) or the scan target
    // was a single file (no module concept).
    ...(profileSummary ? { project_profile: profileSummary } : {}),
    summary: {
      filesScanned: results.length,
      filesWithVulnerabilities: results.filter(r => r.vulnerabilities.length > 0).length,
      totalVulnerabilities: results.reduce((sum, r) => sum + r.vulnerabilities.length, 0),
      crossFileTaintPaths: crossFileData?.taintPaths.length ?? 0,
      crossFileBudgetExceeded: crossFileData?.budgetExceeded ?? false,
      errors: results.filter(r => r.error).length,
      filesWithParseErrors: results.filter(r => !r.error && r.parseErrors).length,
      entryPathDropped: crossFileData?.entryPathDropped ?? 0,
      // Files left out because no analyser handles their type.
      unsupportedFiles: unsupportedFileTotal(crossFileData?.unsupportedFiles),
      unsupportedFilesByExtension: crossFileData?.unsupportedFiles ?? {},
      // Same rule as SARIF `invocations[0].executionSuccessful`.
      executionSuccessful: executionSuccessful(scanNotifications(results, crossFileData)),
    },
  };

  return JSON.stringify(output, null, 2);
}

/**
 * Build a SARIF `physicalLocation` for a file/line pair.
 *
 * SARIF puts `minimum: 1` on `region.startLine`, and a region with no
 * startLine/charOffset/byteOffset fails the `anyOf`. Either way the *whole
 * run* is invalid, not just the one result — GitHub code scanning rejects the
 * upload and every finding in it disappears. Analyzer findings do not always
 * carry a usable line (0 and undefined both occur), so emit the region only
 * when the line is a positive integer and fall back to a file-level location
 * otherwise. A file-level finding is worth strictly more than a dropped run.
 */
function physicalLocation(file: string, line: number | undefined) {
  const hasLine = Number.isInteger(line) && (line as number) >= 1;
  return {
    physicalLocation: {
      artifactLocation: { uri: file },
      ...(hasLine ? { region: { startLine: line } } : {}),
    },
  };
}

/** One step of a taint trace: where it is and what happens there. */
interface TraceStep {
  file: string;
  line: number | undefined;
  text: string;
}

/**
 * SARIF `codeFlows` for a taint result: one thread flow whose locations run
 * source → steps → sink, each with its artifact, line and a short message.
 * A step at the same place as the one before it, or as the sink, is left out,
 * so a path's own source and sink hops are not repeated.
 */
function taintCodeFlows(source: TraceStep, steps: readonly TraceStep[], sink: TraceStep) {
  const same = (a: TraceStep, b: TraceStep): boolean => a.file === b.file && a.line === b.line;
  const ordered: TraceStep[] = [source];
  for (const step of steps) {
    if (same(step, ordered[ordered.length - 1]) || same(step, sink)) continue;
    ordered.push(step);
  }
  ordered.push(sink);
  return [{
    threadFlows: [{
      locations: ordered.map(step => ({
        location: { ...physicalLocation(step.file, step.line), message: { text: step.text } },
      })),
    }],
  }];
}

export function formatSARIF(
  results: ScanResult[],
  crossFileData?: CrossFileData,
  profileSummary?: ProjectProfileSummary,
): string {
  // #615: a truncated or partial scan must not look complete. SARIF
  // consumers (code scanning) only see the run, so every file that was not
  // analysed, every partial parse and every budget cut is a tool
  // notification, and executionSuccessful says whether the run is complete.
  const notifications = scanNotifications(results, crossFileData);
  const sarif = {
    // The OASIS repo moved this file: master/Schemata/ is a 404 today, the
    // schema now lives under main/sarif-2.1/schema/. Consumers that resolve
    // $schema were getting a dead link.
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'cognium-dev',
            version,
            informationUri: 'https://cognium.dev',
            rules: generateRules(results, crossFileData),
          },
        },
        results: generateSarifResults(results, crossFileData),
        // S4: a path the walk left out (a broken or looping symlink, a link
        // out of the root) is also a notification; the run still succeeds.
        invocations: [
          {
            executionSuccessful: executionSuccessful(notifications),
            ...(notifications.length > 0 || crossFileData?.skippedPaths?.length
              ? {
                  toolExecutionNotifications: [
                    ...notifications.map(n => ({
                      level: n.level,
                      message: { text: n.message },
                      ...(n.file ? { locations: [physicalLocation(n.file, n.line)] } : {}),
                      properties: { reason: n.reason, ...n.properties },
                    })),
                    ...(crossFileData?.skippedPaths ?? []).map(p => ({
                      level: (p.reason === 'symlink inside the scan root' ? 'note' : 'warning') as 'note' | 'warning',
                      message: { text: `Not scanned: ${p.path} (${p.reason}).` },
                      locations: [{ physicalLocation: { artifactLocation: { uri: p.path } } }],
                    })),
                  ],
                }
              : {}),
          },
        ],
        // 3.106.0 (#169): per-run project-profile summary. Surfaced under
        // `run.properties.projectProfile` so SARIF consumers (Code
        // Scanning, Defect Dojo, custom dashboards) can attribute results
        // to a shape/env without re-deriving from finding-level fields.
        ...(profileSummary ? { properties: { projectProfile: profileSummary } } : {}),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function generateRules(results: ScanResult[], crossFileData?: CrossFileData): any[] {
  const ruleSet = new Map<string, any>();

  for (const result of results) {
    for (const vuln of result.vulnerabilities) {
      if (!ruleSet.has(vuln.type)) {
        ruleSet.set(vuln.type, {
          id: ruleIdOf(vuln.type),
          name: vuln.type,
          shortDescription: { text: ruleTitle(vuln.type) },
          defaultConfiguration: {
            level: vuln.severity === 'critical' || vuln.severity === 'high' ? 'error' : 'warning',
          },
          properties: {
            'security-severity': vuln.severity === 'critical' ? '9.0' :
                                 vuln.severity === 'high' ? '7.0' :
                                 vuln.severity === 'medium' ? '5.0' : '3.0',
          },
        });
      }
    }
  }

  for (const p of (crossFileData?.taintPaths ?? [])) {
    const ruleId = `cross-file-${p.sink.type}`;
    if (!ruleSet.has(ruleId)) {
      const severity = SINK_SEVERITY[p.sink.type] ?? 'high';
      ruleSet.set(ruleId, {
        id: ruleId,
        name: `cross-file-${p.sink.type}`,
        shortDescription: { text: ruleTitle(ruleId) },
        defaultConfiguration: {
          level: severity === 'critical' || severity === 'high' ? 'error' : 'warning',
        },
        properties: {
          'security-severity': severity === 'critical' ? '9.0' :
                               severity === 'high' ? '7.0' :
                               severity === 'medium' ? '5.0' : '3.0',
        },
      });
    }
  }

  return Array.from(ruleSet.values());
}

function generateSarifResults(results: ScanResult[], crossFileData?: CrossFileData): any[] {
  const sarifResults: any[] = [];

  for (const result of results) {
    for (const vuln of result.vulnerabilities) {
      sarifResults.push({
        ruleId: ruleIdOf(vuln.type),
        level: vuln.severity === 'critical' || vuln.severity === 'high' ? 'error' : 'warning',
        message: { text: vuln.message },
        locations: [physicalLocation(result.file, vuln.line)],
        ...(vuln.source
          ? {
              codeFlows: taintCodeFlows(
                { file: vuln.source.file, line: vuln.source.line, text: 'Source of the tainted value' },
                (vuln.steps ?? []).map(st => ({ file: st.file, line: st.line, text: st.note })),
                { file: result.file, line: vuln.line, text: `Sink: ${vuln.type}` },
              ),
            }
          : {}),
        properties: {
          cwe: vuln.cwe,
          severity: vuln.severity,
          ...(vuln.fix ? { fix: vuln.fix } : {}),
          ...(vuln.tags && vuln.tags.length > 0 ? { tags: vuln.tags } : {}),
          // 3.106.0 (#169): per-finding project-profile attribution. Lets
          // SARIF consumers slice findings by shape/env without joining
          // back to the per-run `projectProfile.modules` table.
          ...(vuln.profile ? { profile: vuln.profile } : {}),
        },
      });
    }
  }

  for (const p of (crossFileData?.taintPaths ?? [])) {
    const severity = SINK_SEVERITY[p.sink.type] ?? 'high';
    sarifResults.push({
      ruleId: `cross-file-${p.sink.type}`,
      level: severity === 'critical' || severity === 'high' ? 'error' : 'warning',
      message: {
        text: `Cross-file taint flow from ${p.source.file}:${p.source.line} to ${p.sink.file}:${p.sink.line}`
          + (p.tags?.includes(TOOL_ARGUMENTS_TAG) ? ` — ${TOOL_ARGUMENTS_NOTE}` : ''),
      },
      locations: [physicalLocation(p.sink.file, p.sink.line)],
      relatedLocations: [
        {
          id: 0,
          message: { text: 'taint source' },
          ...physicalLocation(p.source.file, p.source.line),
        },
      ],
      codeFlows: taintCodeFlows(
        { file: p.source.file, line: p.source.line, text: `Source: ${p.source.type}` },
        (p.hops ?? []).map(h => ({ file: h.file, line: h.line, text: h.note ?? (h.method ? `Step in ${h.method}` : 'Step') })),
        { file: p.sink.file, line: p.sink.line, text: `Sink: ${p.sink.type}` },
      ),
      properties: {
        cwe: p.sink.cwe,
        severity,
        confidence: p.confidence,
        ...(p.tags && p.tags.length > 0 ? { tags: p.tags } : {}),
      },
    });
  }

  return sarifResults;
}
