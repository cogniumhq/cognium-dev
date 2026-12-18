/**
 * `facts@2` Arrow IPC folder export for Conformis read-only Illata queries
 * (end-to-end-model D33 / CF-D33 option (a)).
 *
 * Produces the same `<dir>/<relation>.arrow` + `<dir>/manifest.json` folder
 * layout as `cognium entries --facts-arrow` for Java, TypeScript and JavaScript
 * trees, ready for `illata-query` and `illata-publish`.
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve, sep } from 'node:path';
import {
  buildJavaGraph,
  buildTsCallGraph,
  facts2ToArrow,
  initAnalyzer,
  registrationFileKind,
  tsGraphFact2Set,
  type Facts2Arrow,
  type FactsArrow,
  type RegistrationFile,
  type TsPackageManifest,
  type TsSourceFile,
} from 'circle-ir';

export type FactsArrowLanguage = 'java' | 'typescript' | 'javascript';
export type FactsArrowFamily = 'java' | 'typescript';

export interface ExportFactsArrowParams {
  /** Source language (`java`, `typescript`, or `javascript`). Auto-detected when omitted if only one family is present. */
  language?: FactsArrowLanguage;
  /** Write `<outDir>/<relation>.arrow` and `<outDir>/manifest.json` when set. */
  outDir?: string;
  /** Java only: include exported packages in the entry index. */
  exportedPackages?: boolean;
  /** Directory names to skip (defaults match `cognium entries --facts-arrow`). */
  excludedDirs?: readonly string[];
  /** Maximum source file size in bytes (default 2 MiB). */
  maxFileBytes?: number;
  /** Maximum Java registering file size in bytes (default 32 MiB). */
  maxRegistrationFileBytes?: number;
}

export interface ExportFactsArrowResult {
  root: string;
  language: FactsArrowFamily;
  scheme: 'facts@2';
  engine: string;
  facts: Facts2Arrow;
  outDir?: string;
  files?: string[];
}

export const DEFAULT_FACTS_EXCLUDED_DIRS: readonly string[] = [
  'node_modules',
  'dist',
  'build',
  'out',
  'target',
  'coverage',
  'vendor',
  '__pycache__',
  'venv',
  'samples',
  'test-fixtures',
];

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_REGISTRATION_BYTES = 32 * 1024 * 1024;

const FAMILY_EXTENSIONS: Record<'java' | 'typescript' | 'python' | 'go', RegExp> = {
  java: /\.java$/,
  typescript: /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/,
  python: /\.py$/,
  go: /\.go$/,
};

const FAMILY_LABELS: Record<'java' | 'typescript' | 'python' | 'go', string> = {
  java: 'Java',
  typescript: 'TypeScript/JavaScript',
  python: 'Python',
  go: 'Go',
};

let parserReady: Promise<void> | null = null;
function ensureParser(): Promise<void> {
  parserReady ??= (async () => {
    const req = createRequire(import.meta.url);
    const wasm = join(dirname(req.resolve('circle-ir/package.json')), 'dist', 'wasm');
    const g = (name: string): string => join(wasm, `tree-sitter-${name}.wasm`);
    await initAnalyzer({
      wasmPath: join(wasm, 'web-tree-sitter.wasm'),
      languagePaths: { java: g('java'), javascript: g('javascript'), typescript: g('typescript'), tsx: g('tsx'), python: g('python'), html: g('html') },
    });
  })();
  return parserReady;
}

function circleIrEngineLabel(): string {
  try {
    const req = createRequire(import.meta.url);
    const pkg = JSON.parse(readFileSync(req.resolve('circle-ir/package.json'), 'utf8')) as { version?: string };
    return `circle-ir@${pkg.version ?? 'unknown'}`;
  } catch {
    return 'circle-ir@unknown';
  }
}

function walkTree(
  root: string,
  accept: (rel: string) => boolean,
  excludedDirs: readonly string[],
  limit = Infinity,
  maxBytes = MAX_SOURCE_BYTES,
): string[] {
  const skipped = new Set(excludedDirs);
  const out: string[] = [];
  const visit = (dir: string): void => {
    if (out.length >= limit) return;
    let names: string[];
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (out.length >= limit) return;
      if (name.startsWith('.') || skipped.has(name)) continue;
      const abs = join(dir, name);
      let st;
      try {
        st = lstatSync(abs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        visit(abs);
      } else if (st.isFile()) {
        const rel = relative(root, abs).split(sep).join('/');
        if (!accept(rel)) continue;
        if (st.size <= maxBytes) out.push(rel);
      }
    }
  };
  visit(root);
  return out;
}

function normalizeLanguage(language: string): FactsArrowFamily {
  const lower = language.trim().toLowerCase();
  if (lower === 'java') return 'java';
  if (lower === 'ts' || lower === 'typescript' || lower === 'js' || lower === 'javascript') {
    return 'typescript';
  }
  throw new Error(
    `facts@2: unsupported language '${language}' (supported: java, typescript, javascript; Python and Go have no fact builder in circle-ir yet)`,
  );
}

function detectLanguage(root: string, excludedDirs: readonly string[], maxBytes: number): FactsArrowFamily {
  const found: Array<'java' | 'typescript' | 'python' | 'go'> = [];
  for (const lang of ['java', 'typescript', 'python', 'go'] as const) {
    if (walkTree(root, (rel) => FAMILY_EXTENSIONS[lang].test(rel) && !rel.endsWith('.d.ts.map'), excludedDirs, 1, maxBytes).length > 0) {
      found.push(lang);
    }
  }
  if (found.length === 0) {
    throw new Error(`facts@2: no Java, TypeScript, or JavaScript files found under ${root}`);
  }
  if (found.length > 1) {
    throw new Error(
      `facts@2: tree contains multiple languages (${found.map((l) => FAMILY_LABELS[l]).join(', ')}); pass language explicitly`,
    );
  }
  const only = found[0];
  if (only === 'python' || only === 'go') {
    throw new Error(
      `facts@2: ${FAMILY_LABELS[only]} has no fact builder in circle-ir yet (supported: java, typescript, javascript)`,
    );
  }
  return only;
}

function readSources(
  root: string,
  family: FactsArrowFamily,
  excludedDirs: readonly string[],
  maxBytes: number,
): TsSourceFile[] {
  return walkTree(
    root,
    (rel) => FAMILY_EXTENSIONS[family].test(rel) && !rel.endsWith('.d.ts.map'),
    excludedDirs,
    Infinity,
    maxBytes,
  ).map((path) => ({ path, code: readFileSync(join(root, path), 'utf8') }));
}

function readManifests(root: string, files: readonly TsSourceFile[]): TsPackageManifest[] {
  const dirs = new Set<string>(['']);
  for (const s of files) {
    const parts = s.path.split('/');
    for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join('/'));
  }
  const out: TsPackageManifest[] = [];
  for (const d of [...dirs].sort()) {
    const file = join(root, d, 'package.json');
    if (existsSync(file)) out.push({ root: d, packageJson: readFileSync(file, 'utf8') });
  }
  return out;
}

function readServiceFiles(
  root: string,
  excludedDirs: readonly string[],
  maxBytes: number,
): Array<{ path: string; text: string }> {
  return walkTree(
    root,
    (rel) => /(^|\/)META-INF\/services\/[^/]+$/.test(rel),
    excludedDirs,
    Infinity,
    maxBytes,
  ).map((path) => ({ path, text: readFileSync(join(root, path), 'utf8') }));
}

function readRegistrationFiles(
  root: string,
  excludedDirs: readonly string[],
  maxBytes: number,
): RegistrationFile[] {
  return walkTree(
    root,
    (rel) => registrationFileKind(rel) !== null,
    excludedDirs,
    Infinity,
    maxBytes,
  ).map((path) => ({ path, text: readFileSync(join(root, path), 'utf8') }));
}

/**
 * Write a `facts@2` (or `facts@1`) Arrow IPC folder: `<dir>/<relation>.arrow`
 * for each relation plus `<dir>/manifest.json`. Returns the written file paths.
 */
export function writeFactsArrow(dir: string, facts: FactsArrow | Facts2Arrow): string[] {
  const target = resolve(dir);
  mkdirSync(target, { recursive: true });
  const written: string[] = [];
  for (const name of Object.keys(facts.relations).sort()) {
    const bytes = (facts.relations as Record<string, Uint8Array>)[name];
    const file = join(target, `${name}.arrow`);
    writeFileSync(file, bytes);
    written.push(file);
  }
  const manifest = join(target, 'manifest.json');
  writeFileSync(manifest, JSON.stringify(facts.manifest, null, 2) + '\n');
  written.push(manifest);
  return written;
}

/**
 * Build `facts@2` Arrow IPC buffers for a Java, TypeScript, or JavaScript tree
 * (and write them to `params.outDir` when provided).
 */
export async function exportFacts2Arrow(
  root: string,
  params: ExportFactsArrowParams = {},
): Promise<ExportFactsArrowResult> {
  const resolvedRoot = resolve(root);
  let st;
  try {
    st = statSync(resolvedRoot);
  } catch {
    throw new Error(`facts@2: directory not found: ${root}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`facts@2: not a directory: ${root}`);
  }

  const excludedDirs = params.excludedDirs ?? DEFAULT_FACTS_EXCLUDED_DIRS;
  const maxFileBytes = params.maxFileBytes ?? MAX_SOURCE_BYTES;
  const maxRegBytes = params.maxRegistrationFileBytes ?? MAX_REGISTRATION_BYTES;
  const language = params.language !== undefined
    ? normalizeLanguage(params.language)
    : detectLanguage(resolvedRoot, excludedDirs, maxFileBytes);

  if (params.exportedPackages && language !== 'java') {
    throw new Error('facts@2: exportedPackages is available for Java trees only');
  }

  await ensureParser();
  const engine = circleIrEngineLabel();
  let facts: Facts2Arrow;

  if (language === 'java') {
    const graph = await buildJavaGraph(readSources(resolvedRoot, 'java', excludedDirs, maxFileBytes), {
      serviceFiles: readServiceFiles(resolvedRoot, excludedDirs, maxFileBytes),
      registrationFiles: readRegistrationFiles(resolvedRoot, excludedDirs, maxRegBytes),
      ...(params.exportedPackages ? { exportedPackages: true } : {}),
      emitFacts: 'arrow',
      factsScheme: 'facts@2',
      facts: { engine },
    });
    if (!graph.facts || graph.facts.scheme !== 'facts@2') {
      throw new Error('facts@2: circle-ir returned no facts@2 payload for Java tree');
    }
    facts = graph.facts;
  } else {
    const files = readSources(resolvedRoot, 'typescript', excludedDirs, maxFileBytes);
    const graph = await buildTsCallGraph(files, { packages: readManifests(resolvedRoot, files) });
    const inGraph = new Set(graph.files.map((f) => f.file));
    const inputs = files
      .filter((f) => inGraph.has(f.path))
      .map((f) => ({ path: f.path, code: f.code, imports: [] }));
    facts = await facts2ToArrow(tsGraphFact2Set(graph, inputs), {
      source: 'ts-call-edges@0.1',
      engine,
    });
  }

  if (params.outDir !== undefined) {
    const outDir = resolve(params.outDir);
    const files = writeFactsArrow(outDir, facts);
    return { root: resolvedRoot, language, scheme: 'facts@2', engine, facts, outDir, files };
  }
  return { root: resolvedRoot, language, scheme: 'facts@2', engine, facts };
}
