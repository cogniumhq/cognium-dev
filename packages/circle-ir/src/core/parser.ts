/**
 * Tree-sitter parser initialization and utilities
 *
 * This module provides a universal parser that works in Node.js, browsers, and Workers.
 */

import { Parser, Language, Tree, Node } from 'web-tree-sitter';
import type { ParseErrorLocation, SupportedLanguage } from '../types/index.js';
import { stabilizeTypeScriptConditionalDefaults } from './ts-grammar-workarounds.js';

// Lazy-loaded Node.js modules for WASM path resolution
// These are only used in Node.js environments, not in browsers
let nodeModules: {
  fileURLToPath: (url: string | URL) => string;
  dirname: (path: string) => string;
  join: (...paths: string[]) => string;
  existsSync: (path: string) => boolean;
} | null = null;

let moduleDir: string | null = null;

/**
 * Initialize Node.js modules for path resolution (lazy, only in Node.js)
 */
async function getNodeModules() {
  if (nodeModules) return nodeModules;

  try {
    // Use Function constructor to hide imports from bundlers (esbuild can't
    // statically analyze through `new Function`, so 'url'/'path'/'fs' do not
    // leak into browser bundles).
    //
    // Caveat: `new Function('m', 'return import(m)')` creates an isolated
    // script context. In Node VM sandboxes that don't set a dynamic-import
    // callback (e.g., Vitest's default pool), this throws
    // "A dynamic import callback was not specified". Consumers running in
    // such environments must pass `wasmPath` explicitly to `initParser` /
    // `loadLanguage` to bypass this discovery path.
    const dynamicImport = new Function('m', 'return import(m)');
    const [urlMod, pathMod, fsMod] = await Promise.all([
      dynamicImport('url'),
      dynamicImport('path'),
      dynamicImport('fs'),
    ]);
    // Lazy-init guard: two concurrent callers can both pass the check and
    // initialise, but initialisation is idempotent, so the cost is a
    // repeated call rather than corrupted state.
    // eslint-disable-next-line require-atomic-updates
    nodeModules = {
      fileURLToPath: urlMod.fileURLToPath,
      dirname: pathMod.dirname,
      join: pathMod.join,
      existsSync: fsMod.existsSync,
    };
    // Calculate module directory
    moduleDir = nodeModules.dirname(nodeModules.fileURLToPath(import.meta.url));
    return nodeModules;
  } catch {
    // Not in Node.js environment (browser/worker), or imports failed
    return null;
  }
}

// Re-export types using the correct names
export { Language, Tree };
export type { Node };
// Create type alias for backward compatibility
export type SyntaxNode = Node;

// Re-export the single canonical SupportedLanguage (src/types/index.ts) rather
// than redeclaring it. A local copy silently drifts from the canonical union —
// which is exactly how `csharp` was missing from the root-exported type in
// 4.3.0 while present internally (this module is what `index.ts` re-exports).
export type { SupportedLanguage };

interface ParserOptions {
  /**
   * Custom path/URL to the tree-sitter.wasm file.
   * In Node.js, defaults to the web-tree-sitter package location.
   * In browsers/workers, must be provided.
   */
  wasmPath?: string;

  /**
   * Pre-compiled WebAssembly.Module for tree-sitter.wasm.
   * Use this for Cloudflare Workers where dynamic WASM compilation is blocked.
   * Takes precedence over wasmPath when provided.
   */
  wasmModule?: WebAssembly.Module;

  /**
   * Custom paths/URLs to language grammar WASM files.
   * Key is the language name, value is the path/URL.
   */
  languagePaths?: Partial<Record<SupportedLanguage, string>>;

  /**
   * Pre-compiled WebAssembly.Module for language grammars.
   * Use this for Cloudflare Workers where dynamic WASM compilation is blocked.
   * Takes precedence over languagePaths when provided.
   */
  languageModules?: Partial<Record<SupportedLanguage, WebAssembly.Module>>;
}

let parserInitialized = false;
let parserInitializing: Promise<void> | null = null;
const loadedLanguages = new Map<SupportedLanguage, Language>();
const loadingLanguages = new Map<SupportedLanguage, Promise<Language>>();
// One reusable Parser per language. `new Parser()` allocates a struct in the
// tree-sitter WASM heap; reusing the instance avoids unbounded heap growth
// when many files are parsed in a single process (see issue #16).
const cachedParsers = new Map<SupportedLanguage, Parser>();
let configuredLanguagePaths: Partial<Record<SupportedLanguage, string>> = {};
let configuredLanguageModules: Partial<Record<SupportedLanguage, WebAssembly.Module>> = {};

/**
 * Initialize the Tree-sitter parser runtime.
 * Must be called before parsing any code.
 * Thread-safe: handles concurrent initialization attempts.
 */
export async function initParser(options: ParserOptions = {}): Promise<void> {
  if (parserInitialized) {
    return;
  }

  // If already initializing, wait for that to complete
  if (parserInitializing) {
    return parserInitializing;
  }

  // Store language paths/modules for later use in loadLanguage
  if (options.languagePaths) {
    configuredLanguagePaths = options.languagePaths;
  }
  if (options.languageModules) {
    configuredLanguageModules = options.languageModules;
  }

  // Create initialization promise and store it. #473: on failure the cached
  // promise must be cleared, or every later call returns the same rejection
  // and init can never be retried (bad wasmPath, transient fetch failure).
  parserInitializing = (async () => {
    if (options.wasmModule) {
      // Use pre-compiled module (for Cloudflare Workers where dynamic WASM compilation is blocked)
      // instantiateWasm bypasses emscripten's default WebAssembly.instantiate(bytes) path
      await Parser.init({
        locateFile: () => 'web-tree-sitter.wasm',
        instantiateWasm(imports: WebAssembly.Imports, callback: (instance: WebAssembly.Instance, module?: WebAssembly.Module) => void) {
          const instance = new WebAssembly.Instance(options.wasmModule!, imports);
          // Emscripten's receiveInstance expects (instance, module) for getDylinkMetadata
          callback(instance, options.wasmModule!);
          return instance.exports;
        },
      });

    } else {
      const wasmPath = options.wasmPath ?? await getDefaultWasmPath();
      await Parser.init({
        locateFile: () => wasmPath,
      });
    }
    parserInitialized = true;
  })().finally(() => {
    parserInitializing = null;
  });

  return parserInitializing;
}

/**
 * Load a language grammar for parsing.
 * Thread-safe: handles concurrent load attempts for the same language.
 */
export async function loadLanguage(
  language: SupportedLanguage,
  wasmPath?: string
): Promise<Language> {
  if (!parserInitialized) {
    throw new Error('Parser not initialized. Call initParser() first.');
  }

  // Check cache first
  const cached = loadedLanguages.get(language);
  if (cached) {
    return cached;
  }

  // If already loading this language, wait for that to complete
  const loading = loadingLanguages.get(language);
  if (loading) {
    return loading;
  }

  // Check for pre-compiled module first (Cloudflare Workers)
  const wasmModule = configuredLanguageModules[language];
  if (wasmModule) {
    const loadPromise = (async () => {
      // Pass WebAssembly.Module directly - web-tree-sitter's internal code
      // handles this via `binary instanceof WebAssembly.Module` check
      const lang = await Language.load(wasmModule as unknown as Uint8Array);
      loadedLanguages.set(language, lang);
      return lang;
    })();
    loadingLanguages.set(language, loadPromise);
    return loadPromise;
  }

  // Use explicit wasmPath, configured languagePaths, or default
  const path = wasmPath ?? configuredLanguagePaths[language] ?? await getDefaultLanguagePath(language);

  // Create loading promise and store it
  const loadPromise = (async () => {
    const lang = await Language.load(path);
    loadedLanguages.set(language, lang);
    loadingLanguages.delete(language);
    return lang;
  })();

  loadingLanguages.set(language, loadPromise);

  return loadPromise;
}

/**
 * Get a parser instance configured for the specified language. The Parser is
 * cached per-language and reused across calls — see `cachedParsers` above.
 * Use `createFreshParser()` if you need a non-shared instance.
 */
export async function createParser(language: SupportedLanguage): Promise<Parser> {
  const cached = cachedParsers.get(language);
  if (cached) {
    return cached;
  }
  const lang = await loadLanguage(language);
  const parser = new Parser();
  parser.setLanguage(lang);
  cachedParsers.set(language, parser);
  return parser;
}

/**
 * Create a non-cached parser. Caller is responsible for `parser.delete()` when
 * done. Prefer `createParser` unless isolation is required.
 */
export async function createFreshParser(language: SupportedLanguage): Promise<Parser> {
  const lang = await loadLanguage(language);
  const parser = new Parser();
  parser.setLanguage(lang);
  return parser;
}

/**
 * Parse source code and return the syntax tree.
 *
 * IMPORTANT: The returned Tree holds memory in the tree-sitter WASM heap. Call
 * `disposeTree(tree)` once you no longer need its nodes to free that memory.
 * Failing to dispose causes unbounded WASM heap growth at scale (#16).
 */
export async function parse(
  code: string,
  language: SupportedLanguage
): Promise<Tree> {
  const src = language === 'typescript' ? stabilizeTypeScriptConditionalDefaults(code) : code;
  const parser = await createParser(language);
  const tree = parser.parse(src);
  if (!tree) {
    throw new Error('Failed to parse code');
  }
  return tree;
}

/**
 * Walk a parsed tree once and report its parse health (issue #27).
 *
 * Tree-sitter's `parse()` returns a Tree even when the input doesn't match
 * the grammar — error-recovery inserts ERROR / MISSING nodes around the
 * unrecognized region and keeps going. The Tree object itself carries
 * `rootNode.hasError`, but no count or per-location report; circle-ir's
 * extractors then run on the partial tree and silently drop whatever was
 * under the ERROR nodes. This helper surfaces a structured signal that the
 * top-level `analyze()` can attach to the IR so consumers can distinguish
 * "no findings" from "no findings because half the file didn't parse".
 *
 * Locations are capped at the first 50 in source order to bound memory on
 * pathological inputs.
 * Each location carries the ERROR / MISSING node's span (cognium-dev#1307).
 */
export function extractParseStatus(tree: Tree): {
  state: 'complete' | 'partial';
  success: boolean;
  has_errors: boolean;
  error_count: number;
  error_locations: ParseErrorLocation[];
} {
  const root = tree.rootNode;
  // Fast path: no errors anywhere in the tree — skip the full walk.
  if (!root.hasError) {
    return { state: 'complete', success: true, has_errors: false, error_count: 0, error_locations: [] };
  }

  const MAX_LOCATIONS = 50;
  const locations: ParseErrorLocation[] = [];
  let errorCount = 0;

  // Iterative pre-order DFS using a stack — avoids recursion limits on deeply
  // nested trees that already failed parsing. Children are pushed last-first
  // so they are popped in source order, and the 50-entry cap keeps the first
  // 50 errors of the file rather than an arbitrary 50.
  const stack: Node[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    if (node.type === 'ERROR' || node.isMissing) {
      errorCount++;
      if (locations.length < MAX_LOCATIONS) {
        locations.push({
          line: node.startPosition.row + 1,
          column: node.startPosition.column,
          end_line: node.endPosition.row + 1,
          end_column: node.endPosition.column,
        });
      }
    }
    // Only descend into subtrees that themselves carry errors — saves a
    // huge amount of walking on otherwise-clean files with one bad region.
    for (let i = node.childCount - 1; i >= 0; i--) {
      const child = node.child(i);
      if (child && (child.hasError || child.isMissing)) {
        stack.push(child);
      }
    }
  }

  // Pre-order already yields source order; the sort is a cheap guard.
  locations.sort((a, b) => a.line - b.line || a.column - b.column);

  return {
    state: 'partial',
    success: false,
    has_errors: true,
    error_count: errorCount,
    error_locations: locations,
  };
}

/**
 * Free the WASM memory backing a parsed Tree. Safe to call multiple times.
 */
export function disposeTree(tree: Tree | null | undefined): void {
  if (!tree) return;
  try {
    tree.delete();
  } catch {
    // Already deleted or invalid handle — ignore.
  }
}

/**
 * Walk the syntax tree and call the visitor for each node.
 *
 * Iterative pre-order DFS — visits the parent before its children and walks
 * children left-to-right, matching the semantics of the previous recursive
 * implementation. The iterative form is required because tree-sitter parses
 * left-associative binary expressions (e.g. long `"a" + "b" + "c" + ...`
 * concatenations as found in generated Java sources like CoreNLP's
 * `DefaultTeXHyphenData.java`, 4500+ segments) into a deeply nested AST.
 * A recursive walker blows V8's call stack at ~5K depth and crashes the
 * entire analysis with `RangeError: Maximum call stack size exceeded`
 * (cognium-ai#88). The iterative walker has no such limit.
 */
export function walkTree(
  node: Node,
  visitor: (node: Node) => void
): void {
  const stack: Node[] = [node];
  while (stack.length > 0) {
    const current = stack.pop()!;
    visitor(current);
    // Push children right-to-left so subsequent pops yield left-to-right
    // pre-order visitation.
    for (let i = current.childCount - 1; i >= 0; i--) {
      const child = current.child(i);
      if (child) stack.push(child);
    }
  }
}

/**
 * Find all nodes of a specific type in the tree.
 */
export function findNodes(node: Node, type: string): Node[] {
  const results: Node[] = [];
  walkTree(node, (n) => {
    if (n.type === type) {
      results.push(n);
    }
  });
  return results;
}

/**
 * Cached node collection from a single tree traversal.
 * Use this to avoid multiple traversals of the same tree.
 */
export type NodeCache = Map<string, Node[]>;

/**
 * Collect all nodes of specified types in a single tree traversal.
 * Much more efficient than calling findNodes multiple times.
 */
export function collectAllNodes(node: Node, types: Set<string>): NodeCache {
  const cache: NodeCache = new Map();
  for (const type of types) {
    cache.set(type, []);
  }

  walkTree(node, (n) => {
    if (types.has(n.type)) {
      cache.get(n.type)!.push(n);
    }
  });

  return cache;
}

/**
 * Get nodes from cache, falling back to findNodes if not cached.
 */
export function getNodesFromCache(node: Node, type: string, cache?: NodeCache): Node[] {
  if (cache?.has(type)) {
    return cache.get(type)!;
  }
  return findNodes(node, type);
}

const parentCache = new WeakMap<Tree, Map<number, Node | null>>();

/**
 * `node.parent`, asked for once per node. The grammar runtime finds a parent by
 * going down from the root, so climbing from every node of a deeply nested
 * expression would cost the cube of its depth.
 */
export function parentOf(node: Node): Node | null {
  let known = parentCache.get(node.tree);
  if (!known) parentCache.set(node.tree, known = new Map());
  let parent = known.get(node.id);
  if (parent === undefined) known.set(node.id, parent = node.parent);
  return parent;
}

/**
 * Find the first ancestor of a node that matches the given type.
 */
export function findAncestor(node: Node, type: string): Node | null {
  let current = parentOf(node);
  while (current) {
    if (current.type === type) {
      return current;
    }
    current = parentOf(current);
  }
  return null;
}

/**
 * Get the text of a node from the source code.
 */
export function getNodeText(node: Node): string {
  return node.text;
}

/**
 * Get default WASM path for the Tree-sitter runtime.
 * This is environment-specific and may need to be overridden.
 */
async function getDefaultWasmPath(): Promise<string> {
  const mods = await getNodeModules();

  if (mods && moduleDir) {
    // In Node.js, resolve relative to this module's location
    // This works whether circle-ir is in node_modules or run from source
    const packageRoot = mods.join(moduleDir, '..', '..');

    // First, try the package's own dist/wasm/ directory (shipped with npm package).
    // This is the most reliable location when circle-ir is installed as a dependency,
    // since it doesn't depend on node_modules hoisting structure.
    const distWasmPath = mods.join(packageRoot, 'dist', 'wasm', 'web-tree-sitter.wasm');
    if (mods.existsSync(distWasmPath)) {
      return distWasmPath;
    }

    // Then try the package's node_modules (installed package)
    const packageNodeModulesPath = mods.join(packageRoot, 'node_modules', 'web-tree-sitter', 'web-tree-sitter.wasm');
    if (mods.existsSync(packageNodeModulesPath)) {
      return packageNodeModulesPath;
    }
  }

  // Fallback to CWD node_modules (development or browser)
  return 'node_modules/web-tree-sitter/web-tree-sitter.wasm';
}

/**
 * Get default path for a language grammar WASM file.
 */
async function getDefaultLanguagePath(language: SupportedLanguage): Promise<string> {
  const mods = await getNodeModules();

  if (mods && moduleDir) {
    // In Node.js, resolve relative to this module's location
    const packageRoot = mods.join(moduleDir, '..', '..');

    // First, try dist/wasm/ (shipped with npm package, works regardless of hoisting)
    const distWasmPath = mods.join(packageRoot, 'dist', 'wasm', `tree-sitter-${language}.wasm`);
    if (mods.existsSync(distWasmPath)) {
      return distWasmPath;
    }

    // Then try the source wasm/ directory (development)
    const packageWasmPath = mods.join(packageRoot, 'wasm', `tree-sitter-${language}.wasm`);
    if (mods.existsSync(packageWasmPath)) {
      return packageWasmPath;
    }
  }

  // Fallback to relative path (development or browser)
  return `wasm/tree-sitter-${language}.wasm`;
}

/**
 * Check if the parser has been initialized.
 */
export function isInitialized(): boolean {
  return parserInitialized;
}

/**
 * `SupportedLanguage` values `analyze()` does not parse by default (#1307).
 * `cpp` has no bundled grammar. C ships `tree-sitter-c.wasm` (#1656) and is
 * parsed by `analyze()` (#1728).
 */
const LANGUAGES_WITHOUT_BUNDLED_GRAMMAR: ReadonlySet<SupportedLanguage> = new Set<SupportedLanguage>(['cpp']);

/**
 * Whether `analyze()` will parse `language` by default: a grammar ships in
 * `wasm/` and analysis is implemented, or the caller configured one in
 * `initParser()`.
 */
export function hasGrammar(language: SupportedLanguage): boolean {
  return !LANGUAGES_WITHOUT_BUNDLED_GRAMMAR.has(language)
    || configuredLanguageModules[language] !== undefined
    || configuredLanguagePaths[language] !== undefined;
}

/**
 * Check if a language has been loaded.
 */
export function isLanguageLoaded(language: SupportedLanguage): boolean {
  return loadedLanguages.has(language);
}

/**
 * Reset the parser state (mainly for testing).
 *
 * Disposes any cached Parser instances and clears the language cache so the
 * next `initParser()` call starts with a clean WASM heap.
 */
export function resetParser(): void {
  for (const parser of cachedParsers.values()) {
    try { parser.delete(); } catch { /* ignore */ }
  }
  cachedParsers.clear();
  loadedLanguages.clear();
  loadingLanguages.clear();
  configuredLanguagePaths = {};
  configuredLanguageModules = {};
  parserInitialized = false;
  parserInitializing = null;
}
