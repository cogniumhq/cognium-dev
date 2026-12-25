/**
 * Fixed path constants a Python file imports from another module of the same
 * project (cognium-dev#1758): `helpers.utils.RES_DIR`, where `helpers/utils.py`
 * says `RES_DIR = './helpers/resources'`.
 *
 * One file cannot prove such a name, so this runs over the project's files and
 * hands each file the constants it may rely on. A constant is listed only when
 *
 *   - the import names exactly one project module, by a path that importing
 *     file can use;
 *   - that module binds the name once, from what `PythonFixedPaths` accepts in
 *     one file (a constant built from a third module's constant is not listed);
 *   - neither its name nor its value says that the folder is filled at run
 *     time (`MEDIA_ROOT`, `./uploads`);
 *   - no project file that mentions the name may set it from outside
 *     (`utils.RES_DIR = …`, `setattr(utils, 'RES_DIR', …)`), writes files (it
 *     could replace the XML), or has a syntax error that could hide either;
 *   - no project file uses the module other than to read `utils.name`: with the
 *     module object in hand, `setattr(utils, key, value)` or
 *     `vars(utils).update(…)` sets any constant without spelling its name.
 *
 * Not seen: a module object handed on under another name by a third module,
 * code run by `exec`, and a write below the folder that uses neither this
 * constant nor another one its module gives the same folder.
 *
 * Only files that parse XML are looked at, so another project pays for a text
 * search and nothing else.
 */

import { disposeTree, parse, type SyntaxNode } from '../core/parser.js';
import { logger } from '../utils/logger.js';
import { namesRuntimeFolder, PythonFixedPaths, pythonLiteralText } from './python-fixed-path.js';

/** By file path: qualified name as that file imports it (`helpers.utils.RES_DIR`) → the text it stands for. */
export type PythonFixedImports = ReadonlyMap<string, ReadonlyMap<string, string>>;

/** The `parse` calls the `xml-entity-expansion` rule looks at. */
const XML_PARSE_RE = /\b(?:etree|ET|ElementTree)\s*\.\s*parse\s*\(/;

/** A module that can set its own names by a computed key. */
const DYNAMIC_NAMES_RE = /\b(?:globals|vars|locals|exec|setattr)\s*\(|\b__dict__\b|\bsys\s*\.\s*modules\b/;

/** Ways to a module that no import statement shows. */
const MODULE_LOOKUP_RE = /\bsys\s*\.\s*modules\b|\b(?:import_module|__import__)\b/;

/** Ways to set an attribute whose name is computed. */
const COMPUTED_ATTRIBUTE_RE = /\b(?:setattr|vars)\s*\(|\b__(?:dict|setattr)__\b/;

interface FileFacts {
  /** Its module-level fixed constants. */
  constants: ReadonlyMap<string, string>;
  /** Names it may set on another module: attribute targets, and names spelled in a string. `'any'` when unknown. */
  mayBind: ReadonlySet<string> | 'any';
  writesFiles: boolean;
}

const UNKNOWN_FACTS: FileFacts = { constants: new Map(), mayBind: 'any', writesFiles: true };

async function readFacts(filePath: string, code: string): Promise<FileFacts> {
  let tree: Awaited<ReturnType<typeof parse>> | undefined;
  try {
    tree = await parse(code, 'python');
    if (tree.rootNode.hasError) return UNKNOWN_FACTS;
    const paths = new PythonFixedPaths(tree.rootNode);
    return {
      constants: DYNAMIC_NAMES_RE.test(code) ? new Map() : paths.moduleConstants(),
      mayBind: namesItMayBind(tree.rootNode),
      writesFiles: paths.writesFiles(),
    };
  } catch (err) {
    logger.debug('pythonFixedImports: file not read', { file: filePath, message: String(err) });
    return UNKNOWN_FACTS;
  } finally {
    disposeTree(tree);
  }
}

const TARGET_TYPES: ReadonlySet<string> = new Set([
  'assignment',
  'augmented_assignment',
  'for_statement',
  'for_in_clause',
]);

function namesItMayBind(root: SyntaxNode): Set<string> {
  const names = new Set<string>();
  const stack: Array<{ node: SyntaxNode; target: boolean }> = [{ node: root, target: false }];
  for (let item = stack.pop(); item; item = stack.pop()) {
    const { node } = item;
    const target = item.target || node.type === 'as_pattern_target' || node.type === 'delete_statement';
    if (target && node.type === 'attribute') {
      const name = node.childForFieldName('attribute');
      if (name) names.add(name.text);
    }
    if (node.type === 'string') {
      // `setattr(utils, 'RES_DIR', v)`, `patch('helpers.utils.RES_DIR', v)`
      const name = pythonLiteralText(node)?.split('.').pop();
      if (name) names.add(name);
    }
    const left = TARGET_TYPES.has(node.type) ? node.childForFieldName('left')?.id : undefined;
    for (const child of node.namedChildren) {
      if (child) stack.push({ node: child, target: target || child.id === left });
    }
  }
  return names;
}

/** One name an import statement binds, and the module or member it stands for. */
interface ImportedName {
  /** `utils`, or `*`. */
  bound: string;
  /** Spelled as `PythonFixedPaths` qualifies it: `helpers.utils`, `.utils`. For `*`, the module. */
  spec: string;
}

interface Imports {
  names: ImportedName[];
  /** Modules the file may load; `from a import b` gives `a` and `a.b`. */
  modules: ReadonlySet<string>;
  /** The code without its import statements. */
  body: string;
}

const FROM_IMPORT_RE =
  /(^|[;:])[ \t]*from[ \t]+([.\w]+)[ \t]+import\b[ \t]*(\((?:#[^\n]*\n|[^)#])*\)|(?:\\\r?\n|[^\n#;])+)/gm;
const IMPORT_RE = /(^|[;:])[ \t]*import[ \t]+((?:\\\r?\n|[^\n#;])+)/gm;

function readImports(code: string): Imports {
  const names: ImportedName[] = [];
  const modules = new Set<string>();
  const items = (list: string): string[][] => list
    .replace(/#[^\n]*/g, ' ')
    .replace(/[()\\]/g, ' ')
    .split(',')
    .map(item => item.trim().split(/\s+/))
    .filter(([name]) => name !== '');
  const body = code
    .replace(FROM_IMPORT_RE, (_match, before: string, module: string, list: string) => {
      const prefix = module.endsWith('.') ? module : `${module}.`;
      modules.add(module);
      for (const [name, , alias] of items(list)) {
        modules.add(prefix + name);
        names.push(name === '*' ? { bound: '*', spec: module } : { bound: alias ?? name, spec: prefix + name });
      }
      return before;
    })
    .replace(IMPORT_RE, (_match, before: string, list: string) => {
      for (const [name, , alias] of items(list)) {
        modules.add(name);
        // `import a.b` binds `a`.
        const [top] = name.split('.');
        names.push(alias ? { bound: alias, spec: name } : { bound: top, spec: top });
      }
      return before;
    });
  return { names, modules, body };
}

function pathSegments(filePath: string): string[] {
  return filePath.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').split('/');
}

/** The module at `filePath`, as path segments without `.py` / `/__init__.py`. */
function moduleSegments(filePath: string): string[] {
  const segments = pathSegments(filePath);
  const leaf = (segments.pop() ?? '').replace(/\.py$/, '');
  return leaf === '__init__' ? segments : [...segments, leaf];
}

/** The directory a relative import with `dots` leading dots starts from; undefined above the scan root. */
function relativeBase(fromFile: string, dots: number): string[] | undefined {
  const dirs = pathSegments(fromFile).slice(0, -1);
  return dots - 1 > dirs.length ? undefined : dirs.slice(0, dirs.length - (dots - 1));
}

const leadingDots = (spec: string): number => /^\.*/.exec(spec)![0].length;

/**
 * How `fromFile` may spell the module at `target`, or a package above it,
 * through one import: `helpers` and `helpers.utils` for `import helpers.utils`,
 * `u` for `import helpers.utils as u`. Errs towards more: the import need not
 * resolve to that file for certain.
 */
function spellingsOf(name: ImportedName, fromFile: string, target: readonly string[]): string[] {
  const dots = leadingDots(name.spec);
  const base = dots > 0 ? relativeBase(fromFile, dots) : [];
  if (!base) return [];
  const spec = [...base, ...name.spec.slice(dots).split('.').filter(Boolean)];
  const out: string[] = [];
  for (let end = 1; end <= target.length; end++) {
    // Does the import end where the first `end` segments of the target end?
    const n = Math.min(end, spec.length);
    // `myproj.utils` may be `utils.py` when the scan starts inside `myproj`; `app.app` is not `app/`.
    if (n < spec.length && target.includes(spec[0])) continue;
    if (n === 0 || !spec.slice(-n).every((s, i) => s === target[end - n + i])) continue;
    const rest = target.slice(end);
    const chain = name.bound === '*' ? rest : [name.bound, ...rest];
    for (let k = 1; k <= chain.length; k++) out.push(chain.slice(0, k).join('.'));
  }
  return out;
}

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * May this file hold the module at `target` as an object, or look it up by
 * name, and so set any of its names? Reading `utils.name` does not count.
 */
function mayHoldModule(filePath: string, { names, body }: Imports, target: readonly string[]): boolean {
  const lookedUp = MODULE_LOOKUP_RE.test(body) || names.some(n => MODULE_LOOKUP_RE.test(n.spec));
  if (lookedUp) {
    if (COMPUTED_ATTRIBUTE_RE.test(body)) return true;
    if (new RegExp(`['".]${escapeRegExp(target[target.length - 1])}['"]`).test(body)) return true;
  }
  const spellings = new Set(names.flatMap(n => spellingsOf(n, filePath, target)));
  return [...spellings].some(spelling => {
    // Any use but `utils.name`: `f(utils)`, `u = utils`, `utils.__dict__`.
    const text = spelling.split('.').map(escapeRegExp).join('\\s*\\.\\s*');
    return new RegExp(`(?<![\\p{L}\\p{N}_.])${text}(?![\\p{L}\\p{N}_])(?!\\s*\\.\\s*(?!__)[\\p{L}_])`, 'u').test(body);
  });
}

/** Python files of the project, by module path. */
class ModuleIndex {
  private readonly files = new Map<string, string[]>();
  private readonly byLeaf = new Map<string, string[]>();

  constructor(files: ReadonlyArray<{ filePath: string }>) {
    for (const { filePath } of files) {
      const segments = moduleSegments(filePath);
      const stem = segments.join('/');
      const seen = this.files.get(stem);
      if (seen) seen.push(filePath);
      else {
        this.files.set(stem, [filePath]);
        const leaf = segments[segments.length - 1] ?? '';
        this.byLeaf.set(leaf, [...(this.byLeaf.get(leaf) ?? []), stem]);
      }
    }
  }

  /**
   * The one project file module `spec` names when `fromFile` imports it.
   * Undefined when several files match, or when the match does not sit below a
   * directory that also holds `fromFile`: an installed package may be meant.
   */
  resolve(fromFile: string, spec: string): { file: string; packages: string[] } | undefined {
    const dots = leadingDots(spec);
    const segments = spec.slice(dots).split('.');
    if (segments.some(s => s === '')) return undefined;
    let root: string[] | undefined;
    if (dots > 0) {
      root = relativeBase(fromFile, dots);
      if (!root) return undefined;
    } else {
      const path = segments.join('/');
      const stems = (this.byLeaf.get(segments[segments.length - 1]) ?? [])
        .filter(stem => stem === path || stem.endsWith(`/${path}`));
      if (stems.length !== 1) return undefined;
      root = stems[0].split('/').slice(0, -segments.length);
      const dirs = pathSegments(fromFile).slice(0, -1);
      if (root.some((dir, i) => dirs[i] !== dir)) return undefined;
    }
    const base = root;
    const found = this.files.get([...base, ...segments].join('/'));
    if (found?.length !== 1) return undefined;
    // `a/__init__.py` can bind the name `b` of `a.b` to something else.
    const packages = segments.slice(0, -1)
      .flatMap((_s, i) => this.files.get([...base, ...segments.slice(0, i + 1)].join('/')) ?? []);
    return { file: found[0], packages };
  }
}

/** `make(key)`, computed once per key. */
function memo<T>(make: (key: string) => T): (key: string) => T {
  const known = new Map<string, T>();
  return key => {
    if (!known.has(key)) known.set(key, make(key));
    return known.get(key) as T;
  };
}

/**
 * For `AnalyzerOptions.pythonFixedImports`: the fixed constants each
 * XML-parsing Python file imports from the project's other modules.
 */
export async function pythonFixedImports(
  files: ReadonlyArray<{ filePath: string; code: string; language: string }>,
): Promise<PythonFixedImports> {
  const out = new Map<string, Map<string, string>>();
  const python = files.filter(f => f.language === 'python');
  const parsers = python.filter(f => XML_PARSE_RE.test(f.code));
  if (parsers.length === 0) return out;

  const index = new ModuleIndex(python);
  const codeOf = new Map(python.map(f => [f.filePath, f.code] as const));
  const paths = [...codeOf.keys()];
  const code = (file: string): string => codeOf.get(file) ?? '';
  const facts = memo(file => readFacts(file, code(file)));
  const imports = memo(file => readImports(code(file)));
  const words = memo(file => new Set(code(file).match(/[\p{L}\p{N}_]+/gu)));

  // Is the module only ever read as `module.name` outside its own file?
  const isClosed = memo(file => {
    const target = moduleSegments(file);
    return !paths.some(other => other !== file && mayHoldModule(other, imports(other), target));
  });

  /** Does no project file set the constant from outside, or write files with its folder at hand? */
  const settle = async (file: string, name: string, constants: ReadonlyMap<string, string>): Promise<boolean> => {
    const text = constants.get(name) ?? '';
    if (namesRuntimeFolder(name) || namesRuntimeFolder(text) || !isClosed(file)) return false;
    // `UPLOADS = RES_DIR`: a write through the second name reaches the same folder.
    const sameFolder = [...constants].filter(([, value]) => value === text || value.startsWith(`${text}/`));
    for (const other of paths) {
      const mentioned = words(other);
      const named = mentioned.has(name);
      if (!named && !sameFolder.some(([second]) => mentioned.has(second))) continue;
      const { mayBind, writesFiles } = await facts(other);
      if (writesFiles || (named && (mayBind === 'any' || mayBind.has(name)))) return false;
    }
    return true;
  };
  const settledIn = memo(() => new Map<string, boolean>());

  for (const { filePath } of parsers) {
    const listed = new Map<string, string>();
    for (const spec of imports(filePath).modules) {
      const module = index.resolve(filePath, spec);
      if (!module || module.file === filePath) continue;
      const leaf = spec.split('.').pop() ?? '';
      if (module.packages.some(p => words(p).has(leaf))) continue;
      const { constants } = await facts(module.file);
      const settled = settledIn(module.file);
      for (const [name, text] of constants) {
        if (!words(filePath).has(name)) continue;
        const ok = settled.get(name) ?? await settle(module.file, name, constants);
        settled.set(name, ok);
        if (ok) listed.set(`${spec}.${name}`, text);
      }
    }
    if (listed.size > 0) out.set(filePath, listed);
  }
  return out;
}
