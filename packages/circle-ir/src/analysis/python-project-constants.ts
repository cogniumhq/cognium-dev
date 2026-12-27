/**
 * What a Python file that parses XML needs to know from the rest of its project
 * to tell a file bundled with the code (`python-fixed-path.ts`).
 *
 * **Files the project writes** (cognium-dev#1774). `upload.save('data/in.xml')`
 * in one module makes `ET.parse('data/in.xml')` in another parse the upload.
 * Any write counts, whatever it writes: that the content is harmless cannot be
 * shown, and the same-file check does not ask either. A test file, by its path
 * and by its code (`tests/upload.py` may be the upload view), does not
 * count for other files: it does not run with the application, and what it
 * writes is its own input (`tmp_path / 'in.xml'`). What it parses itself is
 * still compared with what it writes.
 *
 * **Fixed path constants it imports** (cognium-dev#1758): `helpers.utils.RES_DIR`,
 * where `helpers/utils.py` says `RES_DIR = './helpers/resources'`. A constant
 * is listed only when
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
 * code run by `exec`, and a write whose target resolves to neither a file name
 * nor a folder (`open(path, 'wb')` with `path` a parameter), or that a
 * framework makes.
 *
 * Only files that parse XML are looked at, so another project pays for a text
 * search and nothing else.
 */

import { disposeTree, parse, type SyntaxNode } from '../core/parser.js';
import { logger } from '../utils/logger.js';
import { isTestPath } from './path-classification.js';
import { namesRuntimeFolder, PythonFixedPaths, pythonLiteralText, WRITER_WORDS, type PythonProjectFacts } from './python-fixed-path.js';

/** By file path, for each file that has any: plain data, so it can be sent to a worker. */
export type PythonFixedImports = ReadonlyMap<string, PythonProjectFacts>;

/** The `parse` calls the `xml-entity-expansion` rule looks at. */
const XML_PARSE_RE = /\b(?:etree|ET|ElementTree)\s*\.\s*parse\s*\(/;

/**
 * Text of a file that may write one: only these are parsed for their writes.
 * `open` needs a mode, and `replace` alone is nearly always `str.replace`.
 */
const WRITE_RES: readonly RegExp[] = [
  /\.\s*(?:save|write_text|write_bytes)\s*\(/,
  /\bshutil\b|\burlretrieve\b/,
  /\b(?:extract|extractall|unpack_archive|to_xml)\s*\(/,
  /\bos\s*\.\s*(?:rename|replace)\b|\bfrom\s+os\s+import\b|\bimport\s+os\s+as\b/,
];
const OPEN_RE = /\bopen\s*\(/;
const WRITE_MODE_RE = /['"][rbtU]*[wax+][rwaxbtU+]*['"]|\bmode\b/;
const XML_WRITE_RE = /\.\s*write\s*\(/;
const XML_TEXT_RE = /\b(?:c?ElementTree|etree|getroottree)\b|\.(?:xml|xsd|xslt?|svg|rss|kml|gpx|plist|wsdl)\b/i;
const PATH_REPLACE_RE = /\.\s*(?:rename|replace)\s*\(/;

const mayWriteFiles = (code: string): boolean =>
  WRITE_RES.some(re => re.test(code)) ||
  (OPEN_RE.test(code) && WRITE_MODE_RE.test(code)) ||
  (XML_WRITE_RE.test(code) && XML_TEXT_RE.test(code)) ||
  (/\bpathlib\b/.test(code) && PATH_REPLACE_RE.test(code));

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
    const paths = new PythonFixedPaths(tree.rootNode, filePath);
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

/** The files one module writes. Read even around a syntax error: a write missed is an upload missed. */
async function readWrites(filePath: string, code: string, constants: ReadonlyMap<string, string>): Promise<string[]> {
  let tree: Awaited<ReturnType<typeof parse>> | undefined;
  try {
    tree = await parse(code, 'python');
    return new PythonFixedPaths(tree.rootNode, filePath, { constants, writes: [] }).writtenPaths();
  } catch (err) {
    logger.debug('pythonFixedImports: writes not read', { file: filePath, message: String(err) });
    return [];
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

/**
 * Can the text of a file rule out that it sets `name` on a module? Saves a
 * parse: an attribute followed by an operator, a dot or the end of an f-string
 * hole is read (`utils.DIR + '/x'`), and a name in a string stands before its
 * closing quote.
 */
function onlyReads(code: string, name: string): boolean {
  for (let at = code.indexOf(name); at >= 0; at = code.indexOf(name, at + 1)) {
    const next = code.slice(at + name.length, at + name.length + 40);
    if (/^['"]/.test(next)) return false;
    const attribute = /\.[ \t]*$/.test(code.slice(Math.max(0, at - 40), at)) || /[\\\s]/.test(code[at - 1] ?? '');
    if (attribute && !/^[ \t]*(?:[+/](?![=/])|[.}])/.test(next)) return false;
  }
  return true;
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
export class PythonModuleIndex {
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

  /** The `__init__.py` files of the packages that `filePath` lies in, outermost first: Python runs them before it. */
  packagesAbove(filePath: string): string[] {
    const segments = moduleSegments(filePath);
    return segments.flatMap((_s, i) => this.initOf(segments.slice(0, i)) ?? []);
  }

  /** The package that `from . import a` in `fromFile` names; `dots` is the number of dots. */
  packageAt(fromFile: string, dots: number): string | undefined {
    const base = relativeBase(fromFile, dots);
    return base && this.initOf(base);
  }

  private initOf(folder: readonly string[]): string | undefined {
    return this.files.get(folder.join('/'))?.find((file) => /(?:^|[\\/])__init__\.py$/.test(file));
  }
}

/** Only pytest loads a file of this name. */
const CONFTEST_RE = /(?:^|\/)conftest\.py$/;

/** What Django names a test module, which `isTestPath` does not know. */
const DJANGO_TESTS_RE = /(?:^|\/)tests\.py$/;

/** Modules only test code imports. */
const TEST_MODULE_RE = /^(?:pytest|unittest|django\.test|rest_framework\.test)(?:\.|$)/;

/** Arguments pytest itself supplies. Not `request`, which a view takes too. */
const PYTEST_FIXTURES: ReadonlySet<string> = new Set([
  'tmp_path',
  'tmp_path_factory',
  'tmpdir',
  'tmpdir_factory',
  'monkeypatch',
  'capsys',
  'capfd',
  'caplog',
  'recwarn',
]);

const nameOf = (node: SyntaxNode): string => node.childForFieldName('name')?.text ?? '';

/** The functions and classes directly in a module or in the body of a class, and their decorators. */
function definitionsIn(body: SyntaxNode | null): Array<{ node: SyntaxNode; decorated: boolean }> {
  return (body?.namedChildren ?? []).flatMap(child => {
    const inner = child?.type === 'decorated_definition' ? child.childForFieldName('definition') : child;
    if (inner?.type !== 'function_definition' && inner?.type !== 'class_definition') return [];
    return [{ node: inner, decorated: inner !== child }];
  });
}

function contains(node: SyntaxNode, type: string): boolean {
  return node.type === type || node.namedChildren.some(child => child !== null && contains(child, type));
}

/**
 * Is the module test code, going by what it holds? A name says little:
 * `class TestResult(models.Model)` and `def test_connection()` are found in
 * applications. When in doubt it is not a test, so that its writes count.
 */
function holdsTests(root: SyntaxNode): boolean {
  for (const node of root.namedChildren) {
    if (node?.type !== 'import_statement' && node?.type !== 'import_from_statement') continue;
    const from = node.childForFieldName('module_name');
    const names = node.childrenForFieldName('name')
      .map(n => (n?.type === 'aliased_import' ? n.childForFieldName('name') : n)?.text ?? '');
    // `from django import test`
    if ((from ? [from.text, ...names.map(n => `${from.text}.${n}`)] : names).some(m => TEST_MODULE_RE.test(m))) return true;
  }

  const isTest = (node: SyntaxNode): boolean => node.type === 'function_definition' && nameOf(node).startsWith('test_');
  const top = definitionsIn(root);
  const tests: SyntaxNode[] = [];
  let onlyTests = true;
  for (const { node, decorated } of top) {
    if (node.type === 'function_definition') {
      if (isTest(node)) tests.push(node);
      if (decorated || !isTest(node)) onlyTests = false;
      continue;
    }
    const methods = definitionsIn(node.childForFieldName('body')).map(d => d.node).filter(isTest);
    const bases = (node.childForFieldName('superclasses')?.namedChildren ?? []).map(b => b?.text ?? '');
    // `class ReportTest(ApiTestCase)`, whose base is another file of the project.
    if (methods.length > 0 && bases.some(b => /TestCase$/.test(b))) return true;
    if (nameOf(node).startsWith('Test')) tests.push(...methods);
    if (decorated || bases.length > 0 || !nameOf(node).startsWith('Test')) onlyTests = false;
  }
  const takesFixture = (test: SyntaxNode): boolean =>
    (test.childForFieldName('parameters')?.namedChildren ?? [])
      .some(p => p !== null && PYTEST_FIXTURES.has(p.type === 'typed_parameter' ? p.namedChildren[0]?.text ?? '' : p.text));
  return tests.some(takesFixture) || (onlyTests && tests.some(test => contains(test, 'assert_statement')));
}

async function readsAsTest(filePath: string, code: string): Promise<boolean> {
  if (!/\b(?:pytest|unittest|test_\w+)|\btest\b/.test(code)) return false;
  let tree: Awaited<ReturnType<typeof parse>> | undefined;
  try {
    tree = await parse(code, 'python');
    return holdsTests(tree.rootNode);
  } catch (err) {
    logger.debug('pythonFixedImports: file not read', { file: filePath, message: String(err) });
    return false;
  } finally {
    disposeTree(tree);
  }
}

/**
 * Tells the files that lie where tests do. The folder all files share is left out: a
 * project checked out under `test/` is not all tests. So are `testing/` and
 * `spec/`, which `isTestPath` knows from other languages: in Python they are
 * as often part of the application.
 */
function testPaths(files: ReadonlyArray<{ filePath: string }>): (filePath: string) => boolean {
  let shared: string[] | undefined;
  for (const { filePath } of files) {
    const folders = pathSegments(filePath).slice(0, -1);
    shared ??= folders;
    const end = shared.findIndex((folder, i) => folders[i] !== folder);
    if (end >= 0) shared = shared.slice(0, end);
  }
  const start = shared?.length ?? 0;
  return filePath => {
    const path = pathSegments(filePath).slice(start).filter(s => !/^(?:testing|spec)$/i.test(s)).join('/');
    return isTestPath(path) || DJANGO_TESTS_RE.test(path);
  };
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
 * For `AnalyzerOptions.pythonFixedImports`: for each XML-parsing Python file,
 * the fixed constants it imports from the project's other modules, and the
 * files the project writes.
 */
export async function pythonFixedImports(
  files: ReadonlyArray<{ filePath: string; code: string; language: string }>,
): Promise<PythonFixedImports> {
  const out = new Map<string, PythonProjectFacts>();
  const python = files.filter(f => f.language === 'python');
  const parsers = python.filter(f => XML_PARSE_RE.test(f.code));
  if (parsers.length === 0) return out;

  const index = new PythonModuleIndex(python);
  const codeOf = new Map(python.map(f => [f.filePath, f.code] as const));
  const paths = [...codeOf.keys()];
  const code = (file: string): string => codeOf.get(file) ?? '';
  const facts = memo(file => readFacts(file, code(file)));
  const imports = memo(file => readImports(code(file)));
  const atTestPath = testPaths(files);
  const isTest = memo(async file => CONFTEST_RE.test(file) || (atTestPath(file) && await readsAsTest(file, code(file))));
  const words = memo(file => new Set(code(file).match(/[\p{L}\p{N}_]+/gu)));

  // Is the module only ever read as `module.name` outside its own file?
  const isClosed = memo(file => {
    const target = moduleSegments(file);
    return !paths.some(other => other !== file && mayHoldModule(other, imports(other), target));
  });

  /** Does no project file set the constant from outside? */
  const isConstant = async (file: string, name: string): Promise<boolean> => {
    if (!isClosed(file)) return false;
    for (const other of paths) {
      if (!words(other).has(name) || onlyReads(code(other), name)) continue;
      const { mayBind } = await facts(other);
      if (mayBind === 'any' || mayBind.has(name)) return false;
    }
    return true;
  };

  /** Is the constant a folder of bundled files: not a run-time folder, and no file that names it writes files? */
  const isBundled = async (file: string, name: string): Promise<boolean> => {
    const { constants } = await facts(file);
    const text = constants.get(name) ?? '';
    if (namesRuntimeFolder(name) || namesRuntimeFolder(text)) return false;
    // `UPLOADS = RES_DIR`: a write through the second name reaches the same folder.
    const sameFolder = [...constants]
      .filter(([, value]) => value === text || value.startsWith(`${text}/`))
      .map(([second]) => second);
    for (const other of paths) {
      const mentioned = words(other);
      if (!sameFolder.some(second => mentioned.has(second)) || !WRITER_WORDS.some(w => mentioned.has(w))) continue;
      if (await isTest(other)) continue;
      if ((await facts(other)).writesFiles) return false;
    }
    return true;
  };

  /** The answers of `test`, once per constant. */
  const perConstant = (test: (file: string, name: string) => Promise<boolean>) => {
    const inFile = memo(file => memo(name => test(file, name)));
    return (file: string, name: string): Promise<boolean> => inFile(file)(name);
  };
  const constant = perConstant(isConstant);
  const bundled = perConstant(isBundled);

  /** The constants `filePath` imports and mentions that pass `accept`, by the name it imports them under. */
  const importedConstants = async (
    filePath: string,
    accept: (file: string, name: string) => Promise<boolean>,
  ): Promise<Map<string, string>> => {
    const listed = new Map<string, string>();
    for (const spec of imports(filePath).modules) {
      const module = index.resolve(filePath, spec);
      if (!module || module.file === filePath) continue;
      const leaf = spec.split('.').pop() ?? '';
      if (module.packages.some(p => words(p).has(leaf))) continue;
      for (const [name, text] of (await facts(module.file)).constants) {
        if (words(filePath).has(name) && await accept(module.file, name)) listed.set(`${spec}.${name}`, text);
      }
    }
    return listed;
  };

  // A write into `conf.UPLOADS` needs its value, not that the folder is a bundled one.
  const writesOf = async (file: string): Promise<string[]> =>
    readWrites(file, code(file), await importedConstants(file, constant));

  const all = new Set<string>();
  for (const file of paths) {
    if (!mayWriteFiles(code(file)) || await isTest(file)) continue;
    for (const path of await writesOf(file)) all.add(path);
  }

  const written = [...all];
  for (const { filePath } of parsers) {
    const constants = await importedConstants(filePath, async (file, name) => await constant(file, name) && await bundled(file, name));
    const writes = mayWriteFiles(code(filePath)) && await isTest(filePath) ? [...written, ...await writesOf(filePath)] : written;
    if (constants.size > 0 || writes.length > 0) out.set(filePath, { constants, writes });
  }
  return out;
}
