/**
 * Python paths fixed when the application ships (cognium-dev#1758).
 *
 * `os.path.join(os.path.dirname(__file__), 'data', 'employees.xml')` names a
 * file bundled with the code: no caller chooses it. `PythonFixedPaths` answers
 * whether an expression is built only from string literals, `__file__` and pure
 * path helpers (`os.path`, `pathlib`), directly or through names bound once in
 * the same file.
 *
 * The bar is PROOF, as in `literal-expression.ts`. A parameter, a name bound
 * twice, an attribute, or a call that is not a listed helper is unknown, and
 * unknown is not fixed. So is a name imported from another module, unless the
 * caller proved it over the whole project (`python-project-constants.ts`).
 */

import type { SyntaxNode } from '../core/parser.js';

/**
 * Marks in a path text. They are private-use characters, so no source text
 * holds them. `UNKNOWN` stands for a part that could not be resolved, and
 * `ANY_BELOW` as the last segment for any file at any depth. The
 * directory of a module stands between `DIR_OPEN` and `DIR_CLOSE`, its slashes
 * replaced, so that it is one path segment and says which module is meant.
 */
const UNKNOWN = '\uE000';
const DIR_OPEN = '\uE001';
const DIR_CLOSE = '\uE002';
const DIR_SLASH = '\uE003';
const ANY_BELOW = '\uE004';
const MODULE_DIR_RE = new RegExp(`${DIR_OPEN}[^${DIR_OPEN}${DIR_CLOSE}]*${DIR_CLOSE}`, 'g');

/** `os.path` functions that return their argument, spelled another way. */
const OS_PATH_SAME: ReadonlySet<string> = new Set([
  'os.path.abspath',
  'os.path.realpath',
  'os.path.normpath',
  'os.fspath',
]);

const PATHLIB_CLASSES: ReadonlySet<string> = new Set([
  'pathlib.Path',
  'pathlib.PurePath',
  'pathlib.PosixPath',
  'pathlib.PurePosixPath',
]);

/** `pathlib` methods that take no argument and stay on a fixed path. */
const PATHLIB_SAME_PATH: ReadonlySet<string> = new Set(['resolve', 'absolute', 'as_posix']);

/**
 * Text that is constant but does not name a bundled file: a URL (lxml fetches
 * it), `-` (libxml2 reads standard input), a device, and the shared temporary
 * directories, where another user or process may have written the file.
 */
const NOT_BUNDLED_RE = /:\/\/|^-$|^\/(?:dev|proc|tmp|var\/tmp)\//;

/**
 * Words of a folder that is filled while the application runs. A constant that
 * carries one, in its name or its value, does not point at bundled files, even
 * when no write is in sight: a web framework stores the uploads.
 */
const RUNTIME_FOLDER_RE = /^(?:uploads?|uploaded|media|te?mp|te?mp(?:dir|files?)|caches?|cached)$/;

/** Does `MEDIA_ROOT`, `uploadDir` or `./var/cache/xml` name such a folder? `templates` does not. */
export function namesRuntimeFolder(text: string): boolean {
  return text.replace(MODULE_DIR_RE, '').replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).some(w => RUNTIME_FOLDER_RE.test(w));
}

/** Functions that write the file named by their second argument. */
const WRITES_SECOND_ARG: ReadonlySet<string> = new Set([
  'shutil.copy',
  'shutil.copy2',
  'shutil.copyfile',
  'shutil.move',
  'os.rename',
  'os.replace',
  'urllib.request.urlretrieve',
]);

/** Of those, the ones that accept a directory and keep the source's file name. */
const WRITES_INTO_DIRECTORY: ReadonlySet<string> = new Set(['shutil.copy', 'shutil.copy2', 'shutil.move']);

/** Methods that write files whose names this check does not resolve. */
const WRITES_UNKNOWN: ReadonlySet<string> = new Set([
  'extract',
  'extractall',
  'unpack_archive',
  'copytree',
  'download_file',
  'download_fileobj',
]);

/** Of those, the ones that unpack an archive, whose member names nobody knows. */
const UNPACKS: ReadonlySet<string> = new Set(['extract', 'extractall', 'unpack_archive']);
const ARCHIVE_MODULE_RE = /\b(?:zipfile|tarfile|py7zr|rarfile)\b/;
const DATA_FRAME_MODULE_RE = /\b(?:geo)?pandas\b/;

/** What a call by this qualified name returns. */
const RETURNS_TREE_RE = /(?:^|\.)(?:c?ElementTree|etree)\.(?:ElementTree|parse)$/;
const RETURNS_ARCHIVE_RE = /^(?:zipfile\.(?:Py)?ZipFile|tarfile\.(?:open|TarFile)(?:\.\w+)?|py7zr\.SevenZipFile|rarfile\.RarFile)$/;
const RETURNS_HANDLE_RE = /^(?:open|(?:io|codecs|gzip|bz2|lzma)\.open|io\.(?:BytesIO|StringIO)|tempfile\.\w+)$/;

/** A string that is the path of an XML document and not text about one. */
const XML_PATH_RE = /^[^\s<>]+\.(?:xml|xsd|xslt?|svg|rss|kml|gpx|plist|wsdl)$/i;

/** A file whose text has none of these words writes no file that `PythonFixedPaths` recognises. */
export const WRITER_WORDS: readonly string[] = [
  'open',
  'save',
  'write',
  'write_text',
  'write_bytes',
  'to_xml',
  ...[...WRITES_SECOND_ARG].map(name => name.slice(name.lastIndexOf('.') + 1)),
  ...WRITES_UNKNOWN,
];

const SCOPE_TYPES: ReadonlySet<string> = new Set([
  'module',
  'function_definition',
  'lambda',
  'class_definition',
]);

/** One binding of a name; `value` or `imported` is set only for the shapes that can be resolved. */
interface Binding {
  value?: SyntaxNode;
  imported?: string;
}

interface Scope {
  names: Map<string, Binding[]>;
  /** `from m import *`: any name may be rebound here. */
  star: boolean;
}

function namedChildren(node: SyntaxNode): SyntaxNode[] {
  return node.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');
}

function identifiersIn(node: SyntaxNode): string[] {
  if (node.type === 'identifier') return [node.text];
  return namedChildren(node).flatMap(identifiersIn);
}

/** Positional arguments and keywords of a call; null when it unpacks `*args` / `**kwargs`. */
function callArguments(call: SyntaxNode): { positional: SyntaxNode[]; keywords: Map<string, SyntaxNode> } | null {
  const args = call.childForFieldName('arguments');
  if (args?.type !== 'argument_list') return null;
  const positional: SyntaxNode[] = [];
  const keywords = new Map<string, SyntaxNode>();
  for (const arg of namedChildren(args)) {
    if (arg.type === 'list_splat' || arg.type === 'dictionary_splat') return null;
    if (arg.type !== 'keyword_argument') {
      positional.push(arg);
      continue;
    }
    const name = arg.childForFieldName('name');
    const value = arg.childForFieldName('value');
    if (!name || !value) return null;
    keywords.set(name.text, value);
  }
  return { positional, keywords };
}

/** Text of a string written with no f-string hole, `'a' 'b'` included; null for anything else. */
export function pythonLiteralText(node: SyntaxNode): string | null {
  if (node.type === 'parenthesized_expression') {
    const inner = namedChildren(node);
    return inner.length === 1 ? pythonLiteralText(inner[0]) : null;
  }
  if (node.type === 'concatenated_string') {
    const parts = namedChildren(node).map(pythonLiteralText);
    return parts.every((p): p is string => p !== null) ? parts.join('') : null;
  }
  if (node.type !== 'string') return null;
  const parts = namedChildren(node);
  if (parts.some(p => p.type === 'interpolation')) return null;
  return parts.filter(p => p.type === 'string_content').map(p => p.text).join('');
}

const isAbsolute = (path: string): boolean => path.startsWith('/') || path.startsWith(DIR_OPEN);

function joinPaths(left: string, right: string): string {
  // An absolute part discards what stands before it.
  if (left === '' || (isAbsolute(right) && !left.includes(UNKNOWN))) return right;
  return left.endsWith('/') ? left + right : `${left}/${right}`;
}

/** `unpack_archive` for a call of `unpack` after `from shutil import unpack_archive as unpack`. */
function calledName(fn: SyntaxNode, qualified: string | null): string {
  if (qualified?.startsWith('shutil.')) return qualified.slice('shutil.'.length);
  return fn.type === 'attribute' ? fn.childForFieldName('attribute')?.text ?? '' : fn.text;
}

/** The directory of `path`; of the current directory or a module's, the one above. */
function parentOf(path: string): string {
  const cut = path.lastIndexOf('/');
  const name = path.slice(cut + 1);
  if (name.includes(UNKNOWN)) return UNKNOWN;
  if (path === '') return '..';
  if (name === '..' || name === '.' || name.endsWith(DIR_CLOSE)) return `${path}/..`;
  return cut === 0 ? '/' : path.slice(0, Math.max(cut, 0));
}

/** Where a path starts, and its segments with `.` and `..` worked out as far as they can be. */
interface Location {
  /** The file system root, the root of the scan, or the directory the program runs in. */
  from: '/' | 'scan' | 'cwd';
  segments: string[];
}

function locate(path: string): Location {
  let text = path;
  let relative: Location['from'] = 'cwd';
  if (path.startsWith(DIR_OPEN)) {
    const [folder, rest] = path.slice(1).split(DIR_CLOSE);
    text = folder === '' ? rest.replace(/^\//, '') : folder.split(DIR_SLASH).join('/') + rest;
    relative = 'scan';
  }
  const from = /^(?:\/|[A-Za-z]:\/)/.test(text) ? '/' : relative;
  const segments: string[] = [];
  for (const segment of text.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment !== '..' || segments.length === 0 || segments[segments.length - 1] === '..') segments.push(segment);
    else segments.pop();
  }
  return { from, segments };
}

/** Do two lists of path segments agree on the end they share? */
function sameEnd(a: readonly string[], b: readonly string[]): boolean {
  const n = Math.min(a.length, b.length);
  return n === 0 || a.slice(-n).every((segment, i) => segment === b[b.length - n + i]);
}

/**
 * May two locations be the same? Paths with the same start are compared in
 * full. `data/in.xml`, relative to the unknown directory the program runs in,
 * and `app/data/in.xml`, found from a module, can only be the same file when
 * one ends with the other.
 */
function mayBeSame(a: Location, b: Location): boolean {
  if (a.from === b.from) return a.segments.join('/') === b.segments.join('/');
  const known = (l: Location): string[] => l.segments.filter(s => s !== '..');
  return sameEnd(known(a), known(b));
}

/** What is known of a folder whose path has an unknown part, on the side of it that can be compared. */
interface PartlyKnownFolder {
  /** `data/` and `job-` of `f'data/job-{id}'`; undefined when the path starts unknown. */
  start?: { folder: string; name: string };
  /** `-out` and `['xml']` of `f'{root}-out/xml'`. */
  end: { name: string; segments: string[] };
}

function partlyKnown(folder: string): PartlyKnownFolder {
  const known = folder.slice(0, folder.indexOf(UNKNOWN));
  const cut = known.lastIndexOf('/') + 1;
  const [name, ...rest] = folder.slice(folder.lastIndexOf(UNKNOWN) + 1).split('/');
  const up = rest.lastIndexOf('..');
  return {
    ...(known === '' ? {} : { start: { folder: known.slice(0, cut), name: known.slice(cut) } }),
    end: { name: up < 0 ? name : '', segments: rest.slice(up + 1).filter(s => s !== '' && s !== '.') },
  };
}

/** A folder that holds a module, or one above it: the program may well run there. */
const CODE_FOLDER_RE = /^\uE001[^\uE002]*\uE002(?:\/\.\.)*\/*$/;

/**
 * May an archive unpacked into `folder` hold the file at `target`? Its members
 * can lie at any depth, so every folder above the target counts.
 */
function mayUnpackTo(folder: string, target: Location): boolean {
  // The folders above the target, the nearest last.
  const above = target.segments.slice(0, -1).map((_s, i) => target.segments.slice(0, i + 1));
  if (folder.includes(UNKNOWN)) {
    const { start, end } = partlyKnown(folder);
    if (!start) {
      return above.some(segments => sameEnd(end.segments, segments) &&
        (segments[segments.length - 1 - end.segments.length] ?? end.name).endsWith(end.name));
    }
    const from = locate(start.folder);
    return above.some(segments => mayBeSame(from, { ...target, segments: segments.slice(0, -1) }) &&
      segments[segments.length - 1].startsWith(start.name));
  }
  const from = locate(folder);
  // A program that names a file by its absolute path does not look for it where it runs.
  if (from.from === 'cwd' && target.from === '/' && from.segments.every(s => s === '..')) return false;
  if (above.some(segments => mayBeSame(from, { ...target, segments }))) return true;
  if (from.from !== target.from && target.from === 'cwd' && CODE_FOLDER_RE.test(folder)) return true;
  // The working directory, the file system root or the like holds all that is not further up.
  const ups = target.segments.filter(s => s === '..').length;
  return from.segments.every(s => s === '..') && (from.from !== target.from || ups <= from.segments.length);
}

/**
 * May a write to `written` (from `writtenPaths`) reach the file at `path`?
 *
 * Whole paths are compared when `written` is fully resolved. Otherwise the
 * known part decides: for `f'{folder}/in.xml'` what follows the unknown part,
 * and for `f'data/{name}.xml'` the folder and what is known of the name.
 */
function mayReach(written: string, path: string): boolean {
  const target = locate(path);
  if (written.endsWith(ANY_BELOW)) return mayUnpackTo(written.slice(0, -1), target);
  if (!written.includes(UNKNOWN)) return mayBeSame(locate(written), target);
  const file = target.segments[target.segments.length - 1] ?? '';
  const cut = written.lastIndexOf('/');
  const name = written.slice(cut + 1);
  if (name.includes(UNKNOWN)) {
    const folder = locate(written.slice(0, cut + 1));
    return mayBeSame(folder, { ...target, segments: target.segments.slice(0, -1) }) &&
      file.startsWith(name.slice(0, name.indexOf(UNKNOWN))) &&
      file.endsWith(name.slice(name.lastIndexOf(UNKNOWN) + 1));
  }
  const tail = written.slice(written.lastIndexOf(UNKNOWN) + 1).split('/').slice(1);
  return tail.includes('..') ? name === file : sameEnd(tail.filter(s => s !== '' && s !== '.'), target.segments);
}

/** Is enough of the path known for `mayReach` to compare: the file name, or the folder it is in? */
function saysWhere(written: string): boolean {
  if (written.endsWith(ANY_BELOW)) {
    if (!written.includes(UNKNOWN)) return true;
    const { start, end } = partlyKnown(written.slice(0, -1));
    if (!start) return end.name !== '' || end.segments.length > 0;
    return start.name !== '' || start.folder.startsWith(DIR_OPEN) || locate(start.folder).segments.some(s => s !== '..');
  }
  const cut = written.lastIndexOf('/');
  const name = written.slice(cut + 1);
  if (name === '') return false;
  return !name.includes(UNKNOWN) || (cut < 0 ? !name.startsWith(UNKNOWN) : !written.slice(0, cut).includes(UNKNOWN));
}

/** What a project scan knows that one file cannot show (`python-project-constants.ts`). */
export interface PythonProjectFacts {
  /** Fixed constants of other project modules, by the qualified name this file imports them under. */
  constants: ReadonlyMap<string, string>;
  /** Files the project's Python code writes, as `writtenPaths` gives them. */
  writes: readonly string[];
}

/** Resolves fixed paths in one parsed Python file. */
export class PythonFixedPaths {
  private readonly scopes = new Map<number, Scope>();
  private readonly redeclared = new Set<string>();
  private readonly calls: SyntaxNode[] = [];
  /** Does the module import something that reads archives? */
  private readsArchives = false;
  /** Or something that has data frames? */
  private hasDataFrames = false;
  /** Did the path resolved last use a constant of another module? */
  private usedImport = false;

  /** The module's own path: `__file__`. */
  private readonly moduleFile: string;

  constructor(private readonly root: SyntaxNode, filePath: string, private readonly project?: PythonProjectFacts) {
    const file = filePath.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').split('/');
    const name = file.pop() ?? '';
    this.moduleFile = `${DIR_OPEN}${file.join(DIR_SLASH)}${DIR_CLOSE}/${name}`;
    const stack: SyntaxNode[] = [root];
    for (let node = stack.pop(); node; node = stack.pop()) {
      if (node.type === 'call') this.calls.push(node);
      if (node.type === 'import_statement' || node.type === 'import_from_statement') {
        this.readsArchives ||= ARCHIVE_MODULE_RE.test(node.text);
        this.hasDataFrames ||= DATA_FRAME_MODULE_RE.test(node.text);
      }
      // `global x` / `nonlocal x`: a function elsewhere may rebind the name.
      if (node.type === 'global_statement' || node.type === 'nonlocal_statement') {
        for (const name of identifiersIn(node)) this.redeclared.add(name);
      }
      stack.push(...namedChildren(node));
    }
  }

  /** The call `receiver.method(…)` that starts at a 1-based line and 0-based column. */
  callAt(line: number, column: number | undefined, method: string): SyntaxNode | null {
    const found = this.calls.filter(call => {
      const fn = call.childForFieldName('function');
      return (
        call.startPosition.row + 1 === line &&
        (column === undefined || call.startPosition.column === column) &&
        fn?.type === 'attribute' &&
        fn.childForFieldName('attribute')?.text === method
      );
    });
    return found.length === 1 ? found[0] : null;
  }

  /**
   * True when the first argument of `call` is a file bundled with the code, by
   * path or as a handle opened for reading, and nothing in this file, or in the
   * project files the caller read, may write to that file.
   */
  opensBundledFile(call: SyntaxNode): boolean {
    const source = callArguments(call)?.positional[0];
    this.usedImport = false;
    const path = source ? this.fixedPath(source) ?? this.fixedHandle(source) : null;
    if (!path || NOT_BUNDLED_RE.test(path)) return false;
    // `settings.BASE_DIR + '/media/in.xml'`: another module may well write there.
    if (this.usedImport && namesRuntimeFolder(path)) return false;
    return !this.calls.some(other => this.mayWrite(other, path)) &&
      !this.project?.writes.some(written => mayReach(written, path));
  }

  /**
   * The files this module's calls write, for `PythonProjectFacts.writes`: a
   * path text whose unresolved parts are marked. A write whose target says
   * neither the file name nor the folder is left out: it could be any file, and
   * would make every parse in the project report.
   */
  writtenPaths(): string[] {
    const out = new Set<string>();
    for (const call of this.calls) {
      for (const path of this.targetsOf(call)) if (saysWhere(path)) out.add(path);
    }
    return [...out];
  }

  /** Names this module binds once, at its top level, to a fixed path or string. */
  moduleConstants(): Map<string, string> {
    const out = new Map<string, string>();
    const scope = this.scopeOf(this.root);
    if (scope.star || this.root.hasError) return out;
    for (const [name, [first, ...others]] of scope.names) {
      if (others.length > 0 || !first.value || this.redeclared.has(name)) continue;
      const text = this.fixedPath(first.value);
      if (text !== null) out.set(name, text);
    }
    return out;
  }

  /** May this file write any file? */
  writesFiles(): boolean {
    return this.calls.some(call => this.writeTarget(call) !== null);
  }

  /** The fixed path a handle was opened on for reading: `open(path, 'rb')`, or a name bound once to it. */
  private fixedHandle(node: SyntaxNode, active: ReadonlySet<number> = new Set()): string | null {
    if (active.has(node.id)) return null;
    if (node.type === 'identifier') {
      const binding = this.resolve(node.text, node);
      return binding !== 'unbound' && binding?.value
        ? this.fixedHandle(binding.value, new Set(active).add(node.id))
        : null;
    }
    const fn = node.type === 'call' ? node.childForFieldName('function') : null;
    const name = fn ? this.qualifiedName(fn) : null;
    if (name !== 'open' && name !== 'io.open') return null;
    const args = callArguments(node);
    // `opener=` decides what is opened.
    if (!args || args.positional.length === 0 || args.keywords.has('opener')) return null;
    return this.writeTarget(node) === null ? this.fixedPath(args.positional[0]) : null;
  }

  /** The path `node` evaluates to; null when not provably fixed. */
  private fixedPath(node: SyntaxNode): string | null {
    const path = this.pathText(node);
    return path.includes(UNKNOWN) ? null : path;
  }

  /** The path `node` evaluates to, with `UNKNOWN` for each part that is not provably fixed. */
  private pathText(node: SyntaxNode, active: ReadonlySet<number> = new Set()): string {
    if (active.has(node.id)) return UNKNOWN;
    const seen = new Set(active).add(node.id);
    const path = (n: SyntaxNode | null | undefined): string => (n ? this.pathText(n, seen) : UNKNOWN);
    const join = (nodes: SyntaxNode[]): string => (nodes.length > 0 ? nodes.map(path).reduce(joinPaths) : UNKNOWN);

    switch (node.type) {
      case 'identifier': {
        const binding = this.resolve(node.text, node);
        if (binding === 'unbound') return node.text === '__file__' ? this.moduleFile : UNKNOWN;
        if (binding?.imported) return this.importedConstant(binding.imported);
        return path(binding?.value);
      }
      case 'parenthesized_expression': {
        const inner = namedChildren(node);
        return inner.length === 1 ? path(inner[0]) : UNKNOWN;
      }
      case 'concatenated_string':
        return namedChildren(node).map(path).join('');
      case 'string': {
        let text = '';
        for (const part of namedChildren(node)) {
          if (part.type === 'string_content') text += part.text;
          if (part.type !== 'interpolation') continue;
          const inner = namedChildren(part);
          text += inner.length === 1 ? path(inner[0]) : UNKNOWN;
        }
        return text;
      }
      case 'binary_operator': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        const operator = node.childForFieldName('operator')?.type;
        if (!left || !right) return UNKNOWN;
        if (operator === '/') return join([left, right]);
        return operator === '+' ? path(left) + path(right) : UNKNOWN;
      }
      case 'attribute': {
        if (node.childForFieldName('attribute')?.text === 'parent') return parentOf(path(node.childForFieldName('object')));
        // `helpers.utils.RES_DIR`
        const name = this.project ? this.qualifiedName(node) : null;
        return name ? this.importedConstant(name) : UNKNOWN;
      }
      case 'subscript': {
        // `Path(__file__).parents[1]`
        const value = node.childForFieldName('value');
        const index = node.childForFieldName('subscript');
        if (value?.type !== 'attribute' || value.childForFieldName('attribute')?.text !== 'parents') return UNKNOWN;
        if (index?.type !== 'integer') return UNKNOWN;
        let text = path(value.childForFieldName('object'));
        for (let up = Math.min(Number(index.text) || 0, 64); up >= 0; up--) text = parentOf(text);
        return text;
      }
      case 'call': {
        const args = callArguments(node);
        const fn = node.childForFieldName('function');
        if (!args || !fn || args.keywords.size > 0) return UNKNOWN;
        const { positional } = args;
        const name = this.qualifiedName(fn);
        if (name === 'os.path.join' || (name && PATHLIB_CLASSES.has(name))) return join(positional);
        if (name === 'os.path.dirname') return positional.length === 1 ? parentOf(path(positional[0])) : UNKNOWN;
        if (name && (name === 'str' || OS_PATH_SAME.has(name))) {
          return positional.length === 1 ? path(positional[0]) : UNKNOWN;
        }
        if (name || fn.type !== 'attribute') return UNKNOWN;
        const object = fn.childForFieldName('object');
        const method = fn.childForFieldName('attribute')?.text ?? '';
        if (!object) return UNKNOWN;
        if (method === 'joinpath') return join([object, ...positional]);
        return PATHLIB_SAME_PATH.has(method) && positional.length === 0 ? path(object) : UNKNOWN;
      }
      default:
        return UNKNOWN;
    }
  }

  private importedConstant(name: string): string {
    const text = this.project?.constants.get(name);
    if (text === undefined) return UNKNOWN;
    this.usedImport = true;
    return text;
  }

  /** `join` → `os.path.join` through this file's imports; `str` / `open` when nothing rebinds them. */
  private qualifiedName(node: SyntaxNode): string | null {
    if (node.type === 'identifier') {
      const binding = this.resolve(node.text, node);
      if (binding === 'unbound') return node.text === 'str' || node.text === 'open' ? node.text : null;
      return binding?.imported ?? null;
    }
    if (node.type !== 'attribute') return null;
    const object = node.childForFieldName('object');
    const owner = object ? this.qualifiedName(object) : null;
    return owner ? `${owner}.${node.childForFieldName('attribute')?.text ?? ''}` : null;
  }

  /**
   * The only binding `name` has where `from` reads it. Null when it has several
   * or may be rebound out of sight; `'unbound'` when the file never binds it.
   */
  private resolve(name: string, from: SyntaxNode): Binding | 'unbound' | null {
    if (this.redeclared.has(name)) return null;
    let innermost = true;
    let child = from;
    for (let node = from.parent; node; child = node, node = node.parent) {
      if (!SCOPE_TYPES.has(node.type)) continue;
      // A default value or a base class is evaluated outside the scope it sits on.
      if (node.type !== 'module' && node.childForFieldName('body')?.id !== child.id) continue;
      const scope = this.scopeOf(node);
      const bindings = scope.names.get(name);
      if (node.type === 'class_definition') {
        // Class names are visible in the class body only, and not in every
        // expression there: never resolved.
        if (innermost && bindings) return null;
        continue;
      }
      innermost = false;
      if (scope.star && name !== '__file__') return null;
      if (!bindings) continue;
      const [first] = bindings;
      // The same import repeated is one binding: `import os` + `import os.path`.
      const same = bindings.length === 1 ||
        (first.imported !== undefined && bindings.every(b => b.imported === first.imported));
      return same ? first : null;
    }
    return 'unbound';
  }

  /** Every name bound directly in `owner`, not in the functions and classes inside it. */
  private scopeOf(owner: SyntaxNode): Scope {
    const cached = this.scopes.get(owner.id);
    if (cached) return cached;
    const scope: Scope = { names: new Map(), star: false };
    this.scopes.set(owner.id, scope);
    const bind = (name: string, binding: Binding = {}): void => {
      scope.names.set(name, [...(scope.names.get(name) ?? []), binding]);
    };
    const bindTargets = (target: SyntaxNode | null, value?: SyntaxNode): void => {
      if (!target) return;
      if (target.type === 'identifier') bind(target.text, value ? { value } : {});
      // `a.b = …` and `a[b] = …` bind no name.
      else if (target.type !== 'attribute' && target.type !== 'subscript') {
        for (const child of namedChildren(target)) bindTargets(child);
      }
    };

    const parameters = owner.childForFieldName('parameters');
    if (parameters) for (const name of identifiersIn(parameters)) bind(name);

    const body = owner.type === 'module' ? owner : owner.childForFieldName('body');
    const stack = body ? [body] : [];
    for (let node = stack.pop(); node; node = stack.pop()) {
      switch (node.type) {
        case 'function_definition':
        case 'class_definition': {
          const name = node.childForFieldName('name');
          if (name) bind(name.text);
          continue;
        }
        case 'lambda':
          continue;
        case 'assignment': {
          // `path: str` alone declares and binds nothing.
          const right = node.childForFieldName('right');
          if (right) bindTargets(node.childForFieldName('left'), right);
          break;
        }
        case 'augmented_assignment':
        case 'for_statement':
        case 'for_in_clause':
          bindTargets(node.childForFieldName('left'));
          break;
        case 'named_expression':
          bindTargets(node.childForFieldName('name'));
          break;
        case 'as_pattern': {
          // `with open(path) as f`; the targets of `except E as e` get no value.
          const target = node.childForFieldName('alias');
          const value = node.parent?.type === 'with_item' ? namedChildren(node)[0] : undefined;
          const targets = target?.type === 'as_pattern_target' ? namedChildren(target) : [target];
          for (const child of targets) bindTargets(child, value);
          break;
        }
        case 'case_pattern':
          for (const name of identifiersIn(node)) bind(name);
          break;
        case 'import_statement':
        case 'import_from_statement':
          this.bindImports(node, scope, bind);
          continue;
      }
      stack.push(...namedChildren(node));
    }
    return scope;
  }

  private bindImports(node: SyntaxNode, scope: Scope, bind: (name: string, binding: Binding) => void): void {
    const module = node.childForFieldName('module_name');
    // A relative import (`from .os import path`) keeps its dots, so it matches no helper.
    const prefix = !module ? '' : module.text.endsWith('.') ? module.text : `${module.text}.`;
    for (const child of namedChildren(node)) {
      if (child.id === module?.id) continue;
      if (child.type === 'wildcard_import') {
        scope.star = true;
      } else if (child.type === 'aliased_import') {
        const name = child.childForFieldName('name');
        const alias = child.childForFieldName('alias');
        if (name && alias) bind(alias.text, { imported: prefix + name.text });
      } else if (child.type === 'dotted_name') {
        // `import os.path` binds `os`.
        const name = module ? child.text : child.text.split('.')[0];
        bind(name, { imported: prefix + name });
      }
    }
  }

  /**
   * Can `call` write the file at `path`? A constant path does not mean constant
   * content: `upload.save('in.xml'); ET.parse('in.xml')` parses the upload.
   * A write to a file with another name does not count; a write to an unknown
   * name or to a directory does.
   */
  private mayWrite(call: SyntaxNode, path: string): boolean {
    const target = this.writeTarget(call);
    if (target === null) return false;
    const file = target === 'unknown' ? undefined : this.fixedPath(target)?.split('/').pop();
    return !file || !/\.\w+$/.test(file) || file === path.split('/').pop();
  }

  /** The paths `call` may write, for other files to compare with; unlike `writeTarget`, reads keywords. */
  private targetsOf(call: SyntaxNode): string[] {
    const fn = call.childForFieldName('function');
    const args = callArguments(call);
    if (!fn || !args) return [];
    const { positional, keywords } = args;
    const name = this.qualifiedName(fn);
    const object = fn.type === 'attribute' ? fn.childForFieldName('object') : null;
    const method = calledName(fn, name);
    const text = (node: SyntaxNode | null | undefined): string => (node ? this.pathText(node) : UNKNOWN);

    if (name && WRITES_SECOND_ARG.has(name)) {
      const target = text(positional[1] ?? keywords.get('dst') ?? keywords.get('filename'));
      if (!WRITES_INTO_DIRECTORY.has(name) || target.includes(UNKNOWN)) return [target];
      const source = text(positional[0] ?? keywords.get('src')).split('/').pop() ?? '';
      return [target, joinPaths(target, source.includes(UNKNOWN) ? UNKNOWN : source)];
    }
    if (UNPACKS.has(method)) {
      // `extractall` is a method of the archive; `column.str.extractall(pattern)` is a text search.
      if (method !== 'unpack_archive' && (!object || object.childForFieldName('attribute')?.text === 'str')) return [];
      const folder = method === 'extractall' ? positional[0] : positional[1];
      const given = folder ?? keywords.get('path') ?? keywords.get('extract_dir');
      const member = method === 'extract' ? positional[0] ?? keywords.get('member') : undefined;
      // `tag.extract()` and `tldextract.extract(url)` unpack nothing.
      if (method === 'extract' && (!member || (!given && !this.readsArchives))) return [];
      // Without a folder, the archive is unpacked into the working directory,
      // where any relative path of the program starts.
      const into = given && given.type !== 'none' ? text(given) : '';
      const name = member ? text(member) : UNKNOWN;
      return [joinPaths(into, name.includes(UNKNOWN) ? ANY_BELOW : name.replace(/^\/+/, ''))];
    }
    const xml = this.xmlTarget(call);
    if (xml) return [text(xml)];
    if (method === 'write_text' || method === 'write_bytes') return [text(object)];
    if (method === 'save') return [text(positional[0] ?? keywords.get('dst'))];
    // `Path(tmp).replace(target)`; `str.replace` takes two arguments.
    if (object && (method === 'rename' || method === 'replace')) return positional.length === 1 ? [text(positional[0])] : [];
    if (method !== 'open' || this.writeTarget(call) === null) return [];
    // `open(path, 'w')`, `Path(path).open('w')`, `aiofiles.open(path, 'w')`.
    const first = positional[0] ?? keywords.get('file');
    return object ? [text(object), text(positional.length > 1 ? first : null)] : [text(first)];
  }

  /**
   * The path in `tree.write(path)` and `frame.to_xml(path)`. `write` is also
   * what a file object has, so its receiver must be an `ElementTree` or its
   * argument the path of an XML file; `archive.write(path)` reads the file.
   * `to_xml(parent)` is also a common name for a method that builds an element.
   */
  private xmlTarget(call: SyntaxNode): SyntaxNode | null {
    const fn = call.childForFieldName('function');
    const object = fn?.type === 'attribute' ? fn.childForFieldName('object') : null;
    const method = object ? fn?.childForFieldName('attribute')?.text : undefined;
    if (!object || (method !== 'write' && method !== 'to_xml')) return null;
    const args = callArguments(call);
    const target = args?.positional[0] ??
      (method === 'write' ? args?.keywords.get('file_or_filename') ?? args?.keywords.get('file') : args?.keywords.get('path_or_buffer'));
    if (!target) return null;
    if (method === 'write') {
      const receiver = this.kindOf(object);
      if (receiver !== 'tree' && (receiver !== null || !XML_PATH_RE.test(this.pathText(target)))) return null;
    } else if (!this.hasDataFrames && this.pathText(target) === UNKNOWN) {
      return null;
    }
    return this.kindOf(target) === 'handle' ? null : target;
  }

  /** What `node` evaluates to, as far as writing goes, directly or through a name bound once. */
  private kindOf(node: SyntaxNode, active: ReadonlySet<number> = new Set()): 'tree' | 'archive' | 'handle' | null {
    if (active.has(node.id)) return null;
    const seen = new Set(active).add(node.id);
    if (node.type === 'parenthesized_expression') {
      const inner = namedChildren(node);
      return inner.length === 1 ? this.kindOf(inner[0], seen) : null;
    }
    if (node.type === 'identifier') {
      const binding = this.resolve(node.text, node);
      if (binding !== 'unbound' && binding?.value) return this.kindOf(binding.value, seen);
    }
    if (node.type !== 'call') return /^sys\.(?:stdout|stderr)\b/.test(this.qualifiedName(node) ?? '') ? 'handle' : null;
    const fn = node.childForFieldName('function');
    const name = fn ? this.qualifiedName(fn) : null;
    if (name === null) {
      const method = fn?.type === 'attribute' ? fn.childForFieldName('attribute')?.text : undefined;
      return method === 'getroottree' ? 'tree' : method === 'open' ? 'handle' : null;
    }
    if (RETURNS_TREE_RE.test(name)) return 'tree';
    if (RETURNS_ARCHIVE_RE.test(name)) return 'archive';
    return RETURNS_HANDLE_RE.test(name) ? 'handle' : null;
  }

  /** What `call` writes to: null when it writes no file, `'unknown'` when it may write any. */
  private writeTarget(call: SyntaxNode): SyntaxNode | 'unknown' | null {
    const fn = call.childForFieldName('function');
    if (!fn) return null;
    const args = callArguments(call);
    const name = this.qualifiedName(fn);
    const method = calledName(fn, name);
    const object = fn.type === 'attribute' ? fn.childForFieldName('object') : null;

    if (WRITES_UNKNOWN.has(method)) return 'unknown';
    if (name && WRITES_SECOND_ARG.has(name)) return args?.positional[1] ?? 'unknown';
    if (method === 'write_text' || method === 'write_bytes') return object ?? 'unknown';
    // `upload.save(path)`; a bare `record.save()` names no file.
    if (method === 'save') return args ? args.positional[0] ?? null : 'unknown';
    if (method === 'write' || method === 'to_xml') return this.xmlTarget(call);
    if (method !== 'open') return null;

    if (!args) return 'unknown';
    const byPath = !object || name === 'io.open' || name === 'codecs.open';
    const keyword = args.keywords.get('mode');
    const modes = keyword ? [keyword] : args.positional.slice(byPath ? 1 : 0, 2);
    const writes = modes.some(mode => {
      const text = pythonLiteralText(mode);
      // `Image.open(name)`: an argument that is no literal need not be a mode.
      if (text === null) return byPath || keyword !== undefined;
      return /^[rwaxbtU+]+$/.test(text) && /[wax+]/.test(text);
    });
    if (!writes) return null;
    return (byPath ? args.positional[0] : object) ?? 'unknown';
  }
}
