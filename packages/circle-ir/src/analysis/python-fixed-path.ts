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

/** Stands for the module's own location in a resolved path. */
const MODULE_FILE = '<module>';

/** `os.path` functions whose result depends only on their arguments and the install location. */
const OS_PATH_HELPERS: ReadonlySet<string> = new Set([
  'os.path.dirname',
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
  return text.replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).some(w => RUNTIME_FOLDER_RE.test(w));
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

/** Methods that write files whose names this check does not resolve. */
const WRITES_UNKNOWN: ReadonlySet<string> = new Set([
  'extract',
  'extractall',
  'unpack_archive',
  'copytree',
  'download_file',
  'download_fileobj',
]);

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

/** Resolves fixed paths in one parsed Python file. */
export class PythonFixedPaths {
  private readonly scopes = new Map<number, Scope>();
  private readonly redeclared = new Set<string>();
  private readonly calls: SyntaxNode[] = [];
  /** Did the path resolved last use a constant of another module? */
  private usedImport = false;

  /** `imports`: fixed constants of other project modules, by the qualified name this file imports them under. */
  constructor(private readonly root: SyntaxNode, private readonly imports?: ReadonlyMap<string, string>) {
    const stack: SyntaxNode[] = [root];
    for (let node = stack.pop(); node; node = stack.pop()) {
      if (node.type === 'call') this.calls.push(node);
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
   * path or as a handle opened for reading, and nothing in this file may write
   * to that file.
   */
  opensBundledFile(call: SyntaxNode): boolean {
    const source = callArguments(call)?.positional[0];
    this.usedImport = false;
    const path = source ? this.fixedPath(source) ?? this.fixedHandle(source) : null;
    if (!path || NOT_BUNDLED_RE.test(path)) return false;
    // `settings.BASE_DIR + '/media/in.xml'`: another module may well write there.
    if (this.usedImport && namesRuntimeFolder(path)) return false;
    return !this.calls.some(other => this.mayWrite(other, path));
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

  /** The path `node` evaluates to, with the module's location as a placeholder; null when not provably fixed. */
  private fixedPath(node: SyntaxNode, active: ReadonlySet<number> = new Set()): string | null {
    if (active.has(node.id)) return null;
    const seen = new Set(active).add(node.id);
    const path = (n: SyntaxNode | null | undefined) => (n ? this.fixedPath(n, seen) : null);
    const join = (nodes: SyntaxNode[]): string | null => {
      const parts = nodes.map(path);
      if (parts.length === 0 || !parts.every((p): p is string => p !== null)) return null;
      // An absolute part discards what stands before it.
      return parts.reduce((left, right) => (right.startsWith('/') ? right : `${left}/${right}`));
    };

    switch (node.type) {
      case 'identifier': {
        const binding = this.resolve(node.text, node);
        if (binding === 'unbound') return node.text === '__file__' ? MODULE_FILE : null;
        if (binding?.imported) return this.importedConstant(binding.imported);
        return path(binding?.value);
      }
      case 'parenthesized_expression': {
        const inner = namedChildren(node);
        return inner.length === 1 ? path(inner[0]) : null;
      }
      case 'concatenated_string': {
        const parts = namedChildren(node).map(path);
        return parts.every((p): p is string => p !== null) ? parts.join('') : null;
      }
      case 'string': {
        let text = '';
        for (const part of namedChildren(node)) {
          if (part.type === 'string_content') text += part.text;
          if (part.type !== 'interpolation') continue;
          const inner = namedChildren(part);
          const value = inner.length === 1 ? path(inner[0]) : null;
          if (value === null) return null;
          text += value;
        }
        return text;
      }
      case 'binary_operator': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        const operator = node.childForFieldName('operator')?.type;
        if (!left || !right) return null;
        if (operator === '/') return join([left, right]);
        if (operator !== '+') return null;
        const [a, b] = [path(left), path(right)];
        return a !== null && b !== null ? a + b : null;
      }
      case 'attribute': {
        if (node.childForFieldName('attribute')?.text === 'parent') return path(node.childForFieldName('object'));
        // `helpers.utils.RES_DIR`
        const name = this.imports ? this.qualifiedName(node) : null;
        return name ? this.importedConstant(name) : null;
      }
      case 'subscript': {
        // `Path(__file__).parents[1]`
        const value = node.childForFieldName('value');
        const index = node.childForFieldName('subscript');
        return value?.type === 'attribute' &&
          value.childForFieldName('attribute')?.text === 'parents' &&
          index?.type === 'integer'
          ? path(value.childForFieldName('object'))
          : null;
      }
      case 'call': {
        const args = callArguments(node);
        const fn = node.childForFieldName('function');
        if (!args || !fn || args.keywords.size > 0) return null;
        const { positional } = args;
        const name = this.qualifiedName(fn);
        if (name === 'os.path.join' || (name && PATHLIB_CLASSES.has(name))) return join(positional);
        if (name && (name === 'str' || OS_PATH_HELPERS.has(name))) {
          return positional.length === 1 ? path(positional[0]) : null;
        }
        if (name || fn.type !== 'attribute') return null;
        const object = fn.childForFieldName('object');
        const method = fn.childForFieldName('attribute')?.text ?? '';
        if (!object) return null;
        if (method === 'joinpath') return join([object, ...positional]);
        return PATHLIB_SAME_PATH.has(method) && positional.length === 0 ? path(object) : null;
      }
      default:
        return null;
    }
  }

  private importedConstant(name: string): string | null {
    const text = this.imports?.get(name);
    if (text === undefined) return null;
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

  /** What `call` writes to: null when it writes no file, `'unknown'` when it may write any. */
  private writeTarget(call: SyntaxNode): SyntaxNode | 'unknown' | null {
    const fn = call.childForFieldName('function');
    if (!fn) return null;
    const args = callArguments(call);
    const name = this.qualifiedName(fn);
    const method = fn.type === 'attribute' ? fn.childForFieldName('attribute')?.text ?? '' : fn.text;
    const object = fn.type === 'attribute' ? fn.childForFieldName('object') : null;

    if (WRITES_UNKNOWN.has(method)) return 'unknown';
    if (name && WRITES_SECOND_ARG.has(name)) return args?.positional[1] ?? 'unknown';
    if (method === 'write_text' || method === 'write_bytes') return object ?? 'unknown';
    // `upload.save(path)`; a bare `record.save()` names no file.
    if (method === 'save') return args ? args.positional[0] ?? null : 'unknown';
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
