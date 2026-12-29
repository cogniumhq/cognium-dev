/**
 * Python functions an OpenAPI file names as handlers.
 *
 * Connexion routes from the specification: `operationId: api.users.get_user`
 * is the function `get_user` of the module `api/users.py`, and the parameters
 * of the operation arrive as arguments of the same name. Nothing in the Python
 * file says so, so the specification is read from the project's resources
 * (`AnalyzerOptions.resources`).
 */

import { parse as parseYaml } from 'yaml';

/** Kind of value an operation passes: free text, an uploaded file, or a value the framework has checked or converted. */
type OpenApiArgument = 'text' | 'file' | 'checked';

interface OpenApiHandler {
  /** Dotted path of the function: `api.users.get_user`. */
  target: string;
  /** Every argument the operation may pass, under each name it can have. */
  args: ReadonlyMap<string, OpenApiArgument>;
}

type Node = Record<string, unknown>;

const SPEC_FILE_RE = /\.(?:ya?ml|json)$/i;
/** The version line of a specification, in YAML or JSON. */
const SPEC_VERSION_RE = /^[ \t{]*["']?(?:openapi|swagger)["']?[ \t]*:/m;
const HTTP_VERBS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'];
/** Values Connexion converts before the handler runs. */
const CONVERTED_TYPES: ReadonlySet<unknown> = new Set(['integer', 'number', 'boolean']);
const CONTROLLER_KEYS = ['x-openapi-router-controller', 'x-swagger-router-controller'];
const PY_BUILTINS: ReadonlySet<string> = new Set([
  'all', 'any', 'dir', 'file', 'filter', 'format', 'hash', 'help', 'id', 'input', 'iter', 'len', 'list', 'map', 'max',
  'min', 'next', 'object', 'open', 'print', 'property', 'range', 'set', 'slice', 'sorted', 'sum', 'type', 'vars', 'zip',
]);

const isNode = (v: unknown): v is Node => typeof v === 'object' && v !== null && !Array.isArray(v);
const asNode = (v: unknown): Node => (isNode(v) ? v : {});

/** Follow a `$ref` inside the document (`#/components/parameters/Id`). */
function resolveRef(node: unknown, root: Node): Node {
  let current = asNode(node);
  for (let hops = 0; hops < 5 && typeof current.$ref === 'string'; hops++) {
    if (!current.$ref.startsWith('#/')) return {};
    let target: unknown = root;
    for (const part of current.$ref.slice(2).split('/')) {
      target = asNode(target)[part.replace(/~1/g, '/').replace(/~0/g, '~')];
    }
    current = asNode(target);
  }
  return current;
}

/** One piece of a pattern that matches only letters, digits, `_` and `-`. */
const WORD_PIECE_RE =
  /\\[dw]|[\w-]|\[(?:[a-z]-[a-z]|[A-Z]-[A-Z]|\d-\d|\\[dw]|\w|-(?=\]))+\]|[()*+?]|\{\d+(?:,\d*)?\}/y;

/**
 * True for a pattern that lets only letters, digits, `_` and `-` through:
 * `^[0-9a-f]{8}-[0-9a-f]{4}$`. Each alternative must be tied to both ends.
 */
function allowsOnlyWords(pattern: string): boolean {
  return pattern.split('|').every(alternative => {
    if (!alternative.startsWith('^') || !alternative.endsWith('$')) return false;
    const inner = alternative.slice(1, -1);
    let at = 0;
    while (at < inner.length) {
      WORD_PIECE_RE.lastIndex = at;
      if (!WORD_PIECE_RE.test(inner)) return false;
      at = WORD_PIECE_RE.lastIndex;
    }
    return true;
  });
}

function kindOf(schema: Node, root: Node, depth = 0): OpenApiArgument {
  const items = schema.type === 'array' ? resolveRef(schema.items, root) : schema;
  if (items.type === 'file' || items.format === 'binary') return 'file';
  // OpenAPI 3.1: `type: [integer, 'null']`.
  const types: unknown[] = Array.isArray(items.type) ? items.type.filter(t => t !== 'null') : [items.type];
  if ((types.length > 0 && types.every(t => CONVERTED_TYPES.has(t))) || Array.isArray(items.enum)) return 'checked';
  if (typeof items.pattern === 'string' && allowsOnlyWords(items.pattern)) return 'checked';
  // One part of `allOf` is enough to check the value; of `anyOf` and `oneOf` every choice must.
  const parts = (list: unknown): OpenApiArgument[] =>
    depth < 2 && Array.isArray(list) && list.length <= 50 ? list.map(p => kindOf(resolveRef(p, root), root, depth + 1)) : [];
  if (parts(items.allOf).includes('checked')) return 'checked';
  return [items.anyOf, items.oneOf].some(list => {
    const kinds = parts(list);
    return kinds.length > 0 && kinds.every(k => k === 'checked');
  }) ? 'checked' : 'text';
}

/**
 * The names a parameter can have in the handler: without the characters Python
 * does not allow, and with `pythonic_params` also in snake case and with `_`
 * after the name of a builtin.
 */
function pythonNames(name: string): string[] {
  const plain = name.replace(/\W/g, '').replace(/^\d+/, '');
  const snake = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/\W/g, '_').toLowerCase();
  return [...new Set([plain, snake, ...(PY_BUILTINS.has(snake) ? [`${snake}_`] : [])])].filter(Boolean);
}

function argumentsOf(operation: Node, pathItem: Node, root: Node): Map<string, OpenApiArgument> {
  const args = new Map<string, OpenApiArgument>();
  const add = (name: unknown, kind: OpenApiArgument): void => {
    if (typeof name === 'string') for (const n of pythonNames(name)) args.set(n, kind);
  };
  for (const list of [pathItem.parameters, operation.parameters]) {
    for (const entry of Array.isArray(list) ? list : []) {
      const p = resolveRef(entry, root);
      // Header and cookie values are not passed as arguments.
      if (p.in === 'body') add(p.name, 'text');
      else if (p.in === 'path' || p.in === 'query' || p.in === 'formData') {
        add(p.name, kindOf(p.schema === undefined ? p : resolveRef(p.schema, root), root));
      }
    }
  }
  if (operation.requestBody !== undefined) {
    const body = resolveRef(operation.requestBody, root);
    // Connexion 2 also reads the body's name from its schema, beside or behind `$ref`.
    const schemas = Object.values(asNode(body.content)).map(media => asNode(media).schema);
    const inSchema = schemas.flatMap(schema => [asNode(schema), resolveRef(schema, root)])
      .map(schema => schema['x-body-name'])
      .find(name => typeof name === 'string');
    add(body['x-body-name'] ?? operation['x-body-name'] ?? inSchema ?? 'body', 'text');
    // The fields of a form, and its files, may come as arguments of their own.
    for (const [mime, media] of Object.entries(asNode(body.content))) {
      if (!/form/i.test(mime)) continue;
      const fields = asNode(resolveRef(asNode(media).schema, root).properties);
      for (const [field, schema] of Object.entries(fields)) add(field, kindOf(resolveRef(schema, root), root));
    }
  }
  return args;
}

function handlersOf(text: string): OpenApiHandler[] {
  let root: Node;
  try {
    root = asNode(parseYaml(text, { logLevel: 'silent' }));
  } catch {
    // Not a document we can read: it names no handler.
    return [];
  }
  const out: OpenApiHandler[] = [];
  for (const entry of Object.values(asNode(root.paths))) {
    const pathItem = resolveRef(entry, root);
    for (const verb of HTTP_VERBS) {
      const operation = asNode(pathItem[verb]);
      if (typeof operation.operationId !== 'string') continue;
      const controller = [operation, pathItem, root]
        .flatMap(n => CONTROLLER_KEYS.map(k => n[k]))
        .find((c): c is string => typeof c === 'string');
      const target = controller ? `${controller}.${operation.operationId}` : operation.operationId;
      if (/^\w+(?:\.\w+)+$/.test(target)) out.push({ target, args: argumentsOf(operation, pathItem, root) });
    }
  }
  return out;
}

/** Handlers by the name of the function. */
type HandlerIndex = ReadonlyMap<string, readonly OpenApiHandler[]>;

/**
 * The index by the resources it was read from: the files of one scan are read
 * one after another with the same map, and searching every text again for each
 * would cost files × size of the resources. `texts` are the values it was read
 * from. They are the strings of the map itself, so comparing them is quick, and
 * a map changed in place is read again.
 */
const indexes = new WeakMap<ReadonlyMap<string, string>, { texts: readonly string[]; index: HandlerIndex }>();

function handlerIndex(resources: ReadonlyMap<string, string>): HandlerIndex {
  const known = indexes.get(resources);
  if (known && known.texts.length === resources.size) {
    let i = 0;
    let same = true;
    for (const text of resources.values()) {
      if (text !== known.texts[i++]) {
        same = false;
        break;
      }
    }
    if (same) return known.index;
  }
  const index = new Map<string, OpenApiHandler[]>();
  for (const [path, text] of resources) {
    if (!SPEC_FILE_RE.test(path) || !text.includes('operationId') || !SPEC_VERSION_RE.test(text)) continue;
    for (const handler of handlersOf(text)) {
      const name = handler.target.slice(handler.target.lastIndexOf('.') + 1);
      const same = index.get(name);
      if (same) same.push(handler);
      else index.set(name, [handler]);
    }
  }
  indexes.set(resources, { texts: [...resources.values()], index });
  return index;
}

/**
 * Lookup of the operations the OpenAPI / Swagger files among `resources` route
 * to a function; `className` is null for a function of the module itself.
 */
export function openApiHandlerLookup(
  resources: ReadonlyMap<string, string> | undefined,
): (filePath: string, className: string | null, name: string) => readonly OpenApiHandler[] {
  const index = resources ? handlerIndex(resources) : undefined;
  return (filePath, className, name) => (index?.get(name) ?? []).filter(({ target }) => {
    const suffix = className === null ? `.${name}` : `.${className}.${name}`;
    return target.endsWith(suffix) && isPythonModuleFile(target.slice(0, -suffix.length), filePath);
  });
}

/** True when the dotted `module` can be the Python file `filePath` (`api.users` → `src/api/users.py`). */
function isPythonModuleFile(module: string, filePath: string): boolean {
  if (module === '') return false;
  const file = `/${filePath.replace(/\\/g, '/')}`;
  const path = `/${module.replace(/\./g, '/')}`;
  return file.endsWith(`${path}.py`) || file.endsWith(`${path}/__init__.py`);
}
