/**
 * Upload and body size limits that are missing or switched off
 * (`uncontrolled-resource-consumption`, CWE-400), read from the syntax tree, so
 * a comment or a string never counts. Go bodies are read by the size walk.
 */

import type { Node } from 'web-tree-sitter';

export interface LimitHit {
  line: number;
  api: string;
}

type Reader = (node: Node) => string | undefined;

function parts(node: Node | null): Node[] {
  return (node?.namedChildren ?? []).filter((c): c is Node => c !== null && !c.type.endsWith('comment'));
}

/** The pair of an object literal with this key, or its shorthand. */
function property(object: Node, name: string): Node | undefined {
  return parts(object).find((p) => p.type === 'shorthand_property_identifier' ? p.text === name
    : p.type === 'pair' && p.childForFieldName('key')?.text.replace(/['"]/g, '') === name);
}

const hasSpread = (object: Node): boolean => parts(object).some((p) => p.type === 'spread_element');

const NO_LIMIT_RE = /^(?:Infinity|Number\.POSITIVE_INFINITY|Number\.MAX_VALUE|Number\.MAX_SAFE_INTEGER|-1|0)$/;

/** `multer()`, `multer({ … })`: files are written whole unless `limits.fileSize` is set. */
function multer(args: Node[]): string | undefined {
  const options = args[0];
  if (!options) return 'multer() without limits';
  if (options.type !== 'object' || hasSpread(options)) return undefined;
  const limits = property(options, 'limits');
  if (!limits) return 'multer() without limits';
  const value = limits.childForFieldName('value');
  if (value?.type !== 'object' || hasSpread(value)) return undefined;
  const size = property(value, 'fileSize');
  if (!size) return 'multer() with no fileSize limit';
  return NO_LIMIT_RE.test(size.childForFieldName('value')?.text ?? '') ? 'multer() with unbounded fileSize' : undefined;
}

const BODY_PARSER_RE = /^(?:express|bodyParser|body_parser)\.(?:json|urlencoded|raw|text)$/;

const javascriptCall: Reader = (node) => {
  const name = node.childForFieldName('function')?.text ?? '';
  const args = parts(node.childForFieldName('arguments'));
  if (name === 'multer') return multer(args);
  if (name.length > 40 || !BODY_PARSER_RE.test(name) || args[0]?.type !== 'object') return undefined;
  const limit = property(args[0], 'limit')?.childForFieldName('value')?.text ?? '';
  return /^(?:Infinity|Number\.POSITIVE_INFINITY|false)$/.test(limit) ? 'body parser with unbounded limit' : undefined;
};

const PYTHON_SETTINGS: Readonly<Record<string, string>> = {
  DATA_UPLOAD_MAX_MEMORY_SIZE: 'Django DATA_UPLOAD_MAX_MEMORY_SIZE set to None',
  MAX_CONTENT_LENGTH: 'Flask MAX_CONTENT_LENGTH set to None',
};

/** `NAME = None`, `app.config['NAME'] = None`, `config.update(NAME=None)`. */
const pythonSetting: Reader = (node) => {
  const value = node.childForFieldName(node.type === 'assignment' ? 'right' : 'value');
  const target = node.childForFieldName(node.type === 'assignment' ? 'left' : 'name');
  if (value?.type !== 'none' || !target) return undefined;
  if (target.type !== 'subscript') return PYTHON_SETTINGS[target.text];
  const owner = target.childForFieldName('value')?.text ?? '';
  return /(?:^|\.)config$/.test(owner) ? PYTHON_SETTINGS[(target.childForFieldName('subscript')?.text ?? '').replace(/['"]/g, '')] : undefined;
};

const JAVA_NO_LIMIT_RE = /^(?:-1L?|DataSize\.ofBytes\(\s*-1L?\s*\))$/;

const javaSetter: Reader = (node) => {
  const args = parts(node.childForFieldName('arguments'));
  const setter = /^setMax(?:File|Request|Upload)Size$/.test(node.childForFieldName('name')?.text ?? '');
  return setter && args.length === 1 && JAVA_NO_LIMIT_RE.test(args[0]!.text) ? 'setMaxFileSize/setMaxRequestSize(-1)' : undefined;
};

const javaAnnotation: Reader = (node) => {
  if (!/^(?:[\w.]+\.)?MultipartConfig$/.test(node.childForFieldName('name')?.text ?? '')) return undefined;
  const open = parts(node.childForFieldName('arguments')).some((p) => p.type === 'element_value_pair'
    && /^max(?:File|Request)Size$/.test(p.childForFieldName('key')?.text ?? '') && JAVA_NO_LIMIT_RE.test(p.childForFieldName('value')?.text ?? ''));
  return open ? '@MultipartConfig with -1 size limit' : undefined;
};

/** `name` set to `value` in C#: by assignment, initializer or attribute argument. */
function csharpSetting(name: string, value: string): string | undefined {
  if (name === 'MaxRequestBodySize' && value === 'null') return 'MaxRequestBodySize = null';
  const open = name === 'MultipartBodyLengthLimit' && /^(?:long|Int64|System\.Int64)\.MaxValue$/.test(value);
  return open ? 'MultipartBodyLengthLimit = long.MaxValue' : undefined;
}

const csharpAssignment: Reader = (node) =>
  csharpSetting((node.childForFieldName('left')?.text ?? '').split('.').pop()!, node.childForFieldName('right')?.text ?? '');

const csharpArgument: Reader = (node) => {
  const named = node.childForFieldName('name');
  return named ? csharpSetting(named.text, parts(node).find((c) => c.id !== named.id)?.text ?? '') : undefined;
};

const csharpAttribute: Reader = (node) =>
  /(?:^|\.)DisableRequestSizeLimit(?:Attribute)?$/.test(node.childForFieldName('name')?.text ?? '') ? '[DisableRequestSizeLimit]' : undefined;

const JAVASCRIPT: Readonly<Record<string, Reader>> = { call_expression: javascriptCall };
const READERS: Readonly<Record<string, Readonly<Record<string, Reader>>>> = {
  javascript: JAVASCRIPT, typescript: JAVASCRIPT, tsx: JAVASCRIPT,
  python: { assignment: pythonSetting, keyword_argument: pythonSetting },
  java: { method_invocation: javaSetter, annotation: javaAnnotation },
  csharp: { assignment_expression: csharpAssignment, attribute_argument: csharpArgument, attribute: csharpAttribute },
};

/** Every limit of the file that is missing or switched off. */
export function openLimits(root: Node, language: string): LimitHit[] {
  const readers = READERS[language];
  const hits: LimitHit[] = [];
  const open: Node[] = readers ? [root] : [];
  while (open.length > 0) {
    const node = open.pop()!;
    const api = readers?.[node.type]?.(node);
    if (api) hits.push({ line: node.startPosition.row + 1, api });
    for (const child of node.namedChildren) if (child) open.push(child);
  }
  return hits;
}
