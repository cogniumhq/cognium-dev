/**
 * Which values of a sink call did a reject guard check? (Java, Python)
 *
 * `if (n.contains("..")) return;` and `if not re.fullmatch(r'[a-z]+', n): return`
 * vouch for `n` and for what is made of `n` and fixed text. They do not vouch
 * for a second request value in the same call (`"/data/" + n + "/" + m`), for
 * the same name in another function, or for a new value `n` gets below the
 * guard.
 *
 * The walk below runs the statements of each function in order and keeps, for
 * every name, the values it may hold (`Root`), and the values that were
 * checked on every way to the current statement. For each sink call it records
 * which checked and which unchecked values the call reads. It only refines the
 * line based guard rules of the sink filter: a call that no such rule covers is
 * not looked at.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { SinkType, TaintFlowInfo, TaintSanitizer, TaintSink, TaintSource } from '../types/index.js';
import { canSourceReachSink, sourceSemanticsAllowed } from './findings.js';
import { sanitizerCoversSink } from './sanitizer-index.js';
import { pythonNameIsOnly } from './python-imported-name.js';
import {
  ANY, DOT_AFTER, DOT_BEFORE, DOT_PART_BEFORE, DOTS_BESIDE_VALUE, DOTS_ONLY, PIECE, SAME, SEPARATORS, SHORTER,
  subscriptStep, templateParts, textFunctionStep, textMethodStep, type TextChange, type TextStep,
} from './python-text-change.js';

/** Sources that the operator sets, not the caller: no reason to keep a guarded sink. */
const OPERATOR_INPUT: ReadonlySet<string> = new Set(['env_input', 'env_var', 'config_param', 'constructor_field']);

/** A value from outside: a request read, a parameter, or another checked name. */
interface Root {
  id: number;
  /** The syntax node that made the value. */
  at: number;
  /** The engine source of the value; absent for a bare parameter or name. */
  source?: TaintSource;
  line: number;
  /** The first name that held the value. */
  name?: string;
  /** The value this one was computed from: a check of that one covers it too. */
  parent?: Root;
  /** A canonical path: a check of how it starts keeps it in its directory. */
  canonical?: boolean;
  /** Java: a text without a separator that can be `..`: the last part of a path. */
  segment?: boolean;
  /** Java: such a text that no system reads a separator in, neither `/` nor `\`. */
  bare?: boolean;
  /** Java: a path made of a fixed directory and a `bare` name (#1903). It is a file in there, or the directory above. */
  placed?: boolean;
  /** Java: a `bare` name with fixed text beside it (`name + ".pdf"`): never `..` (#1903). */
  within?: boolean;
  /** Java: a `bare` name cut off with the JDK's own call and kept in a local: meant as a file name, wherever it goes. */
  meantAsName?: boolean;
  /** Java: a `placed` path, or the name in it, that a call does something with that can do harm to a directory. */
  spread?: boolean;
  /**
   * Java: stands among the checked values once a check said that this path is a
   * file, or that this name is not `..`. It holds for the value as it is, not
   * for a text made of it: `"x..".substring(1)`, `"." + "."`.
   */
  mark?: Root;
  /** Of such a mark: the value it is about. */
  marks?: Root;
  /** Java: a path whose text was changed: what was said of the name in it does not hold. */
  cut?: boolean;
  /** Python: read from a part of the request that holds texts only, not a parsed body. */
  textRead?: boolean;
  /** Python: a text of the program, see `ValueWalk.edgesOf`. */
  text?: string;
  /** The request read as written, and its function: the same read gives the same value. */
  read?: string;
  /** Python: not a value, but a fact about this one. */
  about?: Root;
  fact?: Fact;
  /** Python: how this text can differ from `parent` for a path. */
  step?: TextStep;
  /** Python: a test of this text is one of `parent` too: `'..' in n.strip()`. */
  covers?: boolean;
  /** Python: this value where a path goes on with it, after a part of the program (`os.path.join(BASE, n)`). */
  after?: Root;
}

/**
 * Python: what is known about a value. It is no absolute path (`relative`), it
 * has no separator (`one part`), it is one of some texts of the program
 * (`listed`), or it counts as checked because the value it comes from was
 * (`by origin`).
 */
type Fact = 'relative' | 'one part' | 'listed' | 'by origin';

type Side = 'first' | 'last';
/** Python: the texts that something starts and ends with; `undefined` for anything else. */
type Edges = Record<Side, (string | undefined)[]>;

type Roots = ReadonlySet<Root>;
const NONE: Roots = new Set<Root>();
/** Python: a name can start or end with something else than a text of the program. */
const UNKNOWN_EDGE: Root = { id: -1, at: -1, line: 0 };
/** Python: a name with more values than this gets one for each origin. */
const MANY = 16;

interface State {
  names: Map<string, Roots>;
  checked: Set<Root>;
  /** The statements so far always leave the block (`return`, `throw`, …). */
  ended: boolean;
}

/** The checked and unchecked values that one sink reads. */
export interface GuardedSink {
  type: SinkType;
  line: number;
  /** First and last line of the sink call. */
  lines: [number, number];
  checked: GuardedValue[];
  unchecked: GuardedValue[];
  /** Every value that was checked on the way to the call, read there or not. */
  passed: GuardedValue[];
  /** Java: does the call read a file name that cannot leave its directory (#1903)? */
  settled: boolean;
  /**
   * Python paths: a checked value can still leave the directory, as `..`, as the
   * start of the whole path (`open(n)`) or as an absolute path after a
   * directory (`os.path.join('/data', n)`).
   */
  mayEscape: boolean;
}

interface GuardedValue {
  line: number;
  /** The names of the value: where it was read first, and in the sink call. */
  names: string[];
  source?: TaintSource;
}

/** What the guards in the file say about a sink. */
export type GuardedSinkLookup = (sink: TaintSink) => GuardedSink | undefined;

/** Builds the lookup for the sources and sanitizers of a file. */
export type GuardedValues = (sources: readonly TaintSource[], sanitizers: readonly TaintSanitizer[]) => GuardedSinkLookup;

interface ReadArgument { position: number; keyword?: string; roots: Map<Root, string | undefined> }
/** Is an argument checked after the call: always, when it answers true, when it answers false? */
type Verdict = [always: boolean, whenTrue: boolean, whenFalse: boolean];
/** Python: how a function returns its argument, and whether the result starts with it. */
interface Returned { change: TextChange; starts: boolean }
interface CallRecord {
  rows: [number, number]; column: number; method: string; args: ReadArgument[]; unchecked: Set<Root>; passed: Set<Root>;
  /** The values that are harmless here (#1903), and the path the call makes of each. */
  settled: Map<Root, Root | undefined>;
  /** The values that were checked before the call. */
  checked: Set<Root>;
  /** Python: the arguments that can leave the directory all the same, see `ValueWalk.escapes`; -1 for the object. */
  escaping: Set<number>;
}

/** Calls whose result is a number, a flag or a position: no text gets through. */
const PLAIN_RESULT: ReadonlySet<string> = new Set([
  'length', 'size', 'equals', 'equalsIgnoreCase', 'isEmpty', 'isBlank', 'contains', 'containsKey', 'startsWith', 'endsWith',
  'matches', 'indexOf', 'lastIndexOf', 'hashCode', 'exists', 'compareTo', 'parseInt', 'parseLong', 'parseBoolean',
  'parseDouble', 'fromString', 'len', 'int', 'float', 'bool', 'isinstance', 'startswith', 'endswith', 'isdigit', 'isalnum',
  'isalpha', 'isidentifier', 'hexdigest', 'ord', 'UUID', 'ObjectId', 'getSize', 'getContentLength', 'getContentLengthLong',
  'intValue', 'longValue', 'ordinal', 'nameUUIDFromBytes', 'strptime', 'fromisoformat', 'secure_filename',
]);
/** Digests: `md5Hex`, `sha256`, `hashString`, `digest`. */
const DIGEST = /^(?:md5|sha_?\d|hmac|crc32|hash|digest)/i;
/** Java: `ReportKind.valueOf(m)` takes the names of the enum only; these take any text. */
const TEXT_VALUE_OF = /^(?:\w*String|\w*(?:Text|Path|Ur[il]|Name|Slug)|MediaType|MimeType|HttpMethod)$/;
/** Java: `LocalDate.parse(m)` and a formatter give a date, not the text. */
const DATE_TYPE = /^(?:LocalDate|LocalTime|LocalDateTime|ZonedDateTime|OffsetDateTime|Instant|Year|YearMonth|Duration|Period|Date|SimpleDateFormat|DateFormat|DateTimeFormatter)$/;
/** Java: what an upload or a request holds, and the answer. It is written to a file, or gets one; it does not name one. */
const CONTENT_READ: ReadonlySet<string> = new Set([
  'getInputStream', 'getReader', 'openStream', 'toInputStream', 'getContentAsByteArray', 'getOutputStream',
]);
const CONTENT_TYPE = /(?:InputStream|Reader)$/;
const UPLOAD_TYPE = /^(?:\w*MultipartFile|Part|FilePart|FileItem|DiskFileItem|FileItemStream|FileUpload|UploadedFile)$/;
/** Java: `new OutputStreamWriter(out, charset)` opens what the first argument names. */
const WRAPPER_TYPE = /(?:OutputStream|Writer)$/;
/** Java: the last part of a path has no separator, but it can be `..`. */
const LAST_PART: ReadonlySet<string> = new Set([
  'FilenameUtils.getName', 'FilenameUtils.getBaseName', 'StringUtils.getFilename', 'Files.getNameWithoutExtension',
]);
/** Java: of these, the ones that know `/` only. */
const SLASH_ONLY: ReadonlySet<string> = new Set(['StringUtils.getFilename']);
/** Java: calls that open one file. For `/data/..`, a directory, they fail. */
const OPENS_FILE = new RegExp(`^(?:new (?:${[
  'FileInputStream', 'FileOutputStream', 'FileReader', 'FileWriter', 'RandomAccessFile', 'PrintWriter', 'PrintStream',
  'Scanner', 'ZipFile', 'JarFile', 'FileSystemResource',
].join('|')})|Files\\.(?:${[
  'readAllBytes', 'readString', 'readAllLines', 'lines', 'newInputStream', 'newOutputStream', 'newBufferedReader',
  'newBufferedWriter', 'newByteChannel', 'write', 'writeString', 'copy', 'probeContentType',
].join('|')})|FileUtils\\.(?:${[
  'readFileToString', 'readFileToByteArray', 'readLines', 'lineIterator', 'write', 'writeLines', 'writeStringToFile',
  'writeByteArrayToFile', 'copyInputStreamToFile', 'copyToFile', 'copyURLToFile', 'copyFile', 'openInputStream',
  'openOutputStream', 'touch', 'sizeOf',
].join('|')})|FileCopyUtils\\.copy|ImageIO\\.(?:read|write)|FileChannel\\.open)$`);
/** Java: the same as methods of the path, or of what is written to it. */
const OPENS_ITSELF: ReadonlySet<string> = new Set(['createNewFile', 'transferTo']);
/** Java: calls that remove, move or read out a directory; as methods of the path, and with the path as argument. */
const HARMS_DIRECTORY = /^(?:delete|deleteOnExit|list|listFiles|renameTo|setWritable|setReadable|setExecutable)$/;
const HARMS_DIRECTORY_GIVEN = /^(?:Files\.(?:delete|deleteIfExists|list|walk|walkFileTree|find|newDirectoryStream|move|setPosixFilePermissions)|FileUtils\.(?:delete\w*|forceDelete\w*|cleanDirectory|listFiles\w*|iterateFiles\w*|copyDirectory\w*|move\w*)|FileSystemUtils\.\w+)$|\.(?:renameTo|directory)$/;
/** Java: the same path in another type. */
const SAME_PATH: ReadonlySet<string> = new Set([
  'File', 'get', 'of', 'toPath', 'toFile', 'toString', 'getPath', 'getAbsolutePath', 'getAbsoluteFile', 'toAbsolutePath', 'requireNonNull',
]);
/** Java: calls that only look at a path or write it to a log. */
const LOOKS_AT_PATH: ReadonlySet<string> = new Set([
  'exists', 'notExists', 'isFile', 'isRegularFile', 'isDirectory', 'isReadable', 'isWritable', 'canRead', 'canWrite', 'length', 'size',
  'lastModified', 'getLastModifiedTime', 'getName', 'getFileName', 'getParent', 'getParentFile', 'equals', 'hashCode', 'startsWith',
  'endsWith', 'contains', 'isEmpty',
  'sendError', 'trace', 'debug', 'info', 'warn', 'error', 'fine', 'println', 'print', 'printf',
]);
/** Java: what follows the last dot has neither a separator nor a dot. */
const EXTENSION: ReadonlySet<string> = new Set([
  'FilenameUtils.getExtension', 'StringUtils.getFilenameExtension', 'Files.getFileExtension',
]);
/** Calls that find a stored record by a key: `repo.findById(m)`, `Item.objects.get(id=m)`. */
const LOOKUP = /^(?:get|getOrDefault|getProperty|get_or_none|first_or_404|get_or_404|find|filter|filter_by|execute|(?:find|select|load|get|fetch|read|query)(?:[A-Z_]\w*)?(?:By|One|_by|_one|ForObject|ForMap|ForList)(?![a-z])\w*)$/;
const SESSION = /(?:^|\.)session$/;
/** `m.replaceAll("[^a-z0-9]", "")`, `re.sub(r'\W+', '_', m)`: only listed characters are left. */
const ONLY_LISTED = /^(?:\[\^(?:\\[wd.-]|[\w.-])+\]|\\W)[+*]?$/;
/** `%s` of a format; one with a position (`%2$s`) is not followed. */
const PLACEHOLDER = /%[-+,]?\d*(?:\.\d+)?[a-zA-Z]/;
/** An answer from another host can be the caller's text when the caller chose the host. */
const REMOTE = /(?:^|\.)(?:requests|httpx|http\w*|\w*client|rest\w*|urllib\w*)$/i;

/** Calls that can bring a rejected text back out of a checked one. */
const DECODING = /decode|unescape|unquote|^loads?$|^parse$|decrypt|decompress|inflate|fromHex/i;
/** Java: calls that give a path without `..`. */
const CANONICAL = /^(?:getCanonicalFile|getCanonicalPath|toRealPath|normalize)$/;
/** Calls that hand the text on as it is, so a check of the result checks the argument. */
const SAME_TEXT: ReadonlySet<string> = new Set([
  'File', 'String', 'StringBuilder', 'StringBuffer', 'of', 'format', 'formatted', 'concat', 'join', 'append', 'toString',
  'valueOf', 'intern', 'trim', 'strip', 'toLowerCase', 'toUpperCase', 'str', 'Path', 'PurePath', 'lower', 'upper',
]);
/** Java: of these, the ones that change nothing about the text, or only the case of its letters. */
const UNCHANGED = /^(?:File|String|StringBuilder|StringBuffer|of|toString|valueOf|intern|toLowerCase|toUpperCase)$/;
const TEXT_BUILDER = /^(?:StringBuilder|StringBuffer)$/;
/** Calls that store their arguments in the receiver. */
const STORING: ReadonlySet<string> = new Set(['append', 'add', 'addAll', 'extend', 'insert', 'put', 'update', 'push']);
const EXITING: ReadonlySet<string> = new Set(['abort', 'exit', '_exit', 'quit']);
const LEAVING: ReadonlySet<string> = new Set([
  'return_statement', 'throw_statement', 'raise_statement', 'break_statement', 'continue_statement',
]);
const CALLS: ReadonlySet<string> = new Set(['method_invocation', 'object_creation_expression', 'call']);
const READS: ReadonlySet<string> = new Set([
  ...CALLS, 'attribute', 'subscript', 'field_access', 'array_access', 'await',
]);
const FUNCTIONS: ReadonlySet<string> = new Set([
  'method_declaration', 'constructor_declaration', 'compact_constructor_declaration', 'function_definition',
]);
const TYPES: ReadonlySet<string> = new Set([
  'class_declaration', 'enum_declaration', 'record_declaration', 'interface_declaration', 'class_definition',
]);
const LITERALS: ReadonlySet<string> = new Set([
  'string_literal', 'character_literal', 'decimal_integer_literal', 'null_literal', 'integer', 'float', 'none', 'true', 'false',
]);
/** Python: `request.args['q']`; the engine names the whole statement as the source. */
const REQUEST_READ = /^(?:self\.)?request\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|query_params|path_params)\b/;
/** A single text; the parsed body (`request.json['m']`) can hold a list or a dict. */
const TEXT_READ = /^(?:flask\.)?(?:self\.)?request\.(?:args|form|values|cookies|headers|GET|POST|query_params)(?:\.get\(|\[)/;
/** A read that gives the same text each time. */
const SAME_READ = /(?:\.(?:getParameter|getHeader|get)\(\s*["'][^"']*["']\s*\)|\.(?:getOriginalFilename|getSubmittedFileName)\(\)|\[["'][^"']*["']\](?:\.filename)?)$/;
const NUMERIC_TYPE = /^(?:int|long|short|byte|float|double|boolean|Integer|Long|Short|Byte|Float|Double|Boolean|UUID|bool|LocalDate|LocalTime|LocalDateTime|ZonedDateTime|OffsetDateTime|Instant|YearMonth)$/;

const children = (node: SyntaxNode): SyntaxNode[] => node.namedChildren.filter((c): c is SyntaxNode => c !== null);
const lineOf = (node: SyntaxNode): number => node.startPosition.row + 1;
const squeeze = (text: string): string => text.replace(/\s+/g, '');

function isLiteral(node: SyntaxNode | null): boolean {
  if (!node) return false;
  if (node.type === 'string') return !children(node).some(c => c.type === 'interpolation');
  return LITERALS.has(node.type);
}

/** Is it the text `..`? */
function isParent(node: SyntaxNode): boolean {
  return literalText(node) === '..';
}

/** Python: `allowed_names`, `VALID` */
const ALLOW_LIST_NAME = /allowed|accepted|whitelist|permitted|valid|approved/i;

/** Python: `ALLOWED`, `('a', 'b')` */
function isFixedList(node: SyntaxNode): boolean {
  return /^[A-Z][A-Z0-9_]*$/.test(node.text) || (/^(?:tuple|list|set)$/.test(node.type) && children(node).every(isLiteral));
}

function literalText(node: SyntaxNode | null | undefined): string | undefined {
  if (!node || (node.type !== 'string' && node.type !== 'string_literal') || !isLiteral(node)) return undefined;
  return node.text.replace(/^[A-Za-z]*(?:"""|'''|["'])/, '').replace(/(?:"""|'''|["'])$/, '');
}

/** Java: the operands of `a + b + c`. */
function operands(node: SyntaxNode): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  let at = node;
  while (at.type === 'binary_expression' && at.childForFieldName('operator')?.text === '+') {
    const left = at.childForFieldName('left');
    const right = at.childForFieldName('right');
    if (!left || !right) break;
    out.unshift(right);
    at = left;
  }
  return [at, ...out];
}

/**
 * Java: can a value between these fixed texts be a whole part of a path?
 * `"/" + v` can, and is the directory above when `v` is `..`; `"_" + v`,
 * `v + ".pdf"` cannot. Beside dots alone it can: in `v + "." + n` the value `.`
 * makes the `..`. A text with an escape such as `\u002f` is `undefined`, as a
 * value is.
 */
function isWholePart(texts: readonly (string | undefined)[], i: number): boolean {
  const before = texts[i - 1]?.split(/[\\/]/).pop() ?? '';
  const after = texts[i + 1]?.split(/[\\/]/)[0] ?? '';
  // A blank goes with the next `trim()`.
  return !/[^.\s]/.test(before + after);
}

/** Java: does the value have a separator or an end of the text on each side? */
function standsAlone(texts: readonly (string | undefined)[], i: number): boolean {
  const before = texts[i - 1];
  const after = texts[i + 1];
  return (i === 0 || (i === 1 && before === '') || (before !== undefined && /[\\/]$/.test(before)))
    && (i === texts.length - 1 || (i === texts.length - 2 && after === '') || (after !== undefined && /^[\\/]/.test(after)));
}

/** Does the pattern of a whole text let `..` through? */
function admitsParent(pattern: string): boolean {
  try {
    return new RegExp(`^(?:${pattern})$`).test('..');
  } catch {
    return false;
  }
}

/** Does the operator of the program give this value, not a request? */
function isOperatorInput(root: Root): boolean {
  return root.source !== undefined && /^env_/.test(root.source.type);
}

/** Java: is the expression part of what a local gets: `String v = …;`, `v = …;`? */
function isKeptInLocal(node: SyntaxNode): boolean {
  let at = node;
  while (at.parent && !/_statement$|_declaration$|^block$|^lambda_expression$/.test(at.parent.type)) {
    at = at.parent;
    if (at.type === 'assignment_expression') return at.childForFieldName('left')?.type === 'identifier';
  }
  return at.parent?.type === 'local_variable_declaration';
}

/** Java: the fixed text of an operand; `undefined` for a value. */
function fixedText(node: SyntaxNode): string | undefined {
  if (node.type !== 'character_literal' && node.type !== 'string_literal') return undefined;
  const text = node.text.replace(/^(?:"""|["'])|(?:"""|["'])$/g, '');
  return /\\[u0-7]/.test(text) ? undefined : text;
}

/**
 * Python: which `..` does a text that matches the pattern allow: none, one that
 * is the whole text (`[\\w.-]+`), or any (`[\\w./]+`)?
 */
function parentsLeft(pattern: string): 'none' | 'last' | 'any' {
  // A class with a `[` in it is not taken apart.
  if (/\[[^[\]]*\[/.test(pattern)) return 'any';
  const classes = pattern.match(/\[(?:[^[\]\\]|\\.)+\]|\\[A-Zs]/g) ?? [];
  const takes = (char: string): boolean => classes.some(c => {
    try { return new RegExp(`^${c}$`).test(char); } catch { return true; }
  });
  if (!takes('.') && !/\\\.[+*{]|\\\.\\\./.test(pattern)) return 'none';
  return takes('/') || takes('\\') || pattern.replace(/\[(?:[^[\]\\]|\\.)+\]/g, '').includes('/') ? 'any' : 'last';
}

/** Python: `''`, `'.'`, `'./'`: a path that goes on is the same without it. */
const NO_PATH = /^(?:\.?\/)*\.?$/;

/** Python: methods of a text or a `Path` whose result starts like the object. */
const KEEPS_START = /^(?:resolve|absolute|expanduser|as_posix|with_suffix|with_name|with_stem|strip|rstrip|replace|lower|upper|casefold|encode)$/;

/** Python: `open(file=n)`, `send_file(path_or_file=n)`, not `download_name=n`. */
const PATH_KEYWORD = /^(?:file|filename|path|path_or_file|src|dst|name|directory)$/;

/** Python: calls that open one file; `..` as the last part of the path is a directory, which they refuse. */
const PY_OPENS_FILE = /^(?:open|send_file|FileResponse|read_text|read_bytes|write_text|write_bytes)$/;
/** Python: `safe_join('/data', n)` gives no path outside of `/data`. */
const SAFE_JOIN = ['werkzeug.utils', 'werkzeug.security', 'flask', 'flask.helpers', 'django.utils._os'].map(m => `${m}.safe_join`);
const LIST_DIR = ['os.listdir'];
const BASE_NAME = ['os.path.basename', 'path.basename'];

/** Python: `''`, `'./'`, `os.getcwd()`, `Path()`: a path after it is one below the working directory. */
function isNoPath(node: SyntaxNode): boolean {
  const inner = unwrap(node);
  const text = literalText(inner);
  if (text !== undefined) return NO_PATH.test(text);
  if (/^os\.(?:path\.)?sep$/.test(inner.text)) return true;
  if (inner.type !== 'call') return false;
  const { name, args } = callParts(inner);
  return /^(?:getcwd|cwd)$/.test(name) ? args.length === 0 : /^(?:Path|PurePath|str|abspath)$/.test(name) && args.every(isNoPath);
}

/** Python: a place that puts something into the name other than by `name = …`, or a function that takes it. */
function setOtherwise(name: string): RegExp {
  return new RegExp(String.raw`\b${name}\s*(?:\.\s*(?:append|extend|insert|add|update)\b|[+|]=|:=)|\b(?:as|global|nonlocal)\s+${name}\b|\b(?:def|lambda|for)\b[^:\n]*\b${name}\b(?!\s*:)`);
}

function unwrap(node: SyntaxNode): SyntaxNode {
  let n = node;
  while (n.type === 'parenthesized_expression' && n.namedChild(0)) n = n.namedChild(0)!;
  return n;
}

/**
 * Python: `'a' + b + f'{c}.d'` as `a`, b, c, `.d`; the same for `'a%s' % b`,
 * `'a{}'.format(b)` and `'/'.join([a, b])`.
 */
function textParts(node: SyntaxNode): (SyntaxNode | string)[] {
  const inner = unwrap(node);
  const left = inner.childForFieldName('left');
  const right = inner.childForFieldName('right');
  const operator = inner.type === 'binary_operator' ? inner.childForFieldName('operator')?.text : undefined;
  if (left && right && operator === '+') return [...textParts(left), ...textParts(right)];
  const text = literalText(inner);
  if (text !== undefined) return [text];
  if (left && right && operator === '%') {
    const given = unwrap(right).type === 'tuple' ? children(unwrap(right)) : [right];
    return filledParts(literalText(left), '%', given) ?? [inner];
  }
  if (inner.type === 'call') {
    const { name, receiver, args } = callParts(inner);
    const fixed = literalText(receiver);
    if (fixed === undefined) return [inner];
    if (name === 'format') return filledParts(fixed, '{', args) ?? [inner];
    const items = name === 'join' && args.length === 1 && /^(?:list|tuple)$/.test(args[0]!.type) ? children(args[0]!) : [];
    if (items.length === 0 || items.some(i => i.type === 'list_splat')) return [inner];
    return items.flatMap((item, i) => (i > 0 ? [fixed, ...textParts(item)] : textParts(item)));
  }
  if (inner.type !== 'string') return [inner];
  return children(inner).filter(c => c.type === 'interpolation' || c.type === 'string_content')
    .flatMap(c => (c.type === 'interpolation' ? (c.namedChild(0) ? textParts(c.namedChild(0)!) : [c]) : [c.text]));
}

function filledParts(template: string | undefined, style: '%' | '{', args: readonly SyntaxNode[]): (SyntaxNode | string)[] | undefined {
  const parts = template === undefined ? undefined : templateParts(template, style);
  if (!parts || args.some(a => /splat/.test(a.type)) || (style === '%' && args.length !== parts.holes.length)) return undefined;
  const given = parts.holes.map(hole => (typeof hole === 'number' ? args.filter(a => a.type !== 'keyword_argument')[hole]
    : args.find(a => a.type === 'keyword_argument' && a.childForFieldName('name')?.text === hole)?.childForFieldName('value')));
  if (given.some(g => !g)) return undefined;
  // `'%s' % n` can be a tuple in `n`, which is no more than one value here.
  return parts.texts.flatMap((text, i) => (given[i] ? [text, ...textParts(given[i]!)] : [text]));
}

/** The name, receiver and arguments of a call. */
function callParts(node: SyntaxNode): { name: string; receiver: SyntaxNode | null; args: SyntaxNode[]; callee: string } {
  const list = node.childForFieldName('arguments');
  // `' '.join(quote(x) for x in xs)` has the generator in the place of the list.
  const args = !list ? [] : list.type === 'generator_expression' ? [list] : children(list).filter(c => !c.type.includes('comment'));
  if (node.type === 'call') {
    const fn = node.childForFieldName('function') ?? node;
    const attribute = fn.type === 'attribute' ? fn.childForFieldName('attribute') : null;
    return {
      name: (attribute ?? fn).text, args, callee: fn.text,
      receiver: attribute ? fn.childForFieldName('object') : null,
    };
  }
  if (node.type === 'object_creation_expression') {
    const type = node.childForFieldName('type') ?? node;
    const name = type.text.split('<')[0]!.split('.').pop() ?? '';
    return { name, receiver: null, args, callee: type.text };
  }
  const name = (node.childForFieldName('name') ?? node).text;
  const receiver = node.childForFieldName('object');
  return { name, receiver, args, callee: receiver ? `${receiver.text}.${name}` : name };
}

/** `break` leaves the switch only. */
function endsWithBreak(node: SyntaxNode): boolean {
  const last = children(node).pop();
  return last?.type === 'break_statement' || (last?.type === 'block' && endsWithBreak(last));
}

/** Java: `FilenameUtils` for `org.apache.commons.io.FilenameUtils`. */
function classOf(receiver: SyntaxNode | null): string {
  const text = squeeze(receiver?.text ?? '');
  const last = text.split('.').pop() ?? '';
  return /^[A-Z]\w*$/.test(last) ? last : text;
}

/** A call without a receiver, or on the object itself. */
const isOwn = (receiver: SyntaxNode | null): boolean => /^(?:this|self)$/.test(receiver?.text ?? 'this');

const copyOf = (st: State): State => ({ names: new Map(st.names), checked: new Set(st.checked), ended: false });

/** Was the value checked in full, or is it only known to be a file, or no `..`? */
function checkOf(root: Root, checked: ReadonlySet<Root>): 'full' | 'mark' | undefined {
  let changed = false;
  let marked = false;
  for (let r: Root | undefined = root; r; r = r.parent) {
    if (checked.has(r)) return 'full';
    marked ||= !changed && r.mark !== undefined && checked.has(r.mark);
    changed ||= !r.placed || r.cut === true;
  }
  return marked ? 'mark' : undefined;
}

const isChecked = (root: Root, checked: ReadonlySet<Root>): boolean => checkOf(root, checked) !== undefined;

function markOf(r: Root): Root {
  return (r.mark ??= { id: -r.id, at: r.at, line: r.line, name: r.name, source: r.source, marks: r });
}

/** Puts `root` among the checked values, as far as it was checked. */
function vouch(root: Root, checkedAs: 'full' | 'mark' | undefined, checked: Set<Root>): void {
  if (checkedAs !== undefined) checked.add(checkedAs === 'full' ? root : markOf(root));
}

/** The state after two ways through the code; a way that left the block does not count. */
function join(a: State, b: State): State {
  if (a.ended !== b.ended) return a.ended ? b : a;
  const held = (st: State): Set<Root> => {
    const roots = new Set([...st.names.values()].flatMap(v => [...v]));
    // `n = n.replace('..', '')`: the check on the other way does not cover the old `n` here.
    for (const r of roots) if (r.step && r.parent && !st.checked.has(r)) roots.add(r.parent);
    return roots;
  };
  const sides = [a, b].map(st => ({ st, holds: held(st) }));
  const names = new Map(a.names);
  for (const [name, roots] of b.names) names.set(name, union(names.get(name) ?? NONE, roots));
  // A side that did not assign the name knows its value only.
  const startIn = (st: State, name: string): Roots => st.names.get(name) ?? st.names.get(name.slice(1)) ?? NONE;
  for (const name of names.keys()) if (name.startsWith('^')) names.set(name, union(startIn(a, name), startIn(b, name)));
  const edgeIn = (st: State, name: string): Roots => st.names.get(name) ?? new Set([UNKNOWN_EDGE]);
  for (const name of names.keys()) if (/^(?:first|last) /.test(name)) names.set(name, union(edgeIn(a, name), edgeIn(b, name)));
  // A value that one of the ways does not hold needs no check there.
  const checked = new Set<Root>();
  const known = [...a.checked, ...b.checked].map(r => r.marks ?? r);
  for (const r of new Set([...known, ...sides[0]!.holds, ...sides[1]!.holds])) {
    if (r.fact === 'by origin') { checked.add(r); continue; }
    if (r.about && !sides.every(({ st, holds }) => st.checked.has(r) || !holds.has(r.about!))) continue;
    const as = sides.map(({ st, holds }) => checkOf(r, st.checked) ?? (holds.has(r) ? 'open' : 'absent'));
    if (as.includes('open')) continue;
    vouch(r, as.includes('mark') ? 'mark' : as.includes('full') ? 'full' : undefined, checked);
  }
  return { names, checked, ended: a.ended };
}

function union(...sets: Roots[]): Roots {
  const filled = sets.filter(s => s.size > 0);
  return filled.length <= 1 ? filled[0] ?? NONE : new Set(filled.flatMap(s => [...s]));
}

class ValueWalk {
  readonly calls = new Map<number, CallRecord>();
  private readonly memo = new Map<string, Root>();
  private readonly sourcesByLine = new Map<number, TaintSource[]>();
  /** Conversions and escapes seen so far: their result is not the request value. */
  private neutral = 0;
  /** What the calls in the file pass to its functions, by function and position. */
  private passed = new Map<string, { roots: Set<Root>; unchecked: Set<Root>; marked: Set<Root>; changed: Set<Root> }>();
  private nextPassed: ValueWalk['passed'] = new Map();
  /** What the functions of the file say about their parameters, by function and position. */
  private verdicts = new Map<string, Verdict>();
  private nextVerdicts: ValueWalk['verdicts'] = new Map();
  /** The loops around the statement. */
  private loops = 0;
  /** The returns of the function that the walk is in. */
  private returns: { st: State; value: SyntaxNode | null }[] = [];
  /** Java: the declared types of the names seen so far. */
  private readonly types = new Map<string, string>();
  /** `SAFE = re.compile(r'…')`, `Pattern SAFE = Pattern.compile("…")` */
  private readonly patterns = new Map<string, string | undefined>();
  /** Java: the types that the file declares, and whether they are enums. */
  private declared: Map<string, boolean> | undefined;
  /** The calls on a receiver that holds a value from outside. */
  private readonly onHeld = new Set<number>();
  /** Python: values whose check lets `..` through, but no separator. */
  readonly mayBeParent = new Set<Root>();
  /** Python: values whose check looked for `..` only. */
  private readonly mayBeAbsolute = new Set<Root>();
  /** Python: values that a path goes on after, `os.path.join(BASE, n, 'x')`, so that `..` for them is one in the middle. */
  readonly inTheMiddle = new Set<Root>();
  /** Python: the lines of the file. */
  private fileLines: string[] | undefined;
  /** Python: names that are only ever set to a list of files, or to the last part of a path. */
  private readonly setTo = new Map<string, boolean>();
  /** Python: the assignments of the file by the names in what they set. */
  private assignments: Map<string, SyntaxNode[]> | undefined;
  /** Python: the smallest change that undoes the check of a value, when it is less than any. */
  private readonly undoneBy = new Map<Root, TextChange>();
  private readonly facts = new Map<string, Root>();
  /** Python: the texts that names start or end with, as the state holds them. */
  private readonly edges = new Map<string | undefined, Root>([[undefined, UNKNOWN_EDGE]]);
  /** Python: what the functions of the file do to an argument, by function and position. */
  private returned = new Map<string, Returned>();
  private nextReturned: ValueWalk['returned'] = new Map();
  private readonly afters = new Map<Root, Root>();
  /** Python: `startOf` reads an expression again: the calls in it are recorded, and their values are in `results`. */
  private readsStart = false;
  private readonly results = new Map<number, Roots>();
  /** Python: the test is one of every character of a text (`all(… for c in m)`). */
  private perCharacter = false;
  /** The function that the walk is in. */
  private inside = 0;
  /** The fields as the functions of the file leave them. */
  private fields: State = { names: new Map(), checked: new Set(), ended: false };
  private nextFields: State | undefined;
  private readonly python: boolean;
  /** Python, and the sink opens a file. */
  private readonly pathText: boolean;

  constructor(
    private readonly root: SyntaxNode,
    language: string,
    private readonly sinkType: SinkType,
    sources: readonly TaintSource[],
    private readonly sanitizers: readonly TaintSanitizer[],
    private readonly isAllowList: (pattern: string) => boolean,
  ) {
    this.python = language === 'python';
    this.pathText = this.python && sinkType === 'path_traversal';
    for (const s of sources) {
      const list = this.sourcesByLine.get(s.line);
      if (list) list.push(s); else this.sourcesByLine.set(s.line, [s]);
    }
  }

  run(): this {
    // The first round finds what the functions pass to each other; the later
    // rounds use it.
    for (let round = 0; round < 3; round++) {
      this.calls.clear();
      this.nextFields = undefined;
      this.nextPassed = new Map();
      this.nextVerdicts = new Map();
      this.nextReturned = new Map();
      this.body(this.root, copyOf(this.fields));
      if (this.nextFields) this.fields = this.nextFields;
      this.passed = this.nextPassed;
      this.verdicts = this.nextVerdicts;
      this.returned = this.nextReturned;
    }
    return this;
  }

  // --- statements ---------------------------------------------------------

  /** Runs the statements of a block, a class body or a module; functions last. */
  private body(node: SyntaxNode, st: State): State {
    const later: SyntaxNode[] = [];
    let state = st;
    const outer = node.type !== 'block';
    for (const child of children(node)) {
      if (outer && (FUNCTIONS.has(child.type) || TYPES.has(child.type) || child.type === 'decorated_definition')) {
        later.push(child);
        continue;
      }
      state = this.statement(child, state);
      if (state.ended) break;
    }
    for (const child of later) this.statement(child, copyOf(state));
    return state;
  }

  private statement(node: SyntaxNode, st: State): State {
    if (FUNCTIONS.has(node.type)) { this.func(node, copyOf(st)); return st; }
    if (TYPES.has(node.type)) {
      const body = node.childForFieldName('body');
      if (body) this.body(body, copyOf(st));
      return st;
    }
    if (LEAVING.has(node.type)) {
      for (const c of children(node)) for (const r of this.value(c, st)) this.spread(r, st);
      if (node.type === 'return_statement') this.returns.push({ st: copyOf(st), value: node.namedChild(0) });
      st.ended = true;
      return st;
    }
    switch (node.type) {
      case 'decorated_definition': {
        const inner = node.childForFieldName('definition');
        return inner ? this.statement(inner, st) : st;
      }
      case 'block':
      case 'enum_body_declarations':
        return this.body(node, st);
      case 'if_statement':
        return this.branches(node, st);
      case 'while_statement': {
        const cond = node.childForFieldName('condition');
        return this.loop(node, st, s => {
          if (!cond) return s;
          this.value(cond, s);
          return this.assume(cond, true, s);
        });
      }
      case 'do_statement':
        return this.loop(node, st, s => s);
      case 'for_statement':
      case 'enhanced_for_statement': {
        const left = node.childForFieldName('left') ?? node.childForFieldName('name');
        const right = node.childForFieldName('right') ?? node.childForFieldName('value');
        if (left) this.declare(left.text, node.childForFieldName('type'));
        if (left && right) return this.loop(node, st, s => {
          this.assign(left, right, s);
          if (this.pathText && left.type === 'identifier') {
            // `for d in ('.', 'a')`
            const items = /^(?:list|tuple)$/.test(right.type) ? children(right).map(c => this.edgesAround(c, s)) : [];
            if (items.length > 0) this.keepEdges(left.text, { first: items.flatMap(e => e.first), last: items.flatMap(e => e.last) }, s);
            else for (const side of ['first', 'last']) s.names.delete(`${side} ${left.text}`);
          }
          return s;
        });
        for (const init of node.childrenForFieldName('init')) if (init) this.statement(init, st);
        const cond = node.childForFieldName('condition');
        return this.loop(node, st, s => {
          if (!cond) return s;
          this.value(cond, s);
          return this.assume(cond, true, s);
        });
      }
      case 'try_statement':
      case 'try_with_resources_statement':
        return this.tryStatement(node, st);
      case 'with_statement': {
        for (const c of children(node)) if (c.type === 'with_clause') this.value(c, st);
        const body = node.childForFieldName('body');
        return body ? this.body(body, st) : st;
      }
      case 'synchronized_statement':
      case 'labeled_statement': {
        let state = st;
        for (const c of children(node)) state = this.statement(c, state);
        return state;
      }
      case 'switch_expression':
      case 'switch_statement':
      case 'match_statement':
        return this.cases(node, st);
      case 'expression_statement': {
        const inner = node.namedChild(0);
        if (inner?.type === 'switch_expression') return this.cases(inner, st);
        for (const c of children(node)) this.value(c, st);
        const call = inner && unwrap(inner);
        if (call && CALLS.has(call.type) && EXITING.has(callParts(call).name)) st.ended = true;
        return st;
      }
      default:
        this.value(node, st);
        return st;
    }
  }

  private branches(node: SyntaxNode, st: State): State {
    const cond = node.childForFieldName('condition');
    if (!cond) return st;
    this.value(cond, st);
    const body = node.childForFieldName('consequence');
    const yes = this.assume(cond, true, copyOf(st));
    const taken = body ? this.statement(body, yes) : yes;
    let no = this.assume(cond, false, copyOf(st), taken.ended);
    let result = taken;
    for (const alt of node.childrenForFieldName('alternative')) {
      if (!alt) continue;
      if (alt.type === 'elif_clause') {
        const altCond = alt.childForFieldName('condition');
        const altBody = alt.childForFieldName('consequence');
        if (!altCond || !altBody) continue;
        this.value(altCond, no);
        const done = this.statement(altBody, this.assume(altCond, true, copyOf(no)));
        no = this.assume(altCond, false, no, done.ended);
        result = join(result, done);
      } else {
        no = this.statement(alt.type === 'else_clause' ? alt.childForFieldName('body') ?? alt : alt, no);
      }
    }
    return join(result, no);
  }

  private loop(node: SyntaxNode, st: State, enter: (s: State) => State): State {
    const body = node.childForFieldName('body');
    if (!body) return st;
    // `for v in (n, m):` runs for each of them.
    const over = node.childForFieldName('right') ?? node.childForFieldName('value');
    const runs = over !== null && !/\bbreak\b/.test(body.text) && (/^(?:tuple|list)$/.test(over.type) ? over.namedChildCount > 0
      : over.type === 'method_invocation' && /^(?:List\.of|Arrays\.asList|Set\.of)$/.test(callParts(over).callee) && callParts(over).args.length > 1);
    let state = st;
    // Twice, so that the end of the body is seen by its start.
    const rounds = this.loops < 3 ? 2 : 1;
    this.loops++;
    for (let round = 0; round < rounds; round++) {
      const inside = this.statement(body, enter(copyOf(state)));
      for (const u of node.childrenForFieldName('update')) if (u) this.value(u, inside);
      inside.ended = false;
      state = runs && round === rounds - 1 ? inside : join(state, inside);
    }
    this.loops--;
    return state;
  }

  private tryStatement(node: SyntaxNode, st: State): State {
    const resources = node.childForFieldName('resources');
    if (resources) this.value(resources, st);
    const body = node.childForFieldName('body');
    const main = body ? this.statement(body, copyOf(st)) : st;
    // A handler starts with what the block had done when it was left; a `throw`
    // in the block can be a guard that did not leave the function.
    const thrown = body && /\b(?:throw|raise)\b/.test(body.text) ? join(copyOf(st), copyOf(main)) : main;
    let result = main;
    let last: SyntaxNode | null = null;
    for (const c of children(node)) {
      if (c.type === 'finally_clause') last = c;
      if (c.type === 'else_clause') result = this.statement(c.childForFieldName('body') ?? c, result);
      if (c.type !== 'catch_clause' && c.type !== 'except_clause' && c.type !== 'except_group_clause') continue;
      const handler = children(c).find(x => x.type === 'block');
      if (handler) result = join(result, this.statement(handler, copyOf(thrown)));
    }
    const block = last && children(last).find(x => x.type === 'block');
    if (!block) return result;
    const ended = result.ended;
    const after = this.statement(block, { ...result, ended: false });
    after.ended ||= ended;
    return after;
  }

  private cases(node: SyntaxNode, st: State): State {
    const subject = node.childForFieldName('condition') ?? node.childForFieldName('subject');
    if (subject) this.value(subject, st);
    let result: State | undefined;
    let hasDefault = false;
    // `case "..":` without a `break` goes on into the next arm.
    let fallsIn = false;
    for (const group of this.groups(node)) {
      const { labels, arm: start } = this.caseStart(group, fallsIn ? null : subject, st);
      hasDefault ||= labels.length === 0;
      let arm = start;
      for (const c of children(group)) {
        if (c.type === 'switch_label' || c.type === 'case_pattern') continue;
        arm = this.statement(c, arm);
        if (arm.ended) break;
      }
      fallsIn = !arm.ended && group.type === 'switch_block_statement_group' && (fallsIn || labels.some(l => children(l).some(isParent)));
      if (arm.ended && endsWithBreak(group)) arm.ended = false;
      result = result ? join(result, arm) : arm;
    }
    return result && hasDefault ? result : result ? join(copyOf(st), result) : st;
  }

  private groups(node: SyntaxNode): SyntaxNode[] {
    const body = node.childForFieldName('body');
    return body ? children(body).filter(c => !c.type.includes('comment')) : [];
  }

  /** The labels of a `case` (none for the default) and the state it starts with: `case "a":` checks the subject. */
  private caseStart(group: SyntaxNode, subject: SyntaxNode | null, st: State): { labels: SyntaxNode[]; arm: State } {
    const heads = children(group).filter(c => c.type === 'switch_label' || c.type === 'case_pattern');
    const labels = heads.flatMap(h => children(h)).flatMap(l => (l.type === 'union_pattern' ? children(l) : [l]));
    const arm = copyOf(st);
    const isDefault = heads.some(h => h.text === '_' || h.text.startsWith('default'));
    if (subject && !isDefault && labels.length > 0 && labels.every(l => isLiteral(l) && !isParent(l))) {
      for (const r of this.listed(this.tester(subject, arm))) arm.checked.add(r);
    }
    if (subject && isDefault && this.sinkType === 'path_traversal' && this.groups(group.parent!.parent!).some(g => g.id !== group.id && children(g).some(c => c.type === 'switch_label' && children(c).some(isParent)))) {
      for (const r of [...this.tester(subject, arm)].filter(x => x.bare).map(markOf)) arm.checked.add(r);
    }
    return { labels: isDefault ? [] : heads, arm };
  }

  /** `switch (m) { case "a" -> "x"; default -> "y"; }` gives one of its results, not `m`. */
  private switchValue(node: SyntaxNode, st: State): Roots {
    const subject = node.childForFieldName('condition');
    if (subject) this.value(subject, st);
    return union(...this.groups(node).map(group => {
      const { arm } = this.caseStart(group, subject, st);
      const results: Roots[] = [];
      for (const c of children(group)) {
        if (c.type === 'switch_label') continue;
        const yields = c.type === 'block' ? c.descendantsOfType('yield_statement') : [];
        if (c.type === 'expression_statement' && c.namedChild(0)) results.push(this.value(c.namedChild(0)!, arm));
        else if (c.type === 'yield_statement') results.push(this.all(children(c), arm));
        else this.statement(c, arm);
        for (const y of yields) if (y) results.push(this.all(children(y), arm));
      }
      return this.carryOut(group, union(...results), arm, st);
    }));
  }

  private func(node: SyntaxNode, st: State): void {
    const name = node.childForFieldName('name')?.text ?? '';
    const params = this.parameters(node.childForFieldName('parameters'), st, name, node);
    const body = node.childForFieldName('body');
    if (!body) return;
    const outside = this.returns;
    const owner = this.inside;
    this.returns = [];
    this.inside = node.id;
    const end = this.body(body, st);
    this.inside = owner;
    if (!end.ended) this.returns.push({ st: copyOf(end), value: null });
    params.forEach((param, i) => this.verdict(`${name}:${i}`, param));
    if (this.pathText) params.forEach((param, i) => this.returnsParameter(`${name}:${i}`, param));
    this.returns = outside;
    end.ended = false;
    // Only what the fields hold goes on to the other functions.
    const own: State = { names: new Map(), checked: new Set(), ended: false };
    for (const [key, roots] of end.names) {
      if (!/^(?:(?:first|last) )?this\./.test(key)) continue;
      own.names.set(key, roots);
      for (const r of roots) vouch(r, checkOf(r, end.checked), own.checked);
    }
    this.nextFields = this.nextFields ? join(this.nextFields, own) : own;
  }

  /** Records whether a function rejects its parameter, or tells the caller to. */
  private verdict(key: string, param: Root): void {
    const all = (test: (value: SyntaxNode, st: State) => boolean): boolean => this.returns.length > 0
      && this.returns.every(({ st, value }) => checkOf(param, st.checked) === 'full' || (value !== null && test(value, st)));
    const answers = (holds: boolean) => (value: SyntaxNode, st: State): boolean =>
      value.text.toLowerCase() === String(!holds) || this.holdsWhen(value, holds, st).has(param);
    const own: Verdict = [all(() => false), all(answers(true)), all(answers(false))];
    // Two functions of one name: only what both say.
    const other = this.nextVerdicts.get(key);
    this.nextVerdicts.set(key, other ? [own[0] && other[0], own[1] && other[1], own[2] && other[2]] : own);
  }

  /** Python: records what the function returns of its parameter. */
  private returnsParameter(key: string, param: Root): void {
    let known = this.nextReturned.get(key) ?? { change: SAME, starts: false };
    const comesFrom = (root: Root): boolean => {
      for (let r: Root | undefined = root; r; r = r.parent) if (r === param) return true;
      return false;
    };
    for (const { st, value } of this.returns) {
      if (!value) continue;
      for (const r of this.quietly(value, st)) {
        if (comesFrom(r) && !this.knows('listed', r, st)) known = { ...known, change: Math.max(known.change, this.changeOf(r, st)) as TextChange };
      }
      known = { ...known, starts: known.starts || [...this.startAgain(value, st)].some(r => !r.after && comesFrom(r)) };
    }
    this.nextReturned.set(key, known);
  }

  /** The values that a call to a function of this file checks. */
  private checkedBy(node: SyntaxNode, st: State, which: 0 | 1 | 2): Roots {
    const { name, receiver, args } = callParts(node);
    if (!isOwn(receiver)) return NONE;
    return union(...args.map((a, i) => this.verdicts.get(`${name}:${i}`)?.[which] ? this.value(a, st) : NONE));
  }

  private parameters(list: SyntaxNode | null, st: State, fn: string, owner: SyntaxNode): Root[] {
    const params: Root[] = [];
    let position = 0;
    for (const p of list ? children(list) : []) {
      const id = p.type === 'identifier' ? p
        : p.childForFieldName('name') ?? children(p).find(c => c.type === 'identifier') ?? null;
      if (!id) continue;
      if (this.python && position === 0 && /^(?:self|cls)$/.test(id.text)) continue;
      const param = this.rootAt(id, 'param', { line: lineOf(id), name: id.text });
      params.push(param);
      const type = p.childForFieldName('type');
      this.declare(id.text, type);
      if (type && (NUMERIC_TYPE.test(type.text) || this.isConverted(p, type.text))) {
        st.names.set(id.text, NONE);
        position++;
        continue;
      }
      const roots = new Set<Root>([param]);
      for (const source of this.sourcesByLine.get(lineOf(id)) ?? []) {
        if (!this.isParameterSource(source, id.text, owner)) continue;
        roots.add(this.rootAt(id, 'source', { line: source.line, name: id.text, source }));
      }
      const given = this.passed.get(`${fn}:${position}`);
      for (const r of given?.roots ?? []) {
        roots.add(r);
        if (given!.unchecked.has(r)) continue;
        vouch(r, given!.marked.has(r) ? 'mark' : 'full', st.checked);
        if (given!.changed.has(r)) st.checked.add(this.factAbout('by origin', r));
      }
      // The parameter itself is checked when each call passes a checked value.
      if (given && given.roots.size > 0) {
        const marked = given.unchecked.size === 0 && given.marked.size > 0;
        for (const r of roots) {
          if (given.roots.has(r)) continue;
          Object.assign(r, { segment: marked, bare: marked });
          if (given.unchecked.size === 0) vouch(r, marked ? 'mark' : 'full', st.checked);
        }
      }
      st.names.set(id.text, roots);
      position++;
    }
    return params;
  }

  /** Java: `@RequestParam ReportKind kind`: the framework converts the text, for example to an enum. */
  private isConverted(param: SyntaxNode, type: string): boolean {
    return !this.python && /@(?:RequestParam|PathVariable|RequestHeader|CookieValue)\b/.test(param.text)
      && /^[A-Z]\w*$/.test(type) && !/String$|^(?:Object|CharSequence|Map|Part|FilePart|Resource)$|File$|Map$/.test(type);
  }

  /** Does the request fill this parameter (`@RequestParam`, FastAPI, a Flask path)? */
  private isParameterSource(source: TaintSource, name: string, owner: SyntaxNode): boolean {
    if (source.type !== 'interprocedural_param') {
      return source.variable === name || source.location.includes(` ${name} in `) || source.location.includes(`'${name}' in `);
    }
    if (!this.python || owner.parent?.type !== 'decorated_definition') return false;
    return source.location.includes(` ${name} in `)
      && children(owner.parent).some(d => d.type === 'decorator' && new RegExp(`<(?:string:|path:)?${name}>`).test(d.text));
  }

  // --- values -------------------------------------------------------------

  private declare(name: string, type: SyntaxNode | null | undefined): void {
    if (!this.python && type) this.types.set(name, type.text.split('<')[0]!.split('.').pop()!);
  }

  /** Java: the type of an expression, as far as the text of the file tells. */
  private typeOf(node: SyntaxNode | null): string {
    const n = node && unwrap(node);
    if (!n) return '';
    if (n.type === 'identifier') return this.types.get(n.text) ?? '';
    if (n.type === 'object_creation_expression') return callParts(n).name;
    if (n.type === 'cast_expression') return n.childForFieldName('type')?.text ?? '';
    if (n.type !== 'method_invocation') return '';
    const { name, receiver } = callParts(n);
    if (/^(?:toPath|resolve|normalize|toAbsolutePath|toRealPath)$/.test(name) || /^Paths?$/.test(receiver?.text ?? '')) return 'Path';
    if (/^(?:toFile|getAbsoluteFile|getCanonicalFile)$/.test(name)) return 'File';
    return /^get(?:Part|File|MultipartFile)$/.test(name) ? 'Part' : '';
  }

  private rootAt(node: SyntaxNode, kind: string, make: Omit<Root, 'id' | 'at'>): Root {
    const key = `${node.id}:${kind}`;
    let root = this.memo.get(key);
    if (!root) this.memo.set(key, root = { ...make, id: this.memo.size, at: node.id });
    return root;
  }

  /** A new value computed from `roots`; `keepsCheck` when a check of them covers it. */
  private derive(node: SyntaxNode, roots: Roots, keepsCheck: boolean, st?: State): Roots {
    if (roots.size === 0) return NONE;
    const out = new Set<Root>();
    const read = st && SAME_READ.test(node.text) ? `${this.inside}:${squeeze(node.text)}` : undefined;
    for (const parent of roots) {
      // In a loop the value can already be the result of this call.
      if (parent.at === node.id) { out.add(parent); continue; }
      const { id, line, name, source } = parent;
      const root = this.rootAt(node, `${keepsCheck ? 'of' : 'new'}:${id}`, { line, name, source, read, ...(keepsCheck && { parent }) });
      if (st) this.readAgain(root, st);
      out.add(root);
    }
    return out;
  }

  /** `req.getParameter("n")` once more, below the check of the first one. */
  private readAgain(root: Root, st: State): void {
    if (root.read !== undefined && [...st.checked].some(r => r.read === root.read)) st.checked.add(root);
  }

  /** The key of a name or an own field in the state. */
  private keyOf(node: SyntaxNode, st: State): string | undefined {
    if (node.type === 'identifier') {
      return st.names.has(node.text) || !st.names.has(`this.${node.text}`) ? node.text : `this.${node.text}`;
    }
    if (node.type !== 'field_access' && node.type !== 'attribute') return undefined;
    const field = /^(?:this|self)\.([A-Za-z_]\w*)$/.exec(node.text);
    return field ? `this.${field[1]}` : undefined;
  }

  private all(nodes: readonly SyntaxNode[], st: State): Roots {
    return union(...nodes.map(n => this.value(n, st)));
  }

  /** The request values that the text of an expression can carry. */
  private value(node: SyntaxNode, st: State): Roots {
    const key = this.keyOf(node, st);
    if (key !== undefined && st.names.has(key)) return st.names.get(key)!;
    if (isLiteral(node) || node.type.includes('comment')) return NONE;
    if (CALLS.has(node.type)) {
      const roots = this.call(node, st);
      if ([...roots].some(r => r.placed)) return roots;
      return this.isHarmless(node) || this.isLastPart(node) ? roots : this.sourceAt(node, roots, st);
    }
    switch (node.type) {
      case 'identifier':
        return NONE;
      case 'assignment':
      case 'assignment_expression':
      case 'augmented_assignment':
      case 'named_expression': {
        const left = node.childForFieldName('left') ?? node.childForFieldName('name');
        const right = node.childForFieldName('right') ?? node.childForFieldName('value');
        if (!left || !right) return NONE;
        const operator = node.childForFieldName('operator')?.text ?? '=';
        return this.assign(left, right, st, operator !== '=' && operator !== ':=');
      }
      case 'variable_declarator':
      case 'resource': {
        const name = node.childForFieldName('name');
        const init = node.childForFieldName('value');
        const type = node.childForFieldName('type') ?? node.parent?.childForFieldName('type');
        if (!name) return init ? this.value(init, st) : NONE;
        this.declare(name.text, type);
        if (init) this.assign(name, init, st);
        if (!init || (type && NUMERIC_TYPE.test(type.text))) st.names.set(name.text, NONE);
        return NONE;
      }
      case 'as_pattern': {
        const target = children(node).find(c => c.type === 'as_pattern_target')?.namedChild(0);
        const from = node.namedChild(0);
        return target && from ? this.assign(target, from, st) : NONE;
      }
      case 'conditional_expression':
      case 'ternary_expression':
        return this.choice(node, st);
      case 'switch_expression':
        return this.switchValue(node, st);
      case 'comparison_operator':
      case 'not_operator':
      case 'instanceof_expression':
        this.all(children(node), st);
        return NONE;
      case 'binary_expression': {
        if (!this.python && node.childForFieldName('operator')?.text === '+') {
          const parts = operands(node);
          return this.joined(node, parts.map(p => this.value(p, st)), parts.map(fixedText), st);
        }
        const roots = this.all(children(node), st);
        return this.python && node.childForFieldName('operator')?.text === '+' ? roots : NONE;
      }
      case 'binary_operator':
      case 'string':
        return this.pathText ? this.composed(node, st) : this.all(children(node), st);
      case 'subscript':
      case 'array_access': {
        const [object, ...index] = children(node);
        this.all(index, st);
        // `type.split("/")[1]` has no separator either.
        if (object?.type === 'method_invocation' && this.sinkType === 'path_traversal'
          && callParts(object).name === 'split' && literalText(callParts(object).args[0]) === '/') {
          this.neutral++;
          return this.lastPart(node, this.value(object, st), st, false);
        }
        // `os.path.splitext(n)[1]` has no separator, and one dot at most.
        if (object && this.isSplitExtension(object) && index[0]?.text === '1') {
          this.neutral++;
          return this.harmless(this.value(object, st), st);
        }
        if (object && this.pathText) {
          return this.sourceAt(node, this.changed(node, this.value(object, st), subscriptStep(node.childrenForFieldName('subscript').map(n => n?.text ?? '').join()), st), st);
        }
        return this.sourceAt(node, object ? this.derive(node, this.value(object, st), true, st) : NONE, st);
      }
      case 'attribute':
      case 'field_access': {
        const object = node.childForFieldName('object');
        if (object && this.pathText && node.childForFieldName('attribute')?.text === 'suffix') {
          this.neutral++;
          return this.harmless(this.value(object, st), st);
        }
        return this.sourceAt(node, object ? this.derive(node, this.value(object, st), true, st) : NONE, st);
      }
      case 'keyword_argument': {
        const inner = node.childForFieldName('value');
        return inner ? this.value(inner, st) : NONE;
      }
      case 'cast_expression': {
        const roots = this.all(children(node), st);
        return NUMERIC_TYPE.test(node.childForFieldName('type')?.text ?? '') ? NONE : roots;
      }
      case 'lambda':
      case 'lambda_expression': {
        const inner = copyOf(st);
        const params = node.childForFieldName('parameters');
        if (params?.type === 'identifier') inner.names.set(params.text, NONE);
        else this.parameters(params, inner, '', node);
        const body = node.childForFieldName('body');
        const outside = this.returns;
        this.returns = [];
        if (body) this.statement(body, inner);
        this.returns = outside;
        return NONE;
      }
      case 'array_initializer': {
        const roots = this.all(children(node), st);
        for (const r of roots) this.spread(r, st);
        return roots;
      }
      case 'class_body':
        this.body(node, copyOf(st));
        return NONE;
      case 'list_comprehension':
      case 'generator_expression':
      case 'set_comprehension':
      case 'dictionary_comprehension': {
        const inner = copyOf(st);
        let state = inner;
        for (const clause of children(node)) {
          if (clause.type === 'for_in_clause') {
            const left = clause.childForFieldName('left');
            const right = clause.childForFieldName('right');
            if (left && right) this.assign(left, right, state);
          } else if (clause.type === 'if_clause') {
            const cond = clause.namedChild(0);
            if (cond) state = this.assume(cond, true, state);
          }
        }
        const body = node.childForFieldName('body');
        const roots = body ? this.value(body, state) : NONE;
        return this.carryOut(node, roots, state, st);
      }
      default:
        return this.all(children(node), st);
    }
  }

  /** `c ? a : b` / `a if c else b`: an arm that runs only after a check gives a checked value. */
  private choice(node: SyntaxNode, st: State): Roots {
    const parts = children(node);
    const [cond, yes, no] = this.python ? [parts[1], parts[0], parts[2]] : [parts[0], parts[1], parts[2]];
    if (!cond || !yes || !no) return this.all(parts, st);
    this.value(cond, st);
    const arms: [SyntaxNode, boolean][] = [[yes, true], [no, false]];
    return union(...arms.map(([arm, holds]) => {
      const state = this.assume(cond, holds, copyOf(st));
      return this.carryOut(arm, this.value(arm, state), state, st);
    }));
  }

  /** The values as seen outside of `inner`: what was checked only in there becomes an own, checked value. */
  private carryOut(node: SyntaxNode, roots: Roots, inner: State, st: State): Roots {
    const out = new Set<Root>();
    for (const r of roots) {
      if (!isChecked(r, inner.checked) || isChecked(r, st.checked)) { out.add(r); continue; }
      if (!this.pathText) { out.add(this.checkedCopy(node, r, inner, st)); continue; }
      for (const own of this.derive(node, new Set([r]), true)) {
        st.checked.add(own);
        this.passOn(r, inner, own, st);
        out.add(own);
      }
    }
    return out;
  }

  /** A checked value under a new identity, which is checked in `st` as far as `r` is in `from`. */
  private checkedCopy(node: SyntaxNode, r: Root, from: State, st: State): Root {
    const as = checkOf(r, from.checked);
    const own = this.rootAt(node, `own:${r.id}`, { line: r.line, name: r.name, source: r.source, ...(st === from && { parent: r }) });
    if (as === 'mark') Object.assign(own, { segment: r.segment, bare: r.bare, placed: r.placed, meantAsName: r.meantAsName });
    vouch(own, as, st.checked);
    return own;
  }

  private call(node: SyntaxNode, st: State): Roots {
    if (!this.pathText) return this.callValue(node, st);
    const known = this.readsStart ? this.results.get(node.id) : undefined;
    if (known) return known;
    const roots = this.callValue(node, st);
    this.results.set(node.id, roots);
    return roots;
  }

  private callValue(node: SyntaxNode, st: State): Roots {
    const { name, receiver, args } = callParts(node);
    const from = receiver ? this.value(receiver, st) : NONE;
    const given = args.map(a => this.value(a, st));
    if (from.size > 0) this.onHeld.add(node.id);
    for (const c of children(node)) if (c.type === 'class_body') this.value(c, st);
    const placed = this.place(node, st, from, given);
    this.record(node, name, args, given, from, st, placed?.settled);
    if (this.isHarmless(node) || this.isEscape(name, node)) {
      this.neutral++;
      return this.harmless(union(from, ...given), st);
    }
    if (this.isLastPart(node)) {
      this.neutral++;
      const parts = this.lastPart(node, union(from, ...given), st, !SLASH_ONLY.has(`${classOf(receiver)}.${name}`));
      // `new File(m)` in `new File(m).getName()` is settled as long as nothing does harm with the name.
      const inner = receiver ? this.calls.get(receiver.id) : undefined;
      for (const part of inner ? parts : []) {
        for (let r = part.parent; r; r = r.parent) if (inner!.settled.has(r)) inner!.settled.set(r, part);
      }
      return parts;
    }
    for (const r of this.checkedBy(node, st, 0)) st.checked.add(r);
    if (placed?.path) return placed.path;

    let carried = given;
    let confined = NONE;
    if (this.isSafeJoin(node)) {
      confined = this.confined(node, union(...given.slice(1)), st);
      carried = given.slice(0, 1);
    }
    if (from.size === 0 && this.isLookup(name, receiver, given)) {
      // `flags.get(m, '-l')`, `repo.findById(m)`: what is stored there, or the default.
      this.neutral++;
      carried = /^get(?:OrDefault|Property)?$/.test(name) && !SESSION.test(receiver?.text ?? '')
        ? given.filter((_, i) => i > 0 && (args[i]!.type !== 'keyword_argument' || args[i]!.childForFieldName('name')?.text === 'default'))
        : [];
    } else if (node.type === 'object_creation_expression' && WRAPPER_TYPE.test(name)) carried = given.slice(0, 1);
    // `String.format("%s_%s.pdf", n, k)`, `"%s_%s.pdf".formatted(n, k)`
    const format = name === 'format' ? args[0] : name === 'formatted' ? receiver : null;
    const texts = !this.python && format ? fixedText(format)?.split(PLACEHOLDER) : undefined;
    const filled = given.slice(name === 'format' ? 1 : 0);
    if (texts?.length === filled.length + 1 && !texts.some(t => t.includes('%'))) {
      const sides = texts.flatMap((t, i) => (i < filled.length ? [t, undefined] : [t]));
      return this.joined(node, sides.map((_, i) => filled[(i - 1) / 2] ?? NONE), sides, st);
    }
    // `w.concat(".")`, `String.join("/", dir, w)`: the same as with `+`.
    const pieces = this.python ? undefined : name === 'concat' && receiver ? [receiver, ...args]
      : name === 'join' && classOf(receiver) === 'String' ? args.slice(1).flatMap((a, i) => (i > 0 ? [args[0]!, a] : [a])) : undefined;
    if (pieces) return this.joined(node, pieces.map(p => (p === receiver ? from : given[args.indexOf(p)]!)), pieces.map(fixedText), st);
    const passed = union(...carried);
    if (receiver && !this.python && TEXT_BUILDER.test(this.typeOf(receiver)) && !UNCHANGED.test(name) && !LOOKS_AT_PATH.has(name)) {
      const key = this.keyOf(receiver, st);
      if (key !== undefined && st.names.has(key)) st.names.set(key, this.cutOff(node, st.names.get(key)!, st));
    }
    if (receiver && STORING.has(name) && passed.size > 0) {
      let target = receiver;
      while (target.type === 'method_invocation' && target.childForFieldName('object')) target = target.childForFieldName('object')!;
      const key = this.keyOf(target, st);
      if (key !== undefined) st.names.set(key, union(st.names.get(key) ?? NONE, passed));
    }
    if (this.pathText && !DECODING.test(name) && receiver?.text !== 'unicodedata') return union(confined, this.textResult(node, from, args, given, carried, st));
    const roots = union(from, passed);
    if (DECODING.test(name) || /^(?:Normalizer|unicodedata)$/.test(receiver?.text ?? '')) return this.derive(node, roots, false);
    if (!this.python && CANONICAL.test(name)) {
      const canonical = this.derive(node, roots, true);
      for (const r of canonical) r.canonical = true;
      return canonical;
    }
    if (!SAME_TEXT.has(name)) return this.derive(node, roots, true, st);
    return this.python || UNCHANGED.test(name) ? roots : this.cutOff(node, roots, st);
  }

  /** Python: the values of the result of a call, each with what the call does to it. */
  private textResult(node: SyntaxNode, from: Roots, args: SyntaxNode[], given: readonly Roots[], carried: readonly Roots[], st: State): Roots {
    const { name, receiver } = callParts(node);
    if (/^(?:joinpath|Path|PurePath|safe_join)$/.test(name) || (name === 'join' && /(?:^|\.)path$/.test(receiver?.text ?? ''))) {
      this.goesBefore(union(...given.slice(0, -1), args.length > 0 && name === 'joinpath' ? from : NONE));
    }
    const parts = textParts(node);
    if (parts.length !== 1 || parts[0] !== node) {
      // The values have just been read.
      const outer = this.readsStart;
      this.readsStart = true;
      const roots = this.placed(node, parts, st);
      this.readsStart = outer;
      return roots;
    }
    return union(
      this.changed(node, from, this.stepOf(node, -1), st),
      ...args.map((_, i) => (carried === given || carried.includes(given[i]!) ? this.changed(node, given[i]!, this.stepOf(node, i), st) : NONE)),
    );
  }

  /** Python: `safe_join` of werkzeug, flask or django. */
  private isSafeJoin(node: SyntaxNode): boolean {
    const { name, callee, args } = callParts(node);
    if (!this.pathText || name !== 'safe_join' || args.some(a => /splat|keyword/.test(a.type))) return false;
    return this.isCallOf(callee, SAFE_JOIN);
  }

  /** Python: is it one of the functions: `os.listdir`, or `listdir` when the file imports it and sets it to nothing else? */
  private isCallOf(callee: string, targets: readonly string[]): boolean {
    if (callee.includes('.')) return targets.includes(callee);
    this.fileLines ??= this.root.text.split('\n');
    return targets.some(target => target.endsWith(`.${callee}`) && pythonNameIsOnly(this.fileLines!, callee, target));
  }

  /** Python: values that count as checked in the result of `node`, but say nothing about the values they are made of. */
  private confined(node: SyntaxNode, roots: Roots, st: State): Roots {
    const out = new Set([...roots].map(({ id, line, name, source }) => this.rootAt(node, `confined:${id}`, { line, name, source })));
    this.check(out, st);
    return out;
  }

  /** Python: what a call does to its argument at `position`, or to its object (-1). */
  private stepOf(node: SyntaxNode, position: number): TextStep {
    const { name, receiver, args, callee } = callParts(node);
    const texts = args.map(a => (a.type === 'string' ? literalText(a) : undefined));
    if (position < 0) return textMethodStep(name, texts);
    if (isOwn(receiver)) {
      const known = this.returned.get(`${name}:${position}`);
      if (known) return { change: known.change };
    }
    const fixed = literalText(receiver);
    if (name === 'format' && receiver) return { change: DOTS_BESIDE_VALUE.test(fixed ?? '') ? ANY : SAME };
    if (name === 'join' && receiver && !/(?:^|\.)path$/.test(receiver.text)) {
      // `'/'.join(parts)`; `''.join(parts)` can put two dots beside each other.
      const list = args[0]!;
      const single = /^(?:list|tuple)$/.test(list.type) && list.namedChildCount < 2;
      return { change: single || /[^.]/.test(fixed ?? '') || /(?:^|\.)sep$/.test(receiver.text) ? SAME : ANY };
    }
    return textFunctionStep(squeeze(callee), texts, position);
  }

  /** Python: the values after a step; a check of them covers the result as far as the step allows. */
  private changed(node: SyntaxNode, roots: Roots, step: TextStep, st: State): Roots {
    if (roots.size === 0) return NONE;
    if (roots.size > MANY) return this.folded(node, roots);
    const { name, args } = CALLS.has(node.type) ? callParts(node) : { name: '', args: [] };
    const covers = SAME_TEXT.has(name) || /^(?:binary_operator|string)$/.test(node.type);
    if (step.change === SAME && !step.relative && covers) return roots;
    // `n.strip()` once more is the same text as before.
    const text = args.every(isLiteral) && node.type === 'call' && callParts(node).receiver ? `${name}(${args.map(a => a.text).join()})` : undefined;
    const out = new Set<Root>();
    for (const parent of roots) {
      let made: Root | undefined = parent;
      while (made && !made.step) made = made.parent;
      // `n.split('/')[0]` is one of the pieces, not a piece of one.
      const own: TextStep = made?.step?.list && node.type === 'subscript' && step.change < ANY ? { change: SAME } : step;
      const kind = `${own.change}:${parent.id}`;
      if (parent.at === node.id || (text !== undefined && this.memo.get(`text:${text}:${parent.parent?.id}`) === parent)) { out.add(parent); continue; }
      const { line, name: first, source } = parent;
      const read = SAME_READ.test(node.text) ? `${this.inside}:${squeeze(node.text)}` : undefined;
      const key = text === undefined ? `${node.id}:${kind}` : `text:${text}:${parent.id}`;
      let root = this.memo.get(key);
      if (!root) this.memo.set(key, root = { id: this.memo.size, at: node.id, line, name: first, source, read, parent, step: own, covers });
      this.readAgain(root, st);
      out.add(root);
    }
    return out;
  }

  /**
   * Python: many values that come from a few, as changes in a row of loops give:
   * one for each origin, that the change can have made any text.
   */
  private folded(node: SyntaxNode, roots: Roots): Roots {
    return new Set([...roots].map(r => {
      let origin = r;
      while (origin.parent) origin = origin.parent;
      const { line, name, source } = origin;
      return this.rootAt(node, `folded:${origin.id}`, { line, name, source, parent: origin, step: { change: ANY } });
    }));
  }

  /** Python: `a + b`, `f'{a}{b}'`, `'%s%s' % (a, b)`: two values beside each other can make a `..` together. */
  private composed(node: SyntaxNode, st: State): Roots {
    const operator = node.childForFieldName('operator')?.text;
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    const parts = textParts(node);
    if (parts.length !== 1 || parts[0] !== node) return this.placed(node, parts, st);
    if (left && right && operator === '%') {
      const beside = DOTS_BESIDE_VALUE.test(literalText(left) ?? '');
      return union(this.changed(node, this.value(left, st), { change: ANY }, st),
        this.changed(node, this.value(right, st), { change: beside ? ANY : SAME }, st));
    }
    if (left && operator === '/') this.goesBefore(this.value(left, st));
    if (left && right && operator === '*') return this.changed(node, this.all([left, right], st), { change: ANY }, st);
    return this.all(children(node), st);
  }

  /** Python: the values of a text made of these parts. */
  private placed(node: SyntaxNode, parts: readonly (SyntaxNode | string)[], st: State): Roots {
    const values = parts.map(p => (typeof p === 'string' ? NONE : this.value(p, st)));
    const open = values.map(v => [...v].some(r => this.canBeDots(r, st)));
    const edge = (i: number, side: Side, risk: RegExp): string | undefined => {
      const texts = parts[i] === undefined ? [undefined] : this.edgesOf(parts[i], side, st);
      const risky = texts.find(t => t !== undefined && risk.test(t));
      return risky ?? (texts.includes(undefined) ? undefined : texts.includes('') ? '' : texts[0]);
    };
    const makesParent = (i: number): boolean => {
      let at = i - 1;
      if (this.edgesOf(parts[i], 'first', st).includes(undefined)) {
        let before = '';
        for (let t = edge(at, 'last', DOT_BEFORE); t !== undefined; t = edge(at, 'last', DOT_BEFORE)) { before = t + before; at--; }
        if (open[at] ? DOTS_ONLY.test(before) || DOT_PART_BEFORE.test(before) : (values[at]?.size ? DOT_PART_BEFORE : DOT_BEFORE).test(before)) return true;
      }
      let after = '';
      at = i + 1;
      for (let t = edge(at, 'first', DOT_AFTER); t !== undefined; t = edge(at, 'first', DOT_AFTER)) { after += t; at++; }
      const ends = this.edgesOf(parts[i], 'last', st);
      if (ends.includes(undefined) && (DOT_AFTER.test(after) || (open[at] && DOTS_ONLY.test(after)))) return true;
      // `n = n + '.'`, then `n + '/x'`
      return /^[.\\/]/.test(after) && ends.some(t => t?.endsWith('.'));
    };
    values.forEach((roots, i) => {
      // `f'{n}/x'`; what another value starts with is not known.
      if (roots.size > 0 && i + 1 < parts.length && this.edgesOf(parts[i + 1], 'first', st).some(t => t === undefined || /^[\\/]/.test(t))) this.goesBefore(roots);
    });
    return union(...values.map((roots, i) => (open[i] && makesParent(i) ? this.changed(node, roots, { change: ANY }, st) : roots)));
  }

  private goesBefore(roots: Roots): void {
    for (const r of roots) this.inTheMiddle.add(r);
  }

  /** Python: the texts of the program that a part can start or end with, and `undefined` when it can be another value. */
  private edgesOf(part: SyntaxNode | string | undefined, side: Side, st: State): (string | undefined)[] {
    if (part === undefined || typeof part === 'string') return [part ?? ''];
    const node = unwrap(part);
    const key = this.keyOf(node, st);
    if (key !== undefined) {
      const known = [...st.names.get(`${side} ${key}`) ?? NONE].map(r => r.text);
      return known.length > 0 ? known : [undefined];
    }
    const either = node.type === 'conditional_expression' ? [children(node)[0], children(node)[2]]
      : node.type === 'boolean_operator' ? [node.childForFieldName('left'), node.childForFieldName('right')] : [];
    const parts = either.map(e => (e ? textParts(e) : []));
    return parts.length === 0 ? [undefined] : parts.flatMap(p => this.edgesOf(side === 'first' ? p[0] : p[p.length - 1], side, st));
  }

  private edgesAround(node: SyntaxNode, st: State): Edges {
    const parts = textParts(node);
    return { first: this.edgesOf(parts[0], 'first', st), last: this.edgesOf(parts[parts.length - 1], 'last', st) };
  }

  private keepEdges(key: string, edges: Edges, st: State, adds = false): void {
    for (const side of ['first', 'last'] as const) {
      if (adds && side === 'first') continue;
      const texts = edges[side].length > MANY ? [undefined] : edges[side];
      st.names.set(`${side} ${key}`, new Set(texts.map(text => {
        let root = this.edges.get(text);
        if (!root) this.edges.set(text, root = { ...UNKNOWN_EDGE, text });
        return root;
      })));
    }
  }

  /** Can a checked value be the `..` of a path? As the last part it only names a directory. */
  canNameParent(root: Root, opensFile: boolean): boolean {
    let middle = !opensFile;
    for (let r: Root | undefined = root; r; r = r.parent) {
      middle ||= this.inTheMiddle.has(r);
      if (middle && this.mayBeParent.has(r)) return true;
    }
    return false;
  }

  /** Python: can the value be, or end with, a dot? Not when it is one of some texts or matches `\w+`. */
  private canBeDots(root: Root, st: State): boolean {
    if (this.knows('listed', root, st)) return false;
    for (let r: Root | undefined = root; r; r = r.parent) {
      if (this.isTested(r, st)) return this.mayBeAbsolute.has(r) || this.mayBeParent.has(r);
    }
    return true;
  }

  /** A checked value stays one; an unchecked one is harmless from here on. */
  private harmless(roots: Roots, st: State): Roots {
    return new Set([...roots].filter(r => isChecked(r, st.checked)));
  }

  /** Python: `os.path.splitext(n)` for a file path. */
  private isSplitExtension(node: SyntaxNode): boolean {
    return this.pathText && node.type === 'call' && callParts(node).name === 'splitext';
  }

  /** Java: like {@link harmless}, but an unchecked value can still be `..`. */
  private lastPart(node: SyntaxNode, roots: Roots, st: State, bare: boolean): Roots {
    // The last part of a name is that name; its base name is not: `getBaseName("...")` is `..`.
    const same = /^get(?:Name|FileName|Filename)$/.test(callParts(node).name);
    const holds = (r: Root): boolean => (same ? isChecked(r, st.checked) : checkOf(r, st.checked) === 'full');
    const unchecked = this.derive(node, new Set([...roots].filter(r => !holds(r))), true, st);
    const meantAsName = /^getName$|^getFileName$/.test(callParts(node).name) && !LAST_PART.has(callParts(node).callee) && isKeptInLocal(node);
    for (const r of unchecked) {
      r.segment = true;
      r.bare = bare;
      r.meantAsName = meantAsName;
    }
    return union(new Set([...roots].filter(holds)), unchecked);
  }

  /** Java: a text made of these: what was only known to be no `..`, or a file, can be `..` again. */
  private cutOff(node: SyntaxNode, roots: Roots, st: State): Roots {
    return new Set([...roots].map(r => {
      if (checkOf(r, st.checked) !== 'mark') return r;
      const text = this.rootAt(node, `cut:${r.id}`, { line: r.line, name: r.name, source: r.source, parent: r });
      return Object.assign(text, { segment: r.segment, bare: r.bare, placed: r.placed, meantAsName: r.meantAsName, cut: true });
    }));
  }

  /** Java: `roots` at the end of a path in a fixed directory: the `bare` names in there, and the others. */
  private placedAt(node: SyntaxNode, roots: Roots): Map<Root, Root> {
    const out = new Map<Root, Root>();
    for (const r of roots) {
      if (!r.bare) continue;
      const path = this.rootAt(node, `in:${r.id}`, { line: r.line, name: r.name, source: r.source, parent: r });
      path.placed = true;
      out.set(r, path);
    }
    return out;
  }

  /** Java: a path that is used for more than opening the file; `harms` when the call is known to do harm to a directory. */
  private spread(root: Root, st: State, harms = false): void {
    if (!root.placed || isChecked(root, st.checked)) return;
    const chain: Root[] = [];
    for (let r: Root | undefined = root; r && (r.placed || r.bare); r = r.parent) chain.push(r);
    if (harms || !chain.some(r => r.meantAsName)) for (const r of chain) r.spread = true;
  }

  /**
   * Java (#1903): `new File("/data", name)`, `Paths.get(dir, name)` and
   * `dir.resolve(name)` with the last part of a path as `name` give a file in
   * the directory or, for `..`, the directory above. A call that opens a file
   * fails for that one, so the name is settled there. Every other call that
   * gets such a path (`delete`, `list`, a function) can do harm with it.
   */
  private place(node: SyntaxNode, st: State, from: Roots, given: readonly Roots[]): { settled: Map<Root, Root | undefined>; path?: Roots } | undefined {
    if (this.python || this.sinkType !== 'path_traversal') return undefined;
    if (![...union(from, ...given)].some(r => r.bare || r.placed)) return undefined;
    const held = union(from, ...given);
    const { name, receiver } = callParts(node);
    const isNew = node.type === 'object_creation_expression';
    const parts = isNew ? (name === 'File' ? given : [])
      : name === 'resolve' && receiver ? [from, ...given]
      : /^(?:Paths\.get|Path\.of)$/.test(`${classOf(receiver)}.${name}`) ? given : [];
    const settled = new Map<Root, Root | undefined>();
    const before = union(...parts.slice(0, -1));
    if (parts.length > 1 && [...before].every(isOperatorInput)) {
      const last = parts[parts.length - 1]!;
      const paths = this.placedAt(node, last);
      if (paths.size === 0) return undefined;
      for (const [r, path] of paths) settled.set(r, path);
      // `new File(System.getProperty("java.io.tmpdir"), name)`: the operator says where.
      for (const r of before) settled.set(r, paths.values().next().value);
      const others = new Set([...last].filter(r => !paths.has(r)));
      return { settled, path: union(new Set(paths.values()), this.derive(node, others, true, st)) };
    }
    const paths = [...held].filter(r => r.placed);
    if (paths.length === 0) return undefined;
    const callee = isNew ? `new ${name}` : `${classOf(receiver)}.${name}`;
    const opens = OPENS_FILE.test(callee) || (!isNew && receiver !== null && OPENS_ITSELF.has(name));
    const harms = (r: Root): boolean => !isNew && (HARMS_DIRECTORY_GIVEN.test(callee) || (HARMS_DIRECTORY.test(name) && from.has(r)));
    if (CANONICAL.test(name) && parts.length === 0) {
      // Still that file, or a directory. A check of the canonical path counts as for any other.
      const canonical = this.derive(node, new Set(paths), true, st);
      for (const r of canonical) r.placed = r.canonical = true;
      for (const r of paths) settled.set(r, undefined);
      return { settled, path: union(new Set([...held].filter(r => !r.placed)), canonical) };
    }
    const same = parts.length <= 1 && SAME_PATH.has(name) && (isNew ? name === 'File' : parts.length === 1 || !/^(?:get|of)$/.test(name));
    for (const r of paths) {
      if (opens) settled.set(r, undefined);
      else if (same) settled.set(r, r);
      else if (isNew ? !/(?:Exception|Error)$/.test(name) : !LOOKS_AT_PATH.has(name)) this.spread(r, st, harms(r) || (isNew && name === 'File'));
    }
    return { settled, ...(same && { path: held }) };
  }

  /** Java: the values of a text made of parts; a `..` that gets text beside it is only a name. */
  private joined(node: SyntaxNode, values: readonly Roots[], texts: readonly (string | undefined)[], st: State): Roots {
    // `"/data/" + name`, `dir + "/" + name` (#1903)
    let end = values.length - 1;
    while (end > 0 && texts[end] === '') end--;
    const whole = (i: number): Roots => (standsAlone(texts, i) ? values[i]! : this.cutOff(node, values[i]!, st));
    if (end > 0 && values.slice(0, end).every(v => [...v].every(isOperatorInput)) && texts.slice(0, end).some(t => t !== '')) {
      const last = whole(end);
      const paths = this.placedAt(node, last);
      if (paths.size > 0 && isWholePart(texts, end)) {
        return union(new Set(paths.values()), new Set([...last].filter(r => !paths.has(r))));
      }
    }
    return union(...values.map((roots, i) => {
      // `path + "/" + n`: no longer the file of that name.
      if ([...roots].some(r => r.placed)) {
        return union(new Set([...roots].filter(r => !r.placed)), this.derive(node, new Set([...roots].filter(r => r.placed)), true));
      }
      if (![...roots].some(r => r.segment)) return roots;
      if (isWholePart(texts, i)) return whole(i);
      this.neutral++;
      const names = [...roots].filter(r => r.bare && checkOf(r, st.checked) !== 'full').map(r => {
        const name = this.rootAt(node, `with:${r.id}`, { line: r.line, name: r.name, source: r.source, parent: r });
        Object.assign(name, { segment: true, bare: true, within: true });
        st.checked.add(markOf(name));
        return name;
      });
      return new Set([...[...roots].filter(r => !r.segment || checkOf(r, st.checked) === 'full'), ...names]);
    }));
  }

  /** Java: is it an enum? One that the file does not declare is taken for one, unless its name says text. */
  private isEnum(type: string): boolean {
    this.declared ??= new Map(this.root.descendantsOfType(['enum_declaration', 'class_declaration', 'record_declaration'])
      .map((node): [string, boolean] => [node?.childForFieldName('name')?.text ?? '', node?.type === 'enum_declaration']));
    return this.declared.get(type) ?? (/^[A-Z]/.test(type) && !TEXT_VALUE_OF.test(type));
  }

  /** Java: is the result a text without a separator, that can be `..`? */
  private isLastPart(node: SyntaxNode): boolean {
    if (this.python || this.sinkType !== 'path_traversal' || node.type === 'object_creation_expression') return false;
    const { name, receiver } = callParts(node);
    return LAST_PART.has(`${classOf(receiver)}.${name}`) || (name === 'getName' && this.typeOf(receiver) === 'File')
      || (name === 'getFileName' && this.typeOf(receiver) === 'Path') || (name === 'replaceAll' && this.onlyListed(node) === 'dots');
  }

  /** `m.replaceAll("[^a-z0-9]", "_")`: only listed characters are left; `dots` when `..` can be. */
  private onlyListed(node: SyntaxNode): 'dots' | 'no dots' | undefined {
    const [pattern, by] = callParts(node).args.map(a => literalText(a)?.replace(/\\\\/g, '\\'));
    if (pattern === undefined || by === undefined || !ONLY_LISTED.test(pattern) || !/^[\w.-]*$/.test(by)) return undefined;
    // `[^.-9]` is a range, and `/` is in it.
    if (this.sinkType === 'path_traversal' && /[.-]-\\?\w/.test(pattern)) return undefined;
    return `${pattern}${by}`.includes('.') ? 'dots' : 'no dots';
  }

  /** Does the result of the call hold no text from outside that matters to this sink? */
  private isHarmless(node: SyntaxNode): boolean {
    const { name, receiver, args } = callParts(node);
    if (PLAIN_RESULT.has(name) || DIGEST.test(name)) return true;
    if (name === (this.python ? 'sub' : 'replaceAll')) {
      const left = this.onlyListed(node);
      return left === 'no dots' || (left === 'dots' && this.sinkType !== 'path_traversal');
    }
    if (this.python) {
      // `request.args.get('w', type=int)`, `map(int, parts)`
      return args.some(a => a.type === 'keyword_argument' && /^type\s*=\s*(?:int|float|bool)$/.test(a.text))
        || (name === 'map' && /^(?:int|float)$/.test(args[0]?.text ?? ''));
    }
    if (name === 'valueOf' && receiver) return this.isEnum(classOf(receiver));
    if (name === 'parse' && (DATE_TYPE.test(receiver?.text ?? '') || DATE_TYPE.test(this.typeOf(receiver)))) return true;
    if (this.sinkType !== 'path_traversal') return false;
    if (node.type === 'object_creation_expression') return CONTENT_TYPE.test(name);
    if (CONTENT_READ.has(name) || (/^(?:getBytes|content|get)$/.test(name) && UPLOAD_TYPE.test(this.typeOf(receiver)))) return true;
    return EXTENSION.has(`${classOf(receiver)}.${name}`);
  }

  private isLookup(name: string, receiver: SyntaxNode | null, given: readonly Roots[]): boolean {
    if (!receiver) return name === 'get_object_or_404';
    if (!LOOKUP.test(name) || isOwn(receiver) || REMOTE.test(receiver.text)) return false;
    // `Paths.get(m)`; `session.get(url)` next to `session.get(Item, m)`.
    if (receiver.type === 'identifier' && /^[A-Z]\w*[a-z]/.test(receiver.text)) return false;
    return !SESSION.test(receiver.text) || !given[0]?.size;
  }

  private isEscape(name: string, node: SyntaxNode): boolean {
    return this.sanitizers.some(s => s.line >= lineOf(node) && s.line <= node.endPosition.row + 1
      && sanitizerCoversSink(s, this.sinkType)
      && (s.method ?? '').replace(/\(\)$/, '').split('.').pop() === name);
  }

  private record(
    node: SyntaxNode, name: string, args: SyntaxNode[], given: Roots[], from: Roots, st: State, settled?: ReadonlyMap<Root, Root | undefined>,
  ): void {
    const own = isOwn(callParts(node).receiver);
    given.forEach((roots, i) => {
      if (!own || roots.size === 0) return;
      const key = `${name}:${i}`;
      const entry = this.nextPassed.get(key) ?? { roots: new Set<Root>(), unchecked: new Set<Root>(), marked: new Set<Root>(), changed: new Set<Root>() };
      for (const r of roots) {
        entry.roots.add(r);
        const as = checkOf(r, st.checked);
        if (as === undefined) entry.unchecked.add(r);
        else if (as === 'mark') entry.marked.add(r);
        else if (this.pathText && this.changeOf(r, st) !== SAME) entry.changed.add(r);
      }
      this.nextPassed.set(key, entry);
    });
    let record = this.calls.get(node.id);
    if (!record) {
      record = {
        rows: [node.startPosition.row + 1, node.endPosition.row + 1], column: node.startPosition.column, method: name,
        args: [], unchecked: new Set(), passed: new Set(), settled: new Map(), checked: new Set(), escaping: new Set(),
      };
      this.calls.set(node.id, record);
    }
    for (const r of st.checked) if (!r.about) record.passed.add(r);
    if (this.pathText && !this.readsStart) {
      [from, ...given].forEach((roots, i) => {
        if ([...roots].some(r => this.isUndone(r, st))) record!.escaping.add(i - 1);
      });
      const receiver = callParts(node).receiver;
      const starts = (text: SyntaxNode): boolean => [...this.startAgain(text, st)].some(r => this.startsAnywhere(r, st));
      const isPath = /^(?:joinpath|Path|PurePath)$/.test(name) || (name === 'join' && /(?:^|\.)path$/.test(receiver?.text ?? ''));
      if (isPath ? starts(node) : receiver && starts(receiver)) record.escaping.add(-1);
      if (!isPath) args.forEach((a, i) => {
        const keyword = a.type === 'keyword_argument' ? a.childForFieldName('name')?.text ?? '' : undefined;
        if ((keyword === undefined || PATH_KEYWORD.test(keyword)) && starts(a)) record!.escaping.add(keyword === undefined ? i : -1);
      });
    }
    // `new File(m).getName()` opens nothing.
    const outer = node.parent;
    const nameOnly = !this.python && outer?.type === 'method_invocation' && outer.childForFieldName('object')?.id === node.id
      && /^(?:getName|getFileName)$/.test(callParts(outer).name) && this.isLastPart(outer);
    const read = (position: number, roots: Roots, text: SyntaxNode | null, keyword?: string): void => {
      if (roots.size === 0) return;
      const names = new Map<Root, string | undefined>();
      for (const r of roots) {
        names.set(r, text ? this.nameIn(text, r, st) : undefined);
        const checked = isChecked(r, st.checked);
        if (settled?.has(r)) record.settled.set(r, settled.get(r));
        else if (nameOnly && !checked) record.settled.set(r, undefined);
        if (checked) record.checked.add(r);
        else if (!record.settled.has(r)) record.unchecked.add(r);
      }
      record.args.push({ position, keyword, roots: names });
    };
    read(-1, from, callParts(node).receiver);
    given.forEach((roots, i) => read(i, roots, args[i]!,
      args[i]!.type === 'keyword_argument' ? args[i]!.childForFieldName('name')?.text : undefined));
  }

  /** The name through which an expression reads a value. */
  private nameIn(node: SyntaxNode, root: Root, st: State): string | undefined {
    const key = this.keyOf(node, st);
    if (key !== undefined && st.names.has(key)) {
      for (let r: Root | undefined = root; r; r = r.parent) if (st.names.get(key)!.has(r)) return node.text;
      return undefined;
    }
    for (const c of children(node)) {
      const name = this.nameIn(c, root, st);
      if (name !== undefined) return name;
    }
    return undefined;
  }

  /** The request value read by this very expression, if the engine has a source for it. */
  private sourceAt(node: SyntaxNode, roots: Roots, st: State): Roots {
    if (this.sourcesByLine.size === 0) return roots;
    const request = REQUEST_READ.test(node.text);
    const callee = CALLS.has(node.type) ? squeeze(callParts(node).callee) : undefined;
    for (let line = lineOf(node); line <= node.endPosition.row + 1; line++) {
      for (const source of this.sourcesByLine.get(line) ?? []) {
        if (source.type === 'interprocedural_param') continue;
        // `DIRS.get(k)` on a map that nothing from outside went into.
        if (source.type === 'plugin_param' && !this.onHeld.has(node.id)) continue;
        if (callee === undefined && request) return new Set([this.fresh(node, source, st)]);
        if (source.variable !== undefined) continue;
        const text = squeeze(source.location.replace(/ in \w+$/, ''));
        if (callee !== undefined ? text !== `${callee}()` : text !== squeeze(node.text)) continue;
        const own = new Set([this.fresh(node, source, st)]);
        // `props.getProperty(k, m)`: a setting of the operator, or the default from the request.
        return OPERATOR_INPUT.has(source.type) ? union(own, roots) : own;
      }
    }
    // A read in the middle of a longer expression: the engine names the
    // expression, which can start some lines above.
    if (callee === undefined && request) {
      const text = squeeze(node.text);
      for (let line = lineOf(node) - 1; line > 0 && line >= lineOf(node) - 20; line--) {
        const source = this.sourcesByLine.get(line)?.find(s => s.variable === undefined
          && s.type !== 'interprocedural_param' && squeeze(s.location).includes(text));
        if (source) return new Set([this.fresh(node, source, st)]);
      }
    }
    return roots;
  }

  private fresh(node: SyntaxNode, source: TaintSource, st: State): Root {
    const read = SAME_READ.test(node.text) ? `${this.inside}:${squeeze(node.text)}` : undefined;
    const root = this.rootAt(node, 'source', { line: source.line, source, read, textRead: TEXT_READ.test(node.text) });
    // Read again, for example in the next round of a loop: a new value.
    if (st.checked.has(root)) st.checked = new Set([...st.checked].filter(r => r !== root && r !== root.mark));
    this.readAgain(root, st);
    return root;
  }

  private assign(left: SyntaxNode, right: SyntaxNode, st: State, adds = false): Roots {
    const targets = left.type === 'pattern_list' || left.type === 'tuple_pattern' ? children(left) : [left];
    const values = right.type === 'expression_list' || right.type === 'tuple' ? children(right) : [];
    if (targets.length > 1 && values.length === targets.length) {
      const all = values.map(v => this.read(v, undefined, st));
      const edges = this.pathText ? values.map(v => this.edgesAround(v, st)) : [];
      targets.forEach((t, i) => {
        this.store(t, all[i]!, st, adds);
        const key = this.keyOf(t, st);
        if (key !== undefined && edges[i]) this.keepEdges(key, edges[i]!, st);
      });
      return NONE;
    }
    this.compiled(left.text, right);
    let roots = this.read(right, left.text, st);
    if (adds && !this.python && targets.length === 1) {
      // `path += "/a.txt"`: no longer the file of that name.
      const held = this.value(left, st);
      if ([...held, ...roots].some(r => r.placed || r.bare)) {
        roots = this.joined(right, [held, roots], [undefined, fixedText(right)], st);
        adds = false;
      }
    }
    if (targets.length === 2 && this.isSplitExtension(right)) {
      this.store(targets[0]!, roots, st, adds);
      this.store(targets[1]!, this.harmless(roots, st), st, adds);
      return roots;
    }
    const key = this.keyOf(left, st);
    let start: Roots | undefined;
    if (this.pathText && key !== undefined && !isNoPath(right)) {
      // `path = '/data/'`, `path += n`
      const before = adds ? st.names.get(`^${key}`) ?? st.names.get(key) : undefined;
      start = before && (before.size > 0 || st.names.has(`^${key}`)) ? before : this.startAgain(right, st);
    }
    let stored = roots;
    if (this.pathText && left.parent?.childForFieldName('operator')?.text === '+=' && !/^(?:list|tuple)/.test(right.type)) {
      // `path += n` puts `n` beside what `path` ends with.
      const outer = this.readsStart;
      this.readsStart = true;
      stored = this.placed(right, [left, ...textParts(right)], st);
      this.readsStart = outer;
    }
    const edges = this.pathText ? this.edgesAround(right, st) : undefined;
    const own = new Map<Root, Root>();
    for (const t of targets) this.store(t, stored, st, adds, own);
    if (edges && key !== undefined) this.keepEdges(key, edges, st, adds);
    if (start && key !== undefined) {
      st.names.set(`^${key}`, new Set([...start].map(r => (r.after ? this.after(own.get(r.after) ?? r.after) : own.get(r) ?? r))));
    }
    return roots;
  }

  /** Keeps the text of a compiled pattern; a name with two of them has none. */
  private compiled(name: string, right: SyntaxNode): void {
    const parts = CALLS.has(right.type) ? callParts(right) : undefined;
    const pattern = parts && /^(?:re|Pattern)\.compile$/.test(parts.callee) && parts.args.length === 1 ? literalText(parts.args[0]) : undefined;
    if (pattern === undefined && !this.patterns.has(name)) return;
    this.patterns.set(name, this.patterns.has(name) && this.patterns.get(name) !== pattern ? undefined : pattern);
  }

  /** Is the target of an assignment a local of the function? For one that declares its name, yes. */
  private isLocal(target: SyntaxNode): boolean {
    if (target.parent?.type !== 'assignment_expression') return true;
    let owner = target.parent;
    while (owner.parent && !FUNCTIONS.has(owner.type)) owner = owner.parent;
    return owner.descendantsOfType(['variable_declarator', 'formal_parameter', 'resource'])
      .some(d => d?.childForFieldName('name')?.text === target.text);
  }

  /** @param copies gets the values that the name holds under an identity of its own */
  private store(target: SyntaxNode, roots: Roots, st: State, adds: boolean, copies?: Map<Root, Root>): void {
    let key = this.keyOf(target, st);
    if (key === undefined) {
      // `d['k'] = v`, `a[0] = v`: the container now holds the value as well.
      const object = target.type === 'subscript' || target.type === 'array_access' ? target.namedChild(0) : null;
      key = object ? this.keyOf(object, st) : undefined;
      if (key === undefined) {
        for (const r of roots) this.spread(r, st);
        return;
      }
      adds = true;
    }
    if (this.pathText && roots.size > MANY) roots = this.folded(target, roots);
    for (const r of roots) {
      r.name ??= target.text;
      // Kept in an object, or in a list: who uses it is not seen here.
      if (r.placed && (key.startsWith('this.') || adds || !this.isLocal(target))) this.spread(r, st);
    }
    // `if (ALLOWED.contains(m)) { k = m; }`: `k` stays checked after the block, `m` does not.
    const held = [...roots].map(r => {
      if (!isChecked(r, st.checked) || st.names.get(key!)?.has(r)) return r;
      const own = this.checkedCopy(target, r, st, st);
      if (this.pathText) this.passOn(r, st, own, st);
      copies?.set(r, own);
      return own;
    });
    // A Java name that is no local of the function is a field.
    if (!this.python && target.type === 'identifier' && target.parent?.type === 'assignment_expression' && !st.names.has(key)) {
      key = `this.${target.text}`;
      for (const r of roots) this.spread(r, st);
    }
    st.names.set(key, adds ? union(st.names.get(key) ?? NONE, new Set(held)) : new Set(held));
    st.names.delete(`^${key}`);
    for (const side of ['first', 'last'] as const) if (!adds || side === 'last') st.names.delete(`${side} ${key}`);
  }

  /**
   * Python: the values that a path can start with. One that goes on after a part
   * of the program, `os.path.join(BASE, n)`, is marked `after`: the path starts
   * with it only when it is absolute.
   */
  private startOf(node: SyntaxNode, st: State): Roots {
    const inner = unwrap(node);
    if (isLiteral(inner)) return NONE;
    const key = this.keyOf(inner, st);
    if (key !== undefined && st.names.has(key)) return st.names.get(`^${key}`) ?? st.names.get(key)!;
    const left = inner.childForFieldName('left');
    const right = inner.childForFieldName('right');
    if (inner.type === 'binary_operator' && left && right) {
      const operator = inner.childForFieldName('operator')?.text;
      const text = literalText(left);
      if (operator === '+') return this.startOf(isNoPath(left) ? right : left, st);
      if (operator === '/') return this.startOfParts([left, right], st);
      if (operator === '%' && text !== undefined) {
        return /^(?:\.?\/)*%/.test(text) ? this.startOf(right, st) : NONE;
      }
    }
    if (inner.type === 'string') {
      // `f'{n}/x'` and `f'./{n}'` start with `n`, `f'/data/{n}'` does not.
      const first = children(inner).find(c => c.type === 'interpolation' || (c.type === 'string_content' && !NO_PATH.test(c.text)));
      const value = first?.type === 'interpolation' ? first.namedChild(0) : null;
      return value ? this.startOf(value, st) : NONE;
    }
    // `'/'.join([BASE, n])`, `'%s/%s' % (BASE, n)`
    if (/^(?:list|tuple)$/.test(inner.type)) {
      const first = children(inner)[0];
      return first ? this.startOf(first, st) : NONE;
    }
    if (inner.type === 'conditional_expression') {
      const [then, cond, otherwise] = children(inner);
      const arm = (node: SyntaxNode | undefined, holds: boolean): Roots => {
        if (!node || !cond) return NONE;
        const state = this.assume(cond, holds, copyOf(st));
        const starts = [...this.startOf(node, state)];
        return union(this.carryOut(node, new Set(starts.filter(r => !r.after)), state, st),
          this.goesOn(this.carryOut(node, new Set(starts.flatMap(r => r.after ?? [])), state, st)));
      };
      return union(arm(then, true), arm(otherwise, false));
    }
    if (inner.type === 'boolean_operator' && left && right) return union(this.startOf(left, st), this.startOf(right, st));
    if (inner.type === 'call') {
      const { name, receiver, args } = callParts(inner);
      const isPath = /(?:^|\.)path$/.test(receiver?.text ?? '');
      if (/^(?:abspath|normpath|realpath|str|fspath)$/.test(name) && args[0]) return this.startOf(args[0], st);
      if (name === 'expanduser' && (args[0] ?? receiver)) {
        // `~/x` is an absolute path, but only at the start.
        const start = this.startOf(args[0] ?? receiver!, st);
        return union(this.changed(inner, new Set([...start].filter(r => !r.after)), { change: SEPARATORS }, st), new Set([...start].filter(r => r.after)));
      }
      if (/^(?:Path|PurePath)$/.test(name) || (name === 'join' && isPath)) return this.startOfParts(args, st);
      if (name === 'joinpath' && receiver) return this.startOfParts([receiver, ...args], st);
      if (name === 'join' && args[0]) return this.startOf(args[0], st);
      if (name === 'format' && literalText(receiver) !== undefined) {
        return /^(?:\.?\/)*\{0?\}/.test(literalText(receiver)!) && args[0] ? this.startOf(args[0], st) : NONE;
      }
      if (receiver && KEEPS_START.test(name)) {
        const step = this.stepOf(inner, -1);
        return union(...[...this.startOf(receiver, st)].map(r => {
          const roots = this.changed(inner, new Set([r.after ?? r]), step, st);
          return r.after ? this.goesOn(roots) : roots;
        }));
      }
      const starting = isOwn(receiver) ? args.filter((_, i) => this.returned.get(`${name}:${i}`)?.starts) : [];
      if (starting.length > 0) return union(...starting.map(a => this.startOf(a, st)), this.goesOn(this.quietly(inner, st)));
      if (receiver && this.quietly(receiver, st).size > 0) return this.quietly(inner, st);
      // What a function puts before its argument is not known here.
      return this.goesOn(this.quietly(inner, st));
    }
    return this.quietly(inner, st);
  }

  /** `startOf` for an expression that has just been read. */
  private startAgain(node: SyntaxNode, st: State): Roots {
    const outer = this.readsStart;
    this.readsStart = true;
    const roots = this.startOf(node, st);
    this.readsStart = outer;
    return roots;
  }

  /** `os.path.join('/data', n)`, `Path(BASE) / n`: a part that is absolute starts the path anew. */
  private startOfParts(parts: readonly SyntaxNode[], st: State): Roots {
    const first = parts.findIndex(p => !isNoPath(p));
    return union(...parts.map((p, i) => (i <= first ? this.startOf(p, st) : this.goesOn(this.startOf(p, st)))));
  }

  /** The value of an expression that is read a second time. */
  private quietly(node: SyntaxNode, st: State): Roots {
    const neutral = this.neutral;
    const roots = this.value(node, st);
    this.neutral = neutral;
    return roots;
  }

  private goesOn(roots: Roots): Roots {
    return new Set([...roots].map(r => this.after(r)));
  }

  private after(root: Root): Root {
    if (root.after) return root;
    let after = this.afters.get(root);
    if (!after) this.afters.set(root, after = { id: 0, at: -1, line: root.line, after: root });
    return after;
  }

  // --- Python: what a check of a path still says after a change -------------

  private factAbout(fact: Fact, root: Root): Root {
    const key = `${fact}:${root.id}`;
    let known = this.facts.get(key);
    if (!known) this.facts.set(key, known = { id: -1 - this.facts.size, at: -1, line: root.line, about: root, fact });
    return known;
  }

  /** Python: `n.startswith('/')`, `os.path.isabs(n)`, `'/' in n` is false: `n` is no absolute path. */
  private known(fact: Fact, text: SyntaxNode, st: State): Roots {
    return new Set([...this.tester(text, st)].map(r => this.factAbout(fact, r)));
  }

  /** Python: these values, known to be texts of the program. */
  private listed(roots: Roots): Roots {
    return this.pathText && !this.perCharacter ? union(roots, new Set([...roots].map(r => this.factAbout('listed', r)))) : roots;
  }

  /** Python: does the fact hold for the value, also when it was made from the one that was tested? */
  private knows(fact: Fact, root: Root, st: State): boolean {
    let change: TextChange = SAME;
    for (let r: Root | undefined = root; r; r = r.parent) {
      const has = (f: Fact): boolean => st.checked.has(this.factAbout(f, r!));
      if (has(fact) && (fact === 'listed' || change <= (fact === 'relative' ? SHORTER : PIECE))) return true;
      if (fact === 'relative' && change <= PIECE && has('one part')) return true;
      if (fact === 'relative' && change <= SHORTER && r.step?.relative) return true;
      change = Math.max(change, r.step?.change ?? SAME) as TextChange;
    }
    return false;
  }

  /** Python: a value that `own` is a copy of was checked, and what is known about it holds for the copy. */
  private passOn(root: Root, from: State, own: Root, st: State): void {
    st.checked.add(this.factAbout('by origin', own));
    for (const fact of ['relative', 'one part', 'listed'] as const) {
      if (this.knows(fact, root, from)) st.checked.add(this.factAbout(fact, own));
    }
  }

  private isTested(root: Root, st: State): boolean {
    return st.checked.has(root) && !st.checked.has(this.factAbout('by origin', root));
  }

  /** Python: how far the value can be from the one that was tested. */
  private changeOf(root: Root, st: State): TextChange {
    let change: TextChange = SAME;
    for (let r: Root | undefined = root; r && !this.isTested(r, st); r = r.parent) change = Math.max(change, r.step?.change ?? SAME) as TextChange;
    return change;
  }

  /** Python: can a change after the check have brought `..` back? */
  private isUndone(root: Root, st: State): boolean {
    if (this.knows('listed', root, st)) return false;
    let tested: Root | undefined = root;
    while (tested && !this.isTested(tested, st)) tested = tested.parent;
    return this.changeOf(root, st) >= (tested ? this.undoneBy.get(tested) ?? ANY : ANY);
  }

  /**
   * Python: can the value still name any file? As the start of the path it can,
   * `open(n)`: a check for `..` and `/` leaves every file below the working
   * directory. After a part of the program it can when it is an absolute path.
   */
  private startsAnywhere(start: Root, st: State): boolean {
    const root = start.after ?? start;
    if (this.knows('listed', root, st) || (start.after && this.knows('relative', root, st))) return false;
    if (this.changeOf(root, st) >= SEPARATORS) return true;
    for (let r: Root | undefined = root; r; r = r.parent) if (this.mayBeAbsolute.has(r)) return true;
    return false;
  }

  /** The value of the right side of an assignment, with the engine source named for the line. */
  private read(node: SyntaxNode, target: string | undefined, st: State): Roots {
    const before = this.neutral;
    const roots = this.value(node, st);
    // `String n = file.getOriginalFilename()`: the engine names this line, not the parameter.
    const named = this.sourcesByLine.get(lineOf(node))?.find(s => s.type !== 'interprocedural_param' && s.variable === target);
    // `d = props.getProperty(k, m)` is a setting of the operator, but its default is still `m`.
    if (named && target !== undefined && !OPERATOR_INPUT.has(named.type)) {
      for (const r of roots) if (r.at === unwrap(node).id && r.parent) Object.assign(r, { line: named.line, name: target, source: named });
    }
    if ([...roots].some(r => r.source) || this.neutral !== before || !READS.has(unwrap(node).type)) return roots;
    // `(f for f in FLAGS.values() …)` inside a longer line: its source is another read.
    if (node.parent?.type === 'for_in_clause' && !/\brequest\b/.test(node.text)) return roots;
    for (let line = lineOf(node); line <= node.endPosition.row + 1; line++) {
      const source = (this.sourcesByLine.get(line) ?? []).find(s => s.type !== 'interprocedural_param'
        && (s.variable === undefined || s.variable === target));
      if (source) return union(roots, new Set([this.fresh(node, source, st)]));
    }
    return roots;
  }

  // --- conditions ---------------------------------------------------------

  /** `st` with the values marked that are harmless when `cond` is `holds`. */
  private assume(cond: SyntaxNode, holds: boolean, st: State, rejects = false): State {
    this.check(this.holdsWhen(cond, holds, st), st);
    if (rejects) {
      // `if (n.contains("..") && strict) return`: the line rules credit the
      // first test of a guard whatever follows it.
      let first = unwrap(cond);
      while (/^(?:binary_expression|boolean_operator)$/.test(first.type) && first.childForFieldName('left')) {
        first = unwrap(first.childForFieldName('left')!);
      }
      if (!this.isEmptyTest(first)) this.check(this.holdsWhen(first, holds, st), st);
    }
    return st;
  }

  private check(roots: Roots, st: State): void {
    for (const r of roots) {
      st.checked.add(r);
      if (this.pathText && !r.about) st.checked.delete(this.factAbout('by origin', r));
    }
  }

  private isEmptyTest(node: SyntaxNode): boolean {
    const inner = node.type === 'not_operator' ? node.childForFieldName('argument') : node;
    return !inner || !CALLS.has(inner.type) || /^(?:isEmpty|isBlank|equals)$/.test(callParts(inner).name);
  }

  private holdsWhen(node: SyntaxNode, holds: boolean, st: State): Roots {
    return this.outcomes(node, st)[holds ? 0 : 1];
  }

  /** The values that are harmless when the condition is true, and when it is false. */
  private outcomes(node: SyntaxNode, st: State): readonly [Roots, Roots] {
    const cond = unwrap(node);
    if (cond.type === 'unary_expression' || cond.type === 'not_operator') {
      const inner = cond.childForFieldName('operand') ?? cond.childForFieldName('argument');
      const negates = cond.type === 'not_operator' || cond.child(0)?.text === '!';
      if (!inner || !negates) return [NONE, NONE];
      const [yes, no] = this.outcomes(inner, st);
      return [no, yes];
    }
    const left = cond.childForFieldName('left');
    const right = cond.childForFieldName('right');
    const operator = cond.childForFieldName('operator')?.text;
    if (left && right && /^(?:&&|\|\||and|or)$/.test(operator ?? '')) {
      const l = this.outcomes(left, st);
      const r = this.outcomes(right, st);
      const all = operator === '&&' || operator === 'and' ? 0 : 1;
      const one = all === 0 ? 1 : 0;
      // One of the two decides; the second only runs after the first went the other way.
      const second = union(l[all], r[one]);
      const either = new Set([...l[one]].filter(x => second.has(x)));
      return all === 0 ? [union(l[0], r[0]), either] : [either, union(l[1], r[1])];
    }
    return [this.fact(cond, true, st), this.fact(cond, false, st)];
  }

  private fact(cond: SyntaxNode, holds: boolean, st: State): Roots {
    const left = cond.childForFieldName('left');
    const right = cond.childForFieldName('right');
    const operator = cond.childForFieldName('operator')?.text;
    if (left && right && cond.type === 'binary_expression') return this.compared(left, operator ?? '', right, holds, st);
    if (cond.type === 'comparison_operator') {
      const [a, b] = children(cond);
      const op = squeeze(cond.childrenForFieldName('operators').map(o => o?.text ?? '').join(''));
      return a && b && cond.namedChildCount === 2 ? this.compared(a, op, b, holds, st) : NONE;
    }
    if (CALLS.has(cond.type)) return this.tested(cond, holds, st);
    // Python: an empty value is falsy.
    return this.python && !holds ? this.tester(cond, st) : NONE;
  }

  private compared(a: SyntaxNode, operator: string, b: SyntaxNode, holds: boolean, st: State): Roots {
    if (/^(?:==|is|!=|isnot)$/.test(operator)) {
      const same = (operator === '==' || operator === 'is') === holds;
      if (this.pathText && same && !isLiteral(a) && !isLiteral(b)) {
        // `n == os.path.basename(n)`: no separator, but it can be `..`.
        const whole = this.isBaseName(b) ? a : this.isBaseName(a) ? b : undefined;
        if (whole) {
          const checked = this.tester(whole, st);
          for (const r of checked) this.mayBeParent.add(r);
          return union(checked, this.known('one part', whole, st));
        }
      }
      const [test, other] = isLiteral(a) ? [b, a] : [a, b];
      if (this.python && other.type === 'none' && CALLS.has(test.type)) return this.tested(test, !same, st);
      if (this.position(test) && /^-\s*1$/.test(other.text)) return same ? this.absent(test, st) : NONE;
      return same && isLiteral(other) && !isParent(other) && this.isPlainCharacter(other) ? this.listed(this.tester(test, st)) : NONE;
    }
    if (/^(?:in|notin)$/.test(operator)) {
      if (this.pathText && /^\.\.[\\/]{0,2}$/.test(literalText(a) ?? '')) {
        // `'..' in m`, `'..' in m.split('/')`
        const parts = CALLS.has(b.type) ? callParts(b) : undefined;
        if ((operator === 'in') === holds) return NONE;
        const checked = this.tester(parts?.name === 'split' && parts.receiver ? parts.receiver : b, st);
        // `..` as a name, or with a separator, comes back with less than `..` as a text.
        const undoneBy = parts?.name === 'split' ? SHORTER : literalText(a) === '..' ? ANY : SEPARATORS;
        for (const r of checked) {
          this.mayBeAbsolute.add(r);
          this.undoneBy.set(r, Math.min(undoneBy, this.undoneBy.get(r) ?? ANY) as TextChange);
        }
        return checked;
      }
      if (this.pathText && literalText(a) === '/') return (operator === 'in') === holds ? NONE : this.known('one part', b, st);
      const listed = this.isFileList(b) || isFixedList(b) || (this.pathText && !this.perCharacter && b.type === 'identifier' && ALLOW_LIST_NAME.test(b.text));
      return listed && this.arePlainCharacters(b) && (operator === 'in') === holds ? this.listed(this.tester(a, st)) : NONE;
    }
    if (!this.position(a)) return NONE;
    const limit = squeeze(b.text);
    if ((operator === '<' && limit === '0' && holds) || (operator === '>=' && limit === '0' && !holds)
      || (operator === '>' && limit === '-1' && !holds)) return this.absent(a, st);
    return NONE;
  }

  /** Python: `os.path.basename(n)`, or a name that is only ever set to one. */
  private isBaseName(node: SyntaxNode): boolean {
    const inner = unwrap(node);
    if (inner.type === 'call') {
      const callee = squeeze(callParts(inner).callee);
      return callee.endsWith('basename') && this.isCallOf(callee, BASE_NAME);
    }
    return inner.type === 'identifier' && this.isOnlySetTo(inner, 'name', right => this.isBaseName(right));
  }

  /** Python: the names of the files in a directory: `os.listdir(d)`, `[f for f in os.listdir(d) if …]`, or a name that is only ever set to one. */
  private isFileList(node: SyntaxNode): boolean {
    const inner = unwrap(node);
    if (!this.pathText || this.perCharacter) return false;
    if (inner.type === 'call') {
      const { name, callee, args } = callParts(inner);
      return (name === 'listdir' && this.isCallOf(callee, LIST_DIR))
        || (/^(?:list|set|sorted|tuple|frozenset)$/.test(callee) && args[0] !== undefined && this.isFileList(args[0]));
    }
    if (/^(?:list|set)_comprehension$/.test(inner.type)) {
      const [body, clause, ...more] = children(inner);
      const right = clause?.childForFieldName('right');
      return !!right && more.every(c => c.type === 'if_clause') && body?.type === 'identifier'
        && clause!.childForFieldName('left')?.text === body.text && this.isFileList(right);
    }
    return inner.type === 'identifier' && this.isOnlySetTo(inner, 'list', right => this.isFileList(right));
  }

  /** Python: does everything that sets the name, in its function or else in the file, set it to such a value? */
  private isOnlySetTo(name: SyntaxNode, kind: string, isSuch: (right: SyntaxNode) => boolean): boolean {
    const text = name.text;
    const all = this.assignmentsOf(text);
    if (all.length === 0) return false;
    let scope = name.parent;
    while (scope && scope.type !== 'function_definition') scope = scope.parent;
    const [from, to] = [scope?.startIndex ?? 0, scope?.endIndex ?? 0];
    let given: readonly SyntaxNode[] = all.filter(a => a.startIndex >= from && a.endIndex <= to);
    if (!scope || given.length === 0) {
      scope = this.root;
      given = all;
    }
    const key = `${kind}:${scope.id}:${text}`;
    let known = this.setTo.get(key);
    if (known === undefined) {
      this.setTo.set(key, false);
      known = given.every(a => {
        const right = a.childForFieldName('right');
        return a.childForFieldName('left')!.type === 'identifier' && right !== null && isSuch(right);
      }) && !setOtherwise(text).test(scope.text);
      this.setTo.set(key, known);
    }
    return known;
  }

  private assignmentsOf(name: string): readonly SyntaxNode[] {
    if (!this.assignments) {
      this.assignments = new Map();
      for (const a of /\b(?:basename|listdir)\s*\(/.test(this.root.text) ? this.root.descendantsOfType('assignment') : []) {
        const left = a?.childForFieldName('left');
        for (const text of new Set(left?.type === 'identifier' ? [left.text] : left?.descendantsOfType('identifier').map(i => i?.text ?? ''))) {
          const known = this.assignments.get(text);
          if (known) known.push(a!);
          else this.assignments.set(text, [a!]);
        }
      }
    }
    return this.assignments.get(name) ?? [];
  }

  /** `x.indexOf("..")` */
  private position(node: SyntaxNode): boolean {
    return node.type === 'method_invocation' && callParts(node).name === 'indexOf';
  }

  private absent(node: SyntaxNode, st: State): Roots {
    const { receiver, args } = callParts(node);
    return receiver && literalText(args[0])?.includes('..') ? this.tester(receiver, st) : NONE;
  }

  private tested(node: SyntaxNode, holds: boolean, st: State): Roots {
    const parts = callParts(node);
    const { name } = parts;
    // `Objects.equals(w, "..")` compares as `w.equals("..")` does.
    const isStatic = name === 'equals' && classOf(parts.receiver) === 'Objects' && parts.args.length === 2;
    const receiver = isStatic ? parts.args[0]! : parts.receiver;
    const args = isStatic ? parts.args.slice(1) : parts.args;
    const told = this.checkedBy(node, st, holds ? 1 : 2);
    if (told.size > 0) {
      // What the function looked for is not known here.
      for (const r of told) { this.mayBeAbsolute.add(r); this.mayBeParent.add(r); }
      return told;
    }
    if (this.python) {
      if (this.sinkType === 'path_traversal' && !holds) {
        if (name === 'startswith' && receiver && children(args[0]?.type === 'tuple' ? args[0] : node.childForFieldName('arguments')!)
          .some(c => literalText(c) === '/')) return this.known('relative', receiver, st);
        if (name === 'isabs' && args[0]) return this.known('relative', args[0], st);
      }
      if (!receiver && holds && name === 'any' && args[0]?.type === 'generator_expression') return this.equalsOne(args[0], st);
      if (!receiver && name === (holds ? 'all' : 'any') && args[0]?.type === 'generator_expression') return this.testedEach(args[0], holds, st);
      if (holds && /^(?:fullmatch|match)$/.test(name) && receiver) {
        const own = this.patterns.get(receiver.text);
        const given = receiver.text === 're' ? literalText(args[0]) : own;
        // `match` alone tests how the text starts.
        const pattern = name === 'fullmatch' || /(?:\$|\\Z)$/.test(given ?? '') ? given : undefined;
        const text = receiver.text === 're' ? args[1] : args[0];
        if (pattern === undefined || !text || !this.isAllowList(pattern) || !this.isPlainClass(pattern)) return NONE;
        const left = this.sinkType === 'path_traversal' ? parentsLeft(pattern) : 'none';
        if (left === 'any') return NONE;
        const checked = this.tester(text, st);
        if (left === 'last') for (const r of checked) this.mayBeParent.add(r);
        return checked;
      }
      return holds && receiver && /^(?:isalnum|isdigit|isalpha|isidentifier|isnumeric|isdecimal)$/.test(name)
        ? this.tester(receiver, st) : NONE;
    }
    if (!receiver) return NONE;
    if (this.sinkType === 'path_traversal') {
      // `/data/..` is a directory (#1903).
      const path = /^is(?:File|Directory)$/.test(name) ? receiver : /^Files\.is(?:RegularFile|Directory)$/.test(`${receiver.text}.${name}`) ? args[0] : undefined;
      if (path) return holds === (name !== 'isDirectory') ? new Set([...this.tester(path, st)].filter(r => r.placed).map(markOf)) : NONE;
      if (name === 'equals' && !holds && args[0]) {
        const text = isParent(args[0]) ? receiver : isParent(receiver) ? args[0] : undefined;
        if (text) return new Set([...this.tester(text, st)].filter(r => r.bare).map(markOf));
      }
      // Known to be `..`: a fixed text, and the harmful one.
      if (/^equals(?:IgnoreCase)?$/.test(name) && [receiver, ...args].some(isParent)) return NONE;
    }
    if (name === 'contains' && args[0]) {
      if (!holds) return this.absent(node, st);
      return /^[A-Z][A-Z0-9_]*$/.test(receiver.text) && !this.listsParent(receiver.text) ? this.tester(args[0], st) : NONE;
    }
    if (!holds) return NONE;
    if (name === 'matches') {
      // `m.matches("…")`, `Pattern.matches("…", m)`, `SAFE.matcher(m).matches()`
      const matcher = receiver.type === 'method_invocation' && callParts(receiver).name === 'matcher' ? callParts(receiver) : undefined;
      const pattern = matcher && args.length === 0 ? this.patterns.get(matcher.receiver?.text ?? '') : literalText(args[0]);
      const text = matcher ? matcher.args[0] : receiver.text === 'Pattern' ? args[1] : receiver;
      const plain = pattern?.replace(/\\\\/g, '\\');
      if (plain === undefined || !text || !this.isAllowList(plain)) return NONE;
      const roots = this.tester(text, st);
      return admitsParent(plain) ? new Set([...roots].filter(r => !r.bare)) : roots;
    }
    if (name === 'startsWith') {
      const inDirectory = [...this.tester(receiver, st)].flatMap(r => {
        const chain: Root[] = [];
        for (let up: Root | undefined = r; up; up = up.parent) {
          chain.push(up);
          if (up.canonical) return chain;
        }
        return [];
      });
      return new Set(inDirectory);
    }
    if (/^(?:isEmpty|isBlank)$/.test(name)) return this.tester(args[0] ?? receiver, st);
    if (/^equals(?:IgnoreCase)?$/.test(name) && args[0]) {
      if (isLiteral(receiver)) return this.tester(args[0], st);
      return isLiteral(args[0]) ? this.tester(receiver, st) : NONE;
    }
    return NONE;
  }

  /** `DOTS = Set.of("..", ".")` */
  private listsParent(constant: string): boolean {
    return this.sinkType === 'path_traversal' && !this.python
      && this.root.descendantsOfType('variable_declarator').some(d => d?.childForFieldName('name')?.text === constant && /"\.\."/.test(d.text));
  }

  /** `all(re.fullmatch(p, v) for v in (n, m))`, `any(not … for v in (n, m))` */
  private testedEach(generator: SyntaxNode, holds: boolean, st: State): Roots {
    const [test, clause, more] = children(generator);
    const left = clause?.childForFieldName('left');
    const right = clause?.childForFieldName('right');
    if (!test || more || !left || !right) return NONE;
    const each = this.value(right, st);
    // `all(c.isalnum() for c in m)`: every character of a text. Of a dict it would be the keys only.
    const characters = right.type === 'identifier' && each.size > 0 && [...each].every(r => r.textRead);
    if (!characters && !/^(?:tuple|list)$/.test(right.type)) return NONE;
    const inner = copyOf(st);
    this.store(left, each, inner, false);
    const outer = this.perCharacter;
    this.perCharacter = characters;
    const checked = this.holdsWhen(test, holds, inner);
    this.perCharacter = outer;
    return checked;
  }

  /**
   * Python: a text of such characters means nothing to a shell. A test of every
   * character that lets another one through (`c == ';'`) is no check; nor is
   * one with a dot for a path, where the text can be `..`.
   */
  private isPlainCharacter(node: SyntaxNode): boolean {
    if (!this.perCharacter) return true;
    const text = literalText(node);
    return text !== undefined && /^[\w.-]*$/.test(text) && !(this.sinkType === 'path_traversal' && text.includes('.'));
  }

  /** Python: the same for `('a', 'b')` and for a list that the file assigns once, `ALLOWED`. */
  private arePlainCharacters(list: SyntaxNode): boolean {
    if (!this.perCharacter) return true;
    if (list.type !== 'identifier') return children(list).every(c => this.isPlainCharacter(c));
    const given = this.root.descendantsOfType('assignment').filter(a => a?.childForFieldName('left')?.text === list.text);
    const value = given.length === 1 ? given[0]!.childForFieldName('right') : null;
    return value !== null && value.type !== 'identifier' && isFixedList(value) && this.arePlainCharacters(value);
  }

  /** Python: the same for `re.fullmatch('[a-z]', c)`. */
  private isPlainClass(pattern: string): boolean {
    return !this.perCharacter || (/^(?:\\[wd]|\[(?:a-z|A-Z|0-9|\\[wd.-]|[\w.])+-?\])[+*]?(?:\$|\\Z)?$/.test(pattern)
      && !(this.sinkType === 'path_traversal' && pattern.includes('.')));
  }

  /** `any(m == a for a in ALLOWED)`: `m` is one of the fixed texts. */
  private equalsOne(some: SyntaxNode, st: State): Roots {
    const [test, clause, more] = children(some);
    const item = clause?.childForFieldName('left');
    const right = clause?.childForFieldName('right');
    if (!test || more || !item || !right || !isFixedList(right) || test.type !== 'comparison_operator' || test.namedChildCount !== 2) return NONE;
    if (squeeze(test.childrenForFieldName('operators').map(o => o?.text ?? '').join('')) !== '==') return NONE;
    const [a, b] = children(test);
    const other = a!.text === item.text ? b! : b!.text === item.text ? a! : undefined;
    return other && other.text !== item.text ? this.listed(this.tester(other, st)) : NONE;
  }

  /** Python: `'..' in n.strip()` is a test of `n` as well. */
  private covered(roots: Roots): Roots {
    if (!this.pathText) return roots;
    const out = new Set(roots);
    for (const r of out) if (r.covers && r.parent) out.add(r.parent);
    return out;
  }

  /** The values of a tested expression; a name without one gets one here. */
  private tester(node: SyntaxNode, st: State): Roots {
    const inner = unwrap(node);
    const neutral = this.neutral;
    const roots = this.covered(this.value(inner, st));
    this.neutral = neutral;
    const key = this.keyOf(inner, st);
    if (roots.size > 0 || key === undefined) return roots;
    const own = new Set([this.rootAt(inner, 'name', { line: lineOf(inner), name: inner.text })]);
    st.names.set(key, own);
    return own;
  }
}

/** Arguments that hold the command or the code when passed by keyword. */
const TEXT_KEYWORDS: ReadonlySet<string> = new Set(['args', 'cmd', 'command', 'source', 'code', 'popenargs']);

function lookup(walk: ValueWalk, sink: TaintSink): GuardedSink | undefined {
  const method = (sink.method ?? '').split('.').pop();
  const calls = [...walk.calls.values()].filter(c => c.method === method && sink.line >= c.rows[0] && sink.line <= c.rows[1]);
  const exact = calls.filter(c => c.rows[0] === sink.line && c.column === sink.callColumn);
  const matching = exact.length > 0 ? exact : calls;
  if (matching.length === 0) return undefined;
  const checked = new Map<string, GuardedValue>();
  const unchecked = new Map<string, GuardedValue>();
  const passed: GuardedValue[] = [];
  let settled = false;
  let mayEscape = false;
  const positions = sink.argPositions ?? [];
  for (const call of matching) {
    mayEscape ||= [...call.escaping].some(i => i < 0 || positions.length === 0 || positions.includes(i));
    for (const root of call.passed) {
      for (let r: Root | undefined = root; r; r = r.parent) passed.push({ line: r.line, names: r.name === undefined ? [] : [r.name], source: r.source });
    }
    for (const arg of call.args) {
      const dangerous = positions.length === 0
        || (arg.keyword !== undefined ? TEXT_KEYWORDS.has(arg.keyword) : positions.includes(arg.position));
      for (const [root, via] of arg.roots) {
        const isSettled = call.settled.has(root) && !call.settled.get(root)?.spread && !call.unchecked.has(root);
        const open = call.unchecked.has(root) || (call.settled.has(root) && !isSettled && !call.checked.has(root));
        if (open && !dangerous) continue;
        for (let r: Root | undefined = root; r; r = r.parent) settled ||= r.within === true || (r.mark !== undefined && call.passed.has(r.mark) && call.checked.has(root));
        if (isSettled) {
          settled = true;
          for (let r: Root | undefined = root; r; r = r.parent) passed.push({ line: r.line, names: r.name === undefined ? [] : [r.name], source: r.source });
        }
        const names = [root.name, via].filter((n): n is string => n !== undefined);
        const into = open ? unchecked : checked;
        if (!open) mayEscape ||= walk.canNameParent(root, PY_OPENS_FILE.test(call.method));
        const key = `${root.line}:${names.join()}:${root.source ? 's' : ''}`;
        if (!into.has(key)) into.set(key, { line: root.line, names, source: root.source });
      }
    }
  }
  const lines: [number, number] = [Math.min(...matching.map(c => c.rows[0])), Math.max(...matching.map(c => c.rows[1]))];
  return { type: sink.type, line: sink.line, lines, checked: [...checked.values()], unchecked: [...unchecked.values()], passed, settled, mayEscape };
}

/** True when a request value that nothing checked reaches the sink. */
export function readsUnchecked(guarded: GuardedSink): boolean {
  return guarded.unchecked.some(v => canReach(v, guarded.type));
}

function canReach(value: GuardedValue, type: SinkType): value is GuardedValue & { source: TaintSource } {
  const { source } = value;
  if (!source || OPERATOR_INPUT.has(source.type)) return false;
  return source.type === 'interprocedural_param' || (canSourceReachSink(source.type, type) && sourceSemanticsAllowed(source, type));
}

/**
 * The guarded values of a Java or Python file. The walk runs on the first
 * lookup for a sink type, so a file without a guard costs nothing.
 *
 * @param isAllowList does the whole pattern admit only listed characters?
 */
export function guardedValues(root: SyntaxNode, language: string, isAllowList: (pattern: string) => boolean): GuardedValues {
  return (sources, sanitizers) => {
    const walks = new Map<SinkType, ValueWalk>();
    return sink => {
      let walk = walks.get(sink.type);
      if (!walk) walks.set(sink.type, walk = new ValueWalk(root, language, sink.type, sources, sanitizers, isAllowList).run());
      return lookup(walk, sink);
    };
  };
}

/**
 * Drops the flows that report a checked value at a sink that stays because of
 * an unchecked one. The engine may have reported the sink for the checked
 * value only; then the unchecked one takes its place, unless `isDropped` says
 * that the engine drops a flow through this variable.
 */
export function reportUncheckedValues(
  flows: TaintFlowInfo[], sinks: readonly GuardedSink[], isDropped: (variable: string, sink: GuardedSink, sourceLine: number) => boolean,
): TaintFlowInfo[] {
  const byPlace = new Map<string, GuardedSink>();
  for (const sink of sinks) {
    const key = `${sink.type}:${sink.line}`;
    const known = byPlace.get(key);
    byPlace.set(key, known ? {
      ...known, passed: [...known.passed, ...sink.passed], unchecked: [...known.unchecked, ...sink.unchecked],
    } : sink);
  }
  if (byPlace.size === 0) return flows;
  const dropped = new Map<string, TaintFlowInfo>();
  const kept = flows.filter(flow => {
    const key = `${flow.sink_type}:${flow.sink_line}`;
    const sink = byPlace.get(key);
    if (!sink || !startsAt(flow, sink.passed)) return true;
    if (startsAt(flow, sink.unchecked)) {
      const names = flow.path.map(step => step.variable);
      const reads = (values: GuardedValue[]): boolean => values.some(v => v.names.some(n => names.includes(n)));
      if (!reads(sink.passed) || reads(sink.unchecked)) return true;
    }
    if (!dropped.has(key)) dropped.set(key, flow);
    return false;
  });
  for (const [key, flow] of dropped) {
    const sink = byPlace.get(key)!;
    const open = sink.unchecked.filter(v => canReach(v, sink.type));
    const within = (line: number): boolean => line >= sink.lines[0] && line <= sink.lines[1];
    const inline = open.some(v => within(v.line));
    if (kept.some(f => `${f.sink_type}:${f.sink_line}` === key
      && (startsAt(f, open) || (inline && within(f.source_line))))) continue;
    const seen = new Set<string>();
    for (const value of open) {
      const first = value.names[0] ?? '<inline>';
      if (seen.has(`${value.line}:${first}`)) continue;
      seen.add(`${value.line}:${first}`);
      const last = value.names[value.names.length - 1] ?? first;
      if (isDropped(last, sink, value.line)) continue;
      kept.push({
        ...flow,
        source_line: value.line,
        source_type: value.source!.type,
        path: [
          { variable: first, line: value.line, type: 'source' },
          { variable: last, line: sink.line, type: 'sink' },
        ],
      });
    }
  }
  return kept;
}

const startsAt = (flow: TaintFlowInfo, values: readonly GuardedValue[]): boolean =>
  values.some(v => v.line === flow.source_line);
