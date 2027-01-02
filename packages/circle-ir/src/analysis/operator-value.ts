/**
 * Is a value made only of what the person who runs the program controls: its
 * command line, its environment, and constants (cognium-dev#1995)?
 *
 * A flow names one source, so a request, a socket or a queue message mixed
 * into the same string is not in it. The answer therefore comes from the text:
 * the value at the sink is followed back through assignments and through the
 * calls of a helper, and every name and every call on the way has to be known.
 * Anything else (an unknown function, a field someone else sets, the parameter
 * of a callback) is a "no", and the finding keeps its severity.
 *
 * Java, JavaScript/TypeScript, Go, Rust, C#.
 */
import type { CallInfo, CircleIR, MethodInfo } from '../types/index.js';

type OperatorIR = Pick<CircleIR, 'meta' | 'types' | 'calls' | 'imports'> & Partial<Pick<CircleIR, 'dfg'>>;

/**
 * Variables a remote party can fill: the request a CGI program answers, what a
 * contributor chooses in a CI job (a branch, a title, a commit message, the
 * input of an action), and the command an SSH client asked for.
 */
const REMOTE_VARIABLE = new RegExp(`^(?:${[
  'HTTPS?_\\w+', 'QUERY_STRING\\w*', 'REQUEST_\\w+', 'REDIRECT_\\w+', 'PATH_(?:INFO|TRANSLATED)', 'CONTENT_(?:TYPE|LENGTH)',
  'REMOTE_\\w+', 'SERVER_NAME', 'SCRIPT_\\w+', 'DOCUMENT_URI', 'SSH_(?:ORIGINAL_COMMAND|CLIENT|CONNECTION)',
  'GITHUB_(?:HEAD_REF|BASE_REF|REF|REF_NAME|ACTOR|TRIGGERING_ACTOR|EVENT\\w*)', 'INPUT_\\w+',
  'CI_(?:COMMIT|MERGE_REQUEST|EXTERNAL_PULL_REQUEST)_(?!SHA$|SHORT_SHA$|BEFORE_SHA$)\\w+', 'CHANGE_\\w+', 'ghprb\\w+',
  'PR_\\w+', 'ISSUE_\\w+',
  '\\w*(?:BRANCH|TITLE|COMMENT|MESSAGE|MSG|DESCRIPTION|BODY|PULL_REQUEST|PAYLOAD|WEBHOOK|AUTHOR|COMMITTER|SUBJECT|USER_?NAME|TAG_NAME)\\w*',
  '\\w*_(?:TAG|REF)', 'GIT_PUSH_OPTION\\w*', 'HEAD',
].join('|')})$`, 'i');

/** Calls whose result holds nothing but their receiver and their arguments. */
const PURE_CALLS: ReadonlySet<string> = new Set([
  // text
  'trim', 'trimStart', 'trimEnd', 'strip', 'toString', 'slice', 'substring', 'substr', 'split', 'replace', 'replaceAll', 'replaceFirst',
  'concat', 'padStart', 'padEnd', 'toLowerCase', 'toUpperCase', 'join', 'format', 'valueOf', 'String', 'Number', 'parseInt',
  'encodeURIComponent', 'at', 'shift', 'pop', 'get', 'of', 'length', 'size', 'isEmpty', 'equals', 'startsWith', 'endsWith', 'includes',
  'ToString', 'Trim', 'TrimStart', 'TrimEnd', 'ToLower', 'ToUpper', 'Substring', 'Replace', 'Split', 'Concat', 'Join', 'Format',
  'Sprintf', 'Sprint', 'TrimSpace', 'TrimPrefix', 'TrimSuffix', 'Fields', 'Itoa', 'Quote', 'Arg', 'Args',
  // paths
  'resolve', 'normalize', 'basename', 'dirname', 'extname', 'relative', 'cwd', 'homedir', 'tmpdir', 'fileURLToPath', 'pathToFileURL',
  'getName', 'getPath', 'getAbsolutePath', 'getAbsoluteFile', 'getCanonicalPath', 'getCanonicalFile', 'getParent', 'getParentFile',
  'toPath', 'toFile', 'toAbsolutePath', 'toURI', 'toURL', 'Clean', 'Base', 'Dir', 'Abs', 'Ext', 'FromSlash', 'ToSlash',
  'Combine', 'GetFullPath', 'GetFileName', 'GetDirectoryName',
  // Rust conversions
  'to_string', 'to_owned', 'to_str', 'to_string_lossy', 'into', 'into_owned', 'into_string', 'into_os_string', 'clone', 'as_str',
  'as_ref', 'as_deref', 'as_bytes', 'as_path', 'as_os_str', 'to_path_buf', 'trim_start', 'trim_end', 'to_lowercase', 'to_uppercase',
  'unwrap', 'unwrap_or', 'unwrap_or_default', 'unwrap_or_else', 'expect', 'ok', 'nth', 'next', 'skip', 'collect', 'cloned', 'copied',
  'iter', 'into_iter', 'from', 'new', 'with_extension', 'len', 'display', 'arg',
  // command-line parsers
  'require', 'minimist', 'yargs', 'hideBin', 'mri', 'parseArgs', 'parse', 'parseSync', 'opts', 'option', 'argument', 'version', 'usage',
]);

/** The ones that exist as plain functions; any other needs a receiver, or an import from one of Node's own modules. */
const PURE_FUNCTIONS: ReadonlySet<string> = new Set([
  'String', 'Number', 'parseInt', 'encodeURIComponent', 'require', 'minimist', 'yargs', 'hideBin', 'mri', 'parseArgs', 'format',
]);

/** Calls that read a list or an object and do not change it. */
const READS_ONLY: ReadonlySet<string> = new Set([
  'exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork', 'log', 'info', 'error', 'stringify', 'join',
  'format', 'Command', 'ProcessBuilder', 'query', 'println', 'Println', 'Printf', 'String', 'if', 'for', 'while', 'switch',
  'len', 'isArray', 'keys', 'values', 'entries', 'includes', 'Join', 'Start',
  'require', 'minimist', 'yargs', 'hideBin', 'mri', 'parseArgs', 'parse', 'parseSync',
]);

/** The calls among them whose result cannot be changed: a text, a number, a path. */
const TEXT_CALLS: ReadonlySet<string> = new Set([
  'trim', 'trimStart', 'trimEnd', 'strip', 'toString', 'substring', 'substr', 'replace', 'replaceAll', 'replaceFirst', 'padStart', 'padEnd',
  'toLowerCase', 'toUpperCase', 'join', 'format', 'String', 'Number', 'parseInt', 'encodeURIComponent', 'length', 'size',
  'ToString', 'Trim', 'TrimStart', 'TrimEnd', 'ToLower', 'ToUpper', 'Substring', 'Replace', 'Join', 'Format', 'Sprintf', 'Sprint',
  'TrimSpace', 'TrimPrefix', 'TrimSuffix', 'Itoa', 'Quote', 'Arg', 'resolve', 'normalize', 'basename', 'dirname', 'extname', 'relative',
  'cwd', 'homedir', 'tmpdir', 'fileURLToPath', 'getName', 'getPath', 'getAbsolutePath', 'getAbsoluteFile', 'getCanonicalPath',
  'getCanonicalFile', 'getParent', 'getParentFile', 'toPath', 'toFile', 'toAbsolutePath', 'toURI', 'Clean', 'Base', 'Dir', 'Abs', 'Ext',
  'FromSlash', 'ToSlash', 'Combine', 'GetFullPath', 'GetFileName', 'GetDirectoryName',
]);

/** Fields of a command-line parser's result that hold a list or an object. */
const LIST_FIELDS: ReadonlySet<string> = new Set(['_', '$0', 'args', 'argv', 'values', 'positionals', 'positional', 'rest', 'options', 'env']);

/** Methods that read a list or an object, next to {@link PURE_CALLS}. */
const READ_METHODS: ReadonlySet<string> = new Set([
  'map', 'filter', 'forEach', 'some', 'every', 'find', 'findIndex', 'indexOf', 'lastIndexOf', 'has', 'hasOwnProperty', 'keys', 'values',
  'entries', 'contains', 'containsKey', 'getOrDefault', 'stream', 'toArray', 'hasNext', 'Contains', 'ContainsKey', 'Any', 'Select', 'Where', 'ToArray', 'ToList',
]);

/** Classes built from a text or a path. */
const PURE_CLASSES: ReadonlySet<string> = new Set([
  'File', 'URL', 'URI', 'Uri', 'String', 'StringBuilder', 'StringBuffer', 'FileInfo', 'DirectoryInfo', 'Command',
]);

/** Modules and classes whose static calls are judged by the name of the call. */
const NAMESPACES: ReadonlySet<string> = new Set([
  'path', 'Path', 'Paths', 'PathBuf', 'filepath', 'fmt', 'strings', 'strconv', 'os', 'url', 'util', 'process', 'String', 'Integer', 'Long',
  'OsString', 'File', 'flag', 'Vec', 'std', 'Boolean', 'Number', 'Command',
]);

/** Words that are no value of their own, and the types a cast or a generic names. */
const WORDS: ReadonlySet<string> = new Set([
  'new', 'await', 'async', 'true', 'false', 'null', 'undefined', 'nil', 'None', 'NaN', 'Infinity', 'typeof', 'as', 'mut', 'ref', 'in', 'range',
  '__dirname', '__filename', 'String', 'string', 'int', 'Integer', 'long', 'Long', 'number', 'any', 'boolean', 'bool', 'usize', 'str',
  'char', 'byte', 'Path', 'PathBuf', 'File', 'OsString', 'Vec', 'const', 'unknown', 'let',
]);

const OPERATOR = '__operator';
/** The same for the whole list of arguments. */
const OPERATOR_LIST = '__operators';
/** The arguments, a part of them (`os.Args[1:]`), or what a call makes of them. */
const LIST_OF_TEXTS = new RegExp(`${OPERATOR_LIST}\\b(?:\\s*\\(\\s*\\))?(?:\\s*\\[[^\\[\\]:]*:[^\\[\\]]*\\])?[^{\\[]*$`);
const REMOTE = '__remote';

/** After a place in masked code: something is written to it. */
const IS_WRITTEN = /^\s*(?:!(?!=)\s*)?(?:(?:[-+*/%|&^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])|\+\+|--|(?:of|in)\b)/;

/** Calls that make a command which can be changed before it runs, and what runs it. */
const COMMAND_MAKERS: ReadonlySet<string> = new Set(['ProcessBuilder', 'ProcessStartInfo', 'Command', 'CommandContext']);
const RUNS_COMMAND = /\.\s*(?:start|run|Run|Start|Output|CombinedOutput|output|status|spawn)\s*\(/;

/** Reads of a named environment variable or of the command line; group 1 is the name. Any other read is unknown. */
const OPERATOR_READS: Record<string, RegExp[]> = {
  java: [/(?<![\w$.])(?:java\.lang\.)?System\s*\.\s*(?:getenv|getProperty)\s*\(\s*"([\w.-]+)"\s*(?=[,)])/g],
  javascript: [
    /(?<![\w$.])process\s*\.\s*env\s*(?:\??\.\s*([A-Za-z_$][\w$]*)(?![\w$]|\s*\()|\[\s*(?:'([\w.-]+)'|"([\w.-]+)")\s*\])/g,
    /(?<![\w$.])process\s*\.\s*argv\b/g,
  ],
  go: [/(?<![\w.])os\s*\.\s*(?:Getenv|LookupEnv)\s*\(\s*"([\w.-]+)"\s*(?=\))/g, /(?<![\w.])os\s*\.\s*Args\b/g],
  rust: [
    /(?<![\w.:])(?:std\s*::\s*)?env\s*::\s*var(?:_os)?\s*\(\s*"([\w.-]+)"\s*(?=\))/g,
    /(?<![\w.:])(?:std\s*::\s*)?env\s*::\s*args(?:_os)?\s*(?=\()/g,
  ],
  csharp: [
    /(?<![\w.])(?:System\s*\.\s*)?Environment\s*\.\s*GetEnvironmentVariable\s*\(\s*"([\w.-]+)"\s*(?=[,)])/g,
    /(?<![\w.])(?:System\s*\.\s*)?Environment\s*\.\s*GetCommandLineArgs\s*(?=\()/g,
  ],
};
OPERATOR_READS.typescript = OPERATOR_READS.javascript!;

/**
 * The program changes its own environment or arguments: a read then gives what
 * was put there. JavaScript: {@link OperatorValues.changesProcess}.
 */
const CHANGES_ENVIRONMENT: Record<string, RegExp> = {
  java: /\bSystem\s*\.\s*(?:setProperty|setProperties)\s*\(/,
  go: /\bos\s*\.\s*(?:Setenv\s*\(|Args\b(?:\s*\[[^\]\n]*\])?\s*=(?!=))/,
  rust: /\bset_var\s*\(/,
  csharp: /\bSetEnvironmentVariable\s*\(/,
};

const COMMONS_CLI_READ = 'getOptionValues?|getParsedOptionValue|getArgs|getArgList|getOptionProperties';

const escaped = (name: string): string => name.replace(/\$/g, '\\$');
const named = (name: string): string => `(?<![\\w$.])${escaped(name)}(?![\\w$])`;

/**
 * `text` with comments and the contents of literals blanked, also their line
 * ends, so that a value over several rows reads as one; offsets kept. The
 * code inside a literal (`${x}`, C# `$"{x}"`, Rust `"{x}"`) stays, in
 * parentheses.
 */
export function maskCode(text: string, language: string): string {
  const out = text.split('');
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to && k < out.length; k++) out[k] = ' ';
  };
  const js = language === 'javascript' || language === 'typescript';
  /** Blank a literal's text from `i` to its end; returns the index after the closing `quote`. */
  const literal = (start: number, quote: string, o: { escapes: boolean; rows: boolean; code?: '${' | '{' }): number => {
    let i = start;
    while (i < text.length) {
      if (text.startsWith(quote, i)) return i + quote.length;
      if (text[i] === '\n' && !o.rows) return i;
      if (o.escapes && text[i] === '\\') { blank(i, i + 2); i += 2; continue; }
      if (o.code && text.startsWith(o.code, i) && !(o.code === '{' && text[i + 1] === '{')) {
        const open = i + o.code.length - 1;
        const end = closing(open);
        blank(i, open);
        out[open] = '(';
        if (text[end - 1] === '}') out[end - 1] = ')';
        const inner = text.slice(open + 1, end - 1);
        // `{total:N2}`: what follows the colon is a format, not code.
        const colon = o.code === '{' ? inner.search(/(?<!:):(?!:)/) : -1;
        const body = colon >= 0 ? inner.slice(0, colon) : inner;
        blank(open + 1, end - 1);
        [...maskCode(body, language)].forEach((c, k) => { out[open + 1 + k] = c; });
        i = end;
        continue;
      }
      if (o.code === '{' && text[i] === '{') { blank(i, i + 2); i += 2; continue; }
      blank(i, i + 1);
      i++;
    }
    return i;
  };
  /** Index after the literal that starts at `start` (a quote or a JS backtick); escapes, and in a template its `${…}`, skipped. */
  const skipLiteral = (start: number, quote: string): number => {
    for (let i = start + 1; i < text.length; i++) {
      const c = text[i]!;
      if (c === '\\' && !(quote === '`' && language === 'go')) { i++; continue; }
      if (c === quote) return i + 1;
      if (c === '\n' && quote !== '`' && language !== 'rust') return i;
      if (quote === '`' && js && c === '$' && text[i + 1] === '{') { i = closing(i + 1) - 1; continue; }
    }
    return text.length;
  };
  /** Index after the brace that closes the one at `open`, strings skipped. */
  const closing = (open: number): number => {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
      const c = text[i]!;
      if (c === '{') depth++;
      else if (c === '}' && --depth === 0) return i + 1;
      else if (c === '"' && language === 'rust') return i;
      else if (js && c === '/' && text[i + 1] === '/') {
        const end = text.indexOf('\n', i);
        if (end < 0) return text.length;
        i = end;
      } else if (js && c === '/' && text[i + 1] === '*') {
        const end = text.indexOf('*/', i + 2);
        if (end < 0) return text.length;
        i = end + 1;
      } else if (js && c === '/' && startsPattern(text.slice(Math.max(0, i - 40), i))) {
        const m = /^\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[a-z]*/.exec(text.slice(i, i + 2000));
        if (m) i += m[0].length - 1;
      } else if (js && c === '`') i = skipLiteral(i, '`') - 1;
      else if (js && (c === '"' || c === "'")) i = skipLiteral(i, c) - 1;
      else if (c === '"' || c === "'") {
        const end = text.indexOf(c, i + 1);
        if (end < 0) return text.length;
        i = end;
      }
    }
    return text.length;
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '/' && text[i + 1] === '/') {
      const end = text.indexOf('\n', i);
      blank(i, end < 0 ? text.length : end);
      i = end < 0 ? text.length : end;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      blank(i, end < 0 ? text.length : end + 2);
      i = end < 0 ? text.length : end + 2;
    } else if (c === '/' && js && startsPattern(text.slice(Math.max(0, i - 40), i))) {
      const m = /^\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[a-z]*/.exec(text.slice(i, i + 2000));
      if (m) { blank(i, i + m[0].length); out[i] = '"'; out[i + 1] = '"'; }
      i += m ? m[0].length : 1;
    } else if (c === '"' && text.startsWith('"""', i) && (language === 'java' || language === 'csharp')) {
      i = literal(i + 3, '"""', { escapes: language === 'java', rows: true, ...(text[i - 1] === '$' ? { code: '{' as const } : {}) });
    } else if (c === '"') {
      const raw = language === 'rust' ? /r(#*)$/.exec(text.slice(Math.max(0, i - 8), i)) : null;
      // C# `$"…"`, `@"…"`: the signs before the quote are no name.
      const signs = language === 'csharp' ? /[$@]{0,2}$/.exec(text.slice(Math.max(0, i - 2), i))![0] : '';
      blank(i - signs.length, i);
      const verbatim = signs.includes('@');
      const filled = language === 'rust' || signs.includes('$');
      i = literal(i + 1, raw ? `"${raw[1]}` : '"', { escapes: !raw && !verbatim, rows: verbatim || language === 'rust', ...(filled ? { code: '{' as const } : {}) });
    } else if (c === "'") {
      if (js) i = literal(i + 1, "'", { escapes: true, rows: false });
      else {
        // A character; a Rust lifetime (`'a`) has no closing quote.
        const m = /^'(?:\\[^\n']+|\\'|[^\\'\n])'/.exec(text.slice(i, i + 12));
        if (m) blank(i + 1, i + m[0].length - 1);
        i += m ? m[0].length : 1;
      }
    } else if (c === '`' && js) i = literal(i + 1, '`', { escapes: true, rows: true, code: '${' });
    else if (c === '`' && language === 'go') i = literal(i + 1, '`', { escapes: false, rows: true });
    else i++;
  }
  return out.join('');
}

/** Does the statement in masked code go on after the line end at `at`? `next` is the offset of what follows. */
function goesOn(masked: string, from: number, at: number, next: number, language: string): boolean {
  let last = at - 1;
  while (last >= from && /\s/.test(masked[last]!)) last--;
  if (last < from) return true;
  // Only a `;` or a block ends a statement there.
  if (language !== 'javascript' && language !== 'typescript' && language !== 'go') return !';{}'.includes(masked[last]!);
  if (/[-+*/%&|?:.(=<>^!~,[]/.test(masked[last]!) || /(?<![\w$.])(?:await|new|typeof|in|instanceof|as|return)$/.test(masked.slice(Math.max(from, last - 12), last + 1))) return true;
  return /^(?:[-+*/%&|?:.,=<>^([`]|!=|(?:in|instanceof|as|satisfies)(?![\w$]))/.test(masked.slice(next, next + 12));
}

/** Index after the value that starts at `from` in masked code: at its end of statement, a `,` or a bracket around it. */
function valueEnd(masked: string, from: number, loop: boolean, language: string): number {
  let depth = 0;
  for (let i = from; i < masked.length; i++) {
    const c = masked[i]!;
    if (loop && depth === 0 && c === '{') return i;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (depth-- === 0) return i; }
    else if (depth === 0 && (c === ';' || c === ',')) return i;
    else if (depth === 0 && c === '\n') {
      let next = i + 1;
      while (next < masked.length && /\s/.test(masked[next]!)) next++;
      if (!goesOn(masked, from, i, next, language)) return i;
      i = next - 1;
    }
  }
  return masked.length;
}

/** The argument is a function written out in the call: it runs later and is no part of the value. */
const isFunctionLiteral = (text: string): boolean =>
  /^(?:async\s+)?(?:function\b|func\s*\(|\([^()]*\)\s*(?::[^=]*)?(?:=>|->)|[A-Za-z_$][\w$]*\s*(?:=>|->))/.test(text.trim());

/** Which methods get the program's own arguments from outside the file: `main`, a Mojo setter. */
export type IsOperatorMethod = (method: MethodInfo) => boolean;

/** The functions a value from another file came in through; undefined for a value of the file itself. */
export type Entered = ReadonlySet<string> | undefined;

interface Scope { method: MethodInfo | undefined; from: number; to: number }
interface Assignment { target: string; from: number; loop: boolean }

/** The name `text` ends with, and whether `new` stands before it (`new java.io.File`). */
function lastName(text: string): { name: string; made: boolean } {
  let end = text.trimEnd().length;
  let name = '';
  for (;;) {
    let start = end;
    while (start > 0 && /[\w$]/.test(text[start - 1]!)) start--;
    const word = text.slice(start, end);
    if (name === '') name = word;
    const head = text.slice(0, start).trimEnd();
    if (!head.endsWith('.') || word === '') return { name, made: /(?<![\w$.])new$/.test(head) };
    end = head.slice(0, -1).trimEnd().length;
  }
}

/** Does a `/` after `before` open a regular expression? */
function startsPattern(before: string): boolean {
  const head = before.trimEnd();
  return head === '' || /[(,=:[!&|?{};]$|\breturn$/.test(head) || before.slice(head.length).includes('\n');
}

/** Offset of the bracket that is open at `at` in masked code (the one closed there, when `at` is a closing one), or -1. */
function opening(masked: string, at: number, limit = masked.length): number {
  let depth = ')]}'.includes(masked[at] ?? ' ') ? 0 : 1;
  for (let i = at; i >= 0 && at - i <= limit; i--) {
    const c = masked[i]!;
    if (c === ')' || c === ']' || c === '}') depth++;
    else if ((c === '(' || c === '[' || c === '{') && --depth === 0) return i;
  }
  return -1;
}

/** Index after the bracket that closes the one at `open` in masked code, or -1. */
function closingBracket(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return i + 1;
  }
  return -1;
}

/** The arguments between the brackets at `open` and before `close`, as they are written. */
function splitArguments(text: string, masked: string, open: number, close: number): string[] {
  const found: string[] = [];
  let depth = 0;
  let from = open + 1;
  for (let i = open + 1; i < close; i++) {
    const c = masked[i]!;
    if (i === close - 1 || (c === ',' && depth === 0)) {
      if (text.slice(from, i).trim() !== '') found.push(text.slice(from, i));
      from = i + 1;
    } else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
  }
  return found;
}

/** Which argument of the call opened at `open` holds the offset `at`. */
function argumentIndex(masked: string, open: number, at: number): number {
  let depth = 0;
  let index = 0;
  for (let i = open + 1; i < at; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) index++;
  }
  return index;
}

/** Follows values of one file; see the file comment. */
export class OperatorValues {
  private readonly text: string;
  private readonly masked: string;
  private readonly rowStart: number[];
  private readonly methods: MethodInfo[];
  private readonly known = new Map<string, boolean>();
  /** Scopes that do not bind a name. */
  private readonly absent = new Set<string>();
  private readonly commandLines: Set<string>;
  private readonly changesEnvironment: boolean;
  private readonly callsAt = new Map<number, CallInfo[]>();
  private readonly callsOf = new Map<string, CallInfo[]>();
  /** Where each name is written, and what the file exports; made on first use. */
  private offsets: Map<string, number[]> | undefined;
  private exported: string | undefined;

  constructor(private readonly ir: OperatorIR, lines: readonly string[], private readonly isOperatorMethod: IsOperatorMethod) {
    this.text = lines.join('\n');
    this.masked = maskCode(this.text, ir.meta.language);
    this.rowStart = [0];
    for (const l of lines) this.rowStart.push(this.rowStart[this.rowStart.length - 1]! + l.length + 1);
    this.methods = ir.types.flatMap(t => t.methods);
    this.changesEnvironment = ir.meta.language === 'javascript' || ir.meta.language === 'typescript'
      ? this.changesProcess() : CHANGES_ENVIRONMENT[ir.meta.language]?.test(this.masked) ?? false;
    for (const c of ir.calls) {
      push(this.callsAt, c.location.line, c);
      push(this.callsOf, c.method_name, c);
    }
    this.commandLines = new Set(ir.calls.filter(c => c.receiver_type === 'CommandLine' && /^\w+$/.test(c.receiver ?? '')).map(c => c.receiver!));
  }

  /**
   * Is every value the call or the assignment on `line` receives the
   * operator's? `sinkMethods` name the sinks there.
   */
  sinkIsOperators(line: number, sinkMethods: readonly string[], entered: Entered): boolean {
    const calls = this.outerCalls(line, sinkMethods);
    if (sinkMethods.length > 0 && sinkMethods.every(m => calls.some(c => c.method_name === m))) {
      // Without arguments (`path.toFile()`) the value is what the call is made on.
      if (sinkMethods.some(m => COMMAND_MAKERS.has(m)) && !this.commandIsOperators(line, entered)) return false;
      return calls.every(c => c.arguments.length > 0 || !sinkMethods.includes(c.method_name) || (!!c.receiver && this.expression(c.receiver, line, entered, 0)))
        && this.argumentsAreOperators(calls, line, entered);
    }
    const row = this.masked.slice(this.rowStart[line - 1], (this.rowStart[line] ?? 1) - 1);
    const eqs = [...row.matchAll(/(?<![=!<>])=(?![=>])/g)];
    return eqs.length > 0 && eqs.every(eq => this.valueAt(this.rowStart[line - 1]! + eq.index + 1, line, entered, false, 0));
  }

  /**
   * A command made on `line` can get more before it runs: in the rest of the
   * statement, or through the variable that holds it. Is all of that the
   * operator's too?
   */
  private commandIsOperators(line: number, entered: Entered): boolean {
    const m = this.masked;
    const from = this.rowStart[line - 1]!;
    // `ProcessBuilder pb = new …`, `cmd := exec.Command(…)`
    const eq = /^[^=()]*=(?![=>])/.exec(m.slice(from, this.rowStart[line]));
    const end = valueEnd(m, eq ? from + eq[0].length : from, false, this.ir.meta.language);
    for (let row = line + 1; row <= this.rowOf(end); row++) {
      if (!this.argumentsAreOperators(this.outerCalls(row).filter(c => this.rowStart[row - 1]! + c.location.column < end), row, entered)) return false;
    }
    if (RUNS_COMMAND.test(m.slice(from, end))) return true;
    if (!eq) return false;
    const name = lastName(eq[0].replace(/:?=$/, '')).name;
    const scope = this.scopes(line)[0]!;
    if (!scope.method || this.ir.meta.language === 'rust') return this.ir.meta.language === 'rust';
    for (const start of this.offsetsOf(name)) {
      if (start < from + eq[0].length || start >= scope.to) continue;
      const before = m.slice(Math.max(scope.from, start - 80), start).trimEnd();
      if (before.endsWith('.')) continue;
      const at = start + name.length;
      // `Process.Start(psi)`
      if (/^\s*\)/.test(m.slice(at, at + 40)) && /\bStart\s*\($/.test(before)) continue;
      const use = /^\s*\.\s*([\w$]+)\s*/.exec(m.slice(at, at + 200));
      if (!use) return false;
      const next = at + use[0].length;
      const row = this.rowOf(start);
      if (m[next] === '(') {
        const close = closingBracket(m, next);
        if (close < 0) return false;
        // `pb.command().add(q)`: what it hands out is changed.
        if (!RUNS_COMMAND.test(m.slice(at, next + 1)) && /^\s*\./.test(m.slice(close, close + 80))) return false;
        if (!splitArguments(this.text, m, next, close).every(a => this.expression(a, row, entered, 0))) return false;
      } else if (/^=(?!=)/.test(m.slice(next, next + 2))) {
        const value = this.text.slice(next + 1, valueEnd(m, next + 1, false, this.ir.meta.language)).trim();
        if (!/^os\.Std(?:in|out|err)$/.test(value) && !this.expression(value, row, entered, 0)) return false;
      } else if (/^(?:\.|\[|[-+]=)/.test(m.slice(next, next + 2))) return false;
    }
    return true;
  }

  /** The same for a place a cross-file path passes: what its calls hand on, or what it returns. */
  hopIsOperators(line: number, entered: Entered): boolean {
    if (!this.argumentsAreOperators(this.outerCalls(line), line, entered)) return false;
    const row = this.masked.slice(this.rowStart[line - 1], (this.rowStart[line] ?? 1) - 1);
    const ret = /(?<![\w$.])return(?![\w$])/.exec(row);
    // The rest of a value that starts on a row above is not looked at.
    const start = this.rowStart[line - 1]! + row.search(/\S|$/);
    if (!ret && line > 1 && goesOn(this.masked, 0, this.rowStart[line - 1]! - 1, start, this.ir.meta.language)) return false;
    return !ret || this.valueAt(this.rowStart[line - 1]! + ret.index + 6, line, entered, false, 0);
  }

  private argumentsAreOperators(calls: readonly CallInfo[], line: number, entered: Entered): boolean {
    return calls.every(c => c.arguments.every(a => isFunctionLiteral(a.expression ?? '') || this.expression(a.expression ?? '', line, entered, 0)));
  }

  /**
   * The calls on `line` that are not an argument of another one there, the
   * sinks in any case. What wraps a sink (`console.log(readFileSync(x))`) or
   * runs in its callback gets the value after it and does not count.
   */
  private outerCalls(line: number, sinkMethods: readonly string[] = []): CallInfo[] {
    const at = this.callsAt.get(line) ?? [];
    const isSink = (c: CallInfo): boolean => sinkMethods.includes(c.method_name);
    const holds = (outer: CallInfo, c: CallInfo): boolean => outer !== c && outer.arguments.some(a => (a.expression ?? '').includes(`${c.method_name}(`));
    const isNested = (c: CallInfo): boolean => at.some(o => o !== c && o.arguments.some(a =>
      (!isFunctionLiteral(a.expression ?? '') || isSink(o)) && (a.expression ?? '').includes(`${c.method_name}(`)));
    return at.filter(c => isSink(c) || (!isNested(c) && !at.some(o => isSink(o) && holds(c, o))));
  }

  private valueAt(from: number, line: number, entered: Entered, loop: boolean, depth: number): boolean {
    const end = valueEnd(this.masked, from, loop, this.ir.meta.language);
    // `a, b := f(), g()`: which value is whose is not worked out.
    if (this.ir.meta.language === 'go' && this.masked[end] === ',') return false;
    return this.expression(this.text.slice(from, end), line, entered, depth);
  }

  /** `text` with the operator's reads replaced by one word. */
  private withReads(text: string): string {
    let t = text;
    for (const re of OPERATOR_READS[this.ir.meta.language] ?? []) {
      t = t.replace(re, (all: string, ...rest: unknown[]) => {
        // The groups come before the offset.
        const name = rest.slice(0, rest.findIndex(r => typeof r === 'number')).find((r): r is string => typeof r === 'string');
        if (name === undefined) return OPERATOR_LIST;
        if (!REMOTE_VARIABLE.test(name)) return /\(/.test(all) ? `${OPERATOR}(""` : OPERATOR;
        return REMOTE;
      });
    }
    // A module of the project can hold anything.
    t = t.replace(/(?<![\w$.])require\s*\(\s*(['"])\.[^'"]*\1\s*\)/g, REMOTE);
    if (this.commandLines.size > 0) {
      t = t.replace(new RegExp(`(?<![\\w$.])(\\w+)\\s*\\.\\s*(?:${COMMONS_CLI_READ})\\s*(?=\\()`, 'g'), (all: string, name: string) =>
        (this.commandLines.has(name) ? /Value\s*$/.test(all) ? OPERATOR : OPERATOR_LIST : all));
    }
    return t;
  }

  /** Is the value of the expression `raw`, read on `line`, the operator's alone? */
  private expression(raw: string, line: number, entered: Entered, depth: number): boolean {
    if (this.changesEnvironment || depth > 12 || raw.length > 4000) return false;
    const text = maskCode(this.withReads(raw), this.ir.meta.language);
    // A name outside ASCII, or with an escape, is not read below.
    if (/[\u0080-\uffff\\]/.test(text)) return false;
    if (/=>|->|\bfunction\b|\bfunc\b|(?<!\|)\|(?!\|)|(?<![=!<>])=(?!=)/.test(text)) return false;
    for (const m of text.matchAll(/(?<![\w$])[A-Za-z_$][\w$]*/g)) {
      const word = m[0];
      const before = text.slice(0, m.index).trimEnd();
      const after = text.slice(m.index + word.length);
      const member = /(?:(?<!\.\.)\.|::)$/.test(before);
      if (word === OPERATOR || word === OPERATOR_LIST) continue;
      if (/^\s*(?:!\s*)?(?:::\s*<[^()]*>\s*)?\(/.test(after)) {
        const allowed = PURE_CALLS.has(word) || (/\bnew$/.test(before) && PURE_CLASSES.has(word));
        // A function of the file with that name does what it likes.
        if (!allowed || (!member && !/\bnew$/.test(before) && !this.isPureFunction(word))) return false;
        // `require('minimist')(argv)` is a call of a parser; a module by itself is no value.
        if (word === 'require' && !member && !/^\s*\([^()]*\)\s*(?:\.\s*\w+\s*)?\(/.test(after)) return false;
        continue;
      }
      if (member) continue;
      if (/^\s*:(?!:)/.test(after) && /[{,(]$/.test(before)) continue;
      const namespace = NAMESPACES.has(word) && /^(?:\s*(?:\.|::)\s*\w+)+\s*(?:::\s*<[^()]*>\s*)?\(|^\s*\.\s*(?:sep|delimiter|separator)\b/.test(after);
      if (namespace && this.isModule(word)) continue;
      const bound = this.name(word, line, entered, depth + 1);
      if (bound === false) return false;
      if (bound === undefined && !WORDS.has(word) && !namespace) return false;
    }
    return true;
  }

  /** Is a call of `name` without a receiver one of the calls that add nothing? */
  private isPureFunction(name: string): boolean {
    if (this.methods.some(f => f.name === name)) return false;
    return PURE_FUNCTIONS.has(name)
      || new RegExp(`\\{[^{}]*${named(name)}[^{}]*\\}\\s*(?:=\\s*require\\s*\\(|from)\\s*['"](?:node:)?(?:path|url|util|os)['"]`).test(this.text);
  }

  /** Does the file bind `name` once, to a package: `const path = require('path')`? */
  private isModule(name: string): boolean {
    return (this.text.match(new RegExp(`\\b(?:const|let|var)\\s+${escaped(name)}(?![\\w$])`, 'g')) ?? []).length === 1
      && new RegExp(`\\b(?:const|let|var)\\s+${escaped(name)}\\s*=\\s*require\\s*\\(\\s*['"][^.'"]`).test(this.text)
      && !this.methods.some(m => m.parameters.some(q => q.name === name));
  }

  /** The functions around `line`, innermost first, then the file. */
  private scopes(line: number): Scope[] {
    const around = this.methods
      .filter(m => m.start_line <= line && line <= m.end_line)
      .sort((a, b) => (a.end_line - a.start_line) - (b.end_line - b.start_line));
    return [
      ...around.map(m => ({ method: m, from: this.rowStart[m.start_line - 1] ?? 0, to: this.rowStart[m.end_line] ?? this.text.length })),
      { method: undefined, from: 0, to: this.text.length },
    ];
  }

  /** Is the variable `name` the operator's? Undefined when the file does not bind it. */
  private name(name: string, line: number, entered: Entered, depth: number): boolean | undefined {
    for (const scope of this.scopes(line)) {
      const place = `${scope.from}:${scope.to}:${name}`;
      if (this.absent.has(place)) continue;
      const key = `${place}:${entered ? [...entered].join() : ''}`;
      const known = this.known.get(key);
      if (known !== undefined) return known;
      const index = scope.method?.parameters.findIndex(p => p.name === name) ?? -1;
      const values = this.assignments(name, scope);
      const callback = index < 0 && this.isCallbackParameter(name, scope);
      if (index < 0 && !callback && values.length === 0) { this.absent.add(place); continue; }
      // A value that depends on itself (`cmd = cmd.trim()`) is decided by the rest.
      this.known.set(key, true);
      const ok = !callback && !this.isChanged(name, scope, values, index) && this.isPrivate(name, scope)
        && (index < 0 || this.parameter(scope.method!, index, entered, depth))
        && values.every(v => this.assigned(v, entered, depth));
      // A yes given while this counted as a yes has to be decided again; a no stays one.
      if (!ok) for (const [k, yes] of this.known) if (yes) this.known.delete(k);
      this.known.set(key, ok);
      return ok;
    }
    return undefined;
  }

  private rowOf(offset: number): number {
    let lo = 0;
    let hi = this.rowStart.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.rowStart[mid]! <= offset) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  }

  /** Where `name` gets a value in `scope`: the text of the pattern before the `=`, and the offset after it. */
  private assignments(name: string, scope: Scope): Assignment[] {
    const code = this.masked.slice(scope.from, scope.to);
    // In the file's scope also as a field: `this.name =`.
    const start = scope.method ? '(?<![\\w$.])' : '(?<![\\w$])';
    const id = `${start}${escaped(name)}(?![\\w$])`;
    const re = new RegExp([
      `(${id}\\s*(?:,\\s*[\\w$]+\\s*)*(?::(?!:)[^=;,(){}\\n]*)?(?:\\|\\||\\?\\?|&&|[-+*/%])?:?=(?![=>]))`,
      `([\\[{(][^()\\[\\]{};=]*${id}[^()\\[\\]{};=]*[\\])}]\\s*:?=(?![=>]))`,
      `(\\bfor(?:each)?\\s*\\(?[^;(){}=\\n]*${id}\\s*(?:\\b(?:of|in)\\b|:(?![:=])))`,
    ].join('|'), 'g');
    return [...code.matchAll(re)].map(m => ({
      target: m[0], from: scope.from + m.index + m[0].length, loop: m[3] !== undefined || /^\s*range\b/.test(code.slice(m.index + m[0].length, m.index + m[0].length + 20)),
    }));
  }

  private assigned(v: Assignment, entered: Entered, depth: number): boolean {
    // `const { NAME } = process.env`
    if (/^[{]/.test(v.target) && /^\s*process\s*\.\s*env\s*(?:[;\n,]|$)/.test(this.text.slice(v.from, v.from + 60))) {
      // `...rest` holds every variable.
      return !v.target.includes('...') && !(v.target.match(/[A-Za-z_$][\w$]*/g) ?? []).some(k => REMOTE_VARIABLE.test(k));
    }
    // Rust `if let Some(x) = …` and the like end at the block, as a loop does.
    const block = v.loop || /\b(?:if|while)\s+let\b[^;\n]*$/.test(this.masked.slice(Math.max(0, v.from - 200), v.from));
    return this.valueAt(v.from, this.rowOf(v.from), entered, block, depth);
  }

  /** `name` is a parameter of a function the IR does not list: a callback, a lambda. */
  private isCallbackParameter(name: string, scope: Scope): boolean {
    const from = this.rowOf(scope.from);
    const to = this.rowOf(Math.max(scope.from, scope.to - 1));
    if ((this.ir.dfg?.defs ?? []).some(d => d.kind === 'param' && d.variable === name && d.line >= from && d.line <= to
      && !this.methods.some(m => m.start_line <= d.line && d.line <= m.end_line && m.parameters.some(p => p.name === name)))) return true;
    const code = this.masked.slice(scope.from, scope.to);
    return new RegExp(`${named(name)}\\s*(?:=>|->)|\\([^()]*${named(name)}[^()]*\\)\\s*(?::[^=;{}()]*)?(?:=>|->)`
      + `|\\bcatch\\s*\\([^()]*${named(name)}`).test(code);
  }

  /** Is `name` changed other than by an assignment: a method that adds to it, a field, or its address handed out? */
  private isMutated(name: string, scope: Scope): boolean {
    const code = this.masked.slice(scope.from, scope.to);
    const id = named(name);
    const address = this.ir.meta.language === 'rust' ? '&\\s*mut\\s+' : this.ir.meta.language === 'go' ? '(?<!&)&\\s*' : '\\b(?:out|ref)\\s+';
    if (new RegExp(`${address}${id}`).test(code)) return true;
    if (new RegExp(`${id}(?:\\s*\\??\\.\\s*[\\w$]+|\\s*\\[[^\\]\\n]*\\])+\\s*(?:[-+*/%|&^]|\\*\\*|<<|>>>?|&&|\\|\\||\\?\\?)?=(?![=>])`).test(code)) return true;
    return new RegExp(`${id}\\s*\\.\\s*(?:push\\w*|unshift|append\\w*|add\\w*|put\\w*|insert\\w*|set\\w*|splice|extend\\w*|write\\w*|read\\w*|args?\\b|envs?\\b|current_dir|Append\\w*|Add\\w*|Insert\\w*|Write\\w*|Push\\w*)\\s*\\(`).test(code);
  }

  /** The same, or can something else change the list or the object it holds? */
  private isChanged(name: string, scope: Scope, values: readonly Assignment[], index: number): boolean {
    if (this.isMutated(name, scope)) return true;
    // Rust lets nothing else change it without `&mut`.
    if (this.ir.meta.language === 'rust' || this.isText(name, scope, values, index, 0)) return false;
    return !this.isOnlyRead(name, scope, values, index, 0);
  }

  /**
   * JS/TS: does the file do anything with `process.env` or `process.argv` but
   * read them, or set a variable to a fixed text (`process.env.NODE_ENV = 'test'`)?
   */
  private changesProcess(): boolean {
    const m = this.masked;
    // The module under another name: `import { env } from 'node:process'`.
    for (const at of this.text.matchAll(/(['"`])(?:node:)?process\1/g)) {
      if (!/\bimport\s+process\s+from$|\b(?:const|let|var)\s+process\s*=\s*require\s*\($/.test(this.text.slice(Math.max(0, at.index - 80), at.index).trimEnd())) return true;
    }
    for (const start of this.offsetsOf('process')) {
      let at = start + 'process'.length;
      const next = (re: RegExp): RegExpExecArray | null => re.exec(m.slice(at, at + 200));
      const before = m.slice(Math.max(0, start - 80), start).trimEnd();
      const list = next(/^\s*(?:!\s*)?\??\.\s*(env|argv)(?![\w$])/);
      if (!list) {
        // `process.exit()`, `queue.process(job)`, `typeof process`, `import process from`.
        if (next(/^\s*(?:!\s*)?\??\.\s*[A-Za-z_$]/) || next(/^\s+from\b|^\s*=\s*require\b/)) continue;
        if (/(?<![\w$.])typeof$/.test(before) && !next(/^\s*(?:\?\.|\[)/)) continue;
        if (/(?<!\.)\.$/.test(before) && (next(/^\s*\(/) || (/(?<![\w$.])this\s*\.$/.test(before) && !next(/^\s*\[/)))) continue;
        return true;
      }
      at += list[0].length;
      const field = next(/^\s*\??\.\s*([\w$]+)/);
      const bracket = next(/^\s*(?:\?\.\s*)?\[/);
      if (field && list[1] === 'argv') {
        // The function given to `map` and the like gets the list itself.
        if (!/^(?:length|slice|includes|indexOf|at|join|concat|shift)$/.test(field[1]!)) return true;
        continue;
      }
      if (field) at += field[0].length;
      else if (bracket) {
        at = closingBracket(m, at + bracket[0].length - 1);
        if (at < 0) return true;
      } else {
        if (!this.isHandedOn(start, at)) return true;
        continue;
      }
      const set = next(IS_WRITTEN);
      if (set && !/^\s*(["'`])\s*\1\s*(?:[;\n)]|$)/.test(m.slice(at + set[0].length, at + set[0].length + 200))) return true;
      if (/[[{,:]$/.test(before) && this.isPattern(start)) return true;
    }
    return false;
  }

  /** Whole `process.env` or `process.argv` at `start`..`end`: only read there, or by the one name it is given? */
  private isHandedOn(start: number, end: number): boolean {
    const m = this.masked;
    const before = m.slice(Math.max(0, start - 80), start);
    // The environment of a program that is started; the pattern of `const { A } = process.env`.
    if (/(?<![\w$.])env\s*:\s*$/.test(before) || /\}\s*=\s*$|\]\s*=\s*$/.test(before)) return true;
    const alias = /(?<![\w$.])const\s+([\w$]+)\s*(?::[^=;]*)?=\s*$/.exec(before)?.[1];
    if (alias !== undefined) {
      const scope: Scope = { method: undefined, from: 0, to: m.length };
      const values = this.assignments(alias, scope);
      return /^\s*(?:[;\n]|$)/.test(m.slice(end, end + 80)) && !this.isMutated(alias, scope) && this.isOnlyRead(alias, scope, values, -1, 0);
    }
    return this.isRead(start, end, 0);
  }

  /** Is the place at `at` inside a pattern that is assigned to: `[process.env.A] = list`? */
  private isPattern(at: number): boolean {
    for (let open = opening(this.masked, at - 1, 2000); open >= 0 && this.masked[open] !== '('; open = opening(this.masked, open - 1, 2000)) {
      const end = closingBracket(this.masked, open);
      if (end < 0 || /^\s*(?:=(?![=>])|(?:of|in)\b)/.test(this.masked.slice(end, end + 80))) return true;
      if (open === 0) break;
    }
    return false;
  }

  /** Can the value of the variable not be changed in place: is it a text, a number or a path, no list and no object? */
  private isText(name: string, scope: Scope, values: readonly Assignment[], index: number, depth: number): boolean {
    if (depth > 6) return false;
    if (index >= 0) {
      const method = scope.method!;
      const type = method.parameters[index]!.type ?? '';
      if (!/^(?:String|string|int|long|boolean|bool|number)$/.test(type)) {
        const calls = this.callsOf.get(method.name) ?? [];
        if (type !== '' && type !== 'any' || calls.length === 0 || !calls.every(c => {
          const arg = c.arguments.find(a => a.position === index)?.expression;
          return arg !== undefined && this.isTextValue(arg, c.location.line, depth + 1);
        })) return false;
      }
    }
    return values.every(v => {
      const line = this.rowOf(v.from);
      const raw = this.text.slice(v.from, valueEnd(this.masked, v.from, v.loop, this.ir.meta.language));
      if (/(?<![\w$.])(?:String|string)\s+[\w$]+\s*=$/.test(v.target)) return true;
      const list = maskCode(this.withReads(raw), this.ir.meta.language);
      // An element of the command line, or a field of what a parser made of it.
      if (v.loop) return LIST_OF_TEXTS.test(list);
      if (/^[[{(]/.test(v.target)) return !v.target.includes('...') && !LIST_FIELDS.has(name) && (/^\s*process\s*\.\s*env\s*$/.test(raw) || LIST_OF_TEXTS.test(list));
      return this.isTextValue(raw, line, depth + 1);
    });
  }

  /** The same for an expression read on `line`. */
  private isTextValue(raw: string, line: number, depth: number): boolean {
    if (depth > 6) return false;
    const text = maskCode(this.withReads(raw), this.ir.meta.language).trim();
    // `a || b`, `c ? a : b`: each may be the value.
    const parts: string[] = [];
    let level = 0;
    let from = 0;
    let sum = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i]!;
      if ('([{'.includes(c)) level++;
      else if (')]}'.includes(c)) level--;
      else if (level > 0) continue;
      else if (c === '+') sum = true;
      else if (/[|&?:]/.test(c) && !/^\?\.\D/.test(text.slice(i, i + 3)) && !text.startsWith('::', i) && text[i - 1] !== ':') {
        if (c === '?' && text[i + 1] !== '?' && text[i - 1] !== '?') sum = false;
        else if (i > from) { parts.push(sum ? '""' : text.slice(from, i)); sum = false; }
        from = i + 1;
      }
    }
    parts.push(sum ? '""' : text.slice(from));
    return parts.every(p => p.trim() === '' || this.isTextPart(p.trim(), line, depth));
  }

  private isTextPart(part: string, line: number, depth: number): boolean {
    if (/^(?:(["'`])[^"'`]*\1|[\d.]+|true|false|null|undefined|nil)$/.test(part) || /^\(\s*(?:String|string)\s*\)/.test(part)) return true;
    if (new RegExp(`^${OPERATOR}(?:\\s*\\([^()]*\\))?$`).test(part)) return true;
    if (part.endsWith(')')) {
      const open = opening(part, part.length - 1);
      const callee = lastName(part.slice(0, Math.max(open, 0)));
      if (callee.name === '') return open === 0 && this.isTextValue(part.slice(1, -1), line, depth + 1);
      return callee.made ? /^(?:File|URI|Uri|String|FileInfo|DirectoryInfo)$/.test(callee.name) : TEXT_CALLS.has(callee.name);
    }
    if (part.endsWith(']')) {
      const at = Math.max(opening(part, part.length - 1), 0);
      const list = part.slice(0, at).trim();
      // Go `os.Args[1:]` is a list.
      if (/^[^?]*:/.test(part.slice(at))) return false;
      if (new RegExp(`^${OPERATOR_LIST}(?:\\s*\\(\\s*\\))?(?:\\s*\\.\\s*slice\\s*\\([^()]*\\))?$`).test(list) || /\.\s*(?:split|Split)\s*\([^()]*\)$/.test(list)) return true;
      return /^[\w$]+$/.test(list) && this.lookUp(list, line, (scope, values, index) =>
        (index < 0 || this.isOperatorMethod(scope.method!) || /^(?:String|string)\s*\[\]$/.test(scope.method!.parameters[index]!.type ?? ''))
        && values.every(v => LIST_OF_TEXTS.test(this.withReads(this.text.slice(v.from, valueEnd(this.masked, v.from, v.loop, this.ir.meta.language)))))) === true;
    }
    if (/^[\w$]+$/.test(part)) return this.lookUp(part, line, (scope, values, index) => this.isText(part, scope, values, index, depth + 1)) === true;
    const field = /^([\w$]+)\s*\??\.\s*([\w$]+)$/.exec(part);
    return !!field && !LIST_FIELDS.has(field[2]!)
      && this.lookUp(field[1]!, line, (_, values, index) => index < 0 && !values.some(v => this.isNested(v))) === true;
  }

  /** `then` for the innermost scope that binds `name`. */
  private lookUp(name: string, line: number, then: (scope: Scope, values: Assignment[], index: number) => boolean): boolean | undefined {
    for (const scope of this.scopes(line)) {
      const index = scope.method?.parameters.findIndex(p => p.name === name) ?? -1;
      const values = this.assignments(name, scope);
      if (index >= 0 || values.length > 0) return then(scope, values, index);
    }
    return undefined;
  }

  /** A list or an object written out, with another one in it. */
  private isNested(v: Assignment): boolean {
    const text = this.masked.slice(v.from, valueEnd(this.masked, v.from, v.loop, this.ir.meta.language)).trim();
    return /^[[{]/.test(text) && /[[{]/.test(text.slice(1));
  }

  /** Can the parameter get a list or an object with another one in it? */
  private mayGetNested(method: MethodInfo, index: number): boolean {
    if (this.isOperatorMethod(method) || /^(?:(?:String|string)\s*(?:\[\]|\.\.\.)|\[\]string)$/.test(method.parameters[index]!.type ?? '')) return false;
    return !(this.callsOf.get(method.name) ?? []).every(c => {
      const arg = maskCode(c.arguments.find(a => a.position === index)?.expression ?? '[[', this.ir.meta.language).trim();
      if (/^[\w$]+$/.test(arg)) return this.lookUp(arg, c.location.line, (_, values, at) => at < 0 && !values.some(v => this.isNested(v))) === true;
      return !/[[{]/.test(arg.slice(1));
    });
  }

  /**
   * Is a list or an object only read in `scope`? Whatever gives it another
   * name, stores it, returns it, exports it or hands it to a function that is
   * not known to read may lead to a change, so only the reads are listed.
   */
  private isOnlyRead(name: string, scope: Scope, values: readonly Assignment[], index: number, depth: number): boolean {
    if (depth > 4) return false;
    const m = this.masked;
    let nested = (index >= 0 && this.mayGetNested(scope.method!, index)) || values.some(v => this.isNested(v));
    // `opts.sub.cmd`: a field that holds an object itself.
    nested ||= new RegExp(`${named(name)}\\s*\\??\\.\\s*[\\w$]+\\s*(?:\\??\\.\\s*(?!length\\b)[\\w$]+(?![\\w$]|\\s*\\()|\\[)`).test(m.slice(scope.from, scope.to));
    const builder = values.some(v => /^\s*new\s+String(?:Builder|Buffer)\b/.test(m.slice(v.from, v.from + 40)));
    let first = index >= 0;
    for (const start of this.offsetsOf(name)) {
      if (start < scope.from || start >= scope.to) continue;
      // Its own place in the parameter list.
      if (first) { first = false; continue; }
      const before = m.slice(Math.max(scope.from, start - 80), start);
      if (/(?<!\.)\.\s*$/.test(before) && !/(?<![\w$.])this\s*\.\s*$/.test(before)) continue;
      // A key: `{ env: … }`.
      if (/[{,]\s*$/.test(before) && /^\s*:(?!:)/.test(m.slice(start + name.length, start + name.length + 80))) continue;
      if (values.some(v => start >= v.from - v.target.length && start < v.from)) {
        if (/(?<![\w$.])export\s+(?:const|let|var)\s+$/.test(before)) return false;
        continue;
      }
      let at = start + name.length;
      let holder = true;
      for (;;) {
        const step = /^\s*(?:\??\.\s*([\w$]+)|(?:\?\.\s*)?\[)/.exec(m.slice(at, at + 200));
        if (!step) break;
        at += step[0].length;
        if (step[1] === undefined) {
          at = closingBracket(m, at - 1);
          if (at < 0 || /^\s*\(/.test(m.slice(at, at + 40))) return false;
          holder = nested;
        } else if (/^\s*\(/.test(m.slice(at, at + 40))) {
          if (!PURE_CALLS.has(step[1]) && !READ_METHODS.has(step[1]) || (builder && step[1] === 'replace')) return false;
          // The third parameter of a callback is the list itself.
          if (READ_METHODS.has(step[1]) && /^\s*\(\s*(?:async\s*)?(?:function\b[^()]*)?\([^()]*,[^()]*,/.test(m.slice(at, at + 200))) return false;
          holder = false;
          break;
        } else holder = nested || LIST_FIELDS.has(step[1]);
      }
      if (at > start + name.length && (IS_WRITTEN.test(m.slice(at, at + 80)) || /(?:\+\+|--)\s*$/.test(before))) return false;
      if (at > start + name.length && /[[{,:]\s*$/.test(before) && this.isPattern(start)) return false;
      if (holder && !this.isRead(start, at, depth)) return false;
    }
    return true;
  }

  /** Is the list or object at `start`..`end` in the masked code only looked at there? */
  private isRead(start: number, end: number, depth: number): boolean {
    const m = this.masked;
    const before = m.slice(Math.max(0, start - 80), start);
    const after = m.slice(end, end + 80);
    if (/^\s*(?:;|$)/.test(after) && /(?<![\w$.])(?:let|var)\s+$|\]\s*$/.test(before)) return true;
    if (/^\s*(?:[!=]==?|&&|\?(?![.?]))/.test(after) || /(?:(?<![\w$.])typeof\s+|!\s*)$/.test(before)) return true;
    if (/(?<![\w$.])(?:of|in|range)\s+(?:\.\.\.)?$/.test(before) || /\bfor\s*\([^()]*(?<!:):\s*$/.test(before)) return true;
    if (/\.\.\.$/.test(before) && !/\(\s*\.\.\.$/.test(before)) return true;
    if (!/^\s*[,)]/.test(after) || !/[(,]\s*(?:\.\.\.)?$/.test(before)) return false;
    const open = opening(m, start - 1, 2000);
    if (open < 0 || m[open] !== '(') return false;
    const head = m.slice(Math.max(0, open - 80), open);
    // `require('minimist')(argv)`
    if (/(?<![\w$.])require\s*\(\s*(["'])\s*\1\s*\)$/.test(head.trimEnd())) return !/require\s*\(\s*['"]\./.test(this.text.slice(Math.max(0, open - 80), open));
    const callee = lastName(head).name;
    if (callee === '') return false;
    const position = argumentIndex(m, open, start);
    // A function of the file that only reads its parameter.
    const methods = this.methods.filter(f => f.name === callee);
    if (methods.length === 0) return callee === 'assign' ? position > 0 : READS_ONLY.has(callee);
        const p = methods[0]?.parameters[position];
    if (methods.length !== 1 || !p) return false;
    const method = methods[0]!;
    const scope = { method, from: this.rowStart[method.start_line - 1] ?? 0, to: this.rowStart[method.end_line] ?? this.text.length };
    return this.isOnlyRead(p.name, scope, this.assignments(p.name, scope), position, depth + 1);
  }

  /** A Java or C# field, or a Go variable of the package, that other files can set is not known. */
  private isPrivate(name: string, scope: Scope): boolean {
    if (scope.method) return true;
    const language = this.ir.meta.language;
    if (language === 'java' || language === 'csharp') {
      return new RegExp(`\\b(?:private|final|const|readonly)\\b[^;={}()]*${named(name)}`).test(this.masked);
    }
    return !(language === 'go' && /^[A-Z]/.test(name));
  }

  /** Does the parameter get the operator's values from every call? */
  private parameter(method: MethodInfo, index: number, entered: Entered, depth: number): boolean {
    if (entered?.has(method.name)) return true;
    const name = method.name;
    const calls = this.callsOf.get(name) ?? [];
    const allOperators = (): boolean => calls.every(c => {
      const arg = c.arguments.find(a => a.position === index)?.expression;
      return arg !== undefined && arg !== '' && !arg.startsWith('...') && this.expression(arg, c.location.line, entered, depth);
    });
    if (this.isOperatorMethod(method)) return allOperators();
    if (!name || this.methods.filter(m => m.name === name).length !== 1 || this.isVisible(method)) return false;
    // Handed out as a value (`app.get('/', run)`), it can get anything.
    for (const at of this.offsetsOf(name)) {
      if (!/^\s*(?:<[^()]*>\s*)?\(/.test(this.masked.slice(at + name.length, at + name.length + 200))
        && !/\b(?:const|let|var)\s+$/.test(this.masked.slice(Math.max(0, at - 8), at))) return false;
    }
    return calls.length > 0 && allOperators();
  }

  /** Can another file call the method? */
  private isVisible(method: MethodInfo): boolean {
    const language = this.ir.meta.language;
    if (language === 'java' || language === 'csharp') return method.modifiers.some(m => m === 'public' || m === 'protected');
    if (language === 'go') return /^[A-Z]/.test(method.name);
    const head = this.masked.slice(this.rowStart[method.start_line - 1], this.rowStart[method.start_line]);
    if (language === 'rust') return /\bpub\b/.test(head);
    this.exported ??= (this.masked.match(/(?<![\w$.])(?:export|(?:module\s*\.\s*)?exports)(?![\w$])[^;]*/g) ?? []).join(';');
    return /(?<![\w$.])(?:export|exports)(?![\w$])/.test(head) || new RegExp(`${named(method.name)}(?!\\s*\\()`).test(this.exported);
  }

  private offsetsOf(name: string): readonly number[] {
    if (!this.offsets) {
      this.offsets = new Map();
      for (const m of this.masked.matchAll(/(?<![\w$])[A-Za-z_$][\w$]*/g)) push(this.offsets, m[0], m.index);
    }
    return this.offsets.get(name) ?? [];
  }
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}
