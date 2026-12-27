/**
 * cognium-dev#1856: the lines a JS/TS reject guard (`if (!/^[a-z]+$/.test(n))
 * return …;`) covers. A guard cleans the variable it tests and the values made
 * only of it; a line that also reads another request value, or another tainted
 * name, is not covered. Read from source text, with string literals blanked
 * so the `n` of `"WHERE n = '"` is not a read of `n`, and property names after
 * a `.` are not reads either.
 */

import type { SinkType, TaintFlowInfo } from '../types/index.js';
import { expressRegistrations } from './js-express-handlers.js';
import { maskJsLiterals } from './js-operand-text.js';
import { readRegexLiteral } from './js-crlf-strip.js';

/** A reject guard: the line where its body ends (0-based) and the names it tests. */
export interface JsRejectGuard {
  /** 0-based line the guard starts on. */
  startLine: number;
  /** 0-based line its body (with the `return` / `throw`) ends on. */
  endLine: number;
  /** The names the guard tests. */
  names: readonly string[];
  /**
   * The checked value can hold `%`, so a URI decoding of it can hold any
   * character. A list, or a pattern of letters and digits, cannot.
   */
  admitsPercent?: boolean;
  /**
   * The guard checks a pattern (`/^[\w-]+$/`), not a list: the value can still
   * be the name of any program (cognium-dev#1848).
   */
  byPattern?: boolean;
}

/** How a statement reads a value no guard cleans: as it is, or only through an HTML encoder. */
export type ReadsBelow = 'raw' | 'html-encoded';

/** The names guards clean on a line, for the sink types they clean them for. */
export interface JsGuardedNames {
  /** 1-based line. */
  line: number;
  names: ReadonlySet<string>;
  sinkTypes: readonly SinkType[];
  /** The sink's statement reads, on a line below it, a value no guard cleans (`JsGuardLines.readsBelow`). */
  readsBelow?: ReadsBelow;
}

/** What a line reads that a guard does not clean. */
export interface JsGuardTaint {
  /** Names the file's tracker holds as tainted. */
  tainted: ReadonlySet<string>;
  /** True when the text reads the request (or another source) directly. */
  readsSource: (text: string) => boolean;
}

const DECLARES = /^\s*(?:const|let|var)\s/;
const STARTS_WITH_NAME = /^\s*([A-Za-z_$][\w$]*)/;

/** A name a line assigns, and the text assigned. */
interface Assigned { name: string; value: string }

/**
 * The names assigned by the statement a line starts with: `name = …`, and each
 * declarator of `const a = …, b: T = …` (#1881). A comma or bracket in a
 * string does not count, and a comma in a type (`Map<string, string>`) does
 * not start a declarator, because no `=`, `:` or `,` follows the name after it.
 */
function assignedNames(line: string): Assigned[] {
  const code = maskJsLiterals(line) ?? line;
  const keyword = DECLARES.exec(code)?.[0].length ?? 0;
  const out: Assigned[] = [];
  let depth = 0;
  let start = keyword;
  let equals = -1;
  const close = (end: number): void => {
    const name = equals < 0 ? undefined : STARTS_WITH_NAME.exec(code.slice(start, equals));
    if (name) {
      // Only a type may stand between the name and its `=`: `a.b = …` and `a += …` assign something else.
      const between = code.slice(start + name[0].length, equals).trimStart();
      if (between === '' || between[0] === ':') out.push({ name: name[1]!, value: line.slice(equals + 1, end) });
    }
    start = end + 1;
    equals = -1;
  };
  for (let i = keyword; i < code.length; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth !== 0) continue;
    else if (c === ';') { close(i); return out; }
    else if (c === '=' && equals < 0) {
      if (code[i + 1] === '>' || code[i + 1] === '=') i++;
      else equals = i;
    } else if (c === ',' && keyword > 0 && startsDeclarator(code, i + 1)) close(i);
  }
  close(code.length);
  return out;
}

/** True when a declarator can start at `at`: a name with `=`, `:`, `,`, `;` or the end of the line after it. */
function startsDeclarator(code: string, at: number): boolean {
  let i = at;
  while (code[i] === ' ' || code[i] === '\t') i++;
  const from = i;
  while (isIdentChar(code[i])) i++;
  if (i === from) return false;
  while (code[i] === ' ' || code[i] === '\t' || code[i] === '\r') i++;
  return i >= code.length || '=:,;'.includes(code[i]!);
}

/** A request header or parameter read by call: `req.get('x-m')`, `req.header('x-m')`, Koa's `ctx.get('x-m')`. */
const REQUEST_READ_CALL = /\b(?:req|request|ctx)\s*\.\s*(?:get|header|param)\s*\(/;

/** 0-based inclusive line range of one Express inline route callback. */
export interface JsHandlerLineRange { from: number; to: number }

/** Inputs to rebuild taint per Express handler (#1880). */
export interface JsGuardTaintScope {
  tracked: Iterable<string>;
  /** 1-based introduction lines per tracked name; scopes handler taint (#1880). */
  trackedAt?: ReadonlyMap<string, readonly number[]>;
  sources: ReadonlyArray<{ line: number; variable?: string | null }>;
  readsSource: (text: string) => boolean;
}

function lineIndexAt(code: string, offset: number): number {
  return code.slice(0, offset).split('\n').length - 1;
}

/** Inline `app.get(…, (req, res) => { … })` callbacks as 0-based line ranges. */
export function jsExpressInlineHandlerLineRanges(code: string): JsHandlerLineRange[] {
  const { inline } = expressRegistrations(code);
  return inline.map(([start, end]) => ({
    from: lineIndexAt(code, start),
    to: lineIndexAt(code, end),
  }));
}

function handlerForLine(line0: number, ranges: readonly JsHandlerLineRange[]): JsHandlerLineRange | undefined {
  return ranges.find(r => line0 >= r.from && line0 <= r.to);
}

function lineInHandler(line1: number, handler?: JsHandlerLineRange): boolean {
  if (!handler) return true;
  const line0 = line1 - 1;
  return line0 >= handler.from && line0 <= handler.to;
}

/**
 * The unchecked values for every JS/TS reject guard of a file: the names the
 * tracker holds as tainted (`tracked`), every name a source assigns, also a
 * source the tracker does not follow, and every name assigned a request read
 * by call (`const h = req.header('x-m')`), which is also read as a source in
 * place. One set for all guards, so none of them misses a value another one
 * counts.
 *
 * With `handler`, only sources and request reads in that Express callback count
 * (#1880): a name assigned from the request in another route is out of scope.
 */
export function jsGuardTaint(
  code: string,
  tracked: Iterable<string>,
  sources: ReadonlyArray<{ line: number; variable?: string | null }>,
  readsSource: (text: string) => boolean,
  handler?: JsHandlerLineRange,
  trackedAt?: ReadonlyMap<string, readonly number[]>,
): JsGuardTaint {
  const lines = code.split('\n');
  const tainted = new Set<string>();
  if (!handler) {
    for (const n of tracked) tainted.add(n);
  } else if (trackedAt) {
    for (const [n, introLines] of trackedAt) {
      for (const line of introLines) {
        if (lineInHandler(line, handler)) {
          tainted.add(n);
          break;
        }
      }
    }
  }
  for (const s of sources) {
    if (!lineInHandler(s.line, handler)) continue;
    if (s.variable) {
      tainted.add(s.variable);
      continue;
    }
    // The names whose own value reads the source. When the text does not show which one, all of them.
    const names = assignedNames(lines[s.line - 1] ?? '');
    const reading = names.filter(({ value }) => readsSource(value) || REQUEST_READ_CALL.test(value));
    for (const { name } of reading.length > 0 ? reading : names) tainted.add(name);
  }
  for (let i = 0; i < lines.length; i++) {
    if (handler && (i < handler.from || i > handler.to)) continue;
    const line = lines[i]!;
    if (!REQUEST_READ_CALL.test(line)) continue;
    for (const { name, value } of assignedNames(line)) if (REQUEST_READ_CALL.test(value)) tainted.add(name);
  }
  return { tainted, readsSource: text => readsSource(text) || REQUEST_READ_CALL.test(text) };
}

const isIdentChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c === '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));

/** `line` without a trailing `//` comment (one outside any literal on the line). */
function withoutLineComment(line: string): string {
  for (let at = line.indexOf('//'); at >= 0; at = line.indexOf('//', at + 1)) {
    if (maskJsLiterals(line.slice(0, at)) !== undefined) return line.slice(0, at);
  }
  return line;
}

/** Whether a `/` after `before` (the row so far) starts a value, so a regex literal, rather than a division. */
function regexMayStart(before: string): boolean {
  const t = before.trimEnd();
  if (t === '') return true;
  if ('(,=:[!&|?{};+-*%<>~^'.includes(t[t.length - 1]!)) return true;
  return /(?:^|[^\w$.])(?:return|typeof|case|do|else|in|of|void|delete|instanceof|new|throw|yield|await)$/.test(t);
}

/**
 * The lines with each `/* … *\/` comment blanked, columns kept, also the rows
 * inside one that runs over several lines and do not start with `*` (#1897
 * review). Quotes on a row and templates over rows are skipped, and so are
 * regex literals (`s.replace(/\/*$/, '')`, `/[/*]/`): a `/` where a value
 * starts opens one. A row with such a `/` that does not close on it is kept
 * as written from there: a comment left in costs at most a report.
 */
function withoutBlockComments(lines: readonly string[]): string[] {
  let inComment = false;
  let inTemplate = false;
  return lines.map((line) => {
    let out = '';
    let quote = '';
    for (let i = 0; i < line.length; i++) {
      const c = line[i]!;
      if (inComment) {
        if (c === '*' && line[i + 1] === '/') { inComment = false; out += '  '; i++; } else out += ' ';
      } else if (inTemplate || quote) {
        out += c;
        if (c === '\\') { out += line[i + 1] ?? ''; i++; } else if (inTemplate && c === '`') inTemplate = false; else if (c === quote) quote = '';
      } else if (c === '/' && line[i + 1] === '/') {
        return out + line.slice(i);
      } else if (c === '/' && line[i + 1] === '*') {
        inComment = true; out += '  '; i++;
      } else if (c === '/' && regexMayStart(out)) {
        const rx = readRegexLiteral(line, i);
        if (!rx) return out + line.slice(i);
        out += line.slice(i, rx.end);
        i = rx.end - 1;
      } else {
        out += c;
        if (c === '`') inTemplate = true; else if (c === '"' || c === "'") quote = c;
      }
    }
    return out;
  });
}

/**
 * The lines with string literals blanked and comments removed. A literal
 * that runs over several lines (a multi-line template) is blanked across
 * them; a line whose literals cannot be closed keeps only its quoted strings
 * blanked.
 */
export function jsCodeLines(source: readonly string[]): string[] {
  const lines = withoutBlockComments(source);
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    if (/^\s*(?:\/\/|\/\*|\*)/.test(raw)) { out.push(''); continue; }
    const line = withoutLineComment(raw);
    const masked = maskJsLiterals(line);
    if (masked !== undefined) { out.push(masked); continue; }
    let joined = line;
    let done = false;
    for (let j = i + 1; j < Math.min(lines.length, i + 40); j++) {
      joined += '\n' + lines[j]!;
      const m = maskJsLiterals(joined);
      if (m === undefined) continue;
      // Offsets are kept, so the original newlines split the masked text.
      let from = 0;
      for (let k = 0; k <= joined.length; k++) {
        if (k === joined.length || joined[k] === '\n') { out.push(m.slice(from, k)); from = k + 1; }
      }
      i = j;
      done = true;
      break;
    }
    if (!done) out.push(line.replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, "''"));
  }
  return out;
}

/** Whether `code` reads `name` as a whole name, not as a property after a `.`. */
export function jsReadsName(code: string, name: string): boolean {
  for (let at = code.indexOf(name); at >= 0; at = code.indexOf(name, at + 1)) {
    if (isIdentChar(code[at - 1]) || isIdentChar(code[at + name.length])) continue;
    let k = at - 1;
    while (k >= 0 && (code[k] === ' ' || code[k] === '\t')) k--;
    if (code[k] === '.' && code[k - 1] !== '.') continue;
    // An object key (`{ m: n }`) names a property, it reads nothing.
    let e = at + name.length;
    while (code[e] === ' ' || code[e] === '\t') e++;
    if (code[e] === ':' && (code[k] === '{' || code[k] === ',')) continue;
    return true;
  }
  return false;
}

/** What a masked text reads: a source, and the tainted names. Kept per text, as many guards ask. */
interface Reads {
  source: boolean;
  names: string[];
}

const readsCache = new WeakMap<JsGuardTaint, Map<string, Reads>>();

function readsOf(code: string, taint: JsGuardTaint): Reads {
  let cache = readsCache.get(taint);
  if (!cache) readsCache.set(taint, (cache = new Map()));
  let r = cache.get(code);
  if (!r) {
    r = { source: taint.readsSource(code), names: [...taint.tainted].filter(n => jsReadsName(code, n)) };
    cache.set(code, r);
  }
  return r;
}

/** Whether `code` (already masked) reads a source, or a tainted name outside `guarded`. */
function readsUnguarded(code: string, guarded: ReadonlySet<string>, taint: JsGuardTaint): boolean {
  const r = readsOf(code, taint);
  return r.source || r.names.some(n => !guarded.has(n));
}

/** A name given to an HTML encoder; group 1 is the name the call goes to. */
const HTML_ENCODED =
  /(?<![\w$.])(?:(escapeHtml|escapeHTML|sanitizeHtml)|(validator)\s*\.\s*escape|(he)\s*\.\s*encode)\s*\(\s*[A-Za-z_$][\w$]*\s*\)/g;
/** What can turn encoded text back or build text that is not read here: a decoder, a replacement, `.concat(…)`. */
const UNDOES_ENCODING = /(?:decode\w*|unescape\w*|parse\w*|replace(?:All)?|split|concat|join)\s*\(/i;
/**
 * HTML where encoding a value does not make it safe: a script, a style, an
 * event handler, an attribute without quotes, and one that holds a URL when
 * the value is the start of it (`javascript:…`).
 */
const ENCODING_IS_NOT_ENOUGH = /<\s*(?:script|style)\b|\bstyle\s*=|\bon[a-z]+\s*=|\bsrcdoc\s*=|\burl\s*=|javascript\s*:|[\s"'`][\w:-]+\s*=\s*(?:\$\{|["'`]\s*\+)|\b(?:href|src|action|formaction|data|content|cite|poster|background|to|from|values)\s*=\s*\\?["']\s*(?:\$\{|["'`]\s*\+)/i;
/** A tag or attribute whose name is a value: `<${n}>`, `<a ${n}="…">`, `'<' + n`. */
const NAMED_BY_A_VALUE = /<\/?\s*(?:\$\{|["'`]\s*\+)|\}\s*=|\+\s*\\?["'`]\s*=/;
/** Text written in pieces: `'<scr' + 'ipt>'`. */
const JOINED_TEXT = /(["'`])\s*\+\s*(["'`])/g;

/** Can this source text put a value in a place where encoding it is not enough? */
function encodingIsNotEnough(raw: string): boolean {
  if (/\.\s*(?:concat|join)\s*\(/.test(raw)) return true;
  return [raw, raw.replace(JOINED_TEXT, '')].some((text) => ENCODING_IS_NOT_ENOUGH.test(text) || NAMED_BY_A_VALUE.test(text));
}

/**
 * Whether the file makes `name` something else than the encoder of a library:
 * declared or set other than by `require`, renamed on import, a parameter, or
 * with a member replaced (`validator.escape = …`).
 */
function isOwnName(code: string, name: string): boolean {
  const loaded = new RegExp(String.raw`\b(?:const|let|var)\s+${name}\s*=\s*(?:await\s+)?(?:require|import)\s*\(`, 'g');
  return new RegExp(String.raw`\b(?:function\*?|class|const|let|var|as)\s+${name}\b`
    + String.raw`|(?<![\w$.])${name}\s*(?:\.\s*\w+\s*)?=(?!=)|:\s*${name}\b(?!\s*[(.])`
    + String.raw`|\([^()]*(?<![\w$.])${name}\b[^()]*\)\s*(?:=>|\{)`).test(code.replace(loaded, '('));
}

/**
 * `text` from `below` on, without the values that reach the output only
 * through an HTML encoder; undefined where that cannot be told. An encoder
 * counts when it is a library's, stands directly in the argument of the sink
 * (not in another call, which could undo it) and nothing in the statement
 * decodes. The rest of the argument has to be known: text, and the names in
 * `known` where no assignment of them opens a script or the like
 * (`const open = '<script>'`). This holds for HTML output only: in a query or
 * a command such a value is still raw.
 */
function withoutHtmlEncoded(text: string, below: number, raw: string, known: ReadonlySet<string>, file: JsEncoderFile): string | undefined {
  if (UNDOES_ENCODING.test(text) || encodingIsNotEnough(raw)) return undefined;
  const masked = text.replace(HTML_ENCODED, (call: string, a: string | undefined, b: string | undefined, c: string | undefined, at: number) => {
    if (/^\s*(?:\?\.|\.|\[)/.test(text.slice(at + call.length)) || file.isOwn((a ?? b ?? c)!)) return call;
    // The calls around it: only the sink's own.
    let depth = 0;
    let calls = 0;
    for (let k = at - 1; k >= 0; k--) {
      if (text[k] === ')') depth++;
      else if (text[k] === '(' && depth > 0) depth--;
      else if (text[k] === '(' && /[\w$)\].]\s*$/.test(text.slice(0, k))) calls++;
    }
    return calls > 1 ? call : ' '.repeat(call.length);
  });
  // The argument starts at the last `(` still open where the lines below start.
  let from = 0;
  for (let k = below - 1, depth = 0; k >= 0; k--) {
    if (masked[k] === ')') depth++;
    else if (masked[k] === '(' && depth-- === 0) { from = k + 1; break; }
  }
  for (const [name] of masked.slice(from).matchAll(/(?<![\w$.])(?!\$\{)[A-Za-z_$][\w$]*/g)) {
    if (!LITERAL_WORDS.has(name) && (!known.has(name) || file.opensContext(name))) return undefined;
  }
  return masked.slice(below);
}

/** What the rest of the file says about the names around an encoder call. */
interface JsEncoderFile {
  /** `isOwnName` for an encoder. */
  isOwn: (name: string) => boolean;
  /** Is the name assigned text in which encoding a value is not enough? */
  opensContext: (name: string) => boolean;
  /**
   * May a part of the page be written before line `l` (0-based)? A `write(…)`
   * above can have opened a script or a tag that this line goes on in.
   */
  writtenBefore: (l: number) => boolean;
}

function jsEncoderFile(lines: readonly string[], code: readonly string[]): JsEncoderFile {
  const own = new Map<string, boolean>();
  const opens = new Map<string, boolean>();
  let firstWrite: number | undefined;
  const once = (cache: Map<string, boolean>, name: string, find: () => boolean): boolean => {
    let answer = cache.get(name);
    if (answer === undefined) cache.set(name, (answer = find()));
    return answer;
  };
  return {
    writtenBefore: (l) => {
      if (firstWrite === undefined) {
        const at = code.findIndex((line) => /\.\s*write\s*\(/.test(line));
        firstWrite = at < 0 ? Infinity : at;
      }
      return firstWrite < l;
    },
    isOwn: (name) => once(own, name, () => isOwnName(code.join('\n'), name)),
    opensContext: (name) => once(opens, name, () => {
      const assigned = new RegExp(String.raw`(?<![\w$.])${name.replace(/\$/g, '\\$')}\s*(?::[^=]*)?[-+*/%&|^?]*=(?![=>])`);
      return code.some((line, l) => assigned.test(line)
        && encodingIsNotEnough(lines.slice(l, l + continuedFrom(code, l, '\n').split('\n').length).join('\n')));
    }),
  };
}

/** Words before `(` that open a condition or a group, not a call. */
const NOT_CALLEE = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'function', 'return', 'typeof', 'await', 'yield', 'void', 'delete', 'in', 'of', 'new', 'case', 'throw', 'else', 'do']);

/** Array/string callbacks whose body can change a value built in the same argument. */
const DATA_TRANSFORM_CALLEE = new Set([
  'map', 'flatMap', 'filter', 'reduce', 'reduceRight', 'find', 'findIndex', 'every', 'some',
  'sort', 'toSorted', 'flat', 'replace', 'replaceAll',
]);

/** A function in masked text: where it starts (`async`, its name or its parameters), its body, and where both end. */
interface JsFunctionSpan { start: number; body: number; bodyEnd: number; end: number }

/**
 * A call's masked text with the parameters of every function blanked, and the
 * body of every function passed to the call: what a callback reads is not an
 * argument of the call (`(err, rows) => { … }`, `function () { … }`, `{ cb() { … } }`).
 * Only a function that is itself an argument of a call the statement makes
 * (`db.query(…, cb)`, `.then(cb)`, or a method of an options object given to
 * it) is a callback; a function passed to a call inside an argument
 * (`ids.map((i) => …)`) or invoked at once makes part of the value, and keeps
 * its body. A body is blanked only from `bodyFrom` on, so a callback written
 * on the call's own line, which may hold a sink of its own (`() => res.send(m)`),
 * keeps its body; so does a function whose body makes a call that starts there
 * and whose arguments run on below it (`new Promise((resolve) => db.query(…`).
 */
export function jsWithoutFunctions(text: string, bodyFrom = 0): string {
  const out = text.split('');
  const closeOf = (open: number): number => {
    let depth = 0;
    for (let k = open; k < text.length; k++) {
      const c = text[k];
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') { depth--; if (depth === 0) return k; }
    }
    return text.length - 1;
  };
  const openOf = (close: number): number => {
    let depth = 0;
    for (let k = close; k >= 0; k--) {
      const c = text[k];
      if (c === ')' || c === ']' || c === '}') depth++;
      else if (c === '(' || c === '[' || c === '{') { depth--; if (depth === 0) return k; }
    }
    return 0;
  };
  const blank = (from: number, to: number): void => {
    for (let k = from; k <= to && k < out.length; k++) if (out[k] !== '\n') out[k] = ' ';
  };
  const isSpace = (k: number): boolean => k >= 0 && k < text.length && /\s/.test(text[k]!);
  const skipBlank = (k: number): number => { while (isSpace(k)) k++; return k; };
  const backBlank = (k: number): number => { while (isSpace(k)) k--; return k; };
  const wordBefore = (k: number): string => {
    let w = k;
    while (w > 0 && /[\w$]/.test(text[w - 1]!)) w--;
    return text.slice(w, k);
  };
  const withAsync = (start: number): number => {
    const k = backBlank(start - 1);
    return wordBefore(k + 1) === 'async' ? k - 4 : start;
  };
  /**
   * TypeScript: the `<` of the type list that ends with the `>` at `p`
   * (`query<Row[]>`, `<T,>`, `Map<string, { a: X }>`), or -1. With `named`,
   * the list must follow a name, so `a < b > (c)` is no type list.
   */
  const typeListBefore = (p: number, named: boolean): number => {
    let depth = 0;
    for (let k = p; k >= 0 && p - k < 200; k--) {
      const c = text[k]!;
      if (c === '>') depth++;
      else if (c === '<') {
        depth--;
        if (depth === 0) return !named || (k > 0 && /[\w$]/.test(text[k - 1]!)) ? k : -1;
      } else if (!/[\w$.,\s[\]{}:;|&?'"`]/.test(c)) return -1;
    }
    return -1;
  };
  /**
   * TypeScript: the `)` of the parameters of an arrow with a return type
   * (`(err: Error | null): void =>`, `(x): Promise<T[]> =>`), from the `=` of
   * its `=>`, or -1.
   */
  const paramsBeforeReturnType = (i: number): number => {
    let depth = 0;
    for (let k = i - 1; k >= 0 && i - k < 200; k--) {
      const c = text[k]!;
      if (c === ')' || c === ']' || c === '}' || (c === '>' && text[k - 1] !== '=')) depth++;
      else if (c === '(' || c === '[' || c === '{' || c === '<') { if (depth === 0) return -1; depth--; }
      else if (depth === 0 && c === ':') {
        const q = backBlank(k - 1);
        return text[q] === ')' ? q : -1;
      } else if (depth === 0 && (c === ',' || c === ';' || (c === '=' && text[k + 1] !== '>'))) return -1;
    }
    return -1;
  };
  /** After a parameter list's `)`: where its body or `=>` starts, past a TypeScript return type (`): void {`), or -1. */
  const bodyAfter = (close: number): number => {
    let k = skipBlank(close + 1);
    if (text[k] === ':') {
      const from = k + 1;
      k = from;
      while (k < text.length && /[\w$.,\s[\]|&?<>]/.test(text[k]!) && !(text[k] === '=' && text[k + 1] === '>')) k++;
      if (!/[\w$]/.test(text.slice(from, k))) return -1;
    }
    return text[k] === '{' || (text[k] === '=' && text[k + 1] === '>') ? k : -1;
  };
  /**
   * TypeScript: the `>` closing the type list opened by the `<` at `k`, or -1:
   * after a name (`query<A, B>`), or before the parameters of a function
   * (`<T,>(x: T) =>`).
   */
  const typeListAfter = (k: number): number => {
    const named = k > 0 && /[\w$]/.test(text[k - 1]!);
    let depth = 0;
    for (let j = k; j < text.length && j - k < 200; j++) {
      const c = text[j]!;
      if (c === '<') depth++;
      else if (c === '>') {
        depth--;
        if (depth === 0) return named || text[skipBlank(j + 1)] === '(' ? j : -1;
      } else if (!/[\w$.,\s[\]{}:;|&?'"`]/.test(c)) return -1;
    }
    return -1;
  };
  /** Steps back over TypeScript type parameters before `(` (`<T>(x: T) =>`, `function <T>(`). */
  const pastTypeParams = (open: number): number => {
    const k = backBlank(open - 1);
    if (text[k] !== '>') return open;
    const lt = typeListBefore(k, false);
    return lt < 0 ? open : lt;
  };
  // Every function, by where it starts; parameters are never reads.
  const fnAt = new Map<number, JsFunctionSpan>();
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '=' && text[i + 1] === '>') {
      // Parameters: `(a, b) =>`, `a =>`, `(a: T): R =>`, `<T>(a: T) =>`.
      let start = backBlank(i - 1);
      const typed = text[start] === ')' ? -1 : paramsBeforeReturnType(i);
      if (typed >= 0 && !/[\w$]/.test(text[backBlank(openOf(typed) - 1)] ?? '') ) start = pastTypeParams(openOf(typed));
      else if (typed >= 0 && wordBefore(backBlank(openOf(typed) - 1) + 1) === 'async') start = openOf(typed);
      else if (text[start] === ')') start = pastTypeParams(openOf(start));
      else while (start > 0 && /[\w$]/.test(text[start - 1]!)) start--;
      const body = skipBlank(i + 2);
      blank(start, i + 1);
      let bodyEnd: number;
      if (text[body] === '{') bodyEnd = closeOf(body);
      else {
        // An expression body runs to the `,` or closing bracket of the argument.
        let depth = 0;
        bodyEnd = body;
        for (; bodyEnd < text.length; bodyEnd++) {
          const c = text[bodyEnd];
          const typeEnd = c === '<' ? typeListAfter(bodyEnd) : -1;
          if (typeEnd >= 0) bodyEnd = typeEnd;
          else if (c === '(' || c === '[' || c === '{') depth++;
          else if (c === ')' || c === ']' || c === '}') { if (depth === 0) break; depth--; }
          else if ((c === ',' || c === ';') && depth === 0) break;
        }
        bodyEnd = backBlank(bodyEnd - 1);
      }
      fnAt.set(withAsync(start), { start: withAsync(start), body, bodyEnd, end: bodyEnd });
      i++;
    } else if (text[i] === ')') {
      // `function (a) {`, `cb(a) {`, `cb(a): void {`: a parameter list followed by a body.
      const body = bodyAfter(i);
      if (body < 0 || text[body] !== '{') continue;
      let start = openOf(i);
      const keyword = /(?:^|[^\w$.])(?:if|for|while|switch|catch|with)\s*$/.exec(text.slice(Math.max(0, start - 12), start));
      if (keyword) continue; // `if (c) {`: a block, not a function
      start = pastTypeParams(start);
      while (start > 0 && /[\s\w$]/.test(text[start - 1]!)) start--;
      start = skipBlank(start);
      const bodyEnd = closeOf(body);
      blank(start, body - 1);
      fnAt.set(start, { start, body, bodyEnd, end: bodyEnd });
    }
  }
  if (fnAt.size === 0) return out.join('');
  /** Splits `from..to` at its top-level commas into trimmed parts. */
  const parts = (from: number, to: number): Array<[number, number]> => {
    const list: Array<[number, number]> = [];
    let depth = 0;
    let at = from;
    for (let k = from; k <= to + 1; k++) {
      const c = k <= to ? text[k] : ',';
      const typeEnd = c === '<' ? typeListAfter(k) : -1;
      if (typeEnd >= 0) k = typeEnd;
      else if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (c === ',' && depth === 0) {
        const a = skipBlank(at);
        const b = backBlank(k - 1);
        if (a <= b) list.push([a, b]);
        at = k + 1;
      }
    }
    return list;
  };
  const callbacks = new Set<JsFunctionSpan>();
  const fnIn = (a: number, b: number): JsFunctionSpan | undefined => {
    const f = fnAt.get(a);
    return f && f.end === b ? f : undefined;
  };
  /** The two arms of a conditional `from..to`, or undefined; `?.` and `??` are no conditional. */
  const conditionalArms = (from: number, to: number): Array<[number, number]> | undefined => {
    let depth = 0;
    let open = 0;
    let first = -1;
    for (let k = from; k <= to; k++) {
      const c = text[k]!;
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (depth !== 0) continue;
      else if (c === '?') {
        if (text[k + 1] === '?') { k++; continue; }
        if (text[k + 1] === '.' && !/\d/.test(text[k + 2] ?? '')) continue;
        if (first < 0) first = k;
        open++;
      } else if (c === ':' && open > 0 && --open === 0) {
        return [[skipBlank(first + 1), backBlank(k - 1)], [skipBlank(k + 1), to]];
      }
    }
    return undefined;
  };
  // A function given as an argument: a callback unless its body starts a call on the first line.
  const argument = (a: number, b: number): void => {
    const f = fnIn(a, b);
    if (f) {
      const inner = text[f.body] === '{' ? [f.body + 1, f.bodyEnd - 1] : [f.body, f.bodyEnd];
      if (!calls(inner[0]!, inner[1]!)) callbacks.add(f);
      return;
    }
    // `wrap(cb)` on a separate sink argument: still a callback, not a data transform.
    {
      let depth = 0;
      for (let j = a; j <= b; j++) {
        const c = text[j]!;
        if (c === '(' || c === '[' || c === '{') {
          if (c === '(' && depth === 0) {
            const p = backBlank(j - 1);
            const word = wordBefore(p + 1);
            const member = text[backBlank(p - word.length)] === '.';
            const callee = word !== '' && (member || !NOT_CALLEE.has(word));
            const close = closeOf(j);
            if (callee && close === b && !DATA_TRANSFORM_CALLEE.has(word)) {
              for (const [ia, ib] of parts(j + 1, close - 1)) argument(ia, ib);
              return;
            }
          }
          depth++;
        } else if (c === ')' || c === ']' || c === '}') depth--;
      }
    }
    // `[cb]`: each element is an argument of its own.
    if (text[a] === '[' && closeOf(a) === b) {
      for (const [pa, pb] of parts(a + 1, b - 1)) argument(pa, pb);
      return;
    }
    // `c ? cb : null`: each arm is an argument of its own; the condition is always read.
    const arms = conditionalArms(a, b);
    if (arms) {
      for (const [pa, pb] of arms) argument(pa, pb);
      return;
    }
    if (text[a] !== '{' || closeOf(a) !== b) return;
    // An options object: its methods and its properties set to a function.
    for (const [pa, pb] of parts(a + 1, b - 1)) {
      if (fnIn(pa, pb)) { argument(pa, pb); continue; }
      const key = /^(?:[\w$]+|'[^']*'|"[^"]*")\s*:\s*/.exec(text.slice(pa, pb + 1));
      if (key) argument(pa + key[0].length, pb);
    }
  };
  // The calls `from..to` makes at its own level; true when one starts before `bodyFrom` and runs on below it.
  function calls(from: number, to: number): boolean {
    let early = false;
    let depth = 0;
    for (let k = from; k <= to; k++) {
      const c = text[k];
      if (c === ')' || c === ']' || c === '}') { if (depth > 0) depth--; continue; }
      if (c === '[' || c === '{') { depth++; continue; }
      if (c !== '(') continue;
      const close = closeOf(k);
      const p = backBlank(k - 1);
      const word = wordBefore(p + 1);
      const header = bodyAfter(close) >= 0;
      // `f(`, `f<T>(`, `f?.(`, `g()(`, `a[0](`.
      const typeList = word === '' && text[p] === '>' ? typeListBefore(p, true) : -1;
      // A keyword only where it is no member name (`.catch(`, `?.delete(`).
      const member = text[backBlank(p - word.length)] === '.';
      const callee = !header && (word !== '' ? member || !NOT_CALLEE.has(word)
        : typeList >= 0 || text[p] === ')' || text[p] === ']' || (text[p] === '.' && text[p - 1] === '?'));
      if (depth > 0 || !callee) { depth++; continue; }
      if (k < bodyFrom && close > bodyFrom) early = true;
      for (const [a, b] of parts(k + 1, close - 1)) argument(a, b);
      k = close;
    }
    return early;
  }
  calls(0, text.length - 1);
  for (const f of callbacks) blank(Math.max(f.body, bodyFrom), f.bodyEnd);
  return out.join('');
}

/** `[const] name [: T] [op]= value`: 1 the name, 2 a compound operator, 3 the value. */
const ASSIGN =
  /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]*)?(\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])(.*)$/;
/** An assignment later in a statement: `if (c) n = …`, `{ n = …`. */
const INNER_ASSIGN =
  /(?:^|[^\w$.!=<>])([A-Za-z_$][\w$]*)\s*(\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])(.*)$/;
/** A destructuring assignment: `({ n } = req.body)`, `[n] = list`: 1 the pattern, 2 the value. */
const DESTRUCTURE = /^\s*(?:(?:const|let|var)\s+)?(?:\(\s*)?([{[][^=]*[}\]])\s*=(?![=>])(.*)$/;
/** Calls whose answer can hold characters the value they decode did not (`%27` → `'`). */
const DECODES = /\b(?:atob|Buffer\s*\.\s*from|JSON\s*\.\s*parse)\s*\(/;
/** URI decoding: new characters only from a `%` escape. */
const URI_DECODES = /\b(?:decodeURI(?:Component)?|unescape)\s*\(/;

/** `m === 'desc' ? 'DESC' : 'ASC'`: whatever the condition, the value is one of two literals (masked text). */
const FIXED_CHOICE = /^[^?]*\?\s*(?:'[^']*'|"[^"]*"|-?\d+|true|false|null)\s*:\s*(?:'[^']*'|"[^"]*"|-?\d+|true|false|null)\s*(?:;\s*)?$/;

const LITERAL_WORDS = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);

/**
 * Whether a masked value is made only of literals and of names in `fixed`
 * (`10`, `'id'`, `limit * 2`): it holds nothing a client sent, whatever the
 * file's tracker says of a name used elsewhere.
 */
function isFixedValue(value: string, fixed: ReadonlySet<string>): boolean {
  if (value.trim() === '') return false;
  if (FIXED_CHOICE.test(value)) return true;
  const names = /[A-Za-z_$][\w$]*/g;
  for (let m = names.exec(value); m; m = names.exec(value)) {
    let k = m.index - 1;
    while (k >= 0 && value[k] === ' ') k--;
    if (value[k] === '.' || /\d/.test(value[m.index - 1] ?? '')) continue; // `x.length`, `1e3`
    if (!fixed.has(m[0]) && !LITERAL_WORDS.has(m[0])) return false;
  }
  return true;
}

/** The assignment a statement makes: the name, a compound operator, the value. */
function assignmentIn(stmt: string): { name: string; op: string | undefined; value: string } | undefined {
  const a = ASSIGN.exec(stmt) ?? INNER_ASSIGN.exec(stmt);
  return a ? { name: a[1]!, op: a[2], value: a[3]! } : undefined;
}

/** Brace depth change of a masked line. */
function depthChange(code: string): number {
  let d = 0;
  for (const c of code) {
    if (c === '{') d++;
    else if (c === '}') d--;
  }
  return d;
}

/**
 * The masked text of the statement that starts on line `l`, over the lines its
 * brackets span and the lines that go on with it: a next line that starts with
 * `.`, `?.`, `(` or `[` continues the expression (`await axios` then
 * `.get(u + m)`, #1897 review), also after empty and comment rows.
 */
function statementFrom(code: readonly string[], l: number): string {
  let text = code[l]!;
  let open = 0;
  for (let k = l; k < Math.min(code.length, l + 20); k++) {
    if (k > l) text += '\n' + code[k]!;
    for (const c of code[k]!) {
      if (c === '(' || c === '[') open++;
      else if (c === ')' || c === ']') open--;
    }
    if (open > 0) continue;
    // Empty rows and comment rows (blank in `code`) can sit before the continuation.
    let next = k + 1;
    while (next < Math.min(code.length, l + 20) && code[next]!.trim() === '') next++;
    if (!/^\s*(?:\?\.(?!\d)|\.(?!\.)|[([])/.test(code[next] ?? '')) break;
  }
  return text;
}

/**
 * The masked text from line `l` on, over the lines an unfinished value runs
 * on to (`const sql = "…" + n +` then `"… " + m;`).
 */
function continuedFrom(code: readonly string[], l: number, join = ' '): string {
  let text = code[l]!;
  let open = 0;
  for (let k = l; k < Math.min(code.length, l + 20); k++) {
    if (k > l) text += join + code[k]!;
    for (const c of code[k]!) {
      if (c === '(' || c === '[') open++;
      else if (c === ')' || c === ']') open--;
    }
    if (open <= 0 && !/(?:[-+*/%&|^,?:=]|\?\?)\s*$/.test(code[k]!)) break;
  }
  return text;
}

/** What `jsGuardCoveredLines` finds. */
export interface JsGuardLines {
  /** 1-based lines a guard covers whole. */
  covered: Set<number>;
  /** 1-based lines covered whole where a name read is guarded only by a pattern. */
  patternOnly: Set<number>;
  /** 1-based line → the names guarded on it by a list, not only by a pattern. */
  listGuarded: Map<number, Set<string>>;
  /** 1-based line → the names guarded on it, covered or not. */
  guarded: Map<number, Set<string>>;
  /**
   * 1-based lines whose statement goes on below them and reads there a value
   * no guard cleans: the flows found for such a sink may name only the
   * checked value (`db.query(\n "… " + m +\n n)`).
   */
  readsBelow: Map<number, ReadsBelow>;
}

/**
 * The 1-based lines covered by the guards: below a guard, in its block, a line
 * that reads a guarded name and nothing a guard does not clean. A name stays
 * guarded through assignments made only of guarded names (`const q = n`,
 * `const p = 'x' + n`); an assignment of anything else ends it, the tested
 * name included. Names guarded by several guards add up. Also gives the names guarded on each line, so the flows of a line that is not
 * covered whole can still be told apart (`jsGuardedFlow`). `focus`, given the
 * 0-based line and the statement's text (literals blanked, columns kept on
 * its first line), may return the part of it that counts for that line.
 */
export function jsGuardCoveredLines(
  lines: readonly string[],
  guards: readonly JsRejectGuard[],
  taint: JsGuardTaint,
  scope?: { code: string } & JsGuardTaintScope,
  focus?: (line: number, statement: string) => string | undefined,
): JsGuardLines {
  const covered = new Set<number>();
  const patternOnly = new Set<number>();
  const guardedOut = new Map<number, Set<string>>();
  const readsBelow = new Map<number, ReadsBelow>();
  const listOut = new Map<number, Set<string>>();
  if (guards.length === 0) return { covered, patternOnly, listGuarded: listOut, guarded: guardedOut, readsBelow };
  const handlerRanges = scope ? jsExpressInlineHandlerLineRanges(scope.code) : [];
  const taintForGuard = (g: JsRejectGuard): JsGuardTaint => {
    if (!scope || handlerRanges.length === 0) return taint;
    const handler = handlerForLine(g.startLine, handlerRanges);
    if (!handler) return taint;
    return jsGuardTaint(scope.code, scope.tracked, scope.sources, scope.readsSource, handler, scope.trackedAt);
  };
  const code = jsCodeLines(lines);
  // The statements of each line, read once for all guards.
  type Stmt = { pattern: string } | { assign: NonNullable<ReturnType<typeof assignmentIn>> };
  const stmtCache = new Map<number, Stmt[]>();
  const stmtsAt = (l: number): Stmt[] => {
    let list = stmtCache.get(l);
    if (!list) {
      list = [];
      for (const stmt of continuedFrom(code, l).split(';')) {
        const d = DESTRUCTURE.exec(stmt);
        if (d) { list.push({ pattern: d[1]! }); continue; }
        const a = assignmentIn(stmt);
        if (a) list.push({ assign: a });
      }
      stmtCache.set(l, list);
    }
    return list;
  };
  const guardedAt = new Map<number, Set<string>>();
  const fixedAt = new Map<number, Set<string>>();
  for (const g of guards) {
    const guardTaint = taintForGuard(g);
    const guarded = new Set<string>(g.names);
    // Locals that hold only literals (`const limit = 10`).
    const fixed = new Set<string>();
    const known = (): Set<string> => new Set([...guarded, ...fixed]);
    const track = (a: { name: string; op: string | undefined; value: string }): void => {
      if (a.op ? isFixedValue(a.value, fixed) && fixed.has(a.name) : isFixedValue(a.value, fixed)) fixed.add(a.name);
      else fixed.delete(a.name);
    };
    const reads = (text: string): boolean => [...guarded].some(n => jsReadsName(text, n));
    const decodes = (value: string): boolean => DECODES.test(value) || (!!g.admitsPercent && URI_DECODES.test(value));
    // Aliases made before the guard, in its block.
    let depth = 0;
    let blockStart = 0;
    for (let p = g.startLine - 1; p >= 0; p--) {
      depth -= depthChange(code[p]!);
      if (depth < 0) { blockStart = p + 1; break; }
    }
    // The tested names hold what the guard tested, whatever they held before.
    const tested = new Set(g.names);
    for (let p = blockStart; p < g.startLine; p++) {
      for (const stmt of stmtsAt(p)) {
        if (!('assign' in stmt)) continue;
        const a = stmt.assign;
        if (tested.has(a.name)) continue;
        track(a);
        const clean = !readsUnguarded(a.value, known(), guardTaint) && !decodes(a.value);
        if (a.op) {
          if (!clean) guarded.delete(a.name);
        } else if (clean && reads(a.value)) guarded.add(a.name);
        else guarded.delete(a.name); // `v = v + req.query.raw`
      }
    }
    // The lines below the guard, up to the end of its block.
    depth = 0;
    for (let l = g.startLine; l <= g.endLine; l++) depth += depthChange(code[l]!);
    for (let l = g.endLine + 1; l < lines.length; l++) {
      const text = code[l]!;
      for (const stmt of stmtsAt(l)) {
        if ('pattern' in stmt) {
          // `({ n } = req.body)`: every name in the pattern gets a new value.
          for (const n of [...guarded]) if (jsReadsName(stmt.pattern, n)) guarded.delete(n);
          for (const n of [...fixed]) if (jsReadsName(stmt.pattern, n)) fixed.delete(n);
          continue;
        }
        const a = stmt.assign;
        track(a);
        const clean = !readsUnguarded(a.value, known(), guardTaint) && !decodes(a.value);
        if (a.op) {
          // `q += …` keeps what `q` held: it stays guarded while it adds nothing unguarded.
          if (!clean) guarded.delete(a.name);
        } else if (clean && reads(a.value)) guarded.add(a.name);
        else guarded.delete(a.name);
      }
      let at = guardedAt.get(l);
      if (!at) guardedAt.set(l, (at = new Set()));
      for (const n of guarded) at.add(n);
      let fixedHere = fixedAt.get(l);
      if (!fixedHere) fixedAt.set(l, (fixedHere = new Set()));
      for (const n of fixed) fixedHere.add(n);
      if (!g.byPattern) {
        let listAt = listOut.get(l + 1);
        if (!listAt) listOut.set(l + 1, (listAt = new Set()));
        for (const n of guarded) listAt.add(n);
      }
      depth += depthChange(text);
      if (depth < 0) break;
    }
  }
  const encoders = jsEncoderFile(lines, code);
  const taintByLine = new Map<number, JsGuardTaint>();
  if (scope && handlerRanges.length > 0) {
    for (const g of guards) {
      const handler = handlerForLine(g.startLine, handlerRanges);
      if (!handler) continue;
      const gt = jsGuardTaint(scope.code, scope.tracked, scope.sources, scope.readsSource, handler, scope.trackedAt);
      for (let l = g.startLine; l < lines.length; l++) {
        if (l >= handler.from && l <= handler.to) taintByLine.set(l, gt);
      }
    }
  }
  const taintAt = (l: number): JsGuardTaint => taintByLine.get(l) ?? taint;
  for (const [l, names] of guardedAt) {
    const lineTaint = taintAt(l);
    // A callback's body below the line is not part of the call; what the line
    // itself holds stays, as a sink of its own may sit there (`() => res.send(m)`).
    const whole = statementFrom(code, l);
    const first = whole.indexOf('\n');
    // `focus`: the part of the statement that matters to the sinks there (#1867).
    const text = ((t: string): string => focus?.(l, t) ?? t)(jsWithoutFunctions(whole, first < 0 ? whole.length : first));
    const clean = new Set([...names, ...(fixedAt.get(l) ?? [])]);
    if (clean.size > 0) guardedOut.set(l + 1, clean);
    const read = [...names].filter(n => jsReadsName(text, n));
    if (read.length > 0 && !readsUnguarded(text, clean, lineTaint)) {
      covered.add(l + 1);
      const byList = listOut.get(l + 1);
      if (read.some(n => !byList?.has(n))) patternOnly.add(l + 1);
    }
    const below = text.indexOf('\n');
    if (below >= 0 && readsUnguarded(text.slice(below), clean, lineTaint)) {
      const raw = lines.slice(l, l + whole.split('\n').length).join('\n');
      const html = encoders.writtenBefore(l) || /\.\s*write\s*\(.*\.\s*(?:write|send|end)\s*\(/.test(text.slice(0, below))
        ? undefined : withoutHtmlEncoded(text, below, raw, clean, encoders);
      readsBelow.set(l + 1, html === undefined || readsUnguarded(html, clean, lineTaint) ? 'raw' : 'html-encoded');
    }
  }
  return { covered, patternOnly, listGuarded: listOut, guarded: guardedOut, readsBelow };
}

/**
 * Whether a flow carries only guarded names to its sink: every variable on its
 * path is one a guard cleans on the sink's line for the flow's sink type, and
 * so is every name defined on a line it passes (`const { n, m } = req.query`
 * hands on `m` too, whichever name the path lists).
 */
export function jsGuardedFlow(
  flow: TaintFlowInfo,
  guarded: readonly JsGuardedNames[],
  defsAt: (line: number) => readonly string[],
): JsGuardedNames | undefined {
  if (flow.path.length === 0 || flow.source_file !== undefined) return undefined;
  const vars = flow.path.map(s => s.variable);
  if (vars.some(v => !v || !/^[A-Za-z_$][\w$]*$/.test(v))) return undefined;
  // A name the sink's own line defines (`[n, m].forEach((n) => db.query(n))`) is another binding.
  const atSink = defsAt(flow.sink_line);
  if (vars.some(v => atSink.includes(v))) return undefined;
  return guarded.find(g => g.line === flow.sink_line && g.sinkTypes.includes(flow.sink_type)
    && vars.every(v => g.names.has(v))
    && flow.path.every(s => s.type === 'sink' || defsAt(s.line).every(d => g.names.has(d))));
}

/**
 * The flows left once those carrying only guarded names are dropped. Where the
 * sink's statement reads an unchecked value on a line below the sink and no
 * other flow reaches that sink, the guarded flow stays: it is the one the
 * engine found for the whole call. A flow from the call's own result
 * (`const rows = await db.query(…)`, a database read on the sink's line) is
 * no other flow.
 */
export function jsDropGuardedFlows(
  flows: TaintFlowInfo[],
  guarded: readonly JsGuardedNames[],
  defsAt: (line: number) => readonly string[],
): TaintFlowInfo[] {
  const match = flows.map(f => jsGuardedFlow(f, guarded, defsAt));
  return flows.filter((f, i) => {
    const g = match[i];
    if (!g) return true;
    // `${escapeHtml(m)}` below is no raw value in HTML; in a query or a command it is.
    if (!g.readsBelow || (g.readsBelow === 'html-encoded' && f.sink_type === 'xss')) return false;
    return !flows.some((o, j) => j !== i && !match[j] && o.sink_line === f.sink_line && o.sink_type === f.sink_type
      && !(o.source_line === o.sink_line && o.source_type === 'db_input'));
  });
}
