/**
 * JS/TS: where an outgoing request goes (`ssrf`), read from the call itself
 * (cognium-dev#1995).
 *
 * - {@link jsRequestHostIsFixed}: `fetch('https://api.example.com/v1/items?id=' + id)`
 *   always goes to `api.example.com`; `id` can only reach the path, the query
 *   or the fragment.
 * - {@link dropOwnResponseFlows}: in `fetch(process.env.API).then(r => r.text())`
 *   the response is read after the request was sent, so it did not choose the
 *   request's target.
 *
 * Both take a report away, so both only accept what they can read whole.
 * Whatever is not recognised stays reported.
 */
import type { CallInfo, TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';
import { maskJsLiterals } from './js-operand-text.js';
import { stripInMethodSuffix } from './js-spawn-argv.js';
import { expressionAt, maskComments } from './passes/_source-text.js';

/**
 * A string literal that names the scheme and the whole host and closes it with
 * `/`, `?` or `#`. No `@` (`https://user@` + h names the host after it) and no
 * `\`, which a URL parser reads as `/`.
 */
const FIXED_ORIGIN_LITERAL = /^(['"`])https?:\/\/[A-Za-z0-9.-]+(?::\d+)?[/?#](?:(?!\1)[^\\$\n])*\1(?=\s*\+)/i;
/**
 * A fixed host where the path alone is the attack: the metadata service of a
 * cloud host hands out credentials (`/latest/meta-data/iam/…`). By address
 * (link-local, Alibaba, Oracle, Azure; an IPv4 address may also be written as
 * one number or in hexadecimal and octal parts) and by name.
 */
const METADATA_HOST = /^(?:169\.254(?:\.\d+){1,2}|100\.100\.100\.200|192\.0\.0\.192|168\.63\.129\.16|0x[\da-f.x]+|0\d[\d.x]*|\d+|(?:rancher-)?metadata|metadata\.(?:google\.internal|goog|azure\.internal|tencentyun\.com|platformequinix\.com)|api\.metadata\.cloud\.ibm\.com|instance-data(?:\.ec2\.internal)?)\.?$/i;

/**
 * Does `url` start with an origin whose path does no harm? It has a plain host:
 * no `user@`, and no `[…]` address, one of which is a metadata service too.
 */
function hasHarmlessOrigin(url: string): boolean {
  const host = /^https?:\/\/([A-Za-z0-9.-]+)(?::\d+)?(?=[/?#]|$)/i.exec(url)?.[1];
  return host !== undefined && !METADATA_HOST.test(host);
}

/** `BASE + '/…'`: a name, then a whole literal that starts with `/`. */
const NAME_THEN_PATH = /^([A-Za-z_$][\w$]*)\s*\+\s*(['"`])\/(?:(?!\2)[^\\$\n])*\2(?=\s*(?:\+|$))/;
/**
 * Options of an HTTP client that say what is sent and how the answer is read.
 * Any other key (`host`, `proxy`, `agent`, `hooks`, `__proto__`) may move the
 * request.
 */
const HARMLESS_OPTIONS: ReadonlySet<string> = new Set([
  'method', 'headers', 'params', 'paramsSerializer', 'data', 'body', 'json', 'form', 'searchParams', 'qs', 'query', 'auth',
  'username', 'password', 'timeout', 'responseType', 'responseEncoding', 'encoding', 'maxRedirects', 'followRedirect', 'follow_max',
  'retry', 'withCredentials', 'signal', 'validateStatus', 'throwHttpErrors', 'decompress', 'compressed', 'maxContentLength',
  'maxBodyLength', 'rejectUnauthorized', 'keepAlive',
]);
/** The second argument of these axios methods is the request body. */
const AXIOS_BODY_METHODS: ReadonlySet<string> = new Set(['post', 'put', 'patch', 'postForm', 'putForm', 'patchForm']);

/**
 * Is `text` one chain of `+`, so that its first operand starts the value?
 * `a + b ? c : d` and `a + b || c` are not. A `/` outside a literal may open a
 * comment or a regular expression, whose brackets would be miscounted.
 */
function isPlainConcatenation(text: string): boolean {
  const masked = maskJsLiterals(text);
  if (masked === undefined || masked.includes('/')) return false;
  let depth = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth === 0) {
      if (c === '?' && /^\?\.\D/.test(masked.slice(i, i + 3))) i++;
      else if ('?|&,=<>^'.includes(c)) return false;
    }
  }
  return depth === 0;
}

/** Can the argument `text` not name a target: a callback, or an options object written out here? */
function namesNoTarget(text: string): boolean {
  if (/^(?:async\s+)?(?:\([\w$,\s]*\)|[A-Za-z_$][\w$]*)\s*=>/.test(text)) return true;
  if (/^(?:async\s+)?function\b/.test(text) && text.endsWith('}')) return true;
  const masked = maskJsLiterals(text);
  if (masked === undefined || !masked.startsWith('{') || afterBracket(masked, 0) !== masked.length || masked.includes('/')) return false;
  let depth = 0;
  let from = 1;
  for (let i = 1; i < masked.length; i++) {
    const c = masked[i]!;
    if (depth === 0 && (c === ',' || i === masked.length - 1)) {
      const entry = text.slice(from, i).trim();
      const key = /^(?:(['"])([\w$-]+)\1\s*:|([\w$]+)\s*(?:[:(]|$))/.exec(entry);
      if (entry !== '' && !HARMLESS_OPTIONS.has(key?.[2] ?? key?.[3] ?? '')) return false;
      from = i + 1;
    } else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
  }
  return true;
}

/**
 * True when the first argument of `call` is a concatenation that starts with a
 * literal origin, or with a name `fixedOrigin` knows the literal origin of, and
 * no other argument can move the request. Never for a cloud metadata service.
 */
export function jsRequestHostIsFixed(call: CallInfo, fixedOrigin: (name: string) => string | undefined): boolean {
  const args = [...call.arguments].sort((a, b) => a.position - b.position);
  const url = (args[0]?.expression ?? '').trim();
  const base = NAME_THEN_PATH.exec(url)?.[1];
  const origin = FIXED_ORIGIN_LITERAL.test(url) ? url.slice(1) : base === undefined ? undefined : fixedOrigin(base);
  if (origin === undefined || !hasHarmlessOrigin(origin)) return false;
  if (!isPlainConcatenation(url)) return false;
  // `fetch` takes no target from its options.
  if (call.method_name === 'fetch') return true;
  const axiosBody = (call.receiver === 'axios' || call.receiver_type === 'axios') && AXIOS_BODY_METHODS.has(call.method_name) ? 1 : -1;
  return args.slice(1).every((a, i) => i + 1 === axiosBody || namesNoTarget((a.expression ?? '').trim()));
}

/** Escaped for use in a pattern. */
const literalName = (name: string): string => name.replace(/\$/g, '\\$');

/** After `process`: `.env.NAME`, `.env['NAME']` or `.argv[2]`, and nothing read from it. */
const ONE_PROCESS_VALUE = /^\s*\.\s*(?:env\s*(?:\.\s*[\w$]+|\[\s*(['"])\s*\1\s*\])|argv\s*\[\s*\d+\s*\])(?!\s*(?:\??\.|\[|\()|[\w$])/;

/** What reads `process.argv`, or copies it. Not `map` and the like: their function gets the list itself. */
const READS_A_LIST: ReadonlySet<string> = new Set([
  'length', 'slice', 'includes', 'indexOf', 'at', 'join', 'concat',
]);

/** A character outside ASCII, or an escape: part of a name the patterns here do not read. */
export const UNREAD_NAME = /[\u0080-\uffff]|\\/;

/** What a bracket around a name says about it. */
type BracketRole = 'binds' | 'body' | 'other';

/**
 * How a JS/TS file binds its names, read once per file: every answer is kept,
 * and brackets are paired in one pass.
 */
export class JsFileNames {
  private readonly plain: string;
  private readonly text: string;
  /** Offsets of the opening brackets, in order, with the end and the bracket around each. */
  private readonly open: number[] = [];
  private readonly close: number[] = [];
  private readonly parent: number[] = [];
  private readonly roles: Array<BracketRole | undefined> = [];
  private readonly shadowed = new Map<string, boolean>();
  private readonly fixed = new Map<string, boolean>();
  /** The file may set a variable of `process.env` or an entry of `process.argv`. */
  private readonly changesProcess: boolean;

  constructor(code: string) {
    this.plain = maskComments(code);
    this.text = maskJsLiterals(this.plain) ?? this.plain;
    const stack: number[] = [];
    for (let i = 0; i < this.text.length; i++) {
      const c = this.text[i];
      if (c === '(' || c === '[' || c === '{') {
        this.parent.push(stack[stack.length - 1] ?? -1);
        stack.push(this.open.length);
        this.open.push(i);
        this.close.push(this.text.length);
      } else if ((c === ')' || c === ']' || c === '}') && stack.length > 0) this.close[stack.pop()!] = i + 1;
    }
    this.changesProcess = this.mayChangeProcess();
  }

  /**
   * Does the file do anything with `process.env` or `process.argv` but read
   * them? Setting a value, and also handing the whole object to a name or a
   * function that could set one: only the forms known to read are accepted.
   */
  private mayChangeProcess(): boolean {
    for (const m of this.plain.matchAll(/(['"`])(?:node:)?process\1/g)) {
      if (!/\bimport\s+process\s+from\s*$|\b(?:const|let|var)\s+process\s*=\s*require\s*\(\s*$/.test(this.plain.slice(Math.max(0, m.index - 80), m.index))) return true;
    }
    for (const m of this.text.matchAll(/(?<![\w$])process(?![\w$])/g)) {
      const before = this.text.slice(Math.max(0, m.index - 80), m.index);
      let at = m.index + m[0].length;
      const next = (re: RegExp): RegExpExecArray | null => re.exec(this.text.slice(at, at + 200));
      // `queue.process(…)` and `this.process` are others; `(globalThis as any).process` is not.
      if (/(?<!\.)\.$/.test(before.trimEnd()) && (next(/^\s*\(/) || (/(?<![\w$.])this\s*\.$/.test(before.trimEnd()) && !next(/^\s*(?:\??\.\s*(?:env|argv)(?![\w$])|\[)/)))) continue;
      if (/(?<![\w$.])typeof$/.test(before.trimEnd()) && !next(/^\s*(?:\?\.|[.[]|!(?!=))/)) continue;
      if (next(/^\s+from\b|^\s*=\s*require\b/) || next(/^\s*\??\.\s*(?!(?:env|argv)(?![\w$]))[A-Za-z_$]/)) continue;
      const list = next(/^\s*(?:!\s*)?\??\.\s*(env|argv)(?![\w$])/);
      if (!list) return true;
      at += list[0].length;
      const field = next(/^\s*\??\.\s*([\w$]+)/);
      const bracket = next(/^\s*(?:\?\.\s*)?\[/);
      if (field) {
        if (list[1] === 'argv' && !READS_A_LIST.has(field[1]!)) return true;
        at += field[0].length;
      } else if (bracket) {
        at = afterBracket(this.text, at + bracket[0].length - 1);
        if (at < 0) return true;
      } else if (/(?:\.\.\.|\}\s*=|(?<![\w$])in|\b(?:Object\s*\.\s*(?:keys|values|entries)|JSON\s*\.\s*stringify)\s*\()\s*$/.test(before)) continue;
      else return true;
      if (next(/^\s*(?:!(?!=)\s*)?(?:(?:[-+*/%|&^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])|\+\+|--|(?:of|in)\b)/) || this.isBound(m.index)) return true;
    }
    return false;
  }

  /**
   * Does the file bind `name` somewhere other than in a `const NAME = …`: as a
   * parameter, in a destructuring pattern, as a function, a class or an import?
   * Such a name may mean another value where it is used.
   */
  isShadowed(name: string): boolean {
    let found = this.shadowed.get(name);
    if (found === undefined) this.shadowed.set(name, found = this.findShadow(name));
    return found;
  }

  private findShadow(name: string): boolean {
    const esc = literalName(name);
    const word = `(?<![\\w$.])${esc}(?![\\w$])`;
    if (new RegExp(`(?<![\\w$.])(?:function\\s*\\*?|class|import)\\s+${esc}(?![\\w$])|${word}\\s*=>|\\bimport\\b[^;'"]*${word}[^;'"]*\\bfrom\\b`).test(this.text)) return true;
    for (const use of this.text.matchAll(new RegExp(word, 'g'))) if (this.isBound(use.index)) return true;
    return false;
  }

  /** Is the name at `at` part of a parameter list or of a destructuring pattern? */
  private isBound(at: number): boolean {
    let lo = 0;
    let hi = this.open.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.open[mid]! < at) lo = mid + 1; else hi = mid;
    }
    // The last bracket opened before the name, or one around it.
    for (let b = lo - 1; b >= 0; b = this.parent[b]!) {
      if (this.close[b]! <= at) continue;
      const role = this.roles[b] ??= this.role(b);
      if (role !== 'other') return role === 'binds';
    }
    return false;
  }

  private role(b: number): BracketRole {
    const at = this.open[b]!;
    const after = this.text.slice(this.close[b], this.close[b]! + 200);
    const before = this.text.slice(Math.max(0, at - 40), at);
    if (this.text[at] === '(') {
      if (/^\s*(?::[^=;{}]*)?=>/.test(after)) return 'binds';
      return /^\s*(?::[^=;{}]*)?\{/.test(after) && !/(?<![\w$.])(?:if|for|for\s+await|while|switch|with)\s*$/.test(before) ? 'binds' : 'other';
    }
    if (/^\s*(?::[^=;(){}]*)?=(?![=>])/.test(after)) return 'binds';
    // `for (const [key, name] of …)`
    if (/^\s*(?:of|in)\b/.test(after) && /(?<![\w$.])(?:const|let|var)\s*$/.test(before)) return 'binds';
    return this.text[at] === '{' && /(?:\)|=>)\s*$/.test(before) ? 'body' : 'other';
  }

  /**
   * Is the value of `text` made only of literals, one variable of
   * `process.env` or one entry of `process.argv` at a time, and `const` names
   * that hold nothing else? Then no response, and no request the engine
   * missed, can be part of it. A list or an object is out, also one made from
   * them (`process.argv.slice(2)`): its content can change.
   */
  isFixedByOperator(text: string, depth = 0): boolean {
    const masked = maskJsLiterals(text);
    if (masked === undefined || masked.trim() === '' || depth > 4 || this.changesProcess || UNREAD_NAME.test(masked)) return false;
    if (/=>|\.\.\.|\bfunction\b|\bnew\b|[/{]/.test(masked)) return false;
    for (let i = masked.indexOf('['); i >= 0; i = masked.indexOf('[', i + 1)) {
      if (!/\bprocess\s*\.\s*(?:argv|env)$/.test(masked.slice(Math.max(0, i - 60), i).trimEnd())) return false;
    }
    for (const m of masked.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)) {
      const rest = masked.slice(m.index + m[0].length);
      if (m[0] === 'process' ? ONE_PROCESS_VALUE.test(rest) : /^\s*\(/.test(rest) && PLAIN_CALLEES.has(m[0])) continue;
      let ok = this.fixed.get(m[0]);
      if (ok === undefined) {
        const init = this.initializer(m[0]);
        ok = init !== undefined && this.isFixedByOperator(init, depth + 1);
        // A chain that was only too long from here may do from a nearer name.
        if (ok || depth === 0) this.fixed.set(m[0], ok);
      }
      if (!ok) return false;
    }
    return true;
  }

  /**
   * {@link isFixedByOperator}, where a field of an own module is fixed too:
   * `config.apiUrl` of `const config = require('../config')` or of an import
   * from a relative path, when the file never sets a field of it.
   */
  isFixedByModules(text: string): boolean {
    return this.isFixedByOperator(text.replace(/(?<![\w$.])([A-Za-z_$][\w$]*)(?:\.[A-Za-z_$][\w$]*)+(?![\w$]|\s*[(.[?])/g,
      (whole, name: string) => (this.isOwnModule(name) ? "''" : whole)));
  }

  private isOwnModule(name: string): boolean {
    const n = literalName(name);
    const word = `(?<![\\w$.])${n}(?![\\w$])`;
    const required = new RegExp(`(?<![\\w$.])const\\s+${n}\\s*=\\s*require\\s*\\(\\s*(['"])\\.[^'"\\n]*\\1\\s*\\)(?:\\s*\\.\\s*default)?\\s*(?:;|\\n)`);
    const imported = new RegExp(`(?<![\\w$.])import\\s+(?:\\*\\s*as\\s+)?${n}\\s+from\\s*(['"])\\.[^'"\\n]*\\1`);
    if (required.test(this.plain) ? this.isShadowed(name)
      : !imported.test(this.plain) || new RegExp(`(?<![\\w$.])(?:function\\s*\\*?|class|const|let|var)\\s+${n}(?![\\w$])|${word}\\s*=>`).test(this.text)
        || [...this.text.matchAll(new RegExp(word, 'g'))].some(use => this.isBound(use.index))) return false;
    return !new RegExp(`(?<![\\w$.])${n}(?:\\.[\\w$]+)+\\s*=(?![=>])|\\bassign\\s*\\(\\s*${n}\\b`).test(this.text);
  }

  /** What the only binding of `name` in the file, a `const`, is set to. */
  private initializer(name: string): string | undefined {
    const found = [...this.plain.matchAll(new RegExp(`(?<![\\w$.])(const|let|var)\\s+${literalName(name)}(?![\\w$])\\s*(?::[^=;]*)?(=(?![=>]))?`, 'g'))];
    if (found.length !== 1 || found[0]![1] !== 'const' || !found[0]![2] || this.isShadowed(name)) return undefined;
    return expressionAt(this.plain, found[0]!.index + found[0]![0].length);
  }
}

/** Functions that only change how a value is written. */
const PLAIN_CALLEES: ReadonlySet<string> = new Set(['String', 'encodeURIComponent', 'encodeURI']);

/** Index after the bracket that closes the one at `open` in masked text, or -1. */
function afterBracket(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return i + 1;
  }
  return -1;
}

/** How much of the file after a request is read to find its `.then(…)` chain. */
const MAX_CHAIN = 4000;

/**
 * Offsets, in the text from the sink's row on, of the `.then(…)`, `.catch(…)`
 * and `.finally(…)` arguments chained on the request at `column`.
 */
function continuation(text: string, column: number): { from: number; to: number } | undefined {
  const masked = maskJsLiterals(text) ?? text;
  const open = masked.indexOf('(', column);
  if (open < 0) return undefined;
  const from = afterBracket(masked, open);
  if (from < 0) return undefined;
  let to = from;
  for (;;) {
    const step = /^\s*\??\.\s*(?:then|catch|finally)\s*\(/.exec(masked.slice(to, to + 200));
    if (!step) break;
    const end = afterBracket(masked, to + step[0].length - 1);
    if (end < 0) break;
    to = end;
  }
  return to > from ? { from, to } : undefined;
}

/**
 * Drop an `ssrf` flow whose source is only ever read in the continuation of
 * the request it is said to reach, when the request's URL is made of literals,
 * operator input and settings of an own module alone. Any other URL keeps the flow: it may be the only
 * report of a target the engine could not trace (`fetch(⏎ req.body.url⏎)`, or a
 * page loop where the response names the next page).
 */
export function dropOwnResponseFlows(
  flows: TaintFlowInfo[],
  sources: readonly TaintSource[],
  sinks: readonly TaintSink[],
  calls: readonly CallInfo[],
  code: string,
): TaintFlowInfo[] {  if (!flows.some(f => f.sink_type === 'ssrf' && f.source_type === 'http_body')) return flows;
  const rows = code.split('\n');
  const names = new JsFileNames(code);
  return flows.filter(f => {
    if (f.sink_type !== 'ssrf' || f.source_type !== 'http_body' || f.source_line < f.sink_line) return true;
    const reads = sources.filter(s => s.line === f.source_line && s.type === f.source_type);
    const requests = sinks.filter(s => s.line === f.sink_line && s.type === 'ssrf');
    if (reads.length === 0 || requests.length === 0) return true;
    const text = rows.slice(f.sink_line - 1, f.source_line + 40).join('\n').slice(0, MAX_CHAIN);
    let rowStart = 0;
    for (let i = f.sink_line; i < f.source_line; i++) rowStart += rows[i - 1]!.length + 1;
    const row = rows[f.source_line - 1] ?? '';
    return !requests.every(sink => {
      if (sink.callColumn === undefined) return false;
      const call = calls.find(c => c.location.line === sink.line && c.location.column === sink.callColumn
        && c.method_name === sink.method?.replace(/\(\)$/, '').split('.').pop());
      const url = call?.arguments.find(a => a.position === 0)?.expression;
      if (call === undefined || url === undefined || !names.isFixedByModules(url)) return false;
      const after = continuation(text, sink.callColumn);
      if (after === undefined) return false;
      // A later request in the continuation, to an address the answer may name, is reported by this flow alone.
      const offsetOf = (c: CallInfo): number => {
        let at = c.location.column;
        for (let i = f.sink_line; i < c.location.line; i++) at += rows[i - 1]!.length + 1;
        return at;
      };
      const sendsOn = calls.some(c => c !== call && c.method_name === call.method_name && c.location.line >= sink.line
        && offsetOf(c) >= after.from && offsetOf(c) < after.to
        && !names.isFixedByModules(c.arguments.find(a => a.position === 0)?.expression ?? ''));
      if (sendsOn) return false;
      return reads.every(s => {
        const read = stripInMethodSuffix(s.location ?? '');
        if (read === '') return false;
        let seen = false;
        for (let at = row.indexOf(read); at >= 0; at = row.indexOf(read, at + 1)) {
          seen = true;
          if (rowStart + at < after.from || rowStart + at >= after.to) return false;
        }
        return seen;
      });
    });
  });
}
