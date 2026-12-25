/**
 * Whether a JS/TS expression can put the text of one of its operands into its
 * value (#1773).
 *
 * `ids.map(() => '?').join(',')`, `ids.map(Number)` and `ids.length` all read
 * `ids` but none of them carries its text: the first is built from constants,
 * the others are numbers. `ids.map(escapeHtml)` carries it only through the
 * function passed by name, so it is clean for the sink types that function
 * cleans and no others.
 *
 * One verdict per operand, used both at the sink and when the value is
 * assigned to a local.
 */

/** How an operand reaches the value of an expression. */
export type JsOperandVerdict =
  /** Its text can reach the value (or the expression could not be read). */
  | { kind: 'raw' }
  /** Only constants or numbers derived from it reach the value. */
  | { kind: 'none' }
  /** Its text reaches the value only through these functions passed by name. */
  | { kind: 'mapped'; callees: string[] };

/** Facts about the file the verdict depends on. */
export interface JsOperandScope {
  /** True when the file binds `name` itself (a local, parameter, function, class or import). */
  binds(name: string): boolean;
  /** True when the file defines a function named `name`. */
  definesFunction(name: string): boolean;
  /**
   * True when `name` holds a request's own property bag (`const b = req.body`,
   * `const { query } = req`), whose `length` is a field the client names.
   */
  isPropertyBag(name: string): boolean;
}

const RAW: JsOperandVerdict = { kind: 'raw' };
const NONE: JsOperandVerdict = { kind: 'none' };

/** Built-ins that turn any value into a number. */
const NUMBER_COERCIONS: ReadonlySet<string> = new Set(['Number', 'parseInt', 'parseFloat']);

/** Names a constant callback body may use. */
const CONSTANT_WORDS: ReadonlySet<string> = new Set(['undefined', 'null', 'true', 'false', 'NaN', 'Infinity']);

/** Array steps after a function passed by name that keep only what it returned. */
const KEEPS_MAPPED: ReadonlySet<string> = new Set(['join', 'slice', 'filter', 'sort', 'reverse', 'toString']);

/**
 * Request property bags: objects keyed by the client, so `.length` on one is
 * a field the client sets, not a count (`req.query.length`).
 */
export const JS_REQUEST_PROPERTY_BAGS: ReadonlySet<string> = new Set([
  'query', 'body', 'params', 'headers', 'cookies', 'signedCookies', 'payload', 'files', 'fields', 'form',
  'queryStringParameters', 'multiValueQueryStringParameters', 'pathParameters', 'multiValueHeaders',
]);

/** Longest expression judged; a longer one is `raw`. */
const MAX_EXPRESSION = 4000;

function isIdentStart(ch: string | undefined): boolean {
  return ch !== undefined && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$');
}

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && (isIdentStart(ch) || (ch >= '0' && ch <= '9'));
}

/**
 * `text` with the contents of string literals and the literal parts of
 * template literals blanked to spaces (quotes and `${ … }` code kept), so
 * offsets are unchanged. Undefined when a literal is not closed.
 */
export function maskJsLiterals(text: string): string | undefined {
  const out = text.split('');
  // Each entry is the brace depth at which a `${` opened, inside a template.
  const templates: number[] = [];
  let depth = 0;
  let i = 0;
  const blankTemplate = (): boolean => {
    // `i` is just after a backtick or `}` that resumes template text.
    while (i < text.length) {
      const c = text[i];
      if (c === '\\') { out[i] = ' '; if (i + 1 < text.length) out[i + 1] = ' '; i += 2; continue; }
      if (c === '`') { i++; return true; }
      if (c === '$' && text[i + 1] === '{') { templates.push(depth); depth++; i += 2; return true; }
      out[i] = ' ';
      i++;
    }
    return false;
  };
  while (i < text.length) {
    const c = text[i];
    if (c === '"' || c === "'") {
      i++;
      while (i < text.length && text[i] !== c) {
        if (text[i] === '\\') { out[i] = ' '; i++; }
        if (i < text.length) out[i] = ' ';
        i++;
      }
      if (i >= text.length) return undefined;
      i++;
      continue;
    }
    if (c === '`') {
      i++;
      if (!blankTemplate()) return undefined;
      continue;
    }
    if (c === '{' || c === '(' || c === '[') depth++;
    else if (c === '}' || c === ')' || c === ']') {
      depth--;
      if (c === '}' && templates.length > 0 && templates[templates.length - 1] === depth) {
        templates.pop();
        i++;
        if (!blankTemplate()) return undefined;
        continue;
      }
    }
    i++;
  }
  return templates.length === 0 ? out.join('') : undefined;
}

/** Index of the bracket closing the one at `open` in masked text, or -1. */
function closingBracket(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) return i;
      if (depth < 0) return -1;
    }
  }
  return -1;
}

/** Top-level comma offsets in masked text. */
function topLevelCommas(masked: string): number[] {
  const out: number[] = [];
  let depth = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) out.push(i);
  }
  return out;
}

function skipSpace(text: string, i: number): number {
  while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  return i;
}

function readIdentifier(text: string, i: number): string | undefined {
  if (!isIdentStart(text[i])) return undefined;
  let j = i + 1;
  while (isIdentChar(text[j])) j++;
  return text.slice(i, j);
}

/** True when `text` is a dotted name (`escapeHtml`, `he.encode`). */
function isDottedName(text: string): boolean {
  if (text.length === 0) return false;
  for (const part of text.split('.')) {
    if (!isIdentStart(part[0])) return false;
    for (let k = 1; k < part.length; k++) if (!isIdentChar(part[k])) return false;
  }
  return true;
}

/** The parameter names of a callback's parameter text (`(c, i)`, `c`, `()`); undefined for patterns. */
function parameterNames(text: string): string[] | undefined {
  let t = text.trim();
  if (t.startsWith('(') && t.endsWith(')')) t = t.slice(1, -1).trim();
  if (t === '') return [];
  const names: string[] = [];
  for (const part of t.split(',')) {
    // A TypeScript annotation (`i: number`) is dropped.
    const name = part.split(':')[0]!.trim();
    if (!isDottedName(name) || name.includes('.')) return undefined;
    names.push(name);
  }
  return names;
}

/**
 * True when the callback text `arg` returns only constants, or its own index:
 * `() => '?'`, `(_, i) => '$' + (i + 1)`, `function () { return '?'; }`.
 */
function isConstantCallback(arg: string, masked: string): boolean {
  let params: string;
  let body: string;
  const fn = /^\s*function\b/.test(masked);
  if (fn) {
    const open = masked.indexOf('(');
    const close = open < 0 ? -1 : closingBracket(masked, open);
    if (close < 0) return false;
    params = arg.slice(open, close + 1);
    body = masked.slice(close + 1).trim();
  } else {
    const arrow = masked.indexOf('=>');
    if (arrow <= 0) return false;
    params = arg.slice(0, arrow);
    if (/^\s*async\b/.test(params)) return false;
    body = masked.slice(arrow + 2).trim();
  }
  const names = parameterNames(params);
  if (!names) return false;
  if (body.startsWith('{')) {
    // `{ return <expr>; }` and nothing else.
    if (!body.endsWith('}')) return false;
    const inner = body.slice(1, -1).trim();
    if (!/^return\b/.test(inner)) return false;
    body = inner.slice('return'.length).trim();
    if (body.endsWith(';')) body = body.slice(0, -1).trim();
  } else if (fn) {
    return false;
  }
  if (body === '' || body.includes(';')) return false;
  const index = names[1];
  // Every name the body reads is its index or a constant word; a name after a
  // `.` is a property (`'?'.repeat(2)`).
  for (let i = 0; i < body.length; i++) {
    if (!isIdentStart(body[i]) || isIdentChar(body[i - 1])) continue;
    if (body[i] === '$' && body[i + 1] === '{') continue; // a template interpolation
    const word = readIdentifier(body, i)!;
    let k = i - 1;
    while (k >= 0 && body[k] === ' ') k--;
    i += word.length - 1;
    if (body[k] === '.') continue;
    if (word === index || CONSTANT_WORDS.has(word)) continue;
    return false;
  }
  return true;
}

/** True when `arg` is a single literal: a string, number, boolean or `null`. */
function isLiteral(arg: string): boolean {
  const t = arg.trim();
  if (t === 'true' || t === 'false' || t === 'null') return true;
  if (/^-?\d+(?:\.\d+)?$/.test(t)) return true;
  const q = t[0];
  return (q === '"' || q === "'") && t.length >= 2 && t[t.length - 1] === q && !t.slice(1, -1).includes(q);
}

type StepVerdict = JsOperandVerdict | undefined;

/**
 * The verdict for one occurrence of the operand, from the member chain that
 * follows it (`.split(',').map(Number).join(',')`). Undefined when no step in
 * the chain drops its text.
 */
function chainVerdict(text: string, masked: string, name: string, from: number, scope: JsOperandScope): StepVerdict {
  let i = from;
  let mapped: string | undefined;
  // What the next step reads from: the operand itself, a named member, or
  // something else (a call result or an index).
  let receiverIsBag = JS_REQUEST_PROPERTY_BAGS.has(name) || scope.isPropertyBag(name);
  for (;;) {
    i = skipSpace(masked, i);
    const c = masked[i];
    if (c === '[') {
      const close = closingBracket(masked, i);
      if (close < 0) return RAW;
      if (mapped) return RAW;
      receiverIsBag = false;
      i = close + 1;
      continue;
    }
    if (c === '?' && masked[i + 1] === '.') i += 1;
    if (masked[i] !== '.') break;
    i = skipSpace(masked, i + 1);
    const member = readIdentifier(masked, i);
    if (!member) return RAW;
    i += member.length;
    const next = skipSpace(masked, i);
    const isCall = masked[next] === '(' || (masked[next] === '?' && masked[next + 1] === '.' && masked[next + 2] === '(');
    if (mapped) {
      // After a function passed by name, keep only steps that keep its results.
      if (!KEEPS_MAPPED.has(member)) return RAW;
    } else if (member === 'length' && !isCall) {
      return receiverIsBag ? RAW : NONE;
    }
    receiverIsBag = !isCall && JS_REQUEST_PROPERTY_BAGS.has(member);
    if (!isCall) continue;
    const open = masked[next] === '(' ? next : next + 2;
    const close = closingBracket(masked, open);
    if (close < 0) return RAW;
    if (!mapped) {
      const argText = text.slice(open + 1, close);
      const argMasked = masked.slice(open + 1, close);
      const single = topLevelCommas(argMasked).length === 0;
      if (member === 'map' && single) {
        const callee = argText.trim();
        if (isDottedName(callee)) {
          if (NUMBER_COERCIONS.has(callee)) {
            if (!scope.binds(callee)) return NONE;
          } else if (!scope.definesFunction(callee.split('.')[0]!)) {
            mapped = callee;
          }
        } else if (isConstantCallback(argText, argMasked)) {
          return NONE;
        }
      } else if (member === 'fill' && single && isLiteral(argText)) {
        return NONE;
      }
    }
    i = close + 1;
  }
  return mapped ? { kind: 'mapped', callees: [mapped] } : undefined;
}

/**
 * How `name` reaches the value of the JS/TS expression `text`. `raw` unless
 * every place `text` reads `name` drops its text.
 */
export function jsOperandVerdict(text: string, name: string, scope: JsOperandScope): JsOperandVerdict {
  if (text.length > MAX_EXPRESSION || !isDottedName(name) || name.includes('.')) return RAW;
  const masked = maskJsLiterals(text);
  if (masked === undefined) return RAW;
  const callees: string[] = [];
  let seen = false;
  let from = masked.indexOf(name);
  while (from !== -1) {
    const end = from + name.length;
    if (isIdentChar(masked[from - 1]) || isIdentChar(masked[end])) {
      from = masked.indexOf(name, end);
      continue;
    }
    let k = from - 1;
    while (k >= 0 && masked[k] === ' ') k--;
    // A property of something else (`x.ids`) is not this operand.
    if (masked[k] === '.' && masked[k - 1] !== '.') {
      from = masked.indexOf(name, end);
      continue;
    }
    seen = true;
    const v = chainVerdict(text, masked, name, end, scope);
    if (!v || v.kind === 'raw') return RAW;
    if (v.kind === 'mapped') callees.push(...v.callees);
    from = masked.indexOf(name, end);
  }
  if (!seen) return RAW;
  return callees.length > 0 ? { kind: 'mapped', callees } : NONE;
}

/** Calls that store their argument in the object they are called on. */
const STORING_METHODS: ReadonlySet<string> = new Set(['push', 'unshift', 'add', 'set', 'splice', 'append', 'concat', 'assign']);

/**
 * True when a callback in the JS/TS value `text` may store what it is given
 * somewhere else (`ids.map((x) => (seen.push(x), '?'))`): the value then says
 * nothing about where the element went, so its length or results are not
 * proof that the text was dropped. Undefined text, or text that cannot be
 * read, counts as storing.
 */
export function jsCallbackMayStore(text: string | undefined): boolean {
  if (text === undefined) return true;
  const masked = maskJsLiterals(text);
  if (masked === undefined) return true;
  if (!masked.includes('=>') && !/\bfunction\b/.test(masked)) return false;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    if (c === '=') {
      const before = masked[i - 1];
      const after = masked[i + 1];
      // `==`, `===`, `!=`, `<=`, `>=` and `=>` do not store.
      if (after === '=' || after === '>' || before === '=' || before === '!' || before === '<' || before === '>') continue;
      return true;
    }
    if (c === '.' && isIdentStart(masked[i + 1])) {
      const member = readIdentifier(masked, i + 1)!;
      if (STORING_METHODS.has(member) && masked[skipSpace(masked, i + 1 + member.length)] === '(') return true;
    }
  }
  return false;
}

