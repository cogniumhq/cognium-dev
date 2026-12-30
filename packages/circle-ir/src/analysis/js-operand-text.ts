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

import type { DFGDef } from '../types/index.js';
import { defValueSpan } from './dfg-walk.js';

/** How an operand reaches the value of an expression. */
export type JsOperandVerdict =
  /** Its text can reach the value (or the expression could not be read). */
  | { kind: 'raw' }
  /** Only constants or numbers derived from it reach the value. */
  | { kind: 'none' }
  /** Its text reaches the value only through these functions passed by name. */
  | { kind: 'mapped'; callees: string[] };

/** Facts about the names of a file that decide whether a value is counted. */
export interface JsNameFacts {
  /**
   * True when `name` can only hold an array or a string the code built itself
   * (`const ids = q.split(',')`), so its `length` is a count. A request field
   * does not qualify: `?q[length]=x` and `{"q":{"length":"x"}}` make it an
   * object whose `length` is client text.
   */
  isCounted(name: string): boolean;
  /** True when every definition of `name` is a plain request read (`const q = req.query.q`). */
  isRequestRead(name: string): boolean;
  /**
   * True when `name` is a local, parameter or import that may hold an object
   * of any kind: it is neither counted nor only ever a request read. A call on
   * it then says nothing about what it returns
   * (`const m = mapper.for(req.body); m.map()`).
   */
  mayHoldObject(name: string): boolean;
}

/** Facts about the file the verdict depends on. */
export interface JsOperandScope extends JsNameFacts {
  /** True when the file binds `name` itself (a local, parameter, function, class or import). */
  binds(name: string): boolean;
  /** True when the file defines a function named `name`. */
  definesFunction(name: string): boolean;
  /** True when `name` is an object or array of constants that the file never changes (`COLUMNS`). */
  isConstantTable(name: string): boolean;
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
 * Methods that return an array or a string when called on one. Called on a
 * parsed request object they throw, because its fields are never functions, so
 * the `length` of the result is a count. That says nothing about a library
 * object with such a method (`mapper.map(req.body)`): see `passesNoData`.
 */
const RETURNS_COUNTED: ReadonlySet<string> = new Set([
  'split', 'map', 'filter', 'slice', 'concat', 'sort', 'reverse', 'flat', 'flatMap', 'fill', 'join',
  'trim', 'trimStart', 'trimEnd', 'toString', 'toLowerCase', 'toUpperCase', 'replace', 'replaceAll',
  'substring', 'substr', 'padStart', 'padEnd', 'repeat',
]);

/** Built-in calls that return an array or a string whatever they are given. */
const COUNTED_CALLS: ReadonlySet<string> = new Set([
  'Array.from', 'Array.of', 'Object.keys', 'Object.values', 'Object.entries', 'String',
]);

/**
 * The request members a handler reads client values from (`req.query.ids`).
 * Koa's `ctx.body` is the response body and `ctx.cookies` an object with
 * methods, so neither is one.
 */
const REQUEST_VALUE = /^(?:(?:req|request|ctx\.request)\.(?:query|body|params|headers|cookies)|ctx\.(?:query|params|headers))\b/;

/**
 * True when the JS/TS value `text` is a read of a request member and nothing
 * else: `req.query.q`, `req.body.items[0]`, `req.query.q || ''`.
 */
export function jsValueIsRequestRead(text: string): boolean {
  const t = text.trim();
  const m = /^[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*|\[\s*(?:'[^']*'|"[^"]*"|\d+)\s*\])*/.exec(t);
  if (!m || !REQUEST_VALUE.test(m[0].replace(/\s+/g, '').replace(/\?\./g, '.'))) return false;
  return /^(?:\s*(?:\|\||\?\?)\s*(?:'[^']*'|"[^"]*"|-?\d+(?:\.\d+)?))?\s*$/.test(t.slice(m[0].length));
}

/** Built-ins an argument may name without passing any data. */
const PLAIN_ARGUMENTS: ReadonlySet<string> = new Set(['Boolean', 'Number', 'String', 'parseInt', 'parseFloat', ...CONSTANT_WORDS]);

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
  // Asked again and again for one value, once per name that could be in it.
  if (lastMasked?.text === text) lastMasked.text = text; // the same string object compares at once next time
  else lastMasked = { text, masked: maskLiterals(text) };
  return lastMasked.masked;
}

let lastMasked: { text: string; masked: string | undefined } | undefined;

function maskLiterals(text: string): string | undefined {
  if (!/["'`]/.test(text)) return text;
  let out = '';
  // Everything before `kept` is in `out`.
  let kept = 0;
  const blank = (from: number, to: number): void => {
    if (from >= to) return;
    out += text.slice(kept, from) + ' '.repeat(to - from);
    kept = to;
  };
  // Each entry is the brace depth at which a `${` opened, inside a template.
  const templates: number[] = [];
  let depth = 0;
  let i = 0;
  const blankTemplate = (): boolean => {
    // `i` is just after a backtick or `}` that resumes template text.
    const start = i;
    while (i < text.length) {
      const c = text[i];
      if (c === '\\') { i += 2; continue; }
      if (c === '`') { blank(start, i); i++; return true; }
      if (c === '$' && text[i + 1] === '{') { blank(start, i); templates.push(depth); depth++; i += 2; return true; }
      i++;
    }
    return false;
  };
  while (i < text.length) {
    const c = text[i];
    if (c === '"' || c === "'") {
      const start = ++i;
      while (i < text.length && text[i] !== c) i += text[i] === '\\' ? 2 : 1;
      if (i >= text.length) return undefined;
      blank(start, i);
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
  return templates.length === 0 ? out + text.slice(kept) : undefined;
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

/**
 * #1768: `callee` when `text` is a single call of a (dotted) name with `name`
 * as its only argument (`escapeHtml(v)`): the value then is what `callee`
 * makes of `name`, as for `items.map(escapeHtml)`.
 */
export function jsSingleCallCallee(text: string, name: string): string | undefined {
  const t = text.trim();
  const open = t.indexOf('(');
  if (open <= 0 || !t.endsWith(')') || t.slice(open + 1, -1).trim() !== name) return undefined;
  const callee = t.slice(0, open).trim();
  return isDottedName(callee) ? callee : undefined;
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
 * The parameter names and the returned expression (from masked text) of the
 * callback text `arg`: `(x, i) => <expr>`, `x => { return <expr>; }`,
 * `function (x) { return <expr>; }`. Undefined for any other shape, an
 * `async` callback, or a body with more than one statement.
 */
function callbackReturn(arg: string, masked: string): { names: string[]; body: string } | undefined {
  let params: string;
  let body: string;
  const fn = /^\s*function\b/.test(masked);
  if (fn) {
    const open = masked.indexOf('(');
    const close = open < 0 ? -1 : closingBracket(masked, open);
    if (close < 0) return undefined;
    params = arg.slice(open, close + 1);
    body = masked.slice(close + 1).trim();
  } else {
    const arrow = masked.indexOf('=>');
    if (arrow <= 0) return undefined;
    params = arg.slice(0, arrow);
    if (/^\s*async\b/.test(params)) return undefined;
    body = masked.slice(arrow + 2).trim();
  }
  const names = parameterNames(params);
  if (!names) return undefined;
  if (body.startsWith('{')) {
    // `{ return <expr>; }` and nothing else.
    if (!body.endsWith('}')) return undefined;
    const inner = body.slice(1, -1).trim();
    if (!/^return\b/.test(inner)) return undefined;
    body = inner.slice('return'.length).trim();
    if (body.endsWith(';')) body = body.slice(0, -1).trim();
  } else if (fn) {
    return undefined;
  }
  if (body === '' || body.includes(';')) return undefined;
  return { names, body };
}

/**
 * True when the callback text `arg` returns only constants, or its own index:
 * `() => '?'`, `(_, i) => '$' + (i + 1)`, `function () { return '?'; }`.
 */
function isConstantCallback(arg: string, masked: string): boolean {
  const cb = callbackReturn(arg, masked);
  if (!cb) return false;
  const { names, body } = cb;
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

/**
 * #1792: true when the callback text `arg` returns its first parameter
 * converted to a number: `(x) => parseInt(x, 10)`, `x => Number(x)`,
 * `function (x) { return parseFloat(x); }`, `(x) => +x`, `(x) => x | 0`.
 * Like `.map(Number)`, the result keeps none of the element's text. False
 * when the conversion is a name the file binds.
 */
function isConvertingCallback(arg: string, masked: string, scope: JsOperandScope): boolean {
  const cb = callbackReturn(arg, masked);
  const param = cb?.names[0];
  if (!cb || !param) return false;
  const call = /^(Number\.parseInt|Number\.parseFloat|Number|parseInt|parseFloat)\s*\(([^()]*)\)$/.exec(cb.body);
  if (call) {
    if (scope.binds(call[1]!.split('.')[0]!)) return false;
    const args = call[2]!.split(',').map(a => a.trim());
    return args[0] === param && args.slice(1).every(a => /^\d+$/.test(a));
  }
  return jsValueIsConverted(cb.body);
}

/** True when `arg` is a single literal: a string, number, boolean or `null`. */
function isLiteral(arg: string): boolean {
  const t = arg.trim();
  if (t === 'true' || t === 'false' || t === 'null') return true;
  if (/^-?\d+(?:\.\d+)?$/.test(t)) return true;
  const q = t[0];
  return (q === '"' || q === "'") && t.length >= 2 && t[t.length - 1] === q && !t.slice(1, -1).includes(q);
}

/**
 * True when the JS/TS value `text` is an array or a string by construction: a
 * literal, a member chain that ends in a call returning one
 * (`(req.query.ids || '').split(',')`), or a `+` with such an operand, which is
 * always a string (`'<p>' + q`). Each side of a top-level `||` or `??` must
 * qualify. False for anything else, including a plain request field.
 */
export function jsValueIsCounted(text: string, facts: Partial<JsNameFacts> = {}): boolean {
  if (text.length > MAX_EXPRESSION) return false;
  const masked = maskJsLiterals(text);
  const no = (): boolean => false;
  return masked !== undefined && maskedValueIsCounted(masked, {
    isCounted: facts.isCounted ?? no,
    isRequestRead: facts.isRequestRead ?? no,
    mayHoldObject: facts.mayHoldObject ?? no,
  });
}

/**
 * True when the masked argument list holds only literals and built-in names, so
 * the call can hand nothing from the client to an unknown receiver.
 */
function passesNoData(args: string): boolean {
  let from = 0;
  for (const comma of [...topLevelCommas(args), args.length]) {
    const arg = args.slice(from, comma).trim();
    from = comma + 1;
    if (arg === '' || PLAIN_ARGUMENTS.has(arg) || /^-?\d+$/.test(arg)) continue;
    const quote = arg[0];
    if ((quote === '"' || quote === "'" || quote === '`') && arg.indexOf(quote, 1) === arg.length - 1 && !arg.includes('${')) continue;
    return false;
  }
  return true;
}

function maskedValueIsCounted(masked: string, names: JsNameFacts): boolean {
  let i = 0;
  // Whether the current side of `||` / `??` has an array or string operand.
  let sideCounted = false;
  for (;;) {
    const operand = readOperand(masked, skipSpace(masked, i), names);
    if (!operand) return false;
    sideCounted ||= operand.counted;
    i = skipSpace(masked, operand.end);
    if (i >= masked.length) return sideCounted;
    const op = masked.slice(i, i + 2);
    if (op === '||' || op === '??') {
      if (!sideCounted) return false;
      sideCounted = false;
      i += 2;
    } else if (op[0] === '+' && op !== '++' && op !== '+=') {
      i += 1;
    } else {
      return false;
    }
  }
}

/** The end of the template literal opened at `open` in masked text, or -1. */
function templateEnd(masked: string, open: number): number {
  for (let i = open + 1; i < masked.length; i++) {
    if (masked[i] === '`') return i;
    if (masked[i] === '$' && masked[i + 1] === '{') {
      i = closingBracket(masked, i + 1);
      if (i < 0) return -1;
    }
  }
  return -1;
}

/**
 * The operand at `start` in masked text and whether it is an array or a string
 * by construction; undefined when it is not a literal, a name or a member chain.
 */
function readOperand(
  masked: string,
  start: number,
  names: JsNameFacts,
): { end: number; counted: boolean } | undefined {
  let i = start;
  let counted: boolean;
  // A call passing no data counts only on a receiver that cannot be a library
  // object: not on a local that may hold one (`m.map()` after
  // `m = mapper.for(req.body)`).
  let noDataCounts = true;
  // Whether the operand is a local holding a request read, so a method of what
  // is read from it before any call returns an array or a string (or throws),
  // as for `req.query.ids.split(',')`.
  let requestRoot = false;
  const c = masked[i];
  if (c === '"' || c === "'" || c === '`') {
    const close = c === '`' ? templateEnd(masked, i) : masked.indexOf(c, i + 1);
    if (close < 0) return undefined;
    i = close + 1;
    counted = true;
  } else if (c === '[' || c === '(') {
    const close = closingBracket(masked, i);
    if (close < 0) return undefined;
    counted = c === '[' || maskedValueIsCounted(masked.slice(i + 1, close), names);
    i = close + 1;
  } else if (c !== undefined && c >= '0' && c <= '9') {
    while (isIdentChar(masked[i])) i++;
    counted = false;
  } else {
    const base = readIdentifier(masked, i);
    if (!base || base === 'new' || base === 'await' || base === 'typeof' || base === 'void') return undefined;
    i += base.length;
    counted = names.isCounted(base);
    requestRoot = !counted && names.isRequestRead(base);
    noDataCounts = counted || requestRoot || !names.mayHoldObject(base);
  }
  // The plain dotted name read so far, for `Array.from(…)`.
  let path = masked.slice(start, i);
  // Whether the object the last member was read from is itself counted, and
  // whether an earlier call was given data that its result may hold.
  let receiverCounted = false;
  let holdsData = false;
  // Whether `counted` rests only on a call that passed no data to a receiver
  // of unknown kind (`lib.map(String)`): the result may then be a library
  // object, so it does not make a later call's result counted.
  let weak = false;
  for (;;) {
    let j = skipSpace(masked, i);
    if (masked[j] === '?' && masked[j + 1] === '.') j += isIdentStart(masked[skipSpace(masked, j + 2)]) ? 1 : 2;
    if (masked[j] === '.') {
      const at = skipSpace(masked, j + 1);
      const member = readIdentifier(masked, at);
      if (!member) return undefined;
      i = at + member.length;
      path = `${path}.${member}`;
      receiverCounted = counted && !weak;
      counted = false;
      weak = false;
    } else if (masked[j] === '(' || masked[j] === '[') {
      const close = closingBracket(masked, j);
      if (close < 0) return undefined;
      if (masked[j] === '(') {
        const dot = path.lastIndexOf('.');
        const noData = passesNoData(masked.slice(j + 1, close));
        const returnsCounted = dot >= 0 && RETURNS_COUNTED.has(path.slice(dot + 1));
        const fromRequest = REQUEST_VALUE.test(path) || (requestRoot && path.includes('.') && !path.startsWith('.'));
        const strong: boolean = COUNTED_CALLS.has(path) || (returnsCounted && (receiverCounted || fromRequest));
        const byNoData: boolean = returnsCounted && noData && !holdsData && noDataCounts;
        counted = strong || byNoData;
        weak = !strong && byNoData;
        holdsData ||= !noData;
      } else {
        counted = false;
        weak = false;
      }
      receiverCounted = false;
      path = '';
      i = close + 1;
    } else {
      return { end: i, counted };
    }
  }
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
  // Whether what the next step reads from is an array or string by construction.
  let counted = scope.isCounted(name);
  // A call on a local that may hold a library object (`m.map()` after
  // `m = mapper.for(req.body)`) says nothing about what it returns.
  const knownKind = counted || !scope.mayHoldObject(name);
  for (;;) {
    i = skipSpace(masked, i);
    const c = masked[i];
    if (c === '[') {
      const close = closingBracket(masked, i);
      if (close < 0) return RAW;
      if (mapped) return RAW;
      counted = false;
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
      return counted ? NONE : RAW;
    }
    counted = isCall && RETURNS_COUNTED.has(member) && (knownKind || counted);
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
        } else if (isConstantCallback(argText, argMasked) || isConvertingCallback(argText, argMasked, scope)) {
          return NONE;
        } else {
          // #1768: `(v) => escapeHtml(v)` is `escapeHtml` passed by name.
          const cb = callbackReturn(argText, argMasked);
          const callee = cb?.names.length === 1 ? jsSingleCallCallee(cb.body, cb.names[0]!) : undefined;
          if (callee && !NUMBER_COERCIONS.has(callee) && !scope.definesFunction(callee.split('.')[0]!)) mapped = callee;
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
    // #1784: `+name`, `name | 0`, `name > 10`: only a number or a boolean.
    if (convertedAt(masked, from, end)) {
      from = masked.indexOf(name, end);
      continue;
    }
    // #1893: `name ? 'DESC' : 'ASC'`, `COLUMNS[name]`: it picks the value only.
    if (onlySelects(text, masked, from, end, scope)) {
      from = masked.indexOf(name, end);
      continue;
    }
    const v = chainVerdict(text, masked, name, end, scope);
    if (!v || v.kind === 'raw') return RAW;
    if (v.kind === 'mapped') callees.push(...v.callees);
    from = masked.indexOf(name, end);
  }
  if (!seen) return RAW;
  return callees.length > 0 ? { kind: 'mapped', callees } : NONE;
}

/** An assignment in masked text: not a comparison and not an arrow. */
const ASSIGNS = /(?<![=!<>])=(?![=>])/;

/** Index of the bracket that opens around `at` in masked text, or -1. */
function enclosingBracket(masked: string, at: number): number {
  let depth = 0;
  for (let i = at - 1; i >= 0; i--) {
    const c = masked[i];
    if (c === ')' || c === ']' || c === '}') depth++;
    else if ((c === '(' || c === '[' || c === '{') && depth-- === 0) return i;
  }
  return -1;
}

/**
 * #1893: true when the operand at `from`..`end` in masked text only chooses
 * between other values, with every call or bracket around it: it is part of the
 * test of a `test ? a : b`, of the left side of an `&&` (kept only when it is
 * falsy), or of the key read from a table of constants (`COLUMNS[name]`); or
 * when the steps after such a bracket keep no text (`[...name].map(() => '?')`).
 * Text with a `/` (a comment, a regex literal or a division) is not judged.
 */
function onlySelects(text: string, masked: string, from: number, end: number, scope: JsOperandScope): boolean {
  if (masked.includes('/')) return false;
  // Whether a `?` / an `&&` further right in this bracket still tests the operand.
  let ternary = true;
  let and = true;
  for (let i = end; i < masked.length; i++) {
    const c = masked[i]!;
    const next = masked[i + 1];
    if (c === '(' || c === '[' || c === '{') {
      i = closingBracket(masked, i);
      if (i < 0) return false;
    } else if (c === ')' || c === ']') {
      const open = enclosingBracket(masked, from);
      if (open < 0 || ASSIGNS.test(masked.slice(open, from))) return false;
      if (c === ']' && scope.isConstantTable(nameBefore(masked, open))) return true;
      // `'?,'.repeat(name.length)` and `Array.from(name, () => '?')`.
      if (c === ')' && (/\.\s*repeat\s*$/.test(masked.slice(0, open)) || fillsFromCallback(text, masked, open, i))) return true;
      // `[...name].map(() => '?')`, `Array(name.length).fill('?')`.
      if (chainVerdict(text, masked, '', i + 1, UNKNOWN_VALUE)?.kind === 'none') return true;
      from = open;
      ternary = and = true;
    } else if (c === '}') {
      // Only the `{ length: name.length }` of an `Array.from`.
      const open = enclosingBracket(masked, from);
      if (open < 0 || !/(?<![\w$.])Array\.from\(\s*$/.test(masked.slice(0, open))) return false;
      from = open;
      ternary = and = false;
    } else if (c === ';') {
      return false;
    } else if (c === ',' || c === ':') {
      // The next argument or branch.
      ternary = and = false;
    } else if (c === '=') {
      // An assignment, or an arrow whose parameter this is (not a callback in a later argument).
      if (next === '>' && !ternary && !and) i++;
      else if (next !== '=') return false;
      while (masked[i + 1] === '=') i++;
    } else if ((c === '!' || c === '<' || c === '>') && next === '=') {
      while (masked[i + 1] === '=') i++;
    } else if (c === '|' && next === '|') {
      // `a || b && c` tests `b` only.
      and = false;
      i++;
    } else if (c === '&' && next === '&') {
      if (masked[i + 2] === '=') return false;
      if (and) return true;
      i++;
    } else if (c === '?') {
      if (next === '?' || (next === '.' && !/\d/.test(masked[i + 2] ?? ''))) i++;
      // `name?: string` is a parameter.
      else if (masked[skipSpace(masked, i + 1)] === ':') return false;
      else if (ternary) return true;
    }
  }
  return false;
}

/** A value of which nothing is known: only a step that drops all text (`.map(() => '?')`) drops it. */
const UNKNOWN_VALUE: JsOperandScope = {
  isCounted: () => false,
  isRequestRead: () => false,
  mayHoldObject: () => true,
  binds: () => true,
  definesFunction: () => true,
  isConstantTable: () => false,
};

/** True when `open`..`close` in masked text are the arguments of `Array.from(x, () => '?')`. */
function fillsFromCallback(text: string, masked: string, open: number, close: number): boolean {
  if (!/(?<![\w$.])Array\.from\s*$/.test(masked.slice(0, open))) return false;
  const args = masked.slice(open + 1, close);
  const commas = topLevelCommas(args);
  if (commas.length !== 1) return false;
  const callback = commas[0]! + 1;
  return isConstantCallback(text.slice(open + 1 + callback, close), args.slice(callback));
}

/** The plain name that the bracket at `open` in masked text reads from (`COLUMNS` in `COLUMNS[k]`, `COLUMNS?.[k]`), or ''. */
function nameBefore(masked: string, open: number): string {
  const before = masked.slice(Math.max(0, open - 100), open).trimEnd().replace(/\?\.$/, '').trimEnd();
  return /(?<![\w$.#])[A-Za-z_$][\w$]*$/.exec(before)?.[0] ?? '';
}

/**
 * The end of the member chain that starts at `from` in masked text
 * (`.a`, `?.b`, `(…)`, `?.(…)`, `[…]`), or -1 when a bracket does not close.
 */
function chainEnd(masked: string, from: number): number {
  let i = from;
  for (;;) {
    let j = skipSpace(masked, i);
    if (masked[j] === '?' && masked[j + 1] === '.') j += 2;
    else if (masked[j] === '.' && masked[j + 1] !== '.') j += 1;
    else if (masked[j] !== '(' && masked[j] !== '[') return i;
    j = skipSpace(masked, j);
    if (masked[j] === '(' || masked[j] === '[') {
      const close = closingBracket(masked, j);
      if (close < 0) return -1;
      i = close + 1;
      continue;
    }
    const member = readIdentifier(masked, j);
    if (!member) return i;
    i = j + member.length;
  }
}

/** Binary operators whose result is a number or a boolean, longest first. */
const CONVERTING_BINARY = ['>>>', '===', '!==', '>>', '<<', '<=', '>=', '==', '!=', '<', '>', '|', '&', '^'];

/** The converting binary operator that starts at `i` in masked text, if any. */
function convertingOperatorAt(masked: string, i: number): string | undefined {
  for (const op of CONVERTING_BINARY) {
    if (!masked.startsWith(op, i)) continue;
    const next = masked[i + op.length];
    // `||`, `&&`, `|=`, `>>=`, `<<=`, `=>`: not this operator.
    if (next === '=' && !op.endsWith('=')) return undefined;
    if ((op === '|' || op === '&') && next === op) return undefined;
    return op;
  }
  return undefined;
}

/** The converting binary operator that ends at index `k` (inclusive) in masked text, if any. */
function convertingOperatorEndingAt(masked: string, k: number): string | undefined {
  for (const op of CONVERTING_BINARY) {
    const at = k + 1 - op.length;
    if (at < 0 || !masked.startsWith(op, at)) continue;
    const prev = masked[at - 1];
    // A longer operator or token around it: `||`, `&&`, `=>`, `>>=`, `a = x`.
    if (prev === op[0] && (op === '|' || op === '&' || op === '<' || op === '>')) return undefined;
    if (op === '>' && prev === '=') return undefined;
    if (op === '==' && (prev === '<' || prev === '>')) return undefined;
    return convertingOperatorAt(masked, at) === op ? op : undefined;
  }
  return undefined;
}

/**
 * Words after which an expression starts, so a `+` or `-` after one is a
 * prefix operator. `this`, `super` and other names end an operand instead.
 */
const EXPRESSION_KEYWORDS: ReadonlySet<string> = new Set([
  'return', 'typeof', 'void', 'delete', 'await', 'yield', 'throw', 'case', 'in', 'instanceof', 'else', 'do',
]);

/**
 * True when the token ending at `k` in masked text provably cannot end an
 * operand, so a `+` or `-` after it is a prefix operator: the start, an
 * opening bracket, `,`, `;`, a ternary `?` or `:`, an operator that is not
 * part of a postfix `++` / `--` or a TypeScript non-null `!`, or a keyword
 * such as `return` (not after `.` or `#`, where it is a member name; `of` is
 * left out, as it may name a variable). `<` and `>` alone could close a type
 * argument or a cast, so they do not count, nor does `>>` when the text holds
 * a `<` (`as Array<Array<string>> + name`), or `<<` when it holds a `>`.
 */
function cannotEndOperand(masked: string, k: number): boolean {
  if (k < 0) return true;
  const c = masked[k]!;
  if ('([{,;:'.includes(c)) return true;
  if (c === '?') return masked[k + 1] !== '.';
  if ('*%&|^~='.includes(c)) return true;
  if (c === '+' || c === '-') return masked[k - 1] !== c;
  if (c === '>') return masked[k - 1] === '=' || (masked[k - 1] === '>' && !masked.includes('<'));
  if (c === '<') return masked[k - 1] === '<' && !masked.includes('>');
  if (isIdentChar(c)) {
    let j = k;
    while (j > 0 && isIdentChar(masked[j - 1])) j--;
    return !isIdentChar(masked[j - 1]) && masked[j - 1] !== '#' && masked[prevNonSpace(masked, j)] !== '.' && EXPRESSION_KEYWORDS.has(masked.slice(j, k + 1));
  }
  return false;
}

/** Tokens after which a whole operand starts: `(`, `,`, `=`, `?`, `:`, `&&`, `||`, `??`, … */
function startsOperand(masked: string, k: number): boolean {
  if (k < 0) return true;
  const c = masked[k]!;
  if ('([{,;:'.includes(c)) return true;
  if (c === '?') return masked[k + 1] !== '.';
  if (c === '=') return masked[k - 1] !== '=' && masked[k - 1] !== '!' && masked[k - 1] !== '<' && masked[k - 1] !== '>';
  if (c === '>' && masked[k - 1] === '=') return true; // `=>`
  if ((c === '&' || c === '|') && masked[k - 1] === c) return true;
  return /\breturn$/.test(masked.slice(Math.max(0, k - 6), k + 1));
}

/** Tokens before which a whole operand ends: `)`, `,`, `;`, `?`, `:`, `&&`, `||`, `??`, the end. */
function endsOperand(masked: string, i: number): boolean {
  if (i >= masked.length) return true;
  const c = masked[i]!;
  if (')]},;:'.includes(c)) return true;
  if (c === '?') return masked[i + 1] !== '.';
  return (c === '&' || c === '|') && masked[i + 1] === c;
}

function prevNonSpace(masked: string, i: number): number {
  let k = i - 1;
  while (k >= 0 && /\s/.test(masked[k]!)) k--;
  return k;
}

/**
 * True when a comparison or shift in masked text could be read as anything
 * else: the text holds a `<` or `>` besides the operator's own (a cast
 * `<T>x`, a type argument `f<T>(x)`, an arrow `=>`).
 */
function angleOperatorIsAmbiguous(masked: string, op: string): boolean {
  if (!/[<>]/.test(op)) return false;
  const own = op.replace(/[^<>]/g, '').length;
  return masked.replace(/[^<>]/g, '').length !== own;
}

/** A TypeScript keyword after which type operators follow (not a member name). */
const TYPE_OPERATOR_KEYWORD = /(?<![\w$.#])(?:as|satisfies|keyof)(?![\w$])/;

/**
 * #1784: true when the operand at `from`..`end` in masked text, with its
 * member chain, is converted whole to a number or a boolean: the operand of a
 * prefix `+`, `-`, `~` or `!` (`+name`, `'a' + +name`), or a whole side of
 * `|`, `&`, `^`, a shift or a comparison (`name | 0`, `name > 10`). Not
 * `a + name` (concatenation), `i++ + name`, `cfg.title! + name`,
 * `name || 0`, or `'a' + name | 0`, whose conversion covers more than the
 * operand. Text with a `/` (a comment, a regex literal or a division) is
 * not judged.
 */
function convertedAt(masked: string, from: number, end: number): boolean {
  if (masked.includes('/')) return false;
  const operandEnd = chainEnd(masked, end);
  if (operandEnd < 0) return false;
  const k = prevNonSpace(masked, from);
  const c = masked[k];
  // `~` and `!` directly before a name can only be prefix operators.
  if (c === '~' || (c === '!' && masked[k + 1] !== '=')) return true;
  if ((c === '+' || c === '-') && masked[k - 1] !== c && cannotEndOperand(masked, prevNonSpace(masked, k))) return true;
  // After a TypeScript `as` or `satisfies`, `|` and `&` may join a union or
  // intersection type and `<` / `>` may be type brackets: no binary operator
  // is taken for a conversion.
  if (TYPE_OPERATOR_KEYWORD.test(masked)) return false;
  const after = skipSpace(masked, operandEnd);
  const left = convertingOperatorAt(masked, after);
  if (left && startsOperand(masked, k) && !angleOperatorIsAmbiguous(masked, left)) return true;
  if (!endsOperand(masked, after) || c === undefined) return false;
  const right = convertingOperatorEndingAt(masked, k);
  return right !== undefined && !angleOperatorIsAmbiguous(masked, right);
}

/**
 * #1784: true when the JS/TS value `text` holds only numbers and booleans
 * made of its operands: every name it reads (not a property after a `.`) is
 * converted whole (`+req.query.limit`, `req.query.n | 0`). False for any
 * text that cannot be read.
 */
export function jsValueIsConverted(text: string): boolean {
  if (text.length > MAX_EXPRESSION) return false;
  const masked = maskJsLiterals(text.trimEnd().replace(/;$/, ''));
  if (masked === undefined || masked.includes(';')) return false;
  let names = 0;
  for (let i = 0; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === '/' ) return false; // a regex literal or a division: not judged
    if (ch !== undefined && ch >= '0' && ch <= '9' && !isIdentChar(masked[i - 1])) {
      while (isIdentChar(masked[i + 1]) || masked[i + 1] === '.') i++;
      continue;
    }
    if (!isIdentStart(ch) || isIdentChar(masked[i - 1])) continue;
    const word = readIdentifier(masked, i)!;
    const k = prevNonSpace(masked, i);
    if (masked[k] === '.' && masked[k - 1] !== '.') { i += word.length - 1; continue; }
    if (CONSTANT_WORDS.has(word)) { i += word.length - 1; continue; }
    const end = i + word.length;
    if (!convertedAt(masked, i, end)) return false;
    names++;
    i = chainEnd(masked, end) - 1;
  }
  return names > 0;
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

/**
 * What the object literal `text` holds under `name`: the text of the value
 * (the name itself for a shorthand), `null` when it holds no such property.
 * Undefined when `text` is no object literal, or one that cannot be read:
 * a computed key or a method. What is spread into it (`...o`) can hold any
 * property that is not written after it, and stands beside it in the answer.
 */
export function jsObjectLiteralMember(text: string, name: string): string | null | undefined {
  const masked = maskJsLiterals(text);
  if (masked === undefined) return undefined;
  const open = skipSpace(masked, 0);
  const close = masked[open] === '{' ? closingBracket(masked, open) : -1;
  if (close < 0 || masked.slice(close + 1).trim() !== '') return undefined;
  const inner = masked.slice(open + 1, close);
  let from = 0;
  let value: string | null = null;
  for (const to of [...topLevelCommas(inner), inner.length]) {
    const entry = inner.slice(from, to);
    const at = open + 1 + from;
    from = to + 1;
    if (entry.trim() === '') continue;
    const written = text.slice(at, at + entry.length);
    const spread = /^\s*\.\.\./.exec(entry);
    if (spread) {
      value = `${value === null ? '' : `${value}, `}${written.slice(spread[0].length).trim()}`;
      continue;
    }
    const key = /^\s*(?:([A-Za-z_$][\w$]*)|(['"])[^'"]*\2)\s*(:|$)/.exec(entry);
    if (!key) return undefined;
    const isIt = (key[1] ?? /^\s*['"]([^'"]*)/.exec(written)?.[1]) === name;
    if (isIt) value = key[3] === ':' ? written.slice(key[0].length).trim() : name;
  }
  return value;
}

/** Where a JS/TS value is assigned: the name written and its 0-based column on `line`. */
export type JsValueAt = Pick<DFGDef, 'variable' | 'line' | 'column'>;

/** Code that goes on with the expression before it. */
const CONTINUES_EXPRESSION = /^(?:[[(`?:.+\-*\/%&|^<>=!,~]|(?:in|instanceof|as|satisfies)\b)/;

/**
 * #1773: the whole value a JS/TS `x = …` def assigns, over all its lines, or
 * with `added` also what a `x += …` adds; undefined for any other def (`push`,
 * a loop variable, a pattern) or when the end of the value cannot be found.
 * The test of a `test ? a : b` value is blank unless `keepTest` is set.
 */
export function jsAssignedValueText(def: JsValueAt, lineText: (line: number) => string | undefined, options: { added?: boolean; keepTest?: boolean } = {}): string | undefined {
  const line = lineText(def.line);
  if (!line || def.column === undefined || !line.startsWith(def.variable, def.column)) return undefined;
  const written = line.slice(def.column + def.variable.length);
  if (!/^\s*(?::[^=;()]+)?=(?![=>])/.test(written) && !(options.added && /^\s*\+=/.test(written))) return undefined;
  const span = defValueSpan(def, lineText, options.keepTest);
  if (!span || span.open) return undefined;
  // A value that ends with its line goes on when the next code opens a bracket
  // or a template, or starts with an operator, `?`, `:` or `.`: `const v =
  // [a, b]` and `[0]` below it are one expression, and so are `v = a > 1`
  // and `? b : c` below it, with comments between them or not. The value is
  // then not judged.
  const segments = span.text.split('\n');
  const last = def.line + segments.length - 1;
  const end = (segments.length === 1 ? span.column : 0) + segments[segments.length - 1]!.length;
  const after = jsCodeAfter(lineText, last, end);
  if (after === undefined || CONTINUES_EXPRESSION.test(after)) return undefined;
  // The span reader does not know regex literals, so a `;` or `,` inside one
  // could end the value early: a value with a `/` outside strings is not judged.
  const masked = maskJsLiterals(span.text);
  if (masked === undefined || masked.includes('/')) return undefined;
  // A value that ends in an operator goes on below, though the span reader
  // stopped (`const v = req.query.a >` with `1 ? b : c` on the next line).
  const tail = masked.trimEnd();
  if (/[-+*%&|^<>=!~?:,.([{]$/.test(tail) && !/(?:\+\+|--)$/.test(tail)) return undefined;
  if (/(?<![\w$.#])(?:in|instanceof|typeof|void|delete|await|new|as|satisfies|keyof|yield|return)$/.test(tail)) return undefined;
  return span.text;
}

/**
 * The text from column `column` of `line` on, without leading spaces, line
 * breaks and comments (16 lines at most): what the code goes on with. Empty
 * at the end of the file; undefined when the look-ahead ends first.
 */
function jsCodeAfter(lineText: (line: number) => string | undefined, line: number, column: number): string | undefined {
  let s = (lineText(line) ?? '').slice(column);
  let inComment = false;
  for (let n = 0; n < 16; n++) {
    for (;;) {
      if (inComment) {
        const close = s.indexOf('*/');
        if (close < 0) { s = ''; break; }
        s = s.slice(close + 2);
        inComment = false;
      }
      s = s.trimStart();
      if (s.startsWith('//')) s = '';
      else if (s.startsWith('/*')) { s = s.slice(2); inComment = true; continue; }
      break;
    }
    if (s !== '') return s;
    const next = lineText(line + n + 1);
    if (next === undefined) return '';
    s = next;
  }
  // #1795: only comments and blank lines as far as the look-ahead goes; what
  // follows them is not known.
  return undefined;
}

/** Request options that do not say where the request goes. */
const NOT_THE_ADDRESS = new Set([
  'headers', 'method', 'body', 'data', 'json', 'form', 'formData', 'timeout', 'auth', 'agent', 'signal', 'responseType',
]);

/**
 * The options object `text` of an HTTP request without the properties that do
 * not say where it goes (`headers`, `body`, …); any other text as it is.
 */
export function jsRequestAddressText(text: string): string {
  const masked = maskJsLiterals(text);
  if (masked === undefined) return text;
  const open = skipSpace(masked, 0);
  const close = masked[open] === '{' ? closingBracket(masked, open) : -1;
  if (close < 0) return text;
  const inner = masked.slice(open + 1, close);
  const kept: string[] = [];
  let from = 0;
  for (const to of [...topLevelCommas(inner), inner.length]) {
    const key = readIdentifier(inner, skipSpace(inner, from));
    if (!key || !NOT_THE_ADDRESS.has(key)) kept.push(text.slice(open + 1 + from, open + 1 + to));
    from = to + 1;
  }
  return `{${kept.join(',')}}`;
}
