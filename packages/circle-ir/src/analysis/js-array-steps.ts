/**
 * cognium-dev#1768: JS/TS array method chains read from source text: where
 * the entries a synchronous callback receives come from, and the names it
 * binds to them. The text form of `jsElementSource` in the DFG builder, for
 * the line-based tracker.
 */

import { JS_PASS_THROUGH_STEPS, JS_RETURNING_STEPS, jsElementParamPositions } from '../core/extractors/js-sync-callbacks.js';
import { maskJsLiterals } from './js-operand-text.js';

const isIdentChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c === '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));

const isSpace = (c: string | undefined): boolean => c !== undefined && c.trim() === '';

/** The last `.name(args)` step of `text`, or undefined when `text` does not end with one. */
function lastStep(text: string): { receiver: string; name: string; args: string } | undefined {
  const masked = maskJsLiterals(text);
  if (masked === undefined || !masked.endsWith(')')) return undefined;
  let depth = 0;
  let open = -1;
  for (let i = masked.length - 1; i >= 0 && open < 0; i--) {
    const c = masked[i];
    if (c === ')' || c === ']' || c === '}') depth++;
    else if ((c === '(' || c === '[' || c === '{') && --depth === 0) open = i;
  }
  if (open <= 0) return undefined;
  let end = open;
  while (end > 0 && isSpace(masked[end - 1])) end--;
  let start = end;
  while (start > 0 && isIdentChar(masked[start - 1])) start--;
  let dot = start;
  while (dot > 0 && isSpace(masked[dot - 1])) dot--;
  if (start === end || masked[dot - 1] !== '.') return undefined;
  return { receiver: text.slice(0, dot - 1).trim(), name: masked.slice(start, end), args: text.slice(open + 1, -1) };
}

/**
 * #1768: the receiver an array chain starts from, past steps that only keep
 * or reorder its entries: `FIELDS` for `FIELDS.filter((f) => f in req.body)`.
 * What the step's callback reads does not become an entry.
 */
export function jsPassThroughRoot(receiver: string): string {
  let text = receiver.trim();
  for (let step = lastStep(text); step && JS_PASS_THROUGH_STEPS.has(step.name); step = lastStep(text)) text = step.receiver;
  return text;
}

/** The first argument of an argument list, up to a comma outside brackets. */
function firstArgument(args: string): string {
  const masked = maskJsLiterals(args) ?? args;
  let depth = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) return args.slice(0, i);
  }
  return args;
}

/** The body of an inline callback (`(v) => escapeHtml(v)`, `function (v) { … }`), or undefined. */
function callbackBody(fn: string): string | undefined {
  let text = fn.trim();
  if (text.startsWith('async ')) text = text.slice(6).trimStart();
  const masked = maskJsLiterals(text) ?? text;
  if (text.startsWith('function')) {
    const brace = masked.indexOf('{');
    return brace >= 0 ? text.slice(brace) : undefined;
  }
  let depth = 0;
  for (let i = 0; i < masked.length - 1; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === '=' && masked[i + 1] === '>' && depth === 0) return text.slice(i + 2);
  }
  return undefined;
}

/**
 * #1768: the text the entries of an array chain come from: the root of the
 * chain past steps that pass entries through, or, after a `map` / `flatMap` /
 * `reduce` step, the body of its callback (what it returns). A callback
 * passed by name keeps the whole step.
 */
export function jsElementValueText(receiver: string): string {
  const root = jsPassThroughRoot(receiver);
  const step = lastStep(root);
  if (!step || !JS_RETURNING_STEPS.has(step.name)) return root;
  return callbackBody(firstArgument(step.args)) ?? root;
}

/** The receiver text before `.method(` at `at`: back to the start of its statement or value. */
export function jsReceiverText(line: string, at: number): string {
  let start = 0;
  for (let k = at - 1; k >= 0; k--) {
    const c = line[k];
    if (c === ';' || c === '{' || c === '}') { start = k + 1; break; }
    if (c === '=' && line[k + 1] !== '>' && line[k + 1] !== '=' && line[k - 1] !== '=' && line[k - 1] !== '!') { start = k + 1; break; }
  }
  return line.slice(start, at);
}

/** Splits a parameter list at commas outside brackets. */
function splitParams(params: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let from = 0;
  for (let k = 0; k <= params.length; k++) {
    const c = params[k];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if ((c === ',' && depth === 0) || k === params.length) { parts.push(params.slice(from, k)); from = k + 1; }
  }
  return parts;
}

/** The names a parameter binds: a plain name without its type or default, or the names of a pattern. */
function paramNames(part: string): string[] {
  let k = 0;
  while (k < part.length && isIdentChar(part[k])) k++;
  if (k > 0 && !(part[0]! >= '0' && part[0]! <= '9')) return [part.slice(0, k)];
  const names: string[] = [];
  let skipDefault = false;
  for (let i = 0; i < part.length; i++) {
    const c = part[i]!;
    if (c === '=') { skipDefault = true; continue; }
    if (c === ',' || c === ']' || c === '}') { skipDefault = false; continue; }
    if (skipDefault || !isIdentChar(c) || (c >= '0' && c <= '9')) continue;
    let j = i;
    while (j < part.length && isIdentChar(part[j])) j++;
    // A key followed by `:` is renamed; the name after it is the binding.
    let after = j;
    while (isSpace(part[after])) after++;
    if (part[after] !== ':') names.push(part.slice(i, j));
    i = j - 1;
  }
  return names;
}

/**
 * #1768: the names bound to the entries by the callback that starts `text`
 * (just after `.forEach(`): `v` of `(v, i) =>`, `v =>`, `function (v)`, the
 * names of `([k, v]) =>`; the second parameter for `reduce`, both for `sort`.
 * The index is never one of them.
 */
export function jsCallbackElementNames(text: string, method: string): string[] {
  let t = text.trimStart();
  if (t.startsWith('async ')) t = t.slice(6).trimStart();
  let params: string;
  if (t.startsWith('function')) {
    const open = t.indexOf('(');
    const close = open < 0 ? -1 : t.indexOf(')', open);
    if (close < 0) return [];
    params = t.slice(open + 1, close);
  } else if (t.startsWith('(')) {
    let depth = 0;
    let close = -1;
    for (let k = 0; k < t.length && close < 0; k++) {
      const c = t[k];
      if (c === '(' || c === '[' || c === '{') depth++;
      else if ((c === ')' || c === ']' || c === '}') && --depth === 0 && c === ')') close = k;
    }
    if (close < 0) return [];
    let rest = t.slice(close + 1).trimStart();
    // A return type annotation (`): string =>`).
    if (rest.startsWith(':')) {
      const arrow = rest.indexOf('=>');
      rest = arrow >= 0 ? rest.slice(arrow) : rest;
    }
    if (!rest.startsWith('=>')) return [];
    params = t.slice(1, close);
  } else {
    let k = 0;
    while (k < t.length && isIdentChar(t[k])) k++;
    if (k === 0 || !t.slice(k).trimStart().startsWith('=>')) return [];
    params = t.slice(0, k);
  }
  const parts = splitParams(params);
  const names: string[] = [];
  for (const i of jsElementParamPositions(method)) {
    const part = parts[i]?.trim();
    if (part) names.push(...paramNames(part));
  }
  return names;
}
