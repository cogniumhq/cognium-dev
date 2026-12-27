/**
 * JS/TS: an HTML encoder (`escapeHtml`, `he.encode`, …) only makes a value safe
 * in the text of an element and in a quoted attribute (cognium-dev#1901). In a
 * script, a style, an event handler, an attribute without quotes, or at the
 * start of a URL, a value holds no character that the encoder changes and still
 * runs (`<script>var x = ${escapeHtml(m)};</script>` with `m = alert(1)`). A
 * value that is decoded again (`decodeURIComponent(escapeHtml(m))`,
 * `he.decode(he.encode(m))`) is raw too.
 *
 * The markup before an encoder call is read from the file: the text of the
 * template literals around it, and the string literals added before it, with
 * every other value as one placeholder character.
 */

import type { TaintSanitizer } from '../types/index.js';
import { htmlContextAt } from '../remedy-class/output-context.js';

/** Calls that encode text for HTML; group 1 is the name a sanitizer entry carries. */
const HTML_ENCODER_CALL =
  /(?<![\w$.])(?:(escapeHtml|escapeHTML|htmlEscape)|(?:he|entities|validator)\s*\.\s*(encode|escape))\s*\(/g;
/** Sanitizer method names of those calls. */
const ENCODER_METHODS = new Set(['escapeHtml', 'escapeHTML', 'htmlEscape', 'encode', 'escape']);
/** The callee of a call that turns encoded text back. */
const DECODER = /(?:^|\.)(?:decode\w*|unescape\w*)$/i;
/** Characters after which a `/` starts a regex literal rather than a division. */
const BEFORE_REGEX = '(,=:[!&|?{};+-*%<>~^';

/** The 1-based rows of HTML encoder calls whose output lands where encoding is not enough. */
export function jsHtmlEncoderUncoveredRows(code: string): Set<number> {
  const rows = new Set<number>();
  const starts = new Set<number>();
  for (const m of code.matchAll(HTML_ENCODER_CALL)) starts.add(m.index);
  if (starts.size === 0) return rows;

  /**
   * What is open around the current position, outermost first: a bracket
   * level of code (the string literals added on it so far, other values as
   * `x`), or a template literal (its text so far, and the bracket depth of
   * its open `${`).
   */
  type Frame = { code: string } | { markup: string; depth: number };
  const frames: Frame[] = [{ code: '' }];
  const top = (): { code: string } => {
    const f = frames[frames.length - 1]!;
    return 'code' in f ? f : (frames.push({ code: '' }), frames[frames.length - 1] as { code: string });
  };
  const template = (): { markup: string; depth: number } | undefined => {
    for (let k = frames.length - 1; k >= 0; k--) { const f = frames[k]!; if ('markup' in f) return f; }
    return undefined;
  };
  let depth = 0;
  let row = 1;
  const markupHere = (): string => frames.map((f) => ('code' in f ? f.code : f.markup)).join('');
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '\n') row++;
    if (starts.has(i) && (encodedAgain(code, i) || encodingIsNotEnough(markupHere()))) rows.add(row);
    if (c === '/' && code[i + 1] === '/') {
      while (i < code.length && code[i] !== '\n') i++;
      row++;
      continue;
    }
    if (c === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      const stop = end < 0 ? code.length : end + 2;
      for (let k = i; k < stop; k++) if (code[k] === '\n') row++;
      i = stop - 1;
      continue;
    }
    if (c === '/' && BEFORE_REGEX.includes(lastCodeChar(code, i))) {
      // A regex literal: skipped up to its closing `/` on the row.
      let inClass = false;
      let k = i + 1;
      for (; k < code.length && code[k] !== '\n'; k++) {
        if (code[k] === '\\') k++;
        else if (code[k] === '[') inClass = true;
        else if (code[k] === ']') inClass = false;
        else if (code[k] === '/' && !inClass) break;
      }
      if (k < code.length && code[k] === '/') i = k;
      continue;
    }
    if (c === '"' || c === "'") {
      let text = '';
      let k = i + 1;
      for (; k < code.length && code[k] !== c && code[k] !== '\n'; k++) {
        if (code[k] === '\\') { text += code[k + 1] ?? ''; k++; } else text += code[k];
      }
      top().code += text;
      // An unclosed string ends at the row's end; the newline is read as code.
      i = code[k] === '\n' ? k - 1 : k;
      continue;
    }
    const open = template();
    if (c === '`' || (c === '}' && open && open.depth === depth)) {
      // Template text, from a backtick or the `}` that closes a substitution, to the next `${` or backtick.
      let t: { markup: string; depth: number };
      if (c === '`') {
        t = { markup: '', depth: -1 };
        top();
        frames.push(t);
      } else {
        depth--;
        while (frames.length > 0 && frames[frames.length - 1] !== open) frames.pop();
        t = open!;
        t.markup += 'x';
      }
      let k = i + 1;
      for (; k < code.length; k++) {
        const d = code[k]!;
        if (d === '\n') row++;
        if (d === '\\') { t.markup += code[k + 1] ?? ''; k++; continue; }
        if (d === '`') break;
        if (d === '$' && code[k + 1] === '{') break;
        t.markup += d;
      }
      if (code[k] === '`' || k >= code.length) {
        // The template is one value of the code around it.
        frames.pop();
        top().code += t.markup;
        i = k;
      } else {
        // `${`: code inside the substitution, one level deeper.
        depth++;
        t.depth = depth;
        frames.push({ code: '' });
        i = k + 1;
      }
      continue;
    }
    if (c === '(' || c === '[' || c === '{') {
      depth++;
      top();
      frames.push({ code: '' });
      continue;
    }
    if (c === ')' || c === ']' || c === '}') {
      if (depth > 0) depth--;
      if (frames.length > 1 && 'code' in frames[frames.length - 1]!) frames.pop();
      top().code += 'x';
      continue;
    }
    if (c === ';' || c === ',' || (c === '=' && code[i + 1] !== '=' && code[i - 1] !== '=' && code[i + 1] !== '>' && !'!<>'.includes(code[i - 1] ?? ''))) {
      top().code = '';
      continue;
    }
    if (/[\w$]/.test(c) && !/[\w$]/.test(code[i - 1] ?? '')) top().code += 'x';
  }
  return rows;
}

/** The last character before `at` on its row that is not a space; empty at the start of a row. */
function lastCodeChar(code: string, at: number): string {
  let k = at - 1;
  while (k >= 0 && (code[k] === ' ' || code[k] === '\t')) k--;
  return k < 0 || code[k] === '\n' ? ';' : code[k]!;
}

/** Is the encoder call at `at` inside the arguments of a decoder (`decodeURIComponent(escapeHtml(m))`)? */
function encodedAgain(code: string, at: number): boolean {
  let open = 0;
  for (let k = at - 1, seen = 0; k >= 0 && seen < 400; k--, seen++) {
    const c = code[k]!;
    if (c === ';' || c === '{' || c === '}') return false;
    if (c === ')' || c === ']') open++;
    else if (c === '(' || c === '[') {
      if (open > 0) { open--; continue; }
      if (c === '[') continue;
      const callee = calleeBefore(code, k);
      if (callee && DECODER.test(callee)) return true;
    }
  }
  return false;
}

/** The dotted callee written right before the `(` at `open` (`he.decode`), without spaces; empty if none. */
function calleeBefore(code: string, open: number): string {
  let k = open - 1;
  let out = '';
  for (let parts = 0; parts < 8; parts++) {
    while (k >= 0 && (code[k] === ' ' || code[k] === '\t')) k--;
    const end = k + 1;
    while (k >= 0 && /[\w$]/.test(code[k]!)) k--;
    if (k + 1 === end) return out;
    out = code.slice(k + 1, end) + (out ? `.${out}` : '');
    let d = k;
    while (d >= 0 && (code[d] === ' ' || code[d] === '\t')) d--;
    if (code[d] !== '.') return out;
    k = d - 1;
  }
  return out;
}

/** Does `markup` end right after `name=` or `name="` of an attribute, so the value starts here? */
function valueJustStarted(markup: string): boolean {
  let k = markup.length - 1;
  while (k >= 0 && /\s/.test(markup[k]!)) k--;
  if (markup[k] === '"' || markup[k] === "'") k--;
  while (k >= 0 && /\s/.test(markup[k]!)) k--;
  if (markup[k] !== '=') return false;
  k--;
  while (k >= 0 && /\s/.test(markup[k]!)) k--;
  const end = k;
  while (k >= 0 && /[\w:-]/.test(markup[k]!)) k--;
  return k < end && k >= 0 && /\s/.test(markup[k]!);
}

/**
 * Does a value written after `markup` land where an HTML encoder does not make
 * it safe: a script, a style, an event handler or a `style` attribute, an
 * attribute without quotes, inside a tag outside any value, or at the start of
 * a URL?
 */
function encodingIsNotEnough(markup: string): boolean {
  const lower = markup.toLowerCase();
  if (lower.lastIndexOf('<style') > lower.lastIndexOf('</style')) return true;
  const context = htmlContextAt(markup);
  if (context === 'html-content' || context === 'html-attribute-quoted') return false;
  // In a URL only its start can pick a scheme (`javascript:`).
  if (context === 'url') return valueJustStarted(markup);
  return true;
}

/**
 * The sanitizers without the HTML encoders that sit, on their row, where
 * encoding is not enough: those no longer count for `xss`.
 */
export function withJsHtmlEncoderContexts(sanitizers: readonly TaintSanitizer[], code: string): TaintSanitizer[] {
  if (!sanitizers.some((s) => ENCODER_METHODS.has(methodName(s.method)))) return [...sanitizers];
  const rows = jsHtmlEncoderUncoveredRows(code);
  if (rows.size === 0) return [...sanitizers];
  return sanitizers.flatMap((s) => {
    if (!rows.has(s.line) || !ENCODER_METHODS.has(methodName(s.method)) || !s.sanitizes.includes('xss')) return [s];
    const sanitizes = s.sanitizes.filter((t) => t !== 'xss');
    return sanitizes.length > 0 ? [{ ...s, sanitizes }] : [];
  });
}

function methodName(method: string): string {
  return method.replace(/\(\)$/, '').split('.').pop() ?? '';
}
