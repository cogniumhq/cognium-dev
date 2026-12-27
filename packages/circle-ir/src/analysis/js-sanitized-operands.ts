/**
 * What an argument still holds outside the sanitizer calls in it:
 *
 *   '<b>' + escapeHtml(n) + '</b>' + m     →  m
 *   { name: escapeHtml(n) }                →  nothing
 *   user ? escapeHtml(user.name) : ''      →  nothing
 *   rows.map((r) => `<li>${escapeHtml(r)}</li>`).join('')  →  nothing
 */

import { maskJsLiterals } from './js-operand-text.js';

const KEYWORDS = new Set(['await', 'new', 'typeof', 'void', 'null', 'undefined', 'true', 'false', 'as', 'const', 'string', 'any', 'unknown']);

/** A name or a member read of one that only decides which value is taken: `user ?`, `user.name &&`. */
const CONDITION = /(?<![\w$.])!{0,2}[A-Za-z_$][\w$.]*\s{0,9}(?:\?(?![.?])|&&)/g;

/** A list turned into text by a callback with nothing raw left in it: `rows.map((r) =>  )`. */
const CLEAN_LIST = /(?<![\w$.])[A-Za-z_$][\w$.]*\.map\(\s{0,9}\(?[\w$, ]{0,80}\)?\s{0,9}=>[^\w$()]*\)/g;

/** Index just past the bracket closing the one at `open` in masked text. */
function closed(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    if (masked[i] === '(') depth++;
    else if (masked[i] === ')' && --depth === 0) return i + 1;
  }
  return masked.length;
}

/** The bracket still open at the end of `before`. */
function opener(before: string): string | undefined {
  let depth = 0;
  for (let i = before.length - 1; i >= 0; i--) {
    const ch = before[i]!;
    if (ch === ')' || ch === ']' || ch === '}') depth++;
    else if ((ch === '(' || ch === '[' || ch === '{') && depth-- === 0) return ch;
  }
  return undefined;
}

/**
 * The names `text` reads outside calls that match `sanitizers`, or undefined
 * when it has no such call or cannot be read.
 */
export function namesOutsideSanitizers(text: string, sanitizers: readonly RegExp[]): string[] | undefined {
  let masked = maskJsLiterals(text);
  if (masked === undefined) return undefined;
  let any = false;
  for (const pattern of sanitizers) {
    for (let m = pattern.exec(masked); m; m = pattern.exec(masked)) {
      const open = masked.indexOf('(', m.index);
      if (open < 0) break;
      any = true;
      const end = closed(masked, open);
      masked = masked.slice(0, m.index) + ' '.repeat(end - m.index) + masked.slice(end);
    }
  }
  if (!any) return undefined;
  const blank = (found: string): string => ' '.repeat(found.length);
  const left = masked.replace(/\$\{/g, ' {').replace(CONDITION, blank).replace(CLEAN_LIST, blank);
  const names: string[] = [];
  for (const m of left.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)) {
    if (KEYWORDS.has(m[0])) continue;
    // A property's name: `{ name: … }`, `{ a: 1, name: … }`.
    const before = left.slice(0, m.index).trimEnd();
    const isKey = /^\s{0,9}:/.test(left.slice(m.index + m[0].length, m.index + m[0].length + 10)) && /[{,]$/.test(before) && opener(before) === '{';
    if (!isKey) names.push(m[0]);
  }
  return names;
}
