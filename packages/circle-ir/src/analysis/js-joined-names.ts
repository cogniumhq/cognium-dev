/**
 * JS/TS (#2155): the names that an expression joins into a text as they are:
 *
 *   `SELECT * FROM ${table} WHERE a = '${name}'`   →  table, name
 *   'ls ' + dir + (flag + name)                    →  dir, flag, name
 *   'ls ' + quote(dir) + name.length               →  nothing
 */

import { maskJsLiterals } from './js-operand-text.js';

const NAME = /[A-Za-z_$][\w$]*/y;

/** Is the bracket at `at` a group or the hole of a template, and not that of a call, a list or an object? */
function joins(masked: string, at: number): boolean {
  if (masked[at] === '{') return masked[at - 1] === '$';
  return masked[at] === '(' && !/[\w$)\]]\s*$/.test(masked.slice(Math.max(0, at - 20), at));
}

export function jsJoinedNames(expression: string): string[] {
  const masked = maskJsLiterals(expression);
  if (masked === undefined) return [];
  const names = new Set<string>();
  const open: boolean[] = [];
  // The last character that is not a space, and the one before it.
  let before = '';
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i]!;
    if (/\s/.test(c)) continue;
    if (c === '(' || c === '[' || c === '{') open.push(joins(masked, i));
    else if (c === ')' || c === ']' || c === '}') open.pop();
    NAME.lastIndex = i;
    const name = masked.startsWith('${', i) ? undefined : NAME.exec(masked)?.[0];
    if (name === undefined) {
      before = before.slice(-1) + c;
      continue;
    }
    i += name.length - 1;
    const next = masked.slice(i + 1).trimStart()[0];
    // `+ +name` is a number.
    const isOperand = (before === '' || /[+({]$/.test(before)) && before !== '++' && (next === undefined || /[+)}]/.test(next));
    if (isOperand && open.every(Boolean)) names.add(name);
    before = 'a';
  }
  return [...names];
}
