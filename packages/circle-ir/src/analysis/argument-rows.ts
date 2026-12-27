/**
 * The rows a call's arguments are written on.
 *
 * A call is recorded on the row it starts on, and code formatters put the
 * arguments of a long one on the rows below it:
 *
 *   db.query(
 *     sql,
 *   );
 *   el.innerHTML =
 *     "<b>" + name + "</b>";
 *
 * A check that reads only the call's own row does not see `sql` or `name`.
 */

import type { ArgumentInfo, CallInfo } from '../types/index.js';

/** An argument starting further below its call than this is not looked for. */
const MAX_ROWS = 400;

/** A function with a body: its statements run on their own, they are not what the argument holds. */
const FUNCTION_BODY = /=>\s{0,9}\{|(?<![\w$.])func(?:tion)?[ *]{0,3}[\w$]{0,80} ?\(/;

const WORD = /[\w$]/;

/** Where `text` is written in `code` at or after `from`, as whole words. -1 when it is not there. */
function indexOfWords(code: string, text: string, from: number): number {
  for (let at = code.indexOf(text, from); at >= 0; at = code.indexOf(text, at + 1)) {
    const cutsWord = (WORD.test(text[0]!) && WORD.test(code[at - 1] ?? '')) ||
      (WORD.test(text[text.length - 1]!) && WORD.test(code[at + text.length] ?? ''));
    if (!cutsWord) return at;
  }
  return -1;
}

/**
 * Where the arguments of a call start in `code`: behind its receiver and its
 * name, which can be written like an argument (`db.query(query)`). 0 when the
 * name is not there.
 */
function behindName(call: CallInfo, code: string): number {
  const receiver = call.receiver && code.startsWith(call.receiver) ? call.receiver.length : 0;
  const name = call.method_name === '' ? -1 : indexOfWords(code, call.method_name, receiver);
  return name < 0 ? receiver : name + call.method_name.length;
}

/**
 * The rows below the call's own row that each argument is written on, by
 * argument position. An argument on the call's row alone has no entry, nor has
 * one that holds a function with a body.
 */
export function laterArgumentRows(call: CallInfo, sourceLines: readonly string[]): Map<number, number[]> {
  const out = new Map<number, number[]>();
  const row1 = sourceLines[call.location.line - 1];
  if (row1 === undefined || call.arguments.length === 0) return out;
  const own = row1.slice(Math.max(0, call.location.column ?? 0));
  const written = (arg: ArgumentInfo): string => (typeof arg.expression === 'string' ? arg.expression : '');
  let from = behindName(call, own);
  const inOwnRow = (arg: ArgumentInfo): boolean => {
    const at = written(arg) === '' ? from : indexOfWords(own, written(arg), from);
    if (at >= 0) from = at + written(arg).length;
    return at >= 0;
  };
  if (call.arguments.every(inOwnRow)) return out;

  const code = [own, ...sourceLines.slice(call.location.line, call.location.line + MAX_ROWS)].join('\n');
  from = behindName(call, code);
  let row = call.location.line;
  let counted = 0;
  const rowAt = (at: number): number => {
    for (; counted < at; counted++) if (code[counted] === '\n') row++;
    return row;
  };
  for (const arg of call.arguments) {
    const text = written(arg);
    if (text === '') continue;
    const at = indexOfWords(code, text, from);
    if (at < 0) continue;
    from = at + text.length;
    const first = rowAt(at);
    const last = rowAt(from);
    if (last === call.location.line || FUNCTION_BODY.test(text)) continue;
    const rows: number[] = [];
    for (let r = Math.max(first, call.location.line + 1); r <= last; r++) rows.push(r);
    out.set(arg.position, rows);
  }
  return out;
}
