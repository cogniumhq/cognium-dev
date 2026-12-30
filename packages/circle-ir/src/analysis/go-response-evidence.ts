/**
 * Go: does a write to an `http.ResponseWriter` reach the browser as data
 * instead of as a page?
 *
 * Two things in the source prove it:
 *   - the handler set a literal Content-Type that no browser renders as a
 *     document (`application/json`, `text/plain`, `audio/…`) before the write,
 *     in a block the write is part of;
 *   - every verb of a `fmt.Fprintf` format prints a number.
 *
 * A type that can carry script (HTML, XHTML, SVG, XML), a computed type and no
 * type at all prove nothing.
 */

import type { CallInfo } from '../types/index.js';

const SET_TYPE_RE = /^\s*([A-Za-z_]\w*)\.Header\(\)\.Set\(\s*"content-type"\s*,(.*)$/i;
const DATA_TYPE_RE = /^\s*"([\w.+-]+\/[\w.+-]+)\s*(?:;[^"]*)?"\s*\)/;
const CAN_RENDER_RE = /html|xml|svg|^multipart\//i;

/** Text without string literals, runes and line comments, so that braces can be counted. */
function bracesOnly(line: string): string {
  return line.replace(/"(?:[^"\\]|\\.)*"|`[^`]*`|'(?:[^'\\]|\\.)+'/g, '').split('//', 1)[0];
}

/** Is the answer that `writer` sends at `line` (1-based) declared to be data, in the function the write stands in? */
export function goAnswersData(sourceLines: readonly string[], line: number, writer: string): boolean {
  if (!/^[A-Za-z_]\w*$/.test(writer)) return false;
  // Walk up from the write. `closed` counts the blocks passed that ended before
  // it: a type set in one of them may not have been set on this path.
  let closed = 0;
  let otherTypeIsData = true;
  for (let i = line - 2; i >= 0; i--) {
    const text = sourceLines[i] ?? '';
    const set = SET_TYPE_RE.exec(text);
    if (set && set[1] === writer) {
      const literal = DATA_TYPE_RE.exec(set[2]);
      const isData = literal !== null && !CAN_RENDER_RE.test(literal[1]);
      if (closed === 0) return isData && otherTypeIsData;
      if (!isData) otherTypeIsData = false;
    }
    const code = bracesOnly(text);
    for (let k = code.length - 1; k >= 0; k--) {
      if (code[k] === '}') closed++;
      else if (code[k] === '{' && closed > 0) closed--;
    }
    // The head of the function, or of the closure that names this writer.
    if (/^func\b/.test(text)) return false;
    if (closed === 0 && new RegExp(`\\bfunc\\s*\\([^)]*\\b${writer}\\s+http\\.ResponseWriter\\b`).test(text)) return false;
  }
  return false;
}

/** Does a `fmt.Fprintf` format print numbers only (`{"added":%d}`)? */
export function goFormatPrintsNumbers(format: string | null | undefined): boolean {
  const text = (format ?? '').trim();
  const literal = /^"((?:[^"\\]|\\.)*)"$/.exec(text) ?? /^`([^`]*)`$/.exec(text);
  if (!literal) return false;
  const verbs = literal[1].replace(/%%/g, '').match(/%[-+# 0]*(?:\d+|\*)?(?:\.(?:\d+|\*)?)?[A-Za-z]?/g) ?? [];
  return verbs.length > 0 && verbs.every(v => /[dfFeEgGb]$/.test(v));
}

/** `w.Write(b)`, `fmt.Fprint*(w, …)`, `io.WriteString(w, s)` on an answer that is data, not a page. */
export function goWritesData(call: CallInfo, sourceLines: readonly string[]): boolean {
  const first = call.arguments.find(a => a.position === 0)?.expression ?? '';
  if (call.method_name === 'Write') {
    // The receiver may hold the declared type by now; its name stands in the line.
    const names = [...(sourceLines[call.location.line - 1] ?? '').matchAll(/(?<![\w.])([A-Za-z_]\w*)\.Write\(/g)];
    return names.length === 1 && goAnswersData(sourceLines, call.location.line, names[0][1]);
  }
  if (!/^(?:Fprint(?:f|ln)?|WriteString)$/.test(call.method_name)) return false;
  if (call.method_name === 'Fprintf' && goFormatPrintsNumbers(call.arguments.find(a => a.position === 1)?.expression)) return true;
  return goAnswersData(sourceLines, call.location.line, first.trim());
}
