/**
 * Python (#2152): an argument list that a function keeps in a local before it
 * runs it.
 *
 *   command = ["git", "log", branch]
 *   command += ["--", path]
 *   subprocess.run(command)
 *
 * Without a shell the program gets each element as it is, as with a list
 * written in the call. That holds when every assignment of the name in the
 * function is a list that starts with a fixed program, and that program does
 * not run its arguments as code.
 */

import type { CallInfo } from '../types/index.js';
import { runsArgvAsCommand } from './arg-executing-programs.js';
import { PY_IDENTIFIER, pythonLogicalLine } from './python-derived-names.js';

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh', 'csh', 'tcsh', 'fish', 'cmd', 'powershell', 'pwsh']);
/** Run code that an argument gives (`-c`, `-e`, `/c`). */
const INTERPRETERS = /^(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|php|lua|osascript)$/;
const TEXT = /^\s*[rbuRBU]{0,2}(['"])([^'"]+)\1\s*$/;

/** `text` with what stands in brackets and quotes taken out: `f(a, b="c")[0]` is `f()[]`. */
function outline(text: string): string {
  let depth = 0;
  let out = '';
  for (const part of text.match(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[()[\]{}]|[^()[\]{}"']+|["']/gs) ?? []) {
    if (/^[)\]}]$/.test(part)) depth = Math.max(0, depth - 1);
    if (depth === 0) out += /^["']./.test(part) ? "''" : part;
    if (/^[([{]$/.test(part)) depth++;
  }
  return out;
}

/** Is `value` a list that starts with a fixed program which takes its arguments as data? */
function startsWithProgram(value: string): boolean {
  if (!/^\[\]\s*(?:\+.*)?$/s.test(outline(value)) || / if /.test(outline(value))) return false;
  const [first, second] = value.slice(1).split(/[,\]]/, 2);
  const program = (TEXT.exec(first ?? '')?.[2] ?? '').split(/[\\/]/).pop()!.toLowerCase().replace(/\.exe$/, '');
  const isPython = first?.trim() === 'sys.executable';
  // `python scan.py …`; not `python -c …`.
  if (isPython || INTERPRETERS.test(program)) return /^[^-]/.test(TEXT.exec(second ?? '')?.[2] ?? '');
  return program !== '' && !SHELLS.has(program) && !runsArgvAsCommand(program);
}

const indentOf = (line: string): number => line.length - line.trimStart().length;

/** First row (from 0) of the function that the row stands in, or -1. */
function functionStart(lines: readonly string[], row: number): number {
  let indent = indentOf(lines[row] ?? '');
  for (let i = row - 1; i >= 0; i--) {
    const line = lines[i]!;
    if (line.trim() === '' || line.trimStart().startsWith('#') || indentOf(line) >= indent) continue;
    indent = indentOf(line);
    if (/^\s*(?:async\s+)?def\s/.test(line)) return i;
  }
  return -1;
}

/** Is the first argument of the call a name for such a list, and does no shell run it? */
export function runsPythonArgumentList(call: CallInfo, lines: readonly string[] | undefined): boolean {
  const name = call.arguments.find(a => a.position === 0)?.expression?.trim() ?? '';
  if (!lines || !PY_IDENTIFIER.test(name)) return false;
  const options = call.arguments.map(a => (a.expression ?? '').trim());
  if (options.some(o => o.startsWith('**') || (/^(?:shell|executable)\s*=/.test(o) && !/^shell\s*=\s*False$/.test(o)))) return false;

  const end = call.location.line - 1;
  const start = functionStart(lines, end);
  if (start < 0) return false;
  const own = `(?<![\\p{L}\\p{N}_.])${name}(?![\\p{L}\\p{N}_])`;
  const isNamed = new RegExp(own, 'u');
  const assigns = new RegExp(`^\\s*${name}\\s*(?::[^=]{1,80})?=(?!=)\\s*(.*)$`, 'su');
  // `command.append(x)`, `command += […]` and `command.extend(…)` leave the program as it is.
  const isLonger = new RegExp(`^\\s*${name}\\s*(?:\\+=|\\.(?:append|extend)\\()`, 'u');
  // Bound in another way, or changed in place.
  const isChanged = new RegExp(
    `^[^=]*${own}[^=]*(?<![!<>])=(?!=)|^\\s*(?:async\\s+)?(?:for|with|def|del|global|nonlocal|import|from|lambda)\\b.*${own}|${own}\\s*(?::=|\\.(?:insert|reverse|sort|pop|remove|clear)\\()`, 'su');
  let isList = false;
  for (let row = start; row < end;) {
    const { text, last } = pythonLogicalLine(lines, row + 1);
    row = last;
    if (!isNamed.test(text) || isLonger.test(text)) continue;
    const value = assigns.exec(text)?.[1];
    if (value !== undefined ? !startsWithProgram(value.trim()) : isChanged.test(/^\s*(?:async\s+)?def\b/.test(text) ? text : outline(text))) return false;
    isList ||= value !== undefined;
  }
  return isList;
}
