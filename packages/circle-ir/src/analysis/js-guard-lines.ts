/**
 * cognium-dev#1856: the lines a JS/TS reject guard (`if (!/^[a-z]+$/.test(n))
 * return …;`) covers. A guard cleans the variable it tests and the values made
 * only of it; a line that also reads another request value, or another tainted
 * name, is not covered. Read from source text, with string literals blanked
 * so the `n` of `"WHERE n = '"` is not a read of `n`, and property names after
 * a `.` are not reads either.
 */

import type { SinkType, TaintFlowInfo } from '../types/index.js';
import { maskJsLiterals } from './js-operand-text.js';

/** A reject guard: the line where its body ends (0-based) and the names it tests. */
export interface JsRejectGuard {
  /** 0-based line the guard starts on. */
  startLine: number;
  /** 0-based line its body (with the `return` / `throw`) ends on. */
  endLine: number;
  /** The names the guard tests. */
  names: readonly string[];
}

/** The names guards clean on a line, for the sink types they clean them for. */
export interface JsGuardedNames {
  /** 1-based line. */
  line: number;
  names: ReadonlySet<string>;
  sinkTypes: readonly SinkType[];
}

/** What a line reads that a guard does not clean. */
export interface JsGuardTaint {
  /** Names the file's tracker holds as tainted. */
  tainted: ReadonlySet<string>;
  /** True when the text reads the request (or another source) directly. */
  readsSource: (text: string) => boolean;
}

const isIdentChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c === '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));

/** `line` without a trailing `//` comment (one outside any literal on the line). */
function withoutLineComment(line: string): string {
  for (let at = line.indexOf('//'); at >= 0; at = line.indexOf('//', at + 1)) {
    if (maskJsLiterals(line.slice(0, at)) !== undefined) return line.slice(0, at);
  }
  return line;
}

/**
 * The lines with string literals blanked and comments removed. A literal
 * that runs over several lines (a multi-line template) is blanked across
 * them; a line whose literals cannot be closed keeps only its quoted strings
 * blanked.
 */
export function jsCodeLines(lines: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    if (/^\s*(?:\/\/|\/\*|\*)/.test(raw)) { out.push(''); continue; }
    const line = withoutLineComment(raw);
    const masked = maskJsLiterals(line);
    if (masked !== undefined) { out.push(masked); continue; }
    let joined = line;
    let done = false;
    for (let j = i + 1; j < Math.min(lines.length, i + 40); j++) {
      joined += '\n' + lines[j]!;
      const m = maskJsLiterals(joined);
      if (m === undefined) continue;
      // Offsets are kept, so the original newlines split the masked text.
      let from = 0;
      for (let k = 0; k <= joined.length; k++) {
        if (k === joined.length || joined[k] === '\n') { out.push(m.slice(from, k)); from = k + 1; }
      }
      i = j;
      done = true;
      break;
    }
    if (!done) out.push(line.replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, "''"));
  }
  return out;
}

/** Whether `code` reads `name` as a whole name, not as a property after a `.`. */
export function jsReadsName(code: string, name: string): boolean {
  for (let at = code.indexOf(name); at >= 0; at = code.indexOf(name, at + 1)) {
    if (isIdentChar(code[at - 1]) || isIdentChar(code[at + name.length])) continue;
    let k = at - 1;
    while (k >= 0 && (code[k] === ' ' || code[k] === '\t')) k--;
    if (code[k] === '.' && code[k - 1] !== '.') continue;
    // An object key (`{ m: n }`) names a property, it reads nothing.
    let e = at + name.length;
    while (code[e] === ' ' || code[e] === '\t') e++;
    if (code[e] === ':' && (code[k] === '{' || code[k] === ',')) continue;
    return true;
  }
  return false;
}

/** Whether `code` (already masked) reads a source, or a tainted name outside `guarded`. */
function readsUnguarded(code: string, guarded: ReadonlySet<string>, taint: JsGuardTaint): boolean {
  if (taint.readsSource(code)) return true;
  for (const name of taint.tainted) {
    if (!guarded.has(name) && jsReadsName(code, name)) return true;
  }
  return false;
}

/** `[const] name [: T] [op]= value`: 1 the name, 2 a compound operator, 3 the value. */
const ASSIGN =
  /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]*)?(\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])(.*)$/;

/** Brace depth change of a masked line. */
function depthChange(code: string): number {
  let d = 0;
  for (const c of code) {
    if (c === '{') d++;
    else if (c === '}') d--;
  }
  return d;
}

/** The masked text of the statement that starts on line `l`, over the lines its brackets span. */
function statementFrom(code: readonly string[], l: number): string {
  let text = code[l]!;
  let open = 0;
  for (let k = l; k < Math.min(code.length, l + 20); k++) {
    if (k > l) text += '\n' + code[k]!;
    for (const c of code[k]!) {
      if (c === '(' || c === '[') open++;
      else if (c === ')' || c === ']') open--;
    }
    if (open <= 0) break;
  }
  return text;
}

/** What `jsGuardCoveredLines` finds. */
export interface JsGuardLines {
  /** 1-based lines a guard covers whole. */
  covered: Set<number>;
  /** 1-based line → the names guarded on it, covered or not. */
  guarded: Map<number, Set<string>>;
}

/**
 * The 1-based lines covered by the guards: below a guard, in its block, a line
 * that reads a guarded name and nothing a guard does not clean. A name stays
 * guarded through assignments made only of guarded names (`const q = n`,
 * `const p = 'x' + n`); an assignment of anything else ends it, the tested
 * name included. Names guarded by several guards add up. Also gives the names guarded on each line, so the flows of a line that is not
 * covered whole can still be told apart (`jsGuardedFlow`).
 */
export function jsGuardCoveredLines(
  lines: readonly string[],
  guards: readonly JsRejectGuard[],
  taint: JsGuardTaint,
): JsGuardLines {
  const covered = new Set<number>();
  const guardedOut = new Map<number, Set<string>>();
  if (guards.length === 0) return { covered, guarded: guardedOut };
  const code = jsCodeLines(lines);
  const guardedAt = new Map<number, Set<string>>();
  for (const g of guards) {
    const guarded = new Set<string>(g.names);
    const reads = (text: string): boolean => [...guarded].some(n => jsReadsName(text, n));
    // Aliases made before the guard, in its block.
    let depth = 0;
    let blockStart = 0;
    for (let p = g.startLine - 1; p >= 0; p--) {
      depth -= depthChange(code[p]!);
      if (depth < 0) { blockStart = p + 1; break; }
    }
    for (let p = blockStart; p < g.startLine; p++) {
      for (const stmt of code[p]!.split(';')) {
        const a = ASSIGN.exec(stmt);
        if (a && !a[2] && reads(a[3]!) && !readsUnguarded(a[3]!, guarded, taint)) guarded.add(a[1]!);
      }
    }
    // The lines below the guard, up to the end of its block.
    depth = 0;
    for (let l = g.startLine; l <= g.endLine; l++) depth += depthChange(code[l]!);
    for (let l = g.endLine + 1; l < lines.length; l++) {
      const text = code[l]!;
      for (const stmt of text.split(';')) {
        const a = ASSIGN.exec(stmt);
        if (!a) continue;
        const clean = !readsUnguarded(a[3]!, guarded, taint);
        if (a[2]) {
          // `q += …` keeps what `q` held: it stays guarded while it adds nothing unguarded.
          if (!clean) guarded.delete(a[1]!);
        } else if (clean && reads(a[3]!)) guarded.add(a[1]!);
        else guarded.delete(a[1]!);
      }
      let at = guardedAt.get(l);
      if (!at) guardedAt.set(l, (at = new Set()));
      for (const n of guarded) at.add(n);
      depth += depthChange(text);
      if (depth < 0) break;
    }
  }
  for (const [l, names] of guardedAt) {
    const text = statementFrom(code, l);
    if (names.size > 0) guardedOut.set(l + 1, names);
    if ([...names].some(n => jsReadsName(text, n)) && !readsUnguarded(text, names, taint)) covered.add(l + 1);
  }
  return { covered, guarded: guardedOut };
}

/**
 * Whether a flow carries only guarded names to its sink: every variable on its
 * path is one a guard cleans on the sink's line for the flow's sink type, and
 * so is every name defined on a line it passes (`const { n, m } = req.query`
 * hands on `m` too, whichever name the path lists).
 */
export function jsGuardedFlow(
  flow: TaintFlowInfo,
  guarded: readonly JsGuardedNames[],
  defsAt: (line: number) => readonly string[],
): boolean {
  if (flow.path.length === 0 || flow.source_file !== undefined) return false;
  const vars = flow.path.map(s => s.variable);
  if (vars.some(v => !v || !/^[A-Za-z_$][\w$]*$/.test(v))) return false;
  return guarded.some(g => g.line === flow.sink_line && g.sinkTypes.includes(flow.sink_type)
    && vars.every(v => g.names.has(v))
    && flow.path.every(s => s.type === 'sink' || defsAt(s.line).every(d => g.names.has(d))));
}
