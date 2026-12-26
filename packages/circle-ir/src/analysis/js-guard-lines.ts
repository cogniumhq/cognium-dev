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
  /** The sink's statement reads, on a line below it, a value no guard cleans (`JsGuardLines.readsBelow`). */
  readsBelow?: boolean;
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
/** An assignment later in a statement: `if (c) n = …`, `{ n = …`. */
const INNER_ASSIGN =
  /(?:^|[^\w$.!=<>])([A-Za-z_$][\w$]*)\s*(\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])(.*)$/;
/** A destructuring assignment: `({ n } = req.body)`, `[n] = list`: 1 the pattern, 2 the value. */
const DESTRUCTURE = /^\s*(?:(?:const|let|var)\s+)?\(?\s*([{[][^=]*[}\]])\s*=(?![=>])(.*)$/;
/** Calls whose answer can hold characters the value they decode did not (`%27` → `'`). */
const DECODES = /\b(?:decodeURI(?:Component)?|unescape|atob|Buffer\s*\.\s*from|JSON\s*\.\s*parse)\s*\(/;

const LITERAL_WORDS = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);

/**
 * Whether a masked value is made only of literals and of names in `fixed`
 * (`10`, `'id'`, `limit * 2`): it holds nothing a client sent, whatever the
 * file's tracker says of a name used elsewhere.
 */
function isFixedValue(value: string, fixed: ReadonlySet<string>): boolean {
  if (value.trim() === '') return false;
  const names = /[A-Za-z_$][\w$]*/g;
  for (let m = names.exec(value); m; m = names.exec(value)) {
    let k = m.index - 1;
    while (k >= 0 && value[k] === ' ') k--;
    if (value[k] === '.' || /\d/.test(value[m.index - 1] ?? '')) continue; // `x.length`, `1e3`
    if (!fixed.has(m[0]) && !LITERAL_WORDS.has(m[0])) return false;
  }
  return true;
}

/** The assignment a statement makes: the name, a compound operator, the value. */
function assignmentIn(stmt: string): { name: string; op: string | undefined; value: string } | undefined {
  const a = ASSIGN.exec(stmt) ?? INNER_ASSIGN.exec(stmt);
  return a ? { name: a[1]!, op: a[2], value: a[3]! } : undefined;
}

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

/**
 * The masked text from line `l` on, over the lines an unfinished value runs
 * on to (`const sql = "…" + n +` then `"… " + m;`).
 */
function continuedFrom(code: readonly string[], l: number): string {
  let text = code[l]!;
  let open = 0;
  for (let k = l; k < Math.min(code.length, l + 20); k++) {
    if (k > l) text += ' ' + code[k]!;
    for (const c of code[k]!) {
      if (c === '(' || c === '[') open++;
      else if (c === ')' || c === ']') open--;
    }
    if (open <= 0 && !/(?:[-+*/%&|^,?:=]|\?\?)\s*$/.test(code[k]!)) break;
  }
  return text;
}

/** What `jsGuardCoveredLines` finds. */
export interface JsGuardLines {
  /** 1-based lines a guard covers whole. */
  covered: Set<number>;
  /** 1-based line → the names guarded on it, covered or not. */
  guarded: Map<number, Set<string>>;
  /**
   * 1-based lines whose statement goes on below them and reads there a value
   * no guard cleans: the flows found for such a sink may name only the
   * checked value (`db.query(\n "… " + m +\n n)`).
   */
  readsBelow: Set<number>;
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
  const readsBelow = new Set<number>();
  if (guards.length === 0) return { covered, guarded: guardedOut, readsBelow };
  const code = jsCodeLines(lines);
  const guardedAt = new Map<number, Set<string>>();
  const fixedAt = new Map<number, Set<string>>();
  for (const g of guards) {
    const guarded = new Set<string>(g.names);
    // Locals that hold only literals (`const limit = 10`).
    const fixed = new Set<string>();
    const known = (): Set<string> => new Set([...guarded, ...fixed]);
    const track = (a: { name: string; op: string | undefined; value: string }): void => {
      if (a.op ? isFixedValue(a.value, fixed) && fixed.has(a.name) : isFixedValue(a.value, fixed)) fixed.add(a.name);
      else fixed.delete(a.name);
    };
    const reads = (text: string): boolean => [...guarded].some(n => jsReadsName(text, n));
    // Aliases made before the guard, in its block.
    let depth = 0;
    let blockStart = 0;
    for (let p = g.startLine - 1; p >= 0; p--) {
      depth -= depthChange(code[p]!);
      if (depth < 0) { blockStart = p + 1; break; }
    }
    // The tested names hold what the guard tested, whatever they held before.
    const tested = new Set(g.names);
    for (let p = blockStart; p < g.startLine; p++) {
      for (const stmt of continuedFrom(code, p).split(';')) {
        const a = assignmentIn(stmt);
        if (!a || tested.has(a.name)) continue;
        track(a);
        const clean = !readsUnguarded(a.value, known(), taint) && !DECODES.test(a.value);
        if (a.op) {
          if (!clean) guarded.delete(a.name);
        } else if (clean && reads(a.value)) guarded.add(a.name);
        else guarded.delete(a.name); // `v = v + req.query.raw`
      }
    }
    // The lines below the guard, up to the end of its block.
    depth = 0;
    for (let l = g.startLine; l <= g.endLine; l++) depth += depthChange(code[l]!);
    for (let l = g.endLine + 1; l < lines.length; l++) {
      const text = code[l]!;
      for (const stmt of continuedFrom(code, l).split(';')) {
        const d = DESTRUCTURE.exec(stmt);
        if (d) {
          // `({ n } = req.body)`: every name in the pattern gets a new value.
          for (const n of [...guarded]) if (jsReadsName(d[1]!, n)) guarded.delete(n);
          for (const n of [...fixed]) if (jsReadsName(d[1]!, n)) fixed.delete(n);
          continue;
        }
        const a = assignmentIn(stmt);
        if (!a) continue;
        track(a);
        const clean = !readsUnguarded(a.value, known(), taint) && !DECODES.test(a.value);
        if (a.op) {
          // `q += …` keeps what `q` held: it stays guarded while it adds nothing unguarded.
          if (!clean) guarded.delete(a.name);
        } else if (clean && reads(a.value)) guarded.add(a.name);
        else guarded.delete(a.name);
      }
      let at = guardedAt.get(l);
      if (!at) guardedAt.set(l, (at = new Set()));
      for (const n of guarded) at.add(n);
      let fixedHere = fixedAt.get(l);
      if (!fixedHere) fixedAt.set(l, (fixedHere = new Set()));
      for (const n of fixed) fixedHere.add(n);
      depth += depthChange(text);
      if (depth < 0) break;
    }
  }
  for (const [l, names] of guardedAt) {
    const text = statementFrom(code, l);
    const clean = new Set([...names, ...(fixedAt.get(l) ?? [])]);
    if (clean.size > 0) guardedOut.set(l + 1, clean);
    if ([...names].some(n => jsReadsName(text, n)) && !readsUnguarded(text, clean, taint)) covered.add(l + 1);
    const below = text.indexOf('\n');
    if (below >= 0 && readsUnguarded(text.slice(below), clean, taint)) readsBelow.add(l + 1);
  }
  return { covered, guarded: guardedOut, readsBelow };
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
): JsGuardedNames | undefined {
  if (flow.path.length === 0 || flow.source_file !== undefined) return undefined;
  const vars = flow.path.map(s => s.variable);
  if (vars.some(v => !v || !/^[A-Za-z_$][\w$]*$/.test(v))) return undefined;
  // A name the sink's own line defines (`[n, m].forEach((n) => db.query(n))`) is another binding.
  const atSink = defsAt(flow.sink_line);
  if (vars.some(v => atSink.includes(v))) return undefined;
  return guarded.find(g => g.line === flow.sink_line && g.sinkTypes.includes(flow.sink_type)
    && vars.every(v => g.names.has(v))
    && flow.path.every(s => s.type === 'sink' || defsAt(s.line).every(d => g.names.has(d))));
}

/**
 * The flows left once those carrying only guarded names are dropped. Where the
 * sink's statement reads an unchecked value on a line below the sink and no
 * other flow reaches that sink, the guarded flow stays: it is the one the
 * engine found for the whole call.
 */
export function jsDropGuardedFlows(
  flows: TaintFlowInfo[],
  guarded: readonly JsGuardedNames[],
  defsAt: (line: number) => readonly string[],
): TaintFlowInfo[] {
  const match = flows.map(f => jsGuardedFlow(f, guarded, defsAt));
  return flows.filter((f, i) => {
    const g = match[i];
    if (!g) return true;
    if (!g.readsBelow) return false;
    return !flows.some((o, j) => j !== i && !match[j] && o.sink_line === f.sink_line && o.sink_type === f.sink_type);
  });
}
