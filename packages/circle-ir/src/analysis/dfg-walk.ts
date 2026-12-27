/**
 * DFG walk primitives.
 *
 * cognium-dev #238 — sanitizer credit failure fix.
 *
 * The taint-propagation engine originally credited a sanitizer only when its
 * line matched the exact line the taint hop was landing on. Idiomatic
 * sanitize-then-sink chains (`safe = escape(x); sink(safe);`) never received
 * credit because `escape` lives on a different line than `sink`.
 *
 * `walkBackwardDefs` performs a bounded backward BFS along the DFG chain from
 * a starting def id, collecting every ancestor def line visited. Callers use
 * that set to check for sanitizer coverage anywhere along the reaching-def
 * chain of a sink use.
 *
 * Cycle-safe via a `visited` Set. Bounded via `maxHops` (default 32).
 */

import type { DFGChain, DFGDef } from '../types/index.js';

export interface BackwardWalkResult {
  /** Every def id visited (including the start). */
  visited: ReadonlySet<number>;
  /** Every distinct line touched by a visited def. */
  lines: ReadonlySet<number>;
  /** True iff the hop cap was reached before the walk fully terminated. */
  hopCapReached: boolean;
}

export interface BackwardWalkOptions {
  /** Max chain hops before termination. Default 32. */
  maxHops?: number;
}

/**
 * Per-file memo for `walkBackwardDefs`. Keyed on `chainsByToDef` identity,
 * so results auto-clear when the caller moves to a new file (each file's
 * `analyze()` builds a fresh `chainsByToDef` map, releasing the previous
 * entry when nothing else references it). Inner key is
 * `${startDefId}|${maxHops}` — same starting def + hop cap within a file
 * returns the cached `BackwardWalkResult` directly.
 *
 * cognium-dev #254 T2#10: multiple sinks in a single file frequently walk
 * back to the same source def; without a memo the DFG chain from that def
 * is re-traversed once per sink. Result Sets are immutable (`ReadonlySet`
 * via the return type), so sharing them across callers is safe.
 */
const walkBackwardDefsMemo = new WeakMap<
  ReadonlyMap<number, DFGChain[]>,
  Map<string, BackwardWalkResult>
>();

/**
 * Bounded backward BFS from `startDefId` along `chainsByToDef`. Every def
 * reached is added to `lines` (via `defById`). Cycle-safe.
 */
export function walkBackwardDefs(
  startDefId: number,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  defById: ReadonlyMap<number, DFGDef>,
  options: BackwardWalkOptions = {}
): BackwardWalkResult {
  const maxHops = options.maxHops ?? 32;

  let perFile = walkBackwardDefsMemo.get(chainsByToDef);
  if (perFile !== undefined) {
    const key = `${startDefId}|${maxHops}`;
    const hit = perFile.get(key);
    if (hit !== undefined) return hit;
  }

  const visited = new Set<number>();
  const lines = new Set<number>();
  let hopCapReached = false;

  const startDef = defById.get(startDefId);
  if (!startDef) {
    return { visited, lines, hopCapReached: false };
  }

  visited.add(startDefId);
  lines.add(startDef.line);

  const queue: number[] = [startDefId];
  let hops = 0;

  while (queue.length > 0) {
    if (hops >= maxHops) {
      hopCapReached = true;
      break;
    }
    hops++;

    const currentId = queue.shift() as number;
    const incoming = chainsByToDef.get(currentId);
    if (!incoming) continue;

    for (const chain of incoming) {
      const fromId = chain.from_def;
      if (visited.has(fromId)) continue;

      visited.add(fromId);
      const fromDef = defById.get(fromId);
      if (fromDef) {
        lines.add(fromDef.line);
      }
      queue.push(fromId);
    }
  }

  const result: BackwardWalkResult = { visited, lines, hopCapReached };

  if (perFile === undefined) {
    perFile = new Map();
    walkBackwardDefsMemo.set(chainsByToDef, perFile);
  }
  perFile.set(`${startDefId}|${maxHops}`, result);

  return result;
}

/**
 * Whether `text` has `name += …` (or `??=`, `||=`, `&&=`), or `name.push(…)` /
 * `name.unshift(…)`: the new value of `name` keeps what it held before.
 */
export function isCompoundAssignmentTo(name: string, text: string | undefined): boolean {
  if (!text || !name) return false;
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length)) {
    if (at > 0 && /[\w$.]/.test(text[at - 1])) continue;
    if (/^\s*(?:(?:\+|\?\?|\|\||&&)=|\.\s*(?:push|unshift)\s*\()/.test(text.slice(at + name.length))) return true;
  }
  return false;
}

/** Whether `def` is written by `x += …` (or `??=`, `||=`, `&&=`, `x.push(…)`, `x.unshift(…)`) on `text`, its line. */
export function isCompoundDef(def: DFGDef, text: string | undefined): boolean {
  if (def.column === undefined || !text) return isCompoundAssignmentTo(def.variable, text);
  return text.startsWith(def.variable, def.column)
    && isCompoundAssignmentTo(def.variable, text.slice(def.column).split(';', 1)[0]);
}

/** The value a JS/TS def is given or an in-place update adds, and the line it ends on. */
export interface InPlaceUpdateSpan {
  /**
   * The arguments of `x.push(…)` / `x.unshift(…)`, or the right side of
   * `x += …` (or of `x = …`, or the `of` / `in` operand of a loop variable,
   * for `defValueSpan`), all its lines. The test of a `test ? a : b` value is
   * blanked: it picks the value and is not part of it.
   */
  text: string;
  /** 0-based column on the def's line where the value starts. */
  column: number;
  /** The line the value ends on. */
  endLine: number;
  /** Set when the end of the value could not be found (unclosed, or too long to follow). */
  open?: true;
}

/** A line that goes on with the value before it: `+ b`, `? a : b`, `.trim()`. */
const CONTINUES_VALUE = /^\s*(?:\+(?!\+)|-(?!-)|[*%?:.]|&&|\|\||\?\?)/;
/** A value that ends in an operator, or nothing yet: the next line holds the rest. */
function isOpenValue(text: string): boolean {
  const t = text.trimEnd();
  if (t === '') return true;
  const last = t[t.length - 1];
  // `i++` / `i--` end a value.
  if (last === '+' || last === '-') return t[t.length - 2] !== last;
  return '*/%&|^?:,=('.includes(last);
}

/**
 * The value that the JS/TS in-place update writing `def` adds to it: the
 * arguments of `x.push(…)` / `x.unshift(…)`, or the right side of `x += …`
 * (`??=`, `||=`, `&&=`), read from `def.column` on its line and onto the lines
 * after it while the value is still open. A loop header, a test or another
 * statement on the same line is not part of it. Undefined when `def` is not
 * written by such an update.
 */
export function inPlaceUpdateSpan(
  def: DFGDef | undefined,
  lineAt: (line: number) => string | undefined,
): InPlaceUpdateSpan | undefined {
  return valueSpan(def, lineAt, IN_PLACE_UPDATE);
}

/**
 * Like `inPlaceUpdateSpan`, and also the value of a JS/TS `x = …` (with an
 * optional type annotation) and the operand of a `for (const x of …)` /
 * `for (const x in …)` loop variable: the value `def` itself is given, apart
 * from other statements on its line. With `keepTest`, the test of a
 * `test ? a : b` stays in the text.
 */
export function defValueSpan(
  def: Pick<DFGDef, 'variable' | 'line' | 'column'> | undefined,
  lineAt: (line: number) => string | undefined,
  keepTest = false,
): InPlaceUpdateSpan | undefined {
  return valueSpan(def, lineAt, ANY_DEF_VALUE, keepTest);
}

// Group 1: an assignment-like form, which ends at `;` or `,`.
const IN_PLACE_UPDATE = /^\s*(?:((?:\+|\?\?|\|\||&&)=)(?![=>])|\.\s*(?:push|unshift)\s*\()/;
const ANY_DEF_VALUE = /^\s*(?:((?:\+|\?\?|\|\||&&)?=|\s(?:of|in)\s)(?![=>])|\.\s*(?:push|unshift)\s*\(|:[^=;()]+?(=)(?![=>]))/;

function valueSpan(
  def: Pick<DFGDef, 'variable' | 'line' | 'column'> | undefined,
  lineAt: (line: number) => string | undefined,
  form: RegExp,
  keepTest = false,
): InPlaceUpdateSpan | undefined {
  const valueText = keepTest ? (value: string): string => value : withoutTernaryTest;
  if (!def || def.column === undefined) return undefined;
  let s = lineAt(def.line);
  if (!s || !s.startsWith(def.variable, def.column)) return undefined;
  const from = def.column + def.variable.length;
  const m = form.exec(s.slice(from));
  if (!m) return undefined;
  // `+=` ends at `;` or `,`; a call ends at its `)`. Either ends at the closer
  // of the block or call it sits in.
  const assigns = m[1] !== undefined || m[2] !== undefined;
  let line = def.line;
  const column = from + m[0].length;
  let i = column;
  let depth = 0;
  let quote: string | null = null;
  let text = '';
  let eof = false;
  for (let lines = 0; lines < 64; lines++) {
    let start = i;
    for (; i < s.length; i++) {
      const c = s[i];
      if (quote) {
        if (c === '\\') i++;
        else if (c === quote) quote = null;
      } else if (c === '"' || c === "'" || c === '`') quote = c;
      else if (c === '/' && s[i + 1] === '/') {
        text += s.slice(start, i);
        start = i = s.length;
      } else if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') {
        if (depth-- === 0) return { text: valueText(text + s.slice(start, i)), column, endLine: line };
      } else if (assigns && depth === 0 && (c === ';' || c === ',')) {
        return { text: valueText(text + s.slice(start, i)), column, endLine: line };
      }
    }
    text += s.slice(start);
    // Only a template literal runs past the end of its line.
    if (quote !== '`') quote = null;
    const next = lineAt(line + 1);
    if (next === undefined) { eof = true; break; }
    if (assigns && depth === 0 && quote === null && !isOpenValue(text) && !CONTINUES_VALUE.test(next)) {
      return { text: valueText(text), column, endLine: line };
    }
    text += '\n';
    s = next;
    line++;
    i = 0;
  }
  // The file ended inside the value, or it ran past the line limit.
  const ended = eof && assigns && depth === 0 && quote === null && !isOpenValue(text);
  return { text: valueText(text), column, endLine: line, ...(ended ? {} : { open: true as const }) };
}

/**
 * `value` with the test of each top-level `test ? a : b` blanked. Each
 * argument of a call (split at top-level commas) is judged on its own, so in
 * `raw, b ? escape(b) : ''` only `b ` is blanked. Line breaks are kept.
 */
function withoutTernaryTest(value: string): string {
  let out = value;
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  let question = -1;
  let blanked = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth !== 0) continue;
    else if (c === ',') {
      start = i + 1;
      question = -1;
      blanked = false;
    } else if (c === '?') {
      // `?.` and `??` are not the conditional operator.
      if (value[i + 1] === '?' || (value[i + 1] === '.' && !/\d/.test(value[i + 2] ?? ''))) {
        i++;
        continue;
      }
      if (question < 0 && !blanked) question = i;
    } else if (c === ':' && question >= 0) {
      out = out.slice(0, start) + out.slice(start, question).replace(/[^\n]/g, ' ') + out.slice(question);
      question = -1;
      blanked = true;
    }
  }
  return out;
}
