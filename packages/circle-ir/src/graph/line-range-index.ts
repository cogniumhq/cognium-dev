/**
 * Line-range indexes for per-method queries (cognium-dev#1719).
 *
 * Several passes ask, once per method, "which DFG defs / CFG blocks / calls
 * fall inside lines [start, end]?" and answered it with a scan over the whole
 * array. That is O(methods × items) per file: on a C# file with thousands of
 * members (generated API listings, model factories) it dominated `analyze()`.
 *
 * These indexes sort once (O(n log n)) and answer each range query with a
 * binary search plus the items in range. Results match the linear scans they
 * replace exactly, including which items are excluded (a non-numeric line
 * never satisfies `line >= start`).
 *
 * Browser + Node.js safe (no platform APIs).
 */

function lowerBound(sorted: readonly number[], value: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid] < value) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Items keyed by a 1-based line number, for repeated inclusive range queries. */
export class LineRangeIndex<T> {
  /** Indexes into `items`, ordered by line (ties keep input order). */
  private readonly order: number[];
  /** `lines[k]` is the line of `items[order[k]]`. */
  private readonly lines: number[];

  constructor(
    private readonly items: readonly T[],
    lineOf: (item: T) => number,
  ) {
    const keyed: Array<{ i: number; line: number }> = [];
    for (let i = 0; i < items.length; i++) {
      const line = lineOf(items[i]);
      // Matches `line >= start && line <= end`, which no NaN or non-number passes.
      if (typeof line === 'number' && !Number.isNaN(line)) keyed.push({ i, line });
    }
    keyed.sort((a, b) => a.line - b.line || a.i - b.i);
    this.order = keyed.map(k => k.i);
    this.lines = keyed.map(k => k.line);
  }

  /** Calls `fn` for every item with `start <= line <= end`, in line order. */
  forEachInRange(start: number, end: number, fn: (item: T) => void): void {
    for (let k = lowerBound(this.lines, start); k < this.lines.length && this.lines[k] <= end; k++) {
      fn(this.items[this.order[k]]);
    }
  }

  /** Items with `start <= line <= end`, in their original input order. */
  inRange(start: number, end: number): T[] {
    const idx: number[] = [];
    for (let k = lowerBound(this.lines, start); k < this.lines.length && this.lines[k] <= end; k++) {
      idx.push(this.order[k]);
    }
    idx.sort((a, b) => a - b);
    return idx.map(i => this.items[i]);
  }
}

interface RangeBlock {
  id: number;
  start_line: number;
  end_line: number;
}

interface RangeEdge {
  from: number;
  to: number;
}

/**
 * CFG blocks and edges indexed for "node and edge count inside [start, end]",
 * the inputs to McCabe v(G) = E − N + 2 per method.
 */
export class CfgRangeIndex {
  private readonly blocks: LineRangeIndex<RangeBlock>;
  /** Blocks that end before they start; checked on every query (normally none). */
  private readonly inverted: RangeBlock[] = [];
  /** Edge targets by source block id; duplicate edges are kept. */
  private readonly targetsByFrom = new Map<number, number[]>();

  constructor(blocks: readonly RangeBlock[], edges: readonly RangeEdge[]) {
    // A block in range starts at or after `start` and ends at or before `end`;
    // walking blocks by start line up to `end` finds every one whose end line
    // is not before its start line. The rest are kept aside.
    this.blocks = new LineRangeIndex(blocks, b => b.start_line);
    for (const b of blocks) {
      if (b.end_line < b.start_line) this.inverted.push(b);
    }
    for (const e of edges) {
      const targets = this.targetsByFrom.get(e.from);
      if (targets) targets.push(e.to);
      else this.targetsByFrom.set(e.from, [e.to]);
    }
  }

  /**
   * Distinct ids of blocks with `start_line >= start && end_line <= end`, and
   * the number of edges whose two endpoints are both among those ids.
   */
  countInRange(start: number, end: number): { nodes: number; edges: number } {
    const ids = new Set<number>();
    const consider = (b: RangeBlock): void => {
      if (b.start_line >= start && b.end_line <= end) ids.add(b.id);
    };
    this.blocks.forEachInRange(start, end, consider);
    for (const b of this.inverted) consider(b);
    let edges = 0;
    for (const id of ids) {
      const targets = this.targetsByFrom.get(id);
      if (!targets) continue;
      for (const to of targets) {
        if (ids.has(to)) edges++;
      }
    }
    return { nodes: ids.size, edges };
  }
}

/**
 * For each line `1..lineCount`, the index of the innermost range containing it:
 * the first range, in input order, with the smallest `end_line - start_line`;
 * -1 where no range contains the line. Building it costs the sum of the range
 * spans (clamped to the file), so a per-line lookup replaces a scan of every
 * range.
 *
 * Returns null when a range has a non-finite bound: comparisons against NaN
 * make a scan's answer depend on the comparison's shape, so callers keep
 * their scan for such input.
 */
export function innermostRangeByLine(
  ranges: ReadonlyArray<{ start_line: number; end_line: number }>,
  lineCount: number,
): Int32Array | null {
  const best = new Int32Array(lineCount + 1).fill(-1);
  const span = new Float64Array(lineCount + 1).fill(Infinity);
  for (let i = 0; i < ranges.length; i++) {
    const { start_line: start, end_line: end } = ranges[i];
    if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
    const s = end - start;
    const from = Math.max(1, Math.ceil(start));
    const to = Math.min(lineCount, Math.floor(end));
    for (let line = from; line <= to; line++) {
      if (s < span[line]) {
        span[line] = s;
        best[line] = i;
      }
    }
  }
  return best;
}
