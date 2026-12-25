/**
 * cognium-dev#1719 — the line-range indexes must answer exactly what the
 * per-method linear scans they replaced answered.
 */
import { describe, it, expect } from 'vitest';
import { CfgRangeIndex, LineRangeIndex, innermostRangeByLine } from '../../src/graph/line-range-index.js';

/** Deterministic pseudo-random numbers (mulberry32). */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('LineRangeIndex', () => {
  it('inRange returns the filter result in input order', () => {
    const r = rng(1);
    const items = Array.from({ length: 500 }, (_, i) => ({ i, line: 1 + Math.floor(r() * 120) }));
    const index = new LineRangeIndex(items, x => x.line);
    for (let q = 0; q < 200; q++) {
      const a = Math.floor(r() * 130);
      const b = a + Math.floor(r() * 40) - 5;
      expect(index.inRange(a, b)).toEqual(items.filter(x => x.line >= a && x.line <= b));
    }
  });

  it('forEachInRange visits the same items, and skips lines no range comparison accepts', () => {
    const items = [
      { line: 3 }, { line: Number.NaN }, { line: 1 }, { line: 3 },
      { line: undefined as unknown as number }, { line: 7 },
    ];
    const index = new LineRangeIndex(items, x => x.line);
    const seen: Array<{ line: number }> = [];
    index.forEachInRange(1, 5, x => seen.push(x));
    expect(seen).toEqual([items[2], items[0], items[3]]);
    expect(index.inRange(-Infinity, Infinity)).toEqual([items[0], items[2], items[3], items[5]]);
  });
});

describe('CfgRangeIndex', () => {
  function naive(
    blocks: Array<{ id: number; start_line: number; end_line: number }>,
    edges: Array<{ from: number; to: number }>,
    start: number,
    end: number,
  ): { nodes: number; edges: number } {
    const ids = new Set(blocks.filter(b => b.start_line >= start && b.end_line <= end).map(b => b.id));
    return { nodes: ids.size, edges: edges.filter(e => ids.has(e.from) && ids.has(e.to)).length };
  }

  it('matches the linear scan, including duplicate edges and blocks that end before they start', () => {
    const r = rng(1719);
    const blocks = Array.from({ length: 300 }, (_, id) => {
      const start = 1 + Math.floor(r() * 200);
      // Mostly well-formed; a few inverted ranges and a few shared ids.
      const len = r() < 0.05 ? -1 - Math.floor(r() * 5) : Math.floor(r() * 6);
      return { id: r() < 0.03 ? 0 : id, start_line: start, end_line: start + len };
    });
    const edges = Array.from({ length: 600 }, () => ({
      from: Math.floor(r() * 310),
      to: Math.floor(r() * 310),
    }));
    edges.push(edges[0], edges[1]);
    const index = new CfgRangeIndex(blocks, edges);
    for (let q = 0; q < 300; q++) {
      const a = Math.floor(r() * 210);
      const b = a + Math.floor(r() * 60) - 3;
      expect(index.countInRange(a, b)).toEqual(naive(blocks, edges, a, b));
    }
  });

  it('reports zero nodes for a range with no blocks', () => {
    const index = new CfgRangeIndex([{ id: 1, start_line: 10, end_line: 12 }], [{ from: 1, to: 1 }]);
    expect(index.countInRange(1, 9)).toEqual({ nodes: 0, edges: 0 });
    expect(index.countInRange(10, 12)).toEqual({ nodes: 1, edges: 1 });
  });
});

describe('innermostRangeByLine', () => {
  /** The scan the table replaces: first range with the smallest span. */
  function naive(ranges: Array<{ start_line: number; end_line: number }>, line: number): number {
    let best = -1;
    let span = Infinity;
    ranges.forEach((r, i) => {
      if (line >= r.start_line && line <= r.end_line && r.end_line - r.start_line < span) {
        best = i;
        span = r.end_line - r.start_line;
      }
    });
    return best;
  }

  it('matches the scan on nested, equal-span, inverted and out-of-file ranges', () => {
    const r = rng(42);
    const lineCount = 150;
    const ranges = Array.from({ length: 120 }, () => {
      const start = Math.floor(r() * 170) - 10;
      return { start_line: start, end_line: start + Math.floor(r() * 50) - 3 };
    });
    ranges.push({ ...ranges[0] }, { start_line: 1, end_line: 500 });
    const table = innermostRangeByLine(ranges, lineCount);
    expect(table).not.toBeNull();
    for (let line = 1; line <= lineCount; line++) {
      expect(table![line]).toBe(naive(ranges, line));
    }
  });

  it('declines ranges with a non-finite bound', () => {
    expect(innermostRangeByLine([{ start_line: 1, end_line: Number.NaN }], 10)).toBeNull();
    expect(innermostRangeByLine([{ start_line: 1, end_line: 3 }], 10)).not.toBeNull();
  });
});
