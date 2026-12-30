/**
 * cognium-dev#2031 (S2) — Express handler alias lookup must not re-parse the
 * file for every destructuring (O(n²) scan time on large files).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

function largeJs(nFunctions: number): string {
  const fns = Array.from({ length: nFunctions }, (_, i) => {
    return `function f${i}(req, res) {
  const { a, b } = req.query;
  const { c, d } = req.body;
  res.send(String(a) + String(c));
}`;
  }).join('\n');
  return `${fns}\n`;
}

async function medianMs(code: string, runs: number): Promise<number> {
  const times: number[] = [];
  for (let r = 0; r < runs; r++) {
    const t0 = performance.now();
    await analyze(code, 'large.js', 'javascript');
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)]!;
}

describe('issue #2031 Express alias scan scaling', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('doubles time at most ~2.8× when the file doubles (400 vs 200 plain handlers)', async () => {
    const small = largeJs(200);
    const big = largeJs(400);
    const t200 = await medianMs(small, 3);
    const t400 = await medianMs(big, 3);
    const ratio = t400 / t200;
    expect(ratio).toBeLessThan(2.8);
  }, 120_000);
});