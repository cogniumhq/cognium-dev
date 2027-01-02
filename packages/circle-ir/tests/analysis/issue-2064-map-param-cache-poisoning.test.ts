/**
 * cognium-dev#2064 — Map.set of a function parameter is not cache_poisoning
 * when the parameter is not request input.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const flowsOf = (ir: Awaited<ReturnType<typeof analyze>>, sinkType: string) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === sinkType && !f.sanitized);

describe('#2064 Map.set cache_poisoning', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('does not report when a module Map stores a bare function parameter', async () => {
    const code = `const cache = new Map<string, number>();

export function remember(key: string, value: number): void {
  cache.set(key, value);
}`;
    const ir = await analyze(code, 'lib/remember.ts', 'typescript');
    expect(flowsOf(ir, 'cache_poisoning')).toEqual([]);
  });

  it('still reports when request query data is written to a module Map', async () => {
    const code = `import express from 'express';
const app = express();
const cache = new Map<string, string>();
app.get('/x', (req, res) => {
  cache.set(String(req.query.k), String(req.query.v));
  res.end('ok');
});`;
    const ir = await analyze(code, 'routes/x.ts', 'typescript');
    expect(flowsOf(ir, 'cache_poisoning').length).toBeGreaterThan(0);
  });

  it('does not report for a function-local Map', async () => {
    const code = `export function count(items: string[]): number {
  const seen = new Map<string, number>();
  for (const item of items) seen.set(item, (seen.get(item) ?? 0) + 1);
  return seen.size;
}`;
    const ir = await analyze(code, 'lib/count.ts', 'typescript');
    expect(flowsOf(ir, 'cache_poisoning')).toEqual([]);
  });
});