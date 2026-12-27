import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** cognium-dev#1855: only a write to a shared `Map` counts. */
describe('cache_poisoning on a module-level Map', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const reported = async (statement: string, declaration = 'const cache = new Map();'): Promise<boolean> => {
    const code = `${declaration}\napp.get('/x', (req, res) => {\n  ${statement}\n  res.end();\n});\n`;
    const ir = await analyze(code, 'src/a.ts', 'typescript');
    return (ir.taint.flows ?? []).some((f) => f.sink_type === 'cache_poisoning')
      || (ir.findings ?? []).some((f) => f.rule_id === 'cache_poisoning');
  };

  it.each([
    ['if (cache.has(req.query.k)) return res.end();'],
    ['cache.delete(req.query.k);'],
    ['const v = cache.get(req.query.k);'],
    ['cache.forEach((v, k) => log(k === req.query.k));'],
    ['const all = [...cache.keys()].filter((k) => k !== req.query.k);'],
    ['cache?.delete(req.query.k);'],
  ])('is not reported for %s', async (statement) => {
    expect(await reported(statement)).toBe(false);
  });

  it.each([
    ["cache.set('k', req.query.v);", undefined],
    ["cache?.set('k', req.query.v);", undefined],
    ["cache.getOrInsert('k', req.query.v);", undefined],
    ["cache.getOrInsertComputed('k', () => req.query.v);", undefined],
    ["store.set('k', req.query.v);", 'const store: Map<string, string> = new Map();'],
    ["const v = req.query.v;\n  if (!cache.has('k')) cache.set('k', v);", undefined],
  ])('is reported for %s', async (statement, declaration) => {
    expect(await reported(statement, declaration)).toBe(true);
  });
});
