/**
 * cognium-dev #1509 — `cache_poisoning` reads argument 1 of a cache write as the
 * cached value. That holds for the key/value contract (`set(key, value[, ttl])`,
 * Redis-style `set(key, value, 'EX', ttl)`), but not for a project-defined port
 * whose key has several parts (`cache.set(term, scope, mode, result, rank)`):
 * there argument 1 is another key component. A tainted key part only selects an
 * entry, so it is not reported. A tainted value under the key/value contract
 * still is.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const flowsOf = (ir: Awaited<ReturnType<typeof analyze>>, sinkType: string) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === sinkType && !f.sanitized);

const COMPOSITE_KEY_PORT = `
interface LookupCachePort {
  get(term: string, scope: string, mode: string): Promise<string | null>;
  set(term: string, scope: string, mode: string, result: string, rank: number): Promise<void>;
}

export class LookupService {
  private cache: LookupCachePort;
  constructor(cache: LookupCachePort) {
    this.cache = cache;
  }

  async lookup(term: string, scope: string, mode: string): Promise<string> {
    const hit = await this.cache.get(term, scope, mode);
    if (hit) return hit;
    const result = 'rows:' + String(term.length);
    this.cache.set(term, scope, mode, result, 1);
    return result;
  }
}
`;

const mod = (body: string) => `declare const cache: any;\n${body}\n`;

describe('#1509: a composite cache key is not a cached value', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('near miss: caller input only in the key parts of a multi-part cache port', async () => {
    const ir = await analyze(COMPOSITE_KEY_PORT, 'lookup-service.ts', 'typescript');
    expect(flowsOf(ir, 'cache_poisoning')).toEqual([]);
  });

  it('still reports a caller-controlled value under the key/value contract', async () => {
    const ir = await analyze(
      mod(`export function put(name: string, body: string) {\n  cache.set(name, body);\n}`),
      'put.ts',
      'typescript',
    );
    expect(flowsOf(ir, 'cache_poisoning').length).toBeGreaterThan(0);
  });

  it('still reports the value with a TTL argument', async () => {
    const ir = await analyze(
      mod(`export function put(body: string, ttl: number) {\n  cache.set('entry', body, ttl);\n}`),
      'put-ttl.ts',
      'typescript',
    );
    expect(flowsOf(ir, 'cache_poisoning').length).toBeGreaterThan(0);
  });

  it('still reports the value with Redis-style option tokens', async () => {
    const ir = await analyze(
      mod(`export function put(body: string, ttl: number) {\n  cache.set('entry', body, 'EX', ttl);\n}`),
      'put-ex.ts',
      'typescript',
    );
    expect(flowsOf(ir, 'cache_poisoning').length).toBeGreaterThan(0);
  });
});
