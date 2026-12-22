/**
 * cognium-dev#1307 — over-long lines blanked before parse are reported in
 * `parse_status` as partial with a reason, not silently dropped.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const LONG = 'A'.repeat(12_000);

describe('over-long line parse_status (#1307)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports partial when an interior line exceeds the max length', async () => {
    const code = [
      'function before() { return 1; }',
      `"${LONG}"`,
      'function after() { return 2; }',
      '',
    ].join('\n');
    const ir = await analyze(code, 'mixed.js', 'javascript');
    expect(ir.parse_status?.state).toBe('partial');
    expect(ir.parse_status?.reason).toMatch(/exceeded 10000 characters/);
    expect(ir.parse_status?.reason).toMatch(/omitted before parse/);
    expect(ir.types.find((t) => t.name === '<module>')?.methods.map((m) => m.name)).toEqual(
      expect.arrayContaining(['before', 'after']),
    );
  });

  it('reports partial for a single-line minified bundle (#460)', async () => {
    const code = '!function(){}();'.padEnd(12_000, 'x');
    const ir = await analyze(code, 'bundle.js', 'javascript');
    expect(ir.parse_status?.state).toBe('partial');
    expect(ir.parse_status?.reason).toMatch(/omitted before parse/);
    expect(ir.taint.flows ?? []).toEqual([]);
  });

  it('stays complete when no line exceeds the max length', async () => {
    const ir = await analyze('function ok() { return 1; }\n', 'ok.js', 'javascript');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.parse_status?.reason).toBeUndefined();
  });
});