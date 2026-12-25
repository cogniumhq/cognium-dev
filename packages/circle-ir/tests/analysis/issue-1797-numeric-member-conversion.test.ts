/**
 * cognium-dev#1797: `parseFloat(n.__input.value)` on a minified dat.gui-style
 * controller must not unblock a separate `n` prototype_pollution flow on the
 * next line when the conversion only touches a member (juice-shop dat.gui).
 * Regression for #1792 beside-raw reporting lives in
 * `issue-1792-numeric-conversion-beside-raw.test.ts`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const datGui = readFileSync(
  '/home/coder/corpora/juice-shop/frontend/src/assets/private/dat.gui.min.js',
  'utf8',
);

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1797 numeric conversion on a member only', () => {
  it('does not add prototype_pollution 18←17 on juice-shop dat.gui.min.js', async () => {
    const ir = await analyze(datGui, 'dat.gui.min.js', 'javascript');
    const got = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'prototype_pollution');
    expect(got.some((f) => f.sink_line === 18 && f.source_line === 17)).toBe(false);
    expect(got.some((f) => f.sink_line === 75 && f.source_line === 17)).toBe(true);
  });
});