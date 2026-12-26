/**
 * cognium-dev#1797: `parseFloat(n.__input.value)` on a minified dat.gui-style
 * controller must not unblock a separate `n` prototype_pollution flow when the
 * conversion only touches a member (juice-shop dat.gui). Regression for #1792
 * beside-raw reporting lives in `issue-1792-numeric-conversion-beside-raw.test.ts`.
 *
 * Fixture: complete in-repo dat.gui.min.js excerpt (Apache-2.0; no corpus path).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const datGuiSnippet = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), '../fixtures/issue-1797/datgui-juice-shop-snippet.js'),
  'utf8',
);

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1797 numeric conversion on a member only', () => {
  it('does not add prototype_pollution on the line after the combined decl', async () => {
    const combinedLine =
      datGuiSnippet.split('\n').findIndex(
        (line) => line.includes('parseFloat(n.__input.value)') && line.includes('var n=this'),
      ) + 1;
    expect(combinedLine).toBeGreaterThan(0);

    const ir = await analyze(datGuiSnippet, 'datgui-juice-shop-snippet.js', 'javascript');
    const got = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'prototype_pollution');
    expect(got.some((f) => f.sink_line === combinedLine + 1 && f.source_line === combinedLine)).toBe(
      false,
    );
    expect(
      got.some((f) => f.source_line === combinedLine && f.sink_line !== combinedLine + 1),
    ).toBe(true);
  });

  it('still sanitizes a bare param converted with Number()', async () => {
    const code = `const express = require('express');
const app = express();
app.get('/x', (req, res) => {
  const id = Number(req.params.id);
  const v = id;
  Object.assign({}, req.query.src);
});
`;
    const ir = await analyze(code, 'r.js', 'javascript');
    const got = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'prototype_pollution');
    expect(got.some((f) => f.source_type === 'http_path' || f.source_type === 'interprocedural_param')).toBe(
      false,
    );
  });
});