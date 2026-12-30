/**
 * cognium-dev#2031 — a named expression-bodied handler passed to app.get must
 * still treat its first parameter as the Express request.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const vulnerable = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) => exec('ls ' + q.query.dir);
app.get('/', h);
`;

async function commandInjectionLines(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
}

describe('issue #2031 named expression-bodied Express handler', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports command_injection for q.query.dir inside const h = (q, r) => …', async () => {
    expect(await commandInjectionLines(vulnerable)).toEqual([4]);
  });
});