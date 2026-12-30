/**
 * cognium-dev#2026 (slice S2/S3) — single-letter Express request aliases are
 * scoped to the handler, not file-wide.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handlerQId = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (q, r) => {
  exec('ls ' + q.id);
});
`;

const noBleedC = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (c, r) => {
  exec('ls /tmp');
});
function f() {
  const c = { path: '/tmp' };
  exec('ls ' + c.path);
}
`;

async function commandInjectionLines(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
}

describe('issue #2026 express single-letter handler aliases', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('flags command_injection for q.id in a handler', async () => {
    expect(await commandInjectionLines(handlerQId)).toEqual([5]);
  });

  it('does not treat an unrelated local c as the handler alias', async () => {
    expect(await commandInjectionLines(noBleedC)).toEqual([]);
  });
});