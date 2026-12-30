/**
 * cognium-dev#2022 — Express handlers may name the request object anything;
 * member reads on that name must seed taint like `req.query`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const vulnerable = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/ls', (q, r) => {
  exec('ls ' + q.query.dir);
  r.send('ok');
});
function handler(q, r) {
  exec('ls ' + q.query.dir);
}
app.get('/ls2', handler);
`;

const safe = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/ls', (q, r) => {
  exec('ls /tmp');
  r.send('ok');
});
`;

async function commandInjectionLines(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
}

describe('issue #2022 express handler request param names', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('flags command_injection for non-req handler parameters', async () => {
    expect(await commandInjectionLines(vulnerable)).toEqual([5, 9]);
  });

  it('leaves a literal exec argument clean', async () => {
    expect(await commandInjectionLines(safe)).toEqual([]);
  });
});