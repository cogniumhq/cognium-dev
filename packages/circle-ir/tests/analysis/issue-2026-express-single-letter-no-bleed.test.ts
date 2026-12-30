/**
 * cognium-dev#2026 — Express request aliases (`q`, `rq`, …) are handler-scoped:
 * member reads inside the handler sink; unrelated locals and bare `.id` do not.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

async function commandInjectionLines(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
}

describe('issue #2026 express handler alias scoping', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('detects injection on a later route that reuses the same one-letter alias', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/a', (q, r) => { r.sendStatus(200); });
app.get('/b', (q, r) => { const d = q.query.dir; exec('ls ' + d); });
`;
    expect(await commandInjectionLines(code)).toEqual([5]);
  });

  it('detects destructuring from q.body inside the handler', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.post('/b', (q, r) => { const { dir } = q.body; exec('ls ' + dir); });
`;
    expect(await commandInjectionLines(code)).toEqual([4]);
  });

  it('detects q.params.id into a sink inside the handler', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/u', (q, r) => { const id = q.params.id; exec('ls ' + id); });
`;
    expect(await commandInjectionLines(code)).toEqual([4]);
  });

  it('detects reassignment from q.query inside the handler', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/x', (q, r) => { let d; d = q.query.dir; exec('ls ' + d); });
`;
    expect(await commandInjectionLines(code)).toEqual([4]);
  });

  it('does not flag q.id like req.id', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (q, r) => { exec('ls ' + q.id); });
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });

  it('does not treat an unrelated local c as the handler alias (c, r)', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (c, r) => { exec('ls /tmp'); });
function f() {
  const c = { path: '/tmp' };
  exec('ls ' + c.path);
}
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });

  it('does not bleed rq into an unrelated local cfg', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (rq, r) => { exec('ls /tmp'); });
const cfg = { path: '/tmp' };
exec('ls ' + cfg.path);
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });

  it('does not treat nested function parameter c as the route alias', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/', (c, r) => { exec('ls /tmp'); });
function f(c) { exec('ls ' + c.path); }
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });
});