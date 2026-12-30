/**
 * cognium-dev#2026 (slice S1) — four-argument Express error handlers use the
 * second parameter as the request object even when the error is not named err.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const nonErrNamesFp = `const express = require('express');
const app = express();
app.use((e, req, res, next) => {
  res.status(500).send(e.message);
});
app.use((e, req, res, next) => {
  console.error(e.stack);
  res.sendStatus(500);
});
`;

const nonErrNamesFn = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use((e, q, r, next) => {
  exec('ls ' + q.query.dir);
  r.sendStatus(500);
});
`;

const errStillWorks = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use((err, q, r, next) => {
  exec('ls ' + q.query.dir);
  r.sendStatus(500);
});
`;

async function flowSinkTypes(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return (r.taint.flows ?? []).map((f) => f.sink_type).sort();
}

describe('issue #2026 express error handler parameter names (S1)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('does not treat a non-err first parameter as the request in a four-arg handler', async () => {
    expect(await flowSinkTypes(nonErrNamesFp)).toEqual([]);
  });

  it('taints the second parameter when the error has another name', async () => {
    expect(await flowSinkTypes(nonErrNamesFn)).toContain('command_injection');
  });

  it('still taints a custom-named request when the error is named err', async () => {
    expect(await flowSinkTypes(errStillWorks)).toContain('command_injection');
  });
});