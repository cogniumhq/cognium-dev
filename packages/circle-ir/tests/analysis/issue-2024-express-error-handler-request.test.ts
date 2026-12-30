/**
 * cognium-dev#2024 — Express error middleware `(err, req, res, next)` must not
 * treat `err` as the request object (regression after #2022 / #2023).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const errorHandlerFp = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).send(err.message);
});
app.use((err, req, res, next) => {
  exec('logger ' + err.code);
  next();
});
`;

const errorHandlerCustomReq = `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use((err, q, r, next) => {
  exec('ls ' + q.query.dir);
  r.send('ok');
});
`;

async function flowSinkTypes(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return (r.taint.flows ?? []).map((f) => f.sink_type).sort();
}

describe('issue #2024 express error handler request param', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('does not taint err in a four-argument error handler', async () => {
    expect(await flowSinkTypes(errorHandlerFp)).toEqual([]);
  });

  it('still taints a custom-named request in a four-argument error handler', async () => {
    expect(await flowSinkTypes(errorHandlerCustomReq)).toContain('command_injection');
  });
});