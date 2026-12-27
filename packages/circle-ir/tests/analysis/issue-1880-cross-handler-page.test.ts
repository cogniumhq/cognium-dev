/**
 * cognium-dev#1880 — request-filled names in another Express handler must not
 * poison guard unchecked sets in this handler when the name is rebound locally.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const CODE = `const express = require('express');
const app = express();
let page;
function currentPage(session) { return Promise.resolve('<safe>'); }
app.get('/a', (req, res) => {
  page = req.query.page;
});
app.get('/b', async (req, res) => {
  const n = req.query.n;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  const page = await currentPage(req.session);
  res.send('<p>' + n + '</p><p>' + page + '</p>');
});
`;

type Result = Awaited<ReturnType<typeof analyze>>;
const flowsOf = (r: Result, type: string) => (r.taint.flows ?? []).filter(f => f.sink_type === type);

describe('cognium-dev #1880 cross-handler page guard scope', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('handler /b stays clean when page is rebound from currentPage, not the request', async () => {
    const r = await analyze(CODE, 'app.js', 'javascript');
    expect(flowsOf(r, 'xss')).toHaveLength(0);
  });
});

const WRAP_HEAD = `const express = require('express');
const app = express();
function wrap(x) { return '[' + x + ']'; }
`;

describe('cognium-dev #1880 same-handler derived request values stay unchecked beside a reject guard', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const sameHandler = (extra: string) => `${WRAP_HEAD}app.get('/x', (req, res) => {
  const n = req.query.n;
  const raw = req.query.raw;
${extra}
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  res.send('<p>' + n + '</p><p>' + w + '</p>');
});
`;

  it('wrap(raw) beside the guard is still a tainted sink', async () => {
    const r = await analyze(sameHandler('  const w = wrap(raw);'), 'app.js', 'javascript');
    expect(flowsOf(r, 'xss').length).toBeGreaterThan(0);
  });

  it('raw.trim() beside the guard is still a tainted sink', async () => {
    const r = await analyze(sameHandler('  const w = raw.trim();'), 'app.js', 'javascript');
    expect(flowsOf(r, 'xss').length).toBeGreaterThan(0);
  });

  it('command_injection flow survives wrap(raw)', async () => {
    const code = `${WRAP_HEAD}const { exec } = require('child_process');
app.get('/x', (req, res) => {
  const n = req.query.n;
  const raw = req.query.raw;
  const w = wrap(raw);
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  exec('ls ' + w);
});
`;
    const r = await analyze(code, 'app.js', 'javascript');
    expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
  });

  it('sql_injection flow survives wrap(raw)', async () => {
    const code = `${WRAP_HEAD}const db = require('./db');
app.get('/x', (req, res) => {
  const n = req.query.n;
  const raw = req.query.raw;
  const w = wrap(raw);
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  db.query("SELECT * FROM t WHERE x = '" + w + "'");
});
`;
    const r = await analyze(code, 'app.js', 'javascript');
    expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
  });
});

const TWO_HANDLER_REUSE = `${WRAP_HEAD}app.get('/b', (req, res) => {
  const n = req.query.n;
  const raw = req.query.raw;
  const w = wrap(raw);
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  res.send('<p>' + n + '</p><p>' + w + '</p>');
});
app.get('/a', (req, res) => {
  const raw = req.query.raw;
  const w = wrap(raw);
  res.send(w);
});
`;

describe('cognium-dev #1880 guarded handler keeps xss when a later handler reuses the same names', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports xss in both /b and /a when /b is declared first', async () => {
    const r = await analyze(TWO_HANDLER_REUSE, 'app.js', 'javascript');
    expect(flowsOf(r, 'xss')).toHaveLength(2);
  });
});