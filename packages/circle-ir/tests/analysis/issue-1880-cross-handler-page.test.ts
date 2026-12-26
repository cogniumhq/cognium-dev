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