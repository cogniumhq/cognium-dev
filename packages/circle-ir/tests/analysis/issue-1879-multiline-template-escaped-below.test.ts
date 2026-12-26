/**
 * cognium-dev#1879 — a multi-line template with guarded `${n}` on the sink line
 * and escaped `${escapeHtml(m)}` on a later line must not report xss on `n`.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const HEAD = `const express = require('express');
const escapeHtml = (s) => s;
const app = express();
`;

const handler = (body: string): string => `${HEAD}app.get('/x', (req, res) => {
  const n = req.query.n;
  const m = req.query.m;
${body}
});
`;

type Result = Awaited<ReturnType<typeof analyze>>;
const flowsOf = (r: Result, type: string) => (r.taint.flows ?? []).filter(f => f.sink_type === type);

describe('cognium-dev #1879 escaped m below guarded n in multi-line template', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('stays clean when m is escaped on the later template line', async () => {
    const body = `  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  res.send(\`<p>\${n}</p>
<span>\${escapeHtml(m)}</span>\`);`;
    const r = await analyze(handler(body), 'h.js', 'javascript');
    expect(flowsOf(r, 'xss')).toHaveLength(0);
  });
});