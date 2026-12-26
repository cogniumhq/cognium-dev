/**
 * cognium-dev#1879 — a multi-line template with a checked `${n}` on the sink line
 * and an escaped `${escapeHtml(m)}` on a later line must not report xss on `n`.
 * HTML escaping cleans HTML output only: a query or a command keeps its finding.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const HEAD = `const express = require('express');
const escapeHtml = require('escape-html');
const he = require('he');
const validator = require('validator');
const { exec } = require('child_process');
const db = require('./db');
const app = express();
`;

const handler = (body: string): string => `${HEAD}app.get('/x', (req, res) => {
  const n = req.query.n;
  const m = req.query.m;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
${body}
});
`;

async function count(body: string, type: string): Promise<number> {
  const r = await analyze(handler(body), 'h.js', 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === type).length;
}

describe('cognium-dev #1879 escaped m below a checked n', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it.each([
    ['escapeHtml', 'escapeHtml(m)'],
    ['he.encode', 'he.encode(m)'],
    ['validator.escape', 'validator.escape(m)'],
  ])('no xss: %s', async (_name, value) => {
    expect(await count(`  res.send(\`<p>\${n}</p>\n<span>\${${value}}</span>\`);`, 'xss')).toBe(0);
  });

  it.each([
    ['raw m', '  res.send(`<p>${n}</p>\n<span>${m}</span>`);', 'xss'],
    ['m escaped and raw', '  res.send(`<p>${n}</p>\n<span>${escapeHtml(m)}${m}</span>`);', 'xss'],
    ['raw m on a third line', '  res.send(`<p>${n}</p>\n<span>${escapeHtml(m)}</span>\n<b>${m}</b>`);', 'xss'],
    ['a function that only looks like an encoder', '  res.send(`<p>${n}</p>\n<span>${notEscapeHtml(m)}</span>`);', 'xss'],
    ['a query, in a template', '  db.query(`SELECT * FROM t ORDER BY ${n}\n    LIMIT ${escapeHtml(m)}`);', 'sql_injection'],
    ['a query, concatenated', '  db.query("SELECT * FROM t WHERE a = " + n +\n    " AND b = " + escapeHtml(m));', 'sql_injection'],
    ['a command', '  exec(`ls ${n}\n    ${escapeHtml(m)}`);', 'command_injection'],
  ])('still reported: %s', async (_name, body, type) => {
    expect(await count(body, type)).toBeGreaterThan(0);
  });
});
