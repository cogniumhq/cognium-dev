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

const handler = (body: string, head = HEAD): string => `${head}app.get('/x', (req, res) => {
  const n = req.query.n;
  const m = req.query.m;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
${body}
});
`;

async function count(body: string, type: string, head = HEAD): Promise<number> {
  const r = await analyze(handler(body, head), 'h.js', 'javascript');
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

  // `main` reports all of these; the encoder does not make the value safe.
  it.each([
    ['decoded again', '<span>${decodeURIComponent(escapeHtml(m))}</span>'],
    ['unescaped again', '<span>${unescape(escapeHtml(m))}</span>'],
    ['decoded by the same library', '<span>${he.decode(he.encode(m))}</span>'],
    ['an entity put back', '<span>${escapeHtml(m).replace(/&lt;/g, "<")}</span>'],
    ['given to another function', '<span>${render(escapeHtml(m))}</span>'],
    ['in a script', '<script>var x = ${escapeHtml(m)};</script>'],
    ['in a style', '<style>${escapeHtml(m)}</style>'],
    ['in an attribute without quotes', '<a href=${escapeHtml(m)}>x</a>'],
    ['in an event handler', '<span onclick="go(${escapeHtml(m)})">x</span>'],
  ])('still reported: %s', async (_name, line) => {
    expect(await count(`  res.send(\`<p>\${n}</p>\n${line}\`);`, 'xss')).toBeGreaterThan(0);
  });

  it.each([
    ['an arrow function', 'const escapeHtml = (x) => x;', 'escapeHtml(m)'],
    ['a function', 'function escapeHtml(s) { return s.trim(); }', 'escapeHtml(m)'],
    ['sanitizeHtml', 'const sanitizeHtml = (h) => h;', 'sanitizeHtml(m)'],
    ['an object called he', 'const he = { encode: (x) => x };', 'he.encode(m)'],
    ['an object called validator', 'const validator = { escape: (x) => x };', 'validator.escape(m)'],
  ])('still reported: the file defines the encoder as %s', async (_name, definition, value) => {
    const head = `const express = require('express');\nconst app = express();\n${definition}\n`;
    expect(await count(`  res.send(\`<p>\${n}</p>\n<span>\${${value}}</span>\`);`, 'xss', head)).toBeGreaterThan(0);
  });

  it('no xss: an encoded value in an attribute with quotes', async () => {
    expect(await count('  res.send(`<p>${n}</p>\n<a title="${escapeHtml(m)}">x</a>`);', 'xss')).toBe(0);
  });
});
