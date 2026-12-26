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
    ['in a style attribute', '<span style="${escapeHtml(m)}">x</span>'],
    ['in an attribute without quotes', '<a href=${escapeHtml(m)}>x</a>'],
    ['at the start of a link', '<a href="${escapeHtml(m)}">x</a>'],
    ['at the start of a link, single quotes', "<a href='${escapeHtml(m)}'>x</a>"],
    ['as the source of a frame', '<iframe src="${escapeHtml(m)}"></iframe>'],
    ['in a javascript: link', '<a href="javascript:go(${escapeHtml(m)})">x</a>'],
    ['in a refresh', '<meta http-equiv="refresh" content="0;url=${escapeHtml(m)}">'],
    ['as the target of a form', '<form action="${escapeHtml(m)}"></form>'],
    ['put back with split and join', '<span>${escapeHtml(m).split("&lt;").join("<")}</span>'],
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
    ['a later assignment', 'let escapeHtml = require("escape-html");\nescapeHtml = (x) => x;', 'escapeHtml(m)'],
    ['a replaced member', 'const validator = require("validator");\nvalidator.escape = (x) => x;', 'validator.escape(m)'],
    ['another function under its name', 'const { identity: escapeHtml } = require("lodash");', 'escapeHtml(m)'],
  ])('still reported: the file defines the encoder as %s', async (_name, definition, value) => {
    const head = `const express = require('express');\nconst app = express();\n${definition}\n`;
    expect(await count(`  res.send(\`<p>\${n}</p>\n<span>\${${value}}</span>\`);`, 'xss', head)).toBeGreaterThan(0);
  });

  it.each([
    ['a script opened from a local', "  const open = '<script>';\n  res.send(`<p>${n}</p>\n${open}${escapeHtml(m)}</script>`);"],
    ['a script opened in a value made from n', "  const top = '<p>' + n + '</p><script>';\n  res.send(`${top}\n${escapeHtml(m)}</script>`);"],
    ['a script opened in a local over two lines', "  const open = '<p>' +\n    '<script>';\n  res.send(`${n}${open}\n${escapeHtml(m)}</script>`);"],
    ['a script opened by an earlier write', "  res.write('<script>');\n  res.send(`<p>${n}</p>\n${escapeHtml(m)}</script>`);"],
    ['a script opened by a write on the same line', "  res.write('<script>'); res.end(`<p>${n}</p>\n${escapeHtml(m)}</script>`);"],
    ['an attribute opened by an earlier write', "  res.write('<a href=\"');\n  res.end(`${escapeHtml(m)}\">${n}</a>\n${escapeHtml(m)}`);"],
    ['a script written in two pieces', "  res.send('<p>' + n + '</p><scr' + 'ipt>' +\n    escapeHtml(m) + '</script>');"],
    ['a script joined with concat', "  res.send(('<p>' + n).concat('<scr', 'ipt>') +\n    escapeHtml(m));"],
    ['a local joined with concat', "  const top = '<p>'.concat('<scr', 'ipt>');\n  res.send(`${n}${top}\n${escapeHtml(m)}</script>`);"],
    ['the checked value as the name of a tag', '  res.send(`<${n}>\n${escapeHtml(m)}</${n}>`);'],
    ['the checked value as the name of an attribute', '  res.send(`<a ${n}=\n"${escapeHtml(m)}">x</a>`);'],
    ['the name of an attribute, concatenated', '  res.send("<a " + n + "=\\"" +\n    escapeHtml(m) + "\\">x</a>");'],
    ['text that is not known', '  res.send(`<p>${n}</p>${layout.top}\n${escapeHtml(m)}`);'],
  ])('still reported: %s', async (_name, body) => {
    expect(await count(body, 'xss')).toBeGreaterThan(0);
  });

  it('no xss: with a local that holds plain text', async () => {
    expect(await count("  const title = 'Results';\n  res.send(`<h1>${title}</h1><p>${n}</p>\n<span>${escapeHtml(m)}</span>`);", 'xss')).toBe(0);
  });

  it.each([
    ['an attribute with quotes', '<a title="${escapeHtml(m)}">x</a>'],
    ['the query of a link', '<a href="/find?q=${escapeHtml(m)}">x</a>'],
    ['two encoded values', '<b>${escapeHtml(m)}</b><i>${he.encode(m)}</i>'],
  ])('no xss: an encoded value in %s', async (_name, line) => {
    expect(await count(`  res.send(\`<p>\${n}</p>\n${line}\`);`, 'xss')).toBe(0);
  });

  it.each([
    ["import escapeHtml from 'escape-html';"],
    ["import { escapeHtml } from './html.js';"],
    ["const { escapeHtml } = require('./html');"],
  ])('no xss: %s', async (load) => {
    const head = `${load}\nimport express from 'express';\nconst app = express();\n`;
    expect(await count('  res.send(`<p>${n}</p>\n<span>${escapeHtml(m)}</span>`);', 'xss', head)).toBe(0);
  });
});
