/**
 * cognium-dev#1901 — JS/TS: an HTML encoder (`escapeHtml`, `he.encode`,
 * `validator.escape`) makes a value safe in the text of an element and in a
 * quoted attribute only. In a script, a style, an event handler, an attribute
 * without quotes or at the start of a URL the value still runs, and a value
 * decoded again after encoding is raw.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jsHtmlEncoderUncoveredRows } from '../../src/analysis/js-html-encoder-context.js';

beforeAll(async () => { await initAnalyzer(); });

const page = (send: string): string => `const express = require('express');
const escapeHtml = require('escape-html');
const he = require('he');
const validator = require('validator');
const app = express();
app.get('/x', (req, res) => {
  const m = req.query.m;
  ${send}
});
`;

async function xss(code: string, file = 'app.js'): Promise<number> {
  const r = await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss' && !f.sanitized).length;
}

describe('#1901 an HTML encoder where encoding is not enough', () => {
  it.each([
    ['the issue example, a script on the next row', 'res.send(`<p>a</p>\n<script>var x = ${escapeHtml(m)};</script>`);'],
    ['a script on one row', 'res.send(`<script>var x = ${escapeHtml(m)};</script>`);'],
    ['a script, added with +', "res.send('<script>var x = ' + escapeHtml(m) + ';</script>');"],
    ['an attribute without quotes', 'res.send(`<a href=${escapeHtml(m)}>x</a>`);'],
    ['a style element', 'res.send(`<style>${escapeHtml(m)}</style>`);'],
    ['an event handler', 'res.send(`<span onclick="go(${escapeHtml(m)})">x</span>`);'],
    ['an event handler without quotes', 'res.send(`<img src=x onerror=${escapeHtml(m)}>`);'],
    ['a style attribute', 'res.send(`<div style="color: ${escapeHtml(m)}">x</div>`);'],
    ['the start of a URL', 'res.send(`<a href="${escapeHtml(m)}">x</a>`);'],
    ['decoded again', 'res.send(`<p>${decodeURIComponent(escapeHtml(m))}</p>`);'],
    ['encoded and decoded by he', 'res.send(`<p>${he.decode(he.encode(m))}</p>`);'],
    ['he.encode in a script', 'res.send(`<script>var x = ${he.encode(m)};</script>`);'],
    ['validator.escape in an attribute without quotes', "res.send('<input value=' + validator.escape(m) + '>');"],
  ])('is reported: %s', async (_label, send) => {
    expect(await xss(page(send))).toBeGreaterThan(0);
  });

  it('is reported in TypeScript', async () => {
    expect(await xss(page('res.send(`<script>var x = ${escapeHtml(m as string)};</script>`);'), 'app.ts')).toBeGreaterThan(0);
  });
});

describe('#1901 an HTML encoder where it is enough stays quiet', () => {
  it.each([
    ['element text', 'res.send(`<p>${escapeHtml(m)}</p>`);'],
    ['element text, added with +', "res.send('<p>' + escapeHtml(m) + '</p>');"],
    ['a quoted attribute', 'res.send(`<a title="${escapeHtml(m)}">x</a>`);'],
    ['an attribute in single quotes', "res.send(`<a title='${escapeHtml(m)}'>x</a>`);"],
    ['he.encode in text', 'res.send(`<p>${he.encode(m)}</p>`);'],
    ['a closed script before it', 'res.send(`<script>init()</script><p>${escapeHtml(m)}</p>`);'],
    ['a script after it', 'res.send(`<div>${escapeHtml(m)}</div><script src="/a.js"></script>`);'],
    ['a URL after its start', 'res.send(`<a href="/search?q=${escapeHtml(m)}">x</a>`);'],
    ['an encoded local in text', 'const e = escapeHtml(m);\n  res.send(`<p>${e}</p>`);'],
  ])('%s', async (_label, send) => {
    expect(await xss(page(send))).toBe(0);
  });
});

describe('jsHtmlEncoderUncoveredRows', () => {
  it('reads the markup of the template around the call', () => {
    expect([...jsHtmlEncoderUncoveredRows('a(`<p>${escapeHtml(x)}</p>`);\nb(`<script>${escapeHtml(x)}</script>`);')]).toEqual([2]);
  });
  it('reads string literals added before the call', () => {
    expect([...jsHtmlEncoderUncoveredRows("a('<p>' + escapeHtml(x));\nb('<style>' + escapeHtml(x));")]).toEqual([2]);
  });
  it('does not read text in comments, regex literals or earlier statements', () => {
    expect([...jsHtmlEncoderUncoveredRows("// <script>\nconst r = /<script>/;\nconst s = '<script>';\na(`<p>${escapeHtml(x)}</p>`);")]).toEqual([]);
  });
  it('finds a decoder around the call', () => {
    expect([...jsHtmlEncoderUncoveredRows('a(unescape(escapeHtml(x)));')]).toEqual([1]);
  });
});
