/**
 * cognium-dev#1901 — JS/TS: an HTML encoder (`escapeHtml`, `he.encode`,
 * `validator.escape`) makes a value safe in the text of an element and in a
 * quoted attribute only. In a script, a style, an event handler, an attribute
 * without quotes or at the start of a URL the value still runs, and a value
 * decoded again after encoding is raw.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { initParser, parse } from '../../src/core/parser.js';
import { jsHtmlEncoderUncoveredRows } from '../../src/analysis/js-html-encoder-context.js';

beforeAll(async () => { await initAnalyzer(); await initParser(); });

async function uncovered(code: string): Promise<number[]> {
  const tree = await parse(code, 'javascript');
  return [...jsHtmlEncoderUncoveredRows(tree.rootNode, code)].sort((a, b) => a - b);
}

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

  it.each([
    ['a script of type module', 'res.send(`<script type="module">var x = ${escapeHtml(m)};</script>`);'],
    ['a script of type text/javascript', "res.send('<script type=\"text/javascript\">var x = ' + escapeHtml(m) + ';</script>');"],
    ['a script without semicolons', 'res.send(`<script>var x = ${escapeHtml(m)}</script>`)'],
    ['a script, the markup over rows of a + chain', "res.send('<script>'\n    + 'var x = '\n    + escapeHtml(m)\n    + '</script>')"],
    ['decoded in the arguments of the same call', 'res.send(`<p>${he.decode(`${he.encode(m)}`)}</p>`);'],
  ])('is reported: %s', async (_label, send) => {
    expect(await xss(page(send))).toBeGreaterThan(0);
  });

  it.each([
    ['a string continued over a row above', "const t = 'a\\\nb';\n  res.write('<p>ok</p>');\n  res.end(`<script>var x = ${escapeHtml(m)};</script>`);"],
    ['a template continued over a row above', "const t = `a\\\nb`;\n  res.write('<p>ok</p>');\n  res.end(`<script>var x = ${escapeHtml(m)};</script>`);"],
    ['a block comment above', '/* a\n b\n c */\n  res.send(`<script>var x = ${escapeHtml(m)};</script>`);'],
    ['a regex literal above', 'const z = /a\\/b[/]c/.test(m);\n  res.send(`<script>var x = ${escapeHtml(m)};</script>`);'],
  ])('is reported on its row after %s', async (_label, send) => {
    expect(await xss(page(send))).toBeGreaterThan(0);
  });

  it('is reported in a file with CRLF row ends', async () => {
    expect(await xss(page('res.send(`<script>var x = ${escapeHtml(m)};</script>`);').replaceAll('\n', '\r\n'))).toBeGreaterThan(0);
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
    // markup of other statements, without semicolons
    ['a const with an open script above, no semicolons', "const a = '<script>'\n  res.send('<p>' + escapeHtml(m) + '</p>')"],
    ['a const with an open tag above, no semicolons', "const open = '<div class='\n  res.send('<p>' + escapeHtml(m) + '</p>')"],
    ['a template const above, no semicolons', "const head = `<script>`\n  res.send('<p>' + escapeHtml(m) + '</p>')"],
    ['a statement between, no semicolons', "const a = '<script>'\n  console.log(a)\n  res.send('<p>' + escapeHtml(m) + '</p>')"],
    ['a case label', "switch (m) {\n    case '<script>':\n      res.send('<p>' + escapeHtml(m) + '</p>');\n      break;\n  }"],
    // element names
    ['a custom element whose name starts with style', 'res.send(`<styled-box>${escapeHtml(m)}</styled-box>`);'],
    ['a custom element whose name starts with script', 'res.send(`<scripted-view>${escapeHtml(m)}</scripted-view>`);'],
    ['a style closed before it', 'res.send(`<style>a > b { c: d }</style><p>${escapeHtml(m)}</p>`);'],
    // data blocks
    ['a JSON data block', 'res.send(`<script type="application/json" id="d">${escapeHtml(JSON.stringify({ m }))}</script>`);'],
    ['a JSON-LD block', 'res.send(`<script type="application/ld+json">${escapeHtml(m)}</script>`);'],
    ['a template block', 'res.send(`<script type="text/template"><p>${escapeHtml(m)}</p></script>`);'],
    ['a template block, type without quotes', 'res.send(`<script type=text/template><p>${escapeHtml(m)}</p></script>`);'],
    // only the decoders by name
    ['passed to a function whose name starts with decode', "decodeAndRender(res, '<p>' + escapeHtml(m) + '</p>');"],
    ['a fixed text encoded in a script on the same row', "res.send(`<script>var x = ${escapeHtml('fixed')};</script><p>${escapeHtml(m)}</p>`);"],
  ])('%s', async (_label, send) => {
    expect(await xss(page(send))).toBe(0);
  });
});

describe('jsHtmlEncoderUncoveredRows', () => {
  it('reads the markup of the template around the call', async () => {
    expect(await uncovered('a(`<p>${escapeHtml(x)}</p>`);\nb(`<script>${escapeHtml(x)}</script>`);')).toEqual([2]);
  });
  it('reads string literals added before the call', async () => {
    expect(await uncovered("a('<p>' + escapeHtml(x));\nb('<style>' + escapeHtml(x));")).toEqual([2]);
  });
  it('reads a template inside a substitution as the same markup', async () => {
    expect(await uncovered('a(`<script>${`var x = ${escapeHtml(x)}`}</script>`);')).toEqual([1]);
  });
  it('does not read text in comments, regex literals or earlier statements', async () => {
    expect(await uncovered("// <script>\nconst r = /<script>/;\nconst s = '<script>'\na(`<p>${escapeHtml(x)}</p>`)")).toEqual([]);
  });
  it('finds a decoder around the call by its name only', async () => {
    expect(await uncovered('a(unescape(escapeHtml(x)));\nb(decodeAndRender(escapeHtml(x)));')).toEqual([1]);
  });
  it('skips a file without an encoder', async () => {
    expect(await uncovered('a(`<script>${x}</script>`);')).toEqual([]);
  });
  it('reads a long chain once', async () => {
    const rows = Array.from({ length: 6000 }, (_, i) => `  + '<p class="r${i}">' + escapeHtml(x) + '</p>'`);
    const code = `a('<div>'\n${rows.join('\n')}\n  + '<script>' + escapeHtml(x));`;
    const started = Date.now();
    expect(await uncovered(code)).toEqual([6002]);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
