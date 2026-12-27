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
import { jsHtmlEncoderUncovered, jsEncoderLeavesRaw } from '../../src/analysis/js-html-encoder-context.js';

beforeAll(async () => { await initAnalyzer(); await initParser(); });

async function uncovered(code: string): Promise<number[]> {
  const tree = await parse(code, 'javascript');
  return [...new Set(jsHtmlEncoderUncovered(tree.rootNode, code).map(u => u.row))].sort((a, b) => a - b);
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

describe('#1901 the answer is per call, not per row', () => {
  // Each quiet case has a raw twin: the request value moved into the call that is not clean.
  it.each([
    ['a link from the database, the request value in text',
      'const item = db.get(1);\n  res.send(`<a href="${escapeHtml(item.url)}">${escapeHtml(m)}</a>`);',
      'const item = db.get(1);\n  res.send(`<a href="${escapeHtml(m)}">${escapeHtml(item.name)}</a>`);'],
    ['a constant form action, the request value in a quoted value',
      'res.send(`<form action="${escapeHtml(ACTION)}"><input name="q" value="${escapeHtml(m)}"></form>`);',
      'res.send(`<form action="${escapeHtml(m)}"><input name="q" value="${escapeHtml(n)}"></form>`);'],
    ['a constant link on one row, the request value in text on the next',
      'res.send(`<a href="${escapeHtml(HOME)}">home</a>\n<p>${escapeHtml(m)}</p>`);',
      'res.send(`<a href="${escapeHtml(HOME)}">home</a>\n<script>var x = ${escapeHtml(m)};</script>`);'],
    ['links of a fixed list beside the request value in text',
      'const links = [{ url: "/a", name: "a" }];\n  res.send(`<p>${escapeHtml(m)}</p>` + links.map(l => `<a href="${escapeHtml(l.url)}">${escapeHtml(l.name)}</a>`).join(""));',
      'const links = [{ url: "/a", name: "a" }];\n  res.send(`<p>${escapeHtml(n)}</p>` + links.map(l => `<a href="${escapeHtml(m)}">${escapeHtml(l.name)}</a>`).join(""));'],
    ['a constant link, a request read in text',
      'res.send(`<a href="${escapeHtml(HOME)}">${escapeHtml(req.query.q)}</a>`);',
      'res.send(`<a href="${escapeHtml(req.query.q)}">${escapeHtml(HOME)}</a>`);'],
    ['a config value in a script, the request value in text',
      'res.send(`<script>var v = ${escapeHtml(config.version)};</script><p>${escapeHtml(m)}</p>`);',
      'res.send(`<script>var v = ${escapeHtml(m)};</script><p>${escapeHtml(config.version)}</p>`);'],
  ])('%s', async (_label, quiet, raw) => {
    expect(await xss(page(quiet))).toBe(0);
    expect(await xss(page(raw))).toBeGreaterThan(0);
  });

  it('reports a value encoded in text and in a script of the same template', async () => {
    expect(await xss(page('res.send(`<p>${escapeHtml(m)}</p><script>var a = ${escapeHtml(m)};</script>`);'))).toBeGreaterThan(0);
  });

  it('reports a local made of the request value on an earlier row', async () => {
    expect(await xss(page('const v = m.trim();\n  res.send(`<p>${escapeHtml(n)}</p><script>var a = ${escapeHtml(v)};</script>`);'))).toBeGreaterThan(0);
  });

  it('reports a value in one arm of a choice in a script', async () => {
    expect(await xss(page('res.send(`<script>var x = ${n ? escapeHtml(m) : 0};</script>`);'))).toBeGreaterThan(0);
    expect(await xss(page('res.send(`<p>${n ? escapeHtml(m) : ""}</p>`);'))).toBe(0);
  });

  it('reports a value in srcdoc', async () => {
    expect(await xss(page('res.send(`<iframe srcdoc="${escapeHtml(m)}"></iframe>`);'))).toBeGreaterThan(0);
  });

  const dom = (assign: string): string => `const escapeHtml = require('escape-html');
function show() {
  const m = location.hash;
  ${assign}
}
`;
  it('reads innerHTML the same way', async () => {
    expect(await xss(dom('document.body.innerHTML = `<a href="${escapeHtml(HOME)}">${escapeHtml(m)}</a>`;'))).toBe(0);
    expect(await xss(dom('document.body.innerHTML = `<a onclick="go(${escapeHtml(m)})">home</a>`;'))).toBeGreaterThan(0);
  });
});

describe('#1901 at the start of a URL only a value the encoded text starts with counts', () => {
  it.each([
    ['a path in front, inside the encoder', "res.send(`<a href=\"${escapeHtml('/user/' + m)}\">x</a>`);", "res.send(`<a href=\"${escapeHtml(m + '/p')}\">x</a>`);"],
    ['an origin in a template inside the encoder', 'res.send(`<a href="${escapeHtml(`https://example.com/u/${m}`)}">x</a>`);', 'res.send(`<a href="${escapeHtml(`${m}/p`)}">x</a>`);'],
    ['a query of an encoded value inside the encoder', "res.send(`<a href=\"${escapeHtml('/s?q=' + encodeURIComponent(m))}\">x</a>`);", 'res.send(`<a href="${escapeHtml(String(m))}">x</a>`);'],
    ['a fixed host in a + chain', "res.send('<img src=\"' + escapeHtml('https://cdn.example.com/' + m + '.png') + '\">');", "res.send('<img src=\"' + escapeHtml(' ' + m) + '\">');"],
    ['a local with a path in front', "const url = '/user/' + m;\n  res.send(`<a href=\"${escapeHtml(url)}\">x</a>`);", 'const v = m.trim();\n  res.send(`<a href="${escapeHtml(v)}">x</a>`);'],
    ['a local template with a path in front', 'const src = `/img/${m}.png`;\n  res.send(`<img src="${escapeHtml(src)}">`);', "let u = '/home';\n  if (n) u = m;\n  res.send(`<a href=\"${escapeHtml(u)}\">x</a>`);"],
    ['the result of a helper', 'res.send(`<a href="${escapeHtml(userUrl(m))}">x</a>`);', "res.send(`<a href=\"${escapeHtml(req.query.next || '/')}\">x</a>`);"],
    ['the path of the request', 'res.send(`<a href="${escapeHtml(req.baseUrl)}/home">x</a>`);', 'res.send(`<a href="${escapeHtml(req.query.u.toLowerCase())}">x</a>`);'],
  ])('%s', async (_label, quiet, raw) => {
    expect(await xss(page(quiet))).toBe(0);
    expect(await xss(page(raw))).toBeGreaterThan(0);
  });
});

describe('#1901 at the start of a URL only a read of the request, in a handler that checks nothing, counts', () => {
  const A = (v: string): string => 'res.send(`<a href="${escapeHtml(' + v + ')}">x</a>`);';
  const other = "\napp.get('/y', (req, res) => {\n  if (!/^\\//.test(req.query.m)) return res.end();\n  res.send('ok');\n});\n";
  it.each([
    ['a regex test, or only an empty test', "if (!/^https?:\\/\\//.test(m)) return res.sendStatus(400);\n  " + A('m'), "if (!m) return res.redirect('/');\n  " + A('m')],
    ['a relative path check, or only a length test', "if (!m.startsWith('/') || m.startsWith('//')) return res.redirect('/');\n  " + A('m'), 'if (m.length > 200) return res.sendStatus(400);\n  ' + A('m')],
    ['a helper check kept in a local, or only typeof', 'const ok = isSafeUrl(m);\n  if (!ok) return res.sendStatus(400);\n  ' + A('m'), "if (typeof m !== 'string') return res.sendStatus(400);\n  " + A('m')],
    ['new URL in a try, or only a comparison with empty', 'try { new URL(m); } catch { return res.sendStatus(400); }\n  ' + A('m'), "if (m === '' || m === undefined) return res.redirect('/');\n  " + A('m')],
    ['the protocol of its URL, or its plain truth in a choice', "const u = new URL(m, 'https://example.com');\n  if (u.protocol !== 'https:') return res.sendStatus(400);\n  " + A('m'), "const t = m ? m : '/';\n  " + A('t')],
    ['a check of another request value, or an auth check', "const n = req.query.n;\n  if (!isSafeUrl(n)) return res.sendStatus(400);\n  " + A('m'), 'if (!req.isAuthenticated()) return res.sendStatus(403);\n  ' + A('m')],
    ['a check after the link, or a test of the method', A('m') + "\n  if (!isSafeUrl(m)) console.log('bad');", "if (req.method !== 'GET') return res.end();\n  " + A('m')],
    ['zod safeParse of the query, or the read unchecked', 'const r = schema.safeParse(req.query);\n  if (!r.success) return res.sendStatus(400);\n  ' + A('r.data.next'), A('req.query.next')],
    ['a joi value, or a name destructured from the query', 'const { error, value } = schema.validate(req.query);\n  if (error) return res.sendStatus(400);\n  ' + A('value.next'), 'const { next } = req.query;\n  ' + A('next')],
    ['a joi error, then the read, or a member of the query held in a local', 'const { error } = schema.validate(req.query);\n  if (error) return res.sendStatus(400);\n  ' + A('req.query.next'), 'const q = req.query;\n  ' + A('q.next')],
    ['a validator function of the query, or the request truth', 'if (!validateQuery(req.query)) return res.sendStatus(400);\n  ' + A('req.query.next'), 'if (!req.query) return res.end();\n  ' + A('req.query.next')],
    ['yup validateSync, or a member of the body in a local', 'const value = schema.validateSync(req.query);\n  ' + A('value.next'), 'const o = req.body;\n  ' + A('o.next')],
    ['express-validator, or a request read with a default', 'const errors = validationResult(req);\n  if (!errors.isEmpty()) return res.sendStatus(400);\n  ' + A('req.query.next'), "const u = req.query.next || '/';\n  " + A('u')],
    ['a switch on the value, or a switch on the method', "switch (m) {\n    case '/a': case '/b': break;\n    default: return res.end();\n  }\n  " + A('m'), "switch (req.method) {\n    case 'GET': break;\n    default: return res.end();\n  }\n  " + A('m')],
    ['a checking statement, or a call with another name', 'validateUrl(m);\n  ' + A('m'), 'logUrl(m);\n  ' + A('m')],
    ['the result of a function, or the read itself', 'const r = load(m);\n  ' + A('r.data'), A('m')],
  ])('%s', async (_label, quiet, raw) => {
    expect(await xss(page(quiet))).toBe(0);
    expect(await xss(page(raw))).toBeGreaterThan(0);
  });

  it('is reported when only another handler checks', async () => {
    expect(await xss(page(A('m')) + other)).toBeGreaterThan(0);
  });
});

describe('#1901 a value of a fixed table is no value of the request', () => {
  it.each([
    ['a lookup in a table in capitals', "const PAGES = { a: '/a', b: '/b' };\n  res.send(`<script>var p = \"${escapeHtml(PAGES[m])}\";</script>`);", 'res.send(`<script>var p = "${escapeHtml(m)}";</script>`);'],
    ['a lookup with a default', "const labels = { a: 'A' };\n  res.send(`<a onclick=\"say(${escapeHtml(labels[m] || 'none')})\">x</a>`);", "const labels = req.body;\n  res.send(`<a onclick=\"say(${escapeHtml(labels[m] || 'none')})\">x</a>`);"],
    ['a lookup with a member of the table as default', "const labels = { none: '-', a: 'A' };\n  const l = labels[m] || labels.none;\n  res.send(`<script>var l = \"${escapeHtml(l)}\";</script>`);", "const labels = { none: '-', a: 'A' };\n  const l = labels[m] || m;\n  res.send(`<script>var l = \"${escapeHtml(l)}\";</script>`);"],
    ['a lookup after `in`', "const links = { home: '/', a: '/a' };\n  const u = m in links ? links[m] : links.home;\n  res.send(`<a onclick=\"go('${escapeHtml(u)}')\">x</a>`);", "const links = { home: '/', a: '/a' };\n  const u = m in links ? links[m] : m;\n  res.send(`<a onclick=\"go('${escapeHtml(u)}')\">x</a>`);"],
    ['a member of a table entry', "const pages = { home: { url: '/' } };\n  const page = pages[m] || pages.home;\n  res.send(`<script>var u = \"${escapeHtml(page.url)}\";</script>`);", "res.send(`<script>var u = \"${escapeHtml(req.body.url)}\";</script>`);"],
    ['a Map lookup', "const ROUTES = new Map([['a', '/a']]);\n  res.send(`<a onclick=\"go(${escapeHtml(ROUTES.get(m))})\">x</a>`);", "res.send(`<a onclick=\"go(${escapeHtml(m || '/')})\">x</a>`);"],
    ['JSON text in a script', 'res.send(`<script>var a = ${escapeHtml(JSON.stringify(m))};</script>`);', 'res.send(`<script>var a = ${escapeHtml(String(m))};</script>`);'],
  ])('%s', async (_label, quiet, raw) => {
    expect(await xss(page(quiet))).toBe(0);
    expect(await xss(page(raw))).toBeGreaterThan(0);
  });
});

describe('#1901 a call on the request object is no read of the request', () => {
  it.each([
    ['a csrf token in a script', 'res.send(`<script>var t = "${escapeHtml(req.csrfToken())}";</script><p>${escapeHtml(m)}</p>`);', 'res.send(`<script>var t = "${escapeHtml(req.query.m)}";</script><p>${escapeHtml(n)}</p>`);'],
    ['an i18n text in a link', 'res.send(`<a href="${escapeHtml(req.t("home.url"))}">${escapeHtml(m)}</a>`);', "res.send(`<script>var a = ${escapeHtml(req.query['m'])};</script>`);"],
    ['the user id in a handler', 'res.send(`<a onclick="go(${escapeHtml(String(req.user.id))})">${escapeHtml(m)}</a>`);', 'res.send(`<script>var a = ${escapeHtml(req.query.m.trim())};</script>`);'],
    ['a session value in a script', 'res.send(`<script>var uid = ${escapeHtml(String(req.session.userId))};</script><p>${escapeHtml(m)}</p>`);', 'const { query } = req;\n  res.send(`<script>var a = ${escapeHtml(query.m)};</script>`);'],
    ['res.locals in a link', 'res.send(`<a href="${escapeHtml(res.locals.home)}">${escapeHtml(m)}</a>`);', 'const o = req.body;\n  res.send(`<script>var a = ${escapeHtml(o.name)};</script>`);'],
  ])('%s', async (_label, quiet, raw) => {
    expect(await xss(page(quiet))).toBe(0);
    expect(await xss(page(raw))).toBeGreaterThan(0);
  });
});

describe('#1901 a script or a style ends at its end tag, whatever its quotes', () => {
  it.each([
    ['an apostrophe in a line comment', "<script>\n// don't track twice\ninit();\n</script>"],
    ['an apostrophe in a block comment', "<script>/* user's settings */ init();</script>"],
    ['a quote in a regex literal', '<script>s = s.replace(/"/g, "");</script>'],
    ['an apostrophe in a style', '<style>a:after{content:"\'"}</style>'],
    ['a markup comment holding a script tag', '<!-- <script> -->'],
  ])('%s', async (_label, before) => {
    const markup = (value: string): string => 'res.send(`' + before + value + '`);';
    expect(await xss(page(markup('<p>${escapeHtml(m)}</p>')))).toBe(0);
    // The raw twin: the value inside the script or the style, before its end tag.
    const inside = before.startsWith('<!--') ? before + '<script>${escapeHtml(m)}</script>' : before.replace(/<\/(script|style)>/, '${escapeHtml(m)}</$1>');
    expect(await xss(page('res.send(`' + inside + '`);'))).toBeGreaterThan(0);
  });
});

describe('jsHtmlEncoderUncovered', () => {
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
  it('gives the names and reads of each call, and the rows of its statement', async () => {
    const code = 'f(\n  `<a href="${escapeHtml(req.query.u)}">${escapeHtml(m)}</a>`\n);\ng(`<p>${escapeHtml(x)}</p>`);';
    const found = jsHtmlEncoderUncovered((await parse(code, 'javascript')).rootNode, code);
    expect(found.map(u => ({ row: u.row, from: u.from, to: u.to, names: [...u.names].sort(), roots: [...u.roots] })))
      .toEqual([{ row: 2, from: 1, to: 3, names: ['req.query', 'req.query.u'], roots: ['req'] }]);
    expect(jsEncoderLeavesRaw(found, 1, 'req.query.u', 'read')).toBe(true);
    expect(jsEncoderLeavesRaw(found, 1, 'req', 'request')).toBe(true);
    expect(jsEncoderLeavesRaw(found, 1, 'm', 'name')).toBe(false);
    expect(jsEncoderLeavesRaw(found, 4, 'req.query.u', 'read')).toBe(false);
  });
  it('never gives the request object of a method call or of another read as a value', async () => {
    const code = 'f(`<script>${escapeHtml(req.csrfToken())} ${escapeHtml(req.user.id)} ${escapeHtml(req.query.m.trim())} ${escapeHtml(o.name)}</script>`);';
    const found = jsHtmlEncoderUncovered((await parse(code, 'javascript')).rootNode, code);
    expect(found.map(u => ({ names: [...u.names].sort(), roots: [...u.roots] }))).toEqual([
      { names: [], roots: ['req'] },
      { names: ['req.user.id'], roots: ['req'] },
      { names: ['req.query', 'req.query.m'], roots: ['req'] },
      { names: ['o.name'], roots: ['o'] },
    ]);
    expect(jsEncoderLeavesRaw(found.slice(0, 2), 1, 'req', 'request')).toBe(false);
    expect(jsEncoderLeavesRaw(found, 1, 'req', 'request')).toBe(true);
    expect(jsEncoderLeavesRaw(found, 1, 'o', 'name')).toBe(true);
  });
  it('gives at the start of a URL only the values the text starts with', async () => {
    const at = async (arg: string): Promise<string[][]> => {
      const code = `function h(req) {\n  const m = req.query.m;\n  const url = '/user/' + m;\n  const v = m.trim();\n  const r = load(m);\n  f(\`<a href="\${escapeHtml(${arg})}">x</a>\`);\n}`;
      return jsHtmlEncoderUncovered((await parse(code, 'javascript')).rootNode, code).map(u => [...u.names].sort());
    };
    expect(await at("'/user/' + m")).toEqual([]);
    expect(await at('`https://e.com/${m}`')).toEqual([]);
    expect(await at('url')).toEqual([]);
    expect(await at('userUrl(m)')).toEqual([]);
    expect(await at('req.baseUrl')).toEqual([]);
    expect(await at('r.data')).toEqual([]);
    expect(await at('n')).toEqual([]);
    const m = ['m', 'req.query', 'req.query.m'];
    expect(await at("m + '/p'")).toEqual([m]);
    expect(await at("' ' + m")).toEqual([m]);
    expect(await at('String(m).trim()')).toEqual([m]);
    expect(await at('v')).toEqual([[...m, 'v']]);
    expect(await at("req.query.next || '/'")).toEqual([['req.query', 'req.query.next']]);
    expect(await at("n ? m : '/'")).toEqual([m]);
  });
  it('works each local out once, in time linear in its definitions', async () => {
    const at = async (body: string, arg: string): Promise<{ names: string[][]; ms: number }> => {
      const code = `function h(req) {\n  const m = req.query.m;\n${body}\n  f(\`<a href="\${escapeHtml(${arg})}">x</a>\`);\n}`;
      const tree = await parse(code, 'javascript');
      const started = Date.now();
      const names = jsHtmlEncoderUncovered(tree.rootNode, code).map(u => [...u.names].sort());
      return { names, ms: Date.now() - started };
    };
    const rows = (n: number, row: (i: number) => string): string => Array.from({ length: n }, (_, i) => row(i)).join('\n');
    // A local assigned from itself, many times over.
    const self = await at('  let u = m;\n' + rows(3000, i => `  u = u + '&a${i}=' + ${i};`), 'u');
    expect(self.names).toEqual([['m', 'req.query', 'req.query.m', 'u']]);
    expect(self.ms).toBeLessThan(5000);
    // Two locals defined from each other.
    const two = await at("  let u = m; let v = m;\n" + rows(2000, () => "  u = v + 'a'; v = u + 'b';"), 'u');
    expect(two.names).toEqual([['m', 'req.query', 'req.query.m', 'u', 'v']]);
    expect(two.ms).toBeLessThan(5000);
    // Sixty locals, each defined from every other.
    const mesh = await at(rows(60, i => `  let l${i} = '/';`) + '\n  l0 = m;\n' + rows(60 * 60, k => `  l${Math.floor(k / 60)} = l${k % 60} + 'x';`), 'l59');
    expect(mesh.names[0]).toContain('m');
    expect(mesh.ms).toBeLessThan(5000);
    // A long chain is followed with a work list: no stack overflow; past 64 locals only the read and the argument are named.
    const chain = await at('  const u0 = m;\n' + rows(20000, i => `  const u${i + 1} = u${i};`), 'u20000');
    expect(chain.names).toEqual([['req.query', 'req.query.m', 'u20000']]);
    expect(chain.ms).toBeLessThan(5000);
    expect((await at('  const u0 = m;\n' + rows(50, i => `  const u${i + 1} = u${i};`), 'u50')).names[0]).toContain('m');
  });
  it('gives each alias of a long chain the same answer, in whatever order they are written', async () => {
    const defs = '  const u0 = m;\n' + Array.from({ length: 400 }, (_, i) => `  const u${i + 1} = u${i};`).join('\n');
    for (const order of ['down', 'up']) {
      const links = Array.from({ length: 400 }, (_, i) => order === 'down' ? 400 - i : i + 1).map(i => `  f(\`<a href="\${escapeHtml(u${i})}">x</a>\`);`);
      const code = `function h(req) {\n  const m = req.query.m;\n${defs}\n${links.join('\n')}\n}`;
      expect(jsHtmlEncoderUncovered((await parse(code, 'javascript')).rootNode, code)).toHaveLength(400);
    }
  });
  it('reads nested conditions in brackets once', async () => {
    const code = `function h(req) {\n  const m = req.query.m;\n  if (${Array.from({ length: 1000 }, (_, i) => `(a${i} && `).join('')}b${')'.repeat(1000)}) return;\n  f(\`<a href="\${escapeHtml(m)}">x</a>\`);\n}`;
    const started = Date.now();
    expect(await uncovered(code)).toEqual([4]);
    expect(Date.now() - started).toBeLessThan(5000);
  });
  it('gives the names of a cycle the same answer, whichever is asked first', async () => {
    const code = (first: string, second: string): string => `function h(req) {\n  const m = req.query.m;\n  let u = m; let v = 'x';\n  v = u; u = v;\n  f(\`<a href="\${escapeHtml(${first})}">x</a><a href="\${escapeHtml(${second})}">y</a>\`);\n}`;
    for (const [first, second] of [['u', 'v'], ['v', 'u']]) {
      const c = code(first!, second!);
      const found = jsHtmlEncoderUncovered((await parse(c, 'javascript')).rootNode, c).map(u => [...u.names].sort());
      expect(found).toEqual([['m', 'req.query', 'req.query.m', 'u', 'v'], ['m', 'req.query', 'req.query.m', 'u', 'v']]);
    }
  });
  it('reads a long condition once', async () => {
    const code = `function h(req) {\n  const m = req.query.m;\n  if (${Array.from({ length: 3000 }, (_, i) => `x${i}`).join(' && ')}) {}\n  f(\`<a href="\${escapeHtml(m)}">x</a>\`);\n}`;
    const started = Date.now();
    expect(await uncovered(code)).toEqual([4]);
    expect(Date.now() - started).toBeLessThan(5000);
  });
  it('reads a long chain once', async () => {
    const rows = Array.from({ length: 6000 }, (_, i) => `  + '<p class="r${i}">' + escapeHtml(x) + '</p>'`);
    const code = `a('<div>'\n${rows.join('\n')}\n  + '<script>' + escapeHtml(x));`;
    const started = Date.now();
    expect(await uncovered(code)).toEqual([6002]);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
