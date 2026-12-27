/**
 * cognium-dev#1895: a sanitizer call covers what it returns, not the raw value
 * in another statement of the same line.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const SETUP = `const express = require('express');
const escapeHtml = require('escape-html');
const path = require('path'), fs = require('fs');
const mysql = require('mysql');
const db = mysql.createConnection({});
const LABELS = { a: 'A' };
const app = express();
`;

/** The sink types reported for statements that are on one line. */
async function reported(statements: string, shape: 'lines' | 'line' | 'function' = 'lines', language: 'javascript' | 'typescript' = 'javascript'): Promise<string[]> {
  const read = 'let u = req.query.user;';
  const code = SETUP + {
    lines: `app.get('/x', async (req, res) => {\n  ${read}\n  ${statements}\n  res.end();\n});\n`,
    line: `app.get('/x', async (req, res) => { ${read} ${statements} res.end(); });\n`,
    function: `function show(req, res) {\n  ${read}\n  ${statements}\n}\napp.get('/x', show);\n`,
  }[shape];
  const ir = await analyze(code, language === 'javascript' ? 'app.js' : 'app.ts', language);
  return [...new Set((ir.taint.flows ?? []).map((f) => f.sink_type))];
}

const SAFE = 'const v = escapeHtml(u);';

const RAW: [string, string][] = [
  ['a second call', `${SAFE} res.write(v); res.write(u);`],
  ['beside the escaped value', `${SAFE} res.write(v + u);`],
  ['in a template', `${SAFE} res.write(\`\${v}\${u}\`);`],
  ['only the length of the escaped value is kept', 'const t = escapeHtml(u).length; res.write(u);'],
  ['the escaped value goes elsewhere', `${SAFE} audit(v); res.write(u);`],
  ['a second local', `${SAFE} const w = u; res.write(v + w);`],
  ['a second local in the same declaration', 'const v = escapeHtml(u), w = u; res.write(v + w);'],
  ['a local with text', `${SAFE} const w = '<b>' + u; res.write(w);`],
  ['an array with both', "const a = [escapeHtml(u), u]; res.write(a.join(''));"],
  ['an array', `${SAFE} const a = [u]; res.write(v + a[0]);`],
  ['put into an array', `${SAFE} const a = []; a.push(u); res.write(v + a.join(''));`],
  ['put into an array of escaped values', "const a = [escapeHtml(u)]; a.push(u); res.write(a.join(''));"],
  ['put into a set', "const s = new Set(); s.add(escapeHtml(u)); s.add(u); res.write([...s].join(''));"],
  ['a loop variable', `${SAFE} for (const x of [u]) res.write(x + v);`],
  ['a loop variable in a second call', `${SAFE} for (const x of [u]) { res.write(v); res.write(x); }`],
  ['collected in a loop', "let out = ''; for (const x of [u]) { out += escapeHtml(x); out += x; } res.write(out);"],
  ['a callback', `${SAFE} [u].forEach(x => res.write(x + v));`],
  ['the result of a callback', "const parts = u.split(',').map(x => escapeHtml(x) + x); res.write(parts.join(','));"],
  ['a property', `${SAFE} const o = { k: u }; res.write(v + o.k);`],
  ['a property set later', `${SAFE} const o = {}; o.k = u; res.write(v + o.k);`],
  ['an object with both, as a whole', 'const o = { v: escapeHtml(u), u }; res.write(JSON.stringify(o));'],
  ['a copied object', `${SAFE} const o = Object.assign({}, { u }); res.write(v + o.u);`],
  ['a name set again', 'let v = escapeHtml(u); v = u; res.write(v);'],
  ['a name added to', 'let v = escapeHtml(u); v += u; res.write(v);'],
  ['a default', 'const v = escapeHtml(u) || u; res.write(v);'],
  ['one arm', `${SAFE} res.write(v ? u : '');`],
  ['one branch', `${SAFE} if (v) res.write(u); else res.write(v);`],
  ['after a return in a branch', `${SAFE} if (!u) { return res.write(u); } res.write(v);`],
  ['a `catch`', `try { ${SAFE} res.write(v); } catch (e) { res.write(u); }`],
  ['a `switch`', "switch (u) { case 'a': res.write(escapeHtml(u)); break; default: res.write(u); }"],
  ['a second local with both', `${SAFE} const s = v + u; res.write(s);`],
  ['a second local with a default', `${SAFE} const s = v || u; res.write(s);`],
  ['the raw one of two names', 'const [a, b] = [escapeHtml(u), u]; res.write(b);'],
  ['the raw one of two keys', 'const { a, b: c } = { a: escapeHtml(u), b: u }; res.write(c);'],
  ['a later callback', `${SAFE} setTimeout(() => res.write(u), 5);`],
];

describe('#1895: the raw value beside a sanitizer call on the line is reported', () => {
  it.each(RAW)('%s', async (_name, statements) => {
    expect(await reported(statements)).toContain('xss');
    expect(await reported(statements, 'line')).toContain('xss');
    expect(await reported(statements, 'function')).toContain('xss');
  });

  it.each([
    ['a request read', 'res.write(escapeHtml(req.query.a)); res.write(req.query.a);'],
    ['another request read', 'res.write(escapeHtml(req.query.a)); res.write(req.query.b);'],
    ['a request read beside the local', 'const v = escapeHtml(req.query.a); res.write(v + req.query.a);'],
    ['two locals', 'const a = escapeHtml(req.query.a), b = req.query.b; res.write(a + b);'],
    ['a destructured value', 'const { user: raw } = req.query; const v = escapeHtml(raw); res.write(v); res.write(raw);'],
    ['a request read in the second local', 'const v = escapeHtml(req.query.a); const s = v + req.query.b; res.write(s);'],
    ['the value of an entry', 'for (const [k, x] of Object.entries(req.query)) res.write(escapeHtml(k) + x);'],
  ])('%s', async (_name, statements) => {
    expect(await reported(statements)).toContain('xss');
  });

  it.each([
    ['sql_injection', "const id = Number(u); db.query('select ' + id); db.query('select ' + u);"],
    ['path_traversal', "const p = path.basename(u); fs.readFile('/d/' + p, cb); fs.readFile('/d/' + u, cb);"],
    ['path_traversal', "const p = path.basename(u), full = path.join('/d', u, p); fs.readFileSync(full);"],
    ['open_redirect', 'const q = encodeURIComponent(u); res.redirect(u);'],
    ['open_redirect', 'audit(encodeURIComponent(u)); res.redirect(u);'],
    ['xss', 'const v = escapeHtml(u); el.innerHTML = v + u;'],
  ])('%s: %s', async (type, statements) => {
    expect(await reported(statements)).toContain(type);
  });

  it('TypeScript', async () => {
    expect(await reported('const v: string = escapeHtml(u as string); res.write(v + (u as string));', 'lines', 'typescript')).toContain('xss');
    expect(await reported('const v: string = escapeHtml(u as string); res.write(v!);', 'lines', 'typescript')).not.toContain('xss');
  });
});

describe('#1895: a line that writes the escaped value only stays quiet', () => {
  it.each([
    ['one local', `${SAFE} res.write(v);`],
    ['with text', `${SAFE} res.write('<b>' + v + '</b>');`],
    ['the raw value goes elsewhere', `${SAFE} audit(u); res.write(v);`],
    ['the raw value goes elsewhere later', `${SAFE} res.write(v); audit({ u });`],
    ['a raw local that is not written', `${SAFE} const w = u; audit(w); res.write(v);`],
    ['a test of the raw value', `${SAFE} if (u) res.write(v);`],
    ['an early answer', `${SAFE} if (!u) { res.write('empty'); return; } res.write(v);`],
    ['an arm of a fixed text', `${SAFE} res.write(u ? v : '');`],
    ['a comparison', `${SAFE} res.write(u === 'a' ? v : 'b');`],
    ['its length', `${SAFE} const n = u.length; res.write(v + n);`],
    ['a number of it', `${SAFE} const n = Number(u); res.write(v + n);`],
    ['a fixed text by its name', `${SAFE} res.write(LABELS[u] + v);`],
    ['the name in a text', `${SAFE} res.write('u' + v);`],
    ['escaped in place', 'let v = u; v = escapeHtml(v); res.write(v);'],
    ['the raw name gets a fixed text', `${SAFE} u = 'x'; res.write(v + u);`],
    ['a default for the escaped value', "let v = escapeHtml(u); if (!v) v = 'none'; res.write(v);"],
    ['an escaped array', "const a = [escapeHtml(u)]; res.write(a.join(''));"],
    ['a loop over escaped values', `${SAFE} const a = [v]; for (const x of a) res.write(x);`],
    ['an escaped loop variable', 'for (const x of [u]) res.write(escapeHtml(x));'],
    ['escaped by name', "const parts = u.split(',').map(escapeHtml); res.write(parts.join(','));"],
    ['escaped in a callback', "const parts = u.split(',').map(x => escapeHtml(x)); res.write(parts.join(','));"],
    ['an escaped property', `${SAFE} const o = { k: v }; res.write(o.k);`],
    ['the escaped property of two', 'const o = { k: escapeHtml(u), raw: u }; res.write(o.k);'],
    ['a destructured escaped property', "const { v, w } = { v: escapeHtml(u), w: 'a' }; res.write(v + w);"],
    ['the key is raw', `${SAFE} const m = { [u]: v }; res.write(m.a);`],
    ['a second local', `${SAFE} const s = v; res.write(s);`],
    ['a second local with text', `${SAFE} const s = '<b>' + v; res.write(s);`],
    ['the escaped one of two names', 'const [a, b] = [escapeHtml(u), u]; audit(b); res.write(a);'],
    ['the escaped one of two keys', 'const { a, b } = { a: escapeHtml(u), b: u }; audit(b); res.write(a);'],
    ['the text of a node', `${SAFE} el.textContent = u; el.innerHTML = v;`],
    ['another callback', `${SAFE} setTimeout(() => audit(u), 5); res.write(v);`],
  ])('%s', async (_name, statements) => {
    expect(await reported(statements)).not.toContain('xss');
    expect(await reported(statements, 'function')).not.toContain('xss');
  });

  it.each([
    ['a number in a query', "const id = Number(u); db.query('select ' + id); audit(u);"],
    ['a bound value', "const id = parseInt(u, 10); db.query('select ' + id, [u]);"],
    ['a base name', "const p = path.basename(u); fs.readFile('/d/' + p, cb); audit(u);"],
    ['a base name in a second local', "const p = path.basename(u), full = path.join('/d', p); fs.readFileSync(full);"],
    ['a base name of a request read', "const p = path.basename(req.query.f); const full = path.join('/d', p); fs.readFileSync(full);"],
    ['a number in a second local', "const n = Number(req.query.n); const q = 'select 1 limit ' + n; db.query(q);"],
    ['the content of a file', "const p = path.basename(u); fs.writeFile('/d/' + p, u, cb);"],
    ['an encoded query value', "const q = encodeURIComponent(u); audit(u); res.redirect('/a?b=' + q);"],
  ])('%s', async (_name, statements) => {
    expect(await reported(statements)).not.toEqual(expect.arrayContaining([expect.stringMatching(/sql_injection|path_traversal|open_redirect/)]));
  });

  it.each([
    ['loops', 'for (const x of [u]) { '.repeat(24) + 'res.write(escapeHtml(x)); res.write(v);' + ' }'.repeat(24)],
    ['callbacks', `res.write(escapeHtml(v) + ${'[u].map(x => '.repeat(24)}x${')'.repeat(24)}.join(''));`],
  ])('%s inside each other finish', async (_name, statements) => {
    const start = performance.now();
    expect(await reported(`const v = req.query.other;\n  ${statements}`)).toContain('xss');
    expect(performance.now() - start).toBeLessThan(20_000);
  }, 60_000);

  it('a line of a bundle is not walked', async () => {
    expect(await reported(`${SAFE} res.write(v); ${'audit(1);'.repeat(300)}`)).not.toContain('xss');
  });
});
