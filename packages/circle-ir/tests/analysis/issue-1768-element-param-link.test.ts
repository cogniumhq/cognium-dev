/**
 * cognium-dev#1768: the parameter of a synchronous callback that receives the
 * entries of the array (`v` in `items.forEach((v) => { html += v; })`) holds
 * what the array holds.
 *
 * The entries come from the root of the receiver chain past steps that pass
 * entries through (`filter`, `sort`, `find`, `slice`, `reverse`); what those
 * steps' callbacks read is not an entry. After a `map` / `flatMap` /
 * `reduce` step the entries are what its callback returns, so a sanitizer
 * there counts. The index parameter is never bound.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { buildJavaScriptTaintedVars } from '../../src/analysis/passes/language-sources-pass.js';

const handler = (body: string) => `const express = require('express');
const escapeHtml = require('escape-html');
const db = require('mysql').createConnection({});
const FIELDS = ['name', 'email', 'city'];
const app = express();
app.post('/x', async (req, res) => {
${body}
});
`;

const flowsOf = async (body: string, sinkType: string, ts?: string) => {
  const file = ts ? 'x.ts' : 'x.js';
  const ir = await analyze(handler(body), file, ts ? 'typescript' : 'javascript');
  return (ir.taint.flows ?? []).filter((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1768: an element parameter holds the entries of its array', () => {
  const REPORT: Array<[string, string, string, string?]> = [
    ["foreach concat", "  let html = '';\n  req.query.items.split(',').forEach((v) => { html += v; });\n  res.send(html);", "xss"],
    ["foreach push", "  const parts = [];\n  req.query.items.split(',').forEach((p) => parts.push(p));\n  res.send(parts.join(''));", "xss"],
    ["foreach plain assignment", "  let last = '';\n  req.body.items.forEach((v) => { last = v; });\n  db.query('SELECT ' + last);", "sql_injection"],
    ["foreach over lines", "  let html = '';\n  req.query.items.split(',').forEach((v) => {\n    html += '<li>' + v + '</li>';\n  });\n  res.send(html);", "xss"],
    ["push over lines, from a local", "  const parts = [];\n  const items = req.query.items.split(',');\n  items.forEach((p) => {\n    parts.push('<b>' + p + '</b>');\n  });\n  res.send(parts.join(''));", "xss"],
    ["reduce element", "  let s = '';\n  const items = String(req.query.q).split(',');\n  items.reduce((acc, v) => { s += v; return acc; }, 0);\n  db.query(\"SELECT * FROM t WHERE n = '\" + s + \"'\");", "sql_injection"],
    ["function expression", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach(function (v) {\n    html += v;\n  });\n  res.send(html);", "xss"],
    ["nested callbacks", "  let html = '';\n  const rows = String(req.query.q).split(';').map((r) => r.split(','));\n  rows.forEach((row) => {\n    row.forEach((cell) => { html += cell; });\n  });\n  res.send(html);", "xss"],
    ["write in if", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    if (v) html += v;\n  });\n  res.send(html);", "xss"],
    ["TypeScript", "  let html: string = '';\n  const items: string[] = String(req.query.q).split(',');\n  items.forEach((v: string) => {\n    html += v;\n  });\n  res.send(html);", "xss", 'ts'],
    ["body field push", "  const out = [];\n  req.body.users.forEach((u) => {\n    out.push(u.name);\n  });\n  res.send(out.join(','));", "xss"],
    ["through filter", "  let h = '';\n  req.body.items.filter((v) => v.length > 0).forEach((v) => { h += v; });\n  res.send(h);", "xss"],
    ["through sort", "  let h = '';\n  req.body.items.sort().forEach((v) => {\n    h += '<li>' + v + '</li>';\n  });\n  res.send(h);", "xss"],
    ["through a map that keeps the text", "  let h = '';\n  req.body.items.map((v) => v.trim()).forEach((s) => { h += s; });\n  res.send(h);", "xss"],
    ["through a map over lines", "  let h = '';\n  const items = req.body.items;\n  items.map((v) => v.trim())\n    .forEach((s) => {\n      h += '<li>' + s + '</li>';\n    });\n  res.send(h);", "xss"],
    ["a map by name beside a raw read", "  const items = req.body.items;\n  const out = items.map(escapeHtml).join('') + req.query.q;\n  res.send(out);", "xss"],
    ["an array default of a map callback", "  const ids = String(req.query.ids).split(',');\n  const out = ids.map((x, i, a = ids) => a[0]);\n  res.send(out.join(''));", "xss"],
  ];
  for (const [label, body, type, ts] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flowsOf(body, type, ts)).length).toBeGreaterThan(0);
    });
  }
});

describe('#1768: what an element parameter does not hold', () => {
  const CLEAN: Array<[string, string, string, string?]> = [
    ["the index, one line", "  let h = '';\n  req.body.items.forEach((v, i) => { h += '<li>' + i + '</li>'; });\n  res.send(h);", "xss"],
    ["the index, over lines", "  let h = '';\n  req.body.items.forEach((v, i) => {\n    h += '<li>' + i + '</li>';\n  });\n  res.send(h);", "xss"],
    ["escaped by map, one line", "  let h = '';\n  req.body.items.map((v) => escapeHtml(v)).forEach((s) => { h += '<li>' + s + '</li>'; });\n  res.send(h);", "xss"],
    ["escaped by map, over lines", "  let h = '';\n  const items = req.body.items;\n  items.map((v) => escapeHtml(v))\n    .forEach((s) => {\n      h += '<li>' + s + '</li>';\n    });\n  res.send(h);", "xss"],
    ["escaped by a map by name, over lines", "  let h = '';\n  const items = req.body.items;\n  items.map(escapeHtml)\n    .forEach((s) => {\n      h += '<li>' + s + '</li>';\n    });\n  res.send(h);", "xss"],
    ["escaped by map in a local", "  let h = '';\n  const safe = req.body.items.map((v) => escapeHtml(v));\n  safe.forEach((s) => {\n    h += '<li>' + s + '</li>';\n  });\n  res.send(h);", "xss"],
    ["fields kept by a filter that reads the body", "  let sql = 'UPDATE t SET ';\n  const vals = [];\n  FIELDS.filter((f) => f in req.body).forEach((f) => { sql += f + ' = ?,'; vals.push(req.body[f]); });\n  db.query(sql.slice(0, -1), vals);", "sql_injection"],
    ["fields kept by a filter, over lines", "  let sql = 'UPDATE t SET ';\n  const vals = [];\n  FIELDS.filter((f) => f in req.body).forEach((f) => {\n    sql += f + ' = ?,';\n    vals.push(req.body[f]);\n  });\n  db.query(sql.slice(0, -1), vals);", "sql_injection"],
    ["fields kept by a filter in a local", "  let sql = 'UPDATE t SET ';\n  const present = FIELDS.filter((f) => f in req.body);\n  present.forEach((f) => {\n    sql += f + ' = ?,';\n  });\n  db.query(sql.slice(0, -1));", "sql_injection"],
    ["fields kept by a filter that compares with the query", "  const skip = req.query.skip;\n  let h = '';\n  FIELDS.filter((f) => f !== skip).forEach((c) => { h += '<th>' + c + '</th>'; });\n  res.send(h);", "xss"],
    ["field names mapped from a filtered constant list", "  const cols = FIELDS.filter((f) => req.body[f] !== undefined);\n  const sets = cols.map((f) => f + ' = ?');\n  db.query('UPDATE t SET ' + sets.join(', '));", "sql_injection"],
    ["rows sorted by a key from the query", "  const key = req.query.sort;\n  const rows = loadRows();\n  rows.sort((a, b) => (a[key] > b[key] ? 1 : -1));\n  let h = '';\n  rows.forEach((r) => { h += '<td>' + r.id + '</td>'; });\n  res.send(h);", "xss"],
    ["numbers mapped in a local", "  let line = '';\n  const nums = req.body.nums.map((n) => parseFloat(n));\n  nums.forEach((n) => {\n    line += n.toFixed(2) + ' ';\n  });\n  res.send('<pre>' + line + '</pre>');", "xss"],
    ["a boolean flag set from the element", "  let allOk = true;\n  req.body.items.every((it) => {\n    allOk = typeof it === 'number';\n    return allOk;\n  });\n  res.send('<p>' + allOk + '</p>');", "xss"],
    ["a constant list", "  let html = '';\n  ['a', 'b'].forEach((v) => {\n    html += v;\n  });\n  res.send(html);", "xss"],
  ];
  for (const [label, body, type, ts] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flowsOf(body, type, ts)).toEqual([]);
    });
  }
});

describe('#1768: the line tracker binds the same parameters', () => {
  const tracked = (body: string) => buildJavaScriptTaintedVars(body, 'javascript', new Map([['q', 1]]));
  it('binds the element of a tainted array, not the index', () => {
    const t = tracked("q.split(',').forEach((v, i) => { h += v; });");
    expect(t.has('v')).toBe(true);
    expect(t.has('i')).toBe(false);
  });
  it('binds the second parameter of reduce and both of sort', () => {
    expect(tracked('q.reduce((acc, v) => acc + v, 0);').has('v')).toBe(true);
    expect(tracked('q.reduce((acc, v) => acc + v, 0);').has('acc')).toBe(false);
    const t = tracked('q.sort((a, b) => a - b);');
    expect(t.has('a') && t.has('b')).toBe(true);
  });
  it('takes the root of the chain past a filter, not what the filter reads', () => {
    expect(tracked('FIELDS.filter((f) => f !== q).forEach((c) => { h += c; });').has('c')).toBe(false);
    expect(tracked('q.filter((f) => f !== 1).forEach((c) => { h += c; });').has('c')).toBe(true);
  });
  it('takes what a map returns', () => {
    expect(tracked("FIELDS.map((f) => q + f).forEach((c) => { h += c; });").has('c')).toBe(true);
    expect(tracked("q.map(() => 'x').forEach((c) => { h += c; });").has('c')).toBe(false);
  });
  it('reads a chain continued from the line above', () => {
    expect(tracked("q\n  .forEach((v) => {\n    h += v;\n  });").has('v')).toBe(true);
  });
});
