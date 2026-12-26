/**
 * cognium-dev#1768: a value written to an outer variable inside a
 * synchronous callback (`items.forEach((v) => { html += v; })`) was not
 * seen after the callback, so the flow to a sink after the call was missed.
 *
 * The callback body is its own scope in the DFG, and its definitions never
 * reached a read after the call. For the array methods that run their
 * callback before they return (`forEach`, `map`, `filter`, `reduce`,
 * `some`, `every`, `find`, `flatMap`, `sort`, …) passed inline, a write
 * to a variable of the enclosing function now reaches the reads after the
 * call beside the definition from before it (the callback may not run). The
 * element parameter is linked to the array the method is called on. A
 * deferred callback (`setTimeout`, `then`, `fs.readFile`, an event
 * handler) is left as it was.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string) => `const express = require('express');
const escapeHtml = require('escape-html');
const db = require('mysql').createConnection({});
const app = express();
app.get('/x', (req, res) => {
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

describe('#1768: a write inside a synchronous callback reaches a read after the call', () => {
  const REPORT: Array<[string, string, string, string?]> = [
    ["foreach concat", "  let html = '';\n  req.query.items.split(',').forEach((v) => { html += v; });\n  res.send(html);", "xss"],
    ["foreach push", "  const parts = [];\n  req.query.items.split(',').forEach((p) => parts.push(p));\n  res.send(parts.join(''));", "xss"],
    ["foreach ml", "  let html = '';\n  req.query.items.split(',').forEach((v) => {\n    html += '<li>' + v + '</li>';\n  });\n  res.send(html);", "xss"],
    ["foreach push ml", "  const parts = [];\n  const items = req.query.items.split(',');\n  items.forEach((p) => {\n    parts.push('<b>' + p + '</b>');\n  });\n  res.send(parts.join(''));", "xss"],
    ["reduce outer", "  let s = '';\n  const items = String(req.query.q).split(',');\n  items.reduce((acc, v) => { s += v; return acc; }, 0);\n  db.query(\"SELECT * FROM t WHERE n = '\" + s + \"'\");", "sql_injection"],
    ["function expr", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach(function (v) {\n    html += v;\n  });\n  res.send(html);", "xss"],
    ["nested foreach", "  let html = '';\n  const rows = String(req.query.q).split(';').map((r) => r.split(','));\n  rows.forEach((row) => {\n    row.forEach((cell) => { html += cell; });\n  });\n  res.send(html);", "xss"],
    ["object entries", "  let html = '';\n  Object.entries(req.query).forEach(([k, v]) => {\n    html += k + '=' + v;\n  });\n  res.send(html);", "xss"],
    ["write in if", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    if (v) html += v;\n  });\n  res.send(html);", "xss"],
    ["ts", "  let html: string = '';\n  const items: string[] = String(req.query.q).split(',');\n  items.forEach((v: string) => {\n    html += v;\n  });\n  res.send(html);", "xss", 'ts'],
    ["body field push", "  const out = [];\n  req.body.users.forEach((u) => {\n    out.push(u.name);\n  });\n  res.send(out.join(','));", "xss"],
  ];
  for (const [label, body, type, ts] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flowsOf(body, type, ts)).length).toBeGreaterThan(0);
    });
  }
});

describe('#1768: what stays unreported', () => {
  const CLEAN: Array<[string, string, string, string?]> = [
    ["constants only", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    html += '<li>item</li>';\n  });\n  res.send(html);", "xss"],
    ["numbers only", "  let total = 0;\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    total += v.length;\n  });\n  res.send('<p>' + total + '</p>');", "xss"],
    ["escaped", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    html += '<li>' + escapeHtml(v) + '</li>';\n  });\n  res.send(html);", "xss"],
    ["escaped push", "  const parts = [];\n  String(req.query.q).split(',').forEach((v) => parts.push(escapeHtml(v)));\n  res.send(parts.join(''));", "xss"],
    ["reassigned after", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    html += v;\n  });\n  html = 'fixed';\n  res.send(html);", "xss"],
    ["deferred timeout", "  let html = '';\n  const v = req.query.q;\n  res.send(html);\n  setTimeout(() => { html += v; }, 10);", "xss"],
    ["local in callback", "  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    let html = '';\n    html += v;\n  });\n  let html = 'x';\n  res.send(html);", "xss"],
    ["number push", "  const lens = [];\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    lens.push(v.length);\n  });\n  res.send(lens.join(','));", "xss"],
    ["parseint", "  let ids = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    ids += parseInt(v, 10) + ',';\n  });\n  db.query('SELECT * FROM t WHERE id IN (' + ids + '0)');", "sql_injection"],
    ["read before call", "  let html = '';\n  res.send(html);\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    html += v;\n  });", "xss"],
    ["constant items", "  let html = '';\n  ['a', 'b'].forEach((v) => {\n    html += v;\n  });\n  res.send(html);", "xss"],
    ["event handler", "  let html = '';\n  const v = req.query.q;\n  req.on('data', () => { html += v; });\n  res.send(html);", "xss"],
    ["window history push", "  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    history.push('/home');\n  });\n  res.send('ok');", "xss"],
    ["param shadow", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((html) => {\n    html += 'x';\n  });\n  res.send(html);", "xss"],
    ["escaped map join", "  let html = '';\n  const items = String(req.query.q).split(',');\n  items.forEach((v) => {\n    const e = escapeHtml(v);\n    html += e;\n  });\n  res.send(html);", "xss"],
    ["fs readfile cb", "  let html = '';\n  const v = req.query.q;\n  require('fs').readFile('/tmp/x', () => { html += v; });\n  res.send(html);", "xss"],
    ["count only", "  let n = 0;\n  String(req.query.q).split(',').forEach(() => { n++; });\n  res.send('<p>' + n + '</p>');", "xss"],
  ];
  for (const [label, body, type, ts] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flowsOf(body, type, ts)).toEqual([]);
    });
  }
});
