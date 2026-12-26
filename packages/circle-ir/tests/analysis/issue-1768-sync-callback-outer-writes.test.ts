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
 * call beside the definition from before it (the callback may not run): a
 * compound update, a `push` on a captured array, or a plain `=`. A deferred
 * callback (`setTimeout`, `then`, `fs.readFile`, an event handler) is left
 * as it was. The element parameter is not linked to the array here, so a
 * write that reads only the element (`forEach((v) => { html += v; })`) is
 * not covered yet.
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
    ["object entries", "  let html = '';\n  Object.entries(req.query).forEach(([k, v]) => {\n    html += k + '=' + v;\n  });\n  res.send(html);", "xss"],
    // A value of the enclosing function written inside a callback over several lines.
    ["outer value, compound", "  let html = '';\n  const q = req.query.q;\n  [1, 2].forEach(() => {\n    html += '<li>' + q + '</li>';\n  });\n  res.send(html);", "xss"],
    ["outer value, push", "  const parts = [];\n  const q = req.query.q;\n  String(req.query.n).split(',').forEach((n) => {\n    parts.push('<b>' + q + '</b>');\n  });\n  res.send(parts.join(''));", "xss"],
    ["outer value, plain assignment", "  let last = '';\n  const q = req.query.q;\n  ['a', 'b'].forEach((k) => {\n    last = q;\n  });\n  res.send(last);", "xss"],
    ["outer value, plain assignment in some", "  let hit = '';\n  const q = req.query.q;\n  ['a'].some((k) => {\n    hit = q;\n    return true;\n  });\n  res.send('<p>' + hit + '</p>');", "xss"],
    ["outer value, function expression", "  let html = '';\n  const q = req.query.q;\n  ['a'].forEach(function (k) {\n    html += q;\n  });\n  res.send(html);", "xss"],
    ["outer value, nested callbacks", "  let html = '';\n  const q = req.query.q;\n  [[1]].forEach((row) => {\n    row.forEach((c) => { html += q; });\n  });\n  res.send(html);", "xss"],
    ["outer value, write in if", "  let html = '';\n  const q = req.query.q;\n  ['a'].forEach((k) => {\n    if (k) html += q;\n  });\n  res.send(html);", "xss"],
    ["outer value, TypeScript", "  let html: string = '';\n  const q: string = String(req.query.q);\n  ['a'].forEach((k: string) => {\n    html += q;\n  });\n  res.send(html);", "xss", 'ts'],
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
    ["outer value escaped", "  let html = '';\n  const q = req.query.q;\n  [1, 2].forEach(() => {\n    html += '<li>' + escapeHtml(q) + '</li>';\n  });\n  res.send(html);", "xss"],
    ["outer name shadowed in the callback", "  let html = '';\n  const q = req.query.q;\n  [1, 2].forEach(() => {\n    const q = 'x';\n    html += q;\n  });\n  res.send(html);", "xss"],
    ["outer value in a deferred callback", "  let html = '';\n  const q = req.query.q;\n  setTimeout(() => {\n    html += q;\n  }, 10);\n  res.send(html);", "xss"],
    ["outer value escaped on its own line", "  let html = '';\n  const who = escapeHtml(req.query.who);\n  ['a', 'b'].forEach((k) => {\n    html += '<p>' + k + ' ' + who + '</p>';\n  });\n  res.send(html);", "xss"],
    ["fields from a constant list, values bound", "  const params = [];\n  let sql = 'UPDATE t SET ';\n  ['name', 'date'].forEach((f) => {\n    if (req.body[f] !== undefined) {\n      sql += f + ' = ?, ';\n      params.push(req.body[f]);\n    }\n  });\n  db.query(sql.slice(0, -2), params);", "sql_injection"],
    // Shapes that read only the element, or nothing from the request, or
    // entries of a constant list kept by `filter`.
    ["element only, one line", "  let html = '';\n  req.query.items.split(',').forEach((v) => { html += v; });\n  res.send(html);", "xss"],
    ["index only", "  let h = '';\n  req.body.items.forEach((v, i) => { h += '<li>' + i + '</li>'; });\n  res.send(h);", "xss"],
    ["escaped by map, then joined", "  let h = '';\n  req.body.items.map((v) => escapeHtml(v)).forEach((s) => { h += '<li>' + s + '</li>'; });\n  res.send(h);", "xss"],
    ["literal written under a test of the element", "  let status = 'none';\n  req.body.items.forEach((v) => { if (v.done) status = 'done'; });\n  res.send('<b>' + status + '</b>');", "xss"],
    ["fields kept by filter, one line", "  let sql = 'UPDATE t SET ';\n  const vals = [];\n  ['name', 'city'].filter((f) => f in req.body).forEach((f) => { sql += f + ' = ?,'; vals.push(req.body[f]); });\n  db.query(sql.slice(0, -1), vals);", "sql_injection"],
    ["fields kept by filter, over lines", "  let sql = 'UPDATE t SET ';\n  const vals = [];\n  ['name', 'city'].filter((f) => f in req.body).forEach((f) => {\n    sql += f + ' = ?,';\n    vals.push(req.body[f]);\n  });\n  db.query(sql.slice(0, -1), vals);", "sql_injection"],
    ["fields kept by filter in a local", "  let sql = 'UPDATE t SET ';\n  const present = ['name', 'city'].filter((f) => f in req.body);\n  present.forEach((f) => {\n    sql += f + ' = ?,';\n  });\n  db.query(sql.slice(0, -1));", "sql_injection"],
    ["count only", "  let n = 0;\n  String(req.query.q).split(',').forEach(() => { n++; });\n  res.send('<p>' + n + '</p>');", "xss"],
  ];
  for (const [label, body, type, ts] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flowsOf(body, type, ts)).toEqual([]);
    });
  }
});

describe('#1768: a callback on the line after a constant-list statement is judged by its own call', () => {
  const FIELDS = "  const FIELDS = ['name', 'city'];\n";
  const REPORT: Array<[string, string]> = [
    ['request list, one-line body', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  req.body.extra.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });\n  res.json(present);"],
    ['request list, multi-line body', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  req.body.extra.forEach((f) => {\n    db.query('SELECT ' + f + ' FROM t');\n  });\n  res.json(present);"],
    ['a constant and a request list on one line', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  FIELDS.forEach((f) => log(f)); req.body.extra.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });\n  res.json(present);"],
    ['a list pushed to in a callback', FIELDS + "  ['a'].forEach(() => { FIELDS.push(req.body.col); });\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['an entry replaced by index', FIELDS + "  FIELDS[1] = req.body.col;\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a splice', FIELDS + "  FIELDS.splice(0, 1, req.body.col);\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a push through an alias', FIELDS + "  const more = FIELDS; more.push(req.body.col);\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a push through what sort returns', FIELDS + "  const more = FIELDS.sort(); more.push(req.body.col);\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a sort callback that writes to the list', FIELDS + "  FIELDS.sort((a, b) => { FIELDS[0] = req.body.col; return 0; });\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a callback that writes through its list parameter', FIELDS + "  FIELDS.forEach((x, i, all) => { all[i] = req.body.col; });\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['a list passed to a function', FIELDS + "  addColumns(FIELDS, req.body.col);\n  const present = FIELDS.filter((x) => x in req.body);\n  present.forEach((f) => { db.query('SELECT ' + f + ' FROM t'); });"],
    ['values mapped from the request', FIELDS + "  const vals = FIELDS.map((f) => req.body[f]);\n  vals.forEach((v) => {\n    db.query('SELECT ' + v + ' FROM t');\n  });"],
  ];
  for (const [label, body] of REPORT) {
    it(`still reports ${label}`, async () => {
      expect((await flowsOf(body, 'sql_injection')).length).toBeGreaterThan(0);
    });
  }
  const CLEAN: Array<[string, string]> = [
    ['the filtered local', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  present.forEach((f) => {\n    db.query('SELECT ' + f + ' FROM t');\n  });"],
    ['the constant list again', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  FIELDS.forEach((f) => {\n    db.query('SELECT ' + f + ' FROM t');\n  });\n  res.json(present);"],
    ['a list that is only read elsewhere', FIELDS + "  // FIELDS are the columns a client may name.\n  const ok = FIELDS.includes(req.body.sort) && FIELDS.length > 1 && FIELDS[0] === 'name';\n  const all = [...FIELDS, 'id'].join(',');\n  const present = FIELDS.filter((f) => f in req.body);\n  present.forEach((f) => {\n    db.query('SELECT ' + f + ' FROM t');\n  });\n  res.json({ ok, all });"],
    ['the filtered local, sorted', FIELDS + "  const present = FIELDS.filter((f) => f in req.body);\n  present.sort().forEach((f) => {\n    db.query('SELECT ' + f + ' FROM t');\n  });"],
  ];
  for (const [label, body] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flowsOf(body, 'sql_injection')).toEqual([]);
    });
  }
});
