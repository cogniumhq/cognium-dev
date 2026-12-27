/**
 * cognium-dev#1799: a numeric conversion elsewhere in a JS/TS handler hid a
 * flow it was not given. With `const v = parseInt(req.query.v, 10)` anywhere
 * in the handler, `h = '<p>' +` / `req.query.b;` over two lines and then
 * `res.send(h)` was not reported.
 *
 * The HTML sink check keeps an HTML sink only when its line names a tainted
 * variable, once the file has one. The name scan read an assignment one line
 * at a time, so `h` was missing, and the converted `v` was enough to start
 * dropping sinks. The scan now reads a value over its lines, and a name that
 * holds only converted request values, or is found only on a value's later
 * lines, keeps sinks without starting to drop others.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
app.get('/x', (req, res) => {
${body}
});
`;

const reports = async (body: string, sinkType = 'xss'): Promise<boolean> => {
  const ir = await analyze(handler(body), 'r.js', 'javascript');
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

const PARSE = '  const v = parseInt(req.query.v, 10);';
const NUMBER = '  const n = Number(req.query.n);';

describe('#1799: a conversion of another value does not hide a flow', () => {
  const REPORT: Array<[string, string, string?]> = [
    ['a multi-line assignment, parseInt after it', `  let h;\n  h = '<p>' +\n    req.query.b +\n    '</p>';\n${PARSE}\n  res.send(h);`],
    ['a multi-line assignment, parseInt before it', `${PARSE}\n  let h;\n  h = '<p>' +\n    req.query.b;\n  res.send(h);`],
    ['a multi-line assignment, Number() after it', `  let h;\n  h = '<p>'\n    + req.query.b;\n${NUMBER}\n  res.send(h);`],
    ['a multi-line declaration', `  const h = '<p>' +\n    req.query.b;\n${NUMBER}\n  res.send(h);`],
    ['a multi-line property target', `  const o = {};\n  o.h = '<p>' +\n    req.query.b;\n${PARSE}\n  res.send(o.h);`],
    ['a multi-line ternary', `  let h;\n  h = req.query.c\n    ? req.query.b\n    : '';\n${PARSE}\n  res.send(h);`],
    ['a one-line assignment', `  let h;\n  h = '<p>' + req.query.b + '</p>';\n${PARSE}\n  res.send(h);`],
    ['a one-line property target', `  const o = {};\n  o.h = '<p>' + req.query.b;\n${PARSE}\n  res.send(o.h);`],
    ['a converted value used beside the raw one', `${PARSE}\n  let h;\n  h = '<p>' + v +\n    req.query.b;\n  res.send(h);`],
    ['a multi-line assignment into SQL', `  let h;\n  h = 'SELECT ' +\n    req.query.b;\n${PARSE}\n  db.query(h);`, 'sql_injection'],
  ];
  for (const [label, body, sinkType] of REPORT) {
    it(`reports ${label}`, async () => {
      expect(await reports(body, sinkType)).toBe(true);
    });
  }
});

describe('#1799: what stays clean', () => {
  const CLEAN: Array<[string, string, string?]> = [
    ['the converted value itself', `${PARSE}\n  res.send('<p>' + v + '</p>');`],
    ['a multi-line conversion of the request read', `  let h;\n  h = parseInt(\n    req.query.b, 10);\n  db.query('SELECT ' + h);`, 'sql_injection'],
    ['a constant beside a conversion', `  let h;\n  h = '<p>' + parseInt(req.query.b, 10);\n  res.send(h);`],
    ['a constant sent beside a converted value', `${PARSE}\n  const h = '<p>fixed</p>';\n  res.send(h);`],
  ];
  for (const [label, body, sinkType] of CLEAN) {
    it(`keeps ${label} clean`, async () => {
      expect(await reports(body, sinkType)).toBe(false);
    });
  }
});
