/**
 * cognium-dev#1795: a request value on a later line of a JS/TS assignment was
 * not a source. `v = '<p>' +` with `req.query.b;` below it, a property target
 * (`o.v = …`), and an initialiser outside a route handler were missed,
 * because the assignment scan read one line at a time.
 *
 * The scan now reads the whole value over its lines. The source stays on the
 * assignment's line, as for the one-line form. A value that holds a function
 * is not read past its line, and a value converted or sanitized as a whole
 * stays clean. Sanitizers called on the value's later lines count on its
 * first line, as they do when the value fits on one line, when no input is
 * read outside them.
 *
 * Also: the whole-value reader gave up after 16 lines of comments and took
 * the value as complete; it now leaves such a value unjudged.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const validator = require('validator');
const app = express();
app.get('/x', (req, res) => {
${body}
});
`;

const flowsOf = async (code: string, sinkType = 'xss') => {
  const ir = await analyze(code, 'r.js', 'javascript');
  return (ir.taint.flows ?? []).filter((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1795: a request value on a later line of an assignment is a source', () => {
  const REPORT: Array<[string, string]> = [
    ['an operator ending the first line', "  let v;\n  v = '<p>' +\n    req.query.b;\n  res.send(v);"],
    ['an operator starting the second line', "  let v;\n  v = '<p>'\n    + req.query.b;\n  res.send(v);"],
    ['a ternary over three lines', "  let v;\n  const flag = 1;\n  v = flag\n    ? req.query.b\n    : '';\n  res.send(v);"],
    ['= ending the first line', "  let v;\n  v =\n    req.query.b;\n  res.send(v);"],
    ['a template literal over two lines', "  let v;\n  v = `<p>\n    ${req.query.b}`;\n  res.send(v);"],
    ['a property target, operator ending the line', "  const o = {};\n  o.v = '<p>' +\n    req.query.b;\n  res.send(o.v);"],
    ['a property target, operator starting the line', "  const o = {};\n  o.v = '<p>'\n    + req.query.b;\n  res.send(o.v);"],
    ['a property target, a ternary', "  const o = {};\n  const flag = 1;\n  o.v = flag\n    ? req.query.b\n    : '';\n  res.send(o.v);"],
    ['two statements on the first line', "  let v; v = '<p>' +\n    req.query.b;\n  res.send(v);"],
    ['a ternary with one raw arm on a later line', "  let v;\n  const flag = 1;\n  v = flag\n    ? validator.escape(req.query.a)\n    : req.query.b;\n  res.send(v);"],
    ['a sanitized arm beside a raw read on the first line', "  let v;\n  v = req.query.c +\n    validator.escape(req.query.a);\n  res.send(v);"],
    ['a comment line inside the value', "  let v;\n  v = '<p>' +\n    // the name\n    req.query.b;\n  res.send(v);"],
  ];
  for (const [label, body] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flowsOf(handler(body))).length).toBeGreaterThan(0);
    });
  }

  it('reports an initialiser over two lines outside a route handler', async () => {
    const code = "function build(req, res) {\n  const v = '<p>' +\n    req.query.b;\n  res.send(v);\n}\nmodule.exports = build;\n";
    expect((await flowsOf(code)).length).toBeGreaterThan(0);
  });

  it('puts the source on the assignment line, once, as the one-line form does', async () => {
    const one = await flowsOf(handler("  let v;\n  v = '<p>' + req.query.b;\n  res.send(v);"));
    const two = await flowsOf(handler("  let v;\n  v = '<p>' +\n    req.query.b;\n  res.send(v);"));
    expect(one.map((f) => f.source_line)).toEqual([6]);
    expect(two.map((f) => f.source_line)).toEqual([6]);
    const ir = await analyze(handler("  let v;\n  v = '<p>' +\n    req.query.b;\n  res.send(v);"), 'r.js', 'javascript');
    expect(ir.taint.sources.filter((s) => s.variable === 'v')).toHaveLength(1);
  });

  it('reports a test whose continuation follows more than 16 comment lines', async () => {
    const comments = Array.from({ length: 17 }, (_, i) => `    // note ${i}`).join('\n');
    const body = `  let v;\n  v = req.query.a == null\n${comments}\n    ? '' : req.query.b;\n  res.send(v);`;
    expect((await flowsOf(handler(body))).length).toBeGreaterThan(0);
  });
});

describe('#1795: what stays clean', () => {
  const CLEAN: Array<[string, string, string?]> = [
    ['a sanitizer over two lines', "  let v;\n  v = validator.escape(\n    req.query.b);\n  res.send(v);"],
    ['a sanitizer around a concatenation over two lines', "  let v;\n  v = validator.escape('<p>' +\n    req.query.b);\n  res.send(v);"],
    ['a conversion over two lines', "  let v;\n  v = +req.query.b ||\n    0;\n  res.send('<p>' + v);"],
    ['parseInt over two lines', "  let v;\n  v = parseInt(\n    req.query.b, 10);\n  db.query('SELECT ' + v);", 'sql_injection'],
    ['a function whose body reads the request', "  let handler;\n  handler = async (r, s) => {\n    s.send(req.query.b);\n  };\n  res.send(String(handler));"],
    ['an object with a method that reads the request', "  let o;\n  o = {\n    run() { return req.query.b; },\n  };\n  res.send(String(o.x));"],
    ['a call with a callback over two lines', "  let v;\n  v = [1, 2].map(\n    (x) => req.query.b + x);\n  res.send(String(v.length));"],
    ['an object passed to a call over several lines', "  let r;\n  r = JSON.stringify(\n    { headers: { token: req.query.b } },\n  ).length;\n  res.send(String(r));"],
    ['a value replaced before the sink', "  let v;\n  v = '<p>' +\n    req.query.b;\n  v = 'fixed';\n  res.send(v);"],
    ['a ternary whose arms are both sanitized on later lines', "  let v;\n  const flag = 1;\n  v = flag\n    ? validator.escape(req.query.a)\n    : validator.escape(req.query.b);\n  res.send(v);"],
    ['a declaration whose arms are both sanitized on later lines', "  const flag = 1;\n  const v = flag\n    ? validator.escape(req.query.a)\n    : validator.escape(req.query.b);\n  res.send(v);"],
  ];
  for (const [label, body, sinkType] of CLEAN) {
    it(`keeps ${label} clean`, async () => {
      const code = handler(sinkType ? `  const db = require('mysql').createConnection({});\n${body}` : body);
      expect(await flowsOf(code, sinkType)).toEqual([]);
    });
  }
});
