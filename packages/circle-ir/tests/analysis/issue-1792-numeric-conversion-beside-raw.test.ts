/**
 * cognium-dev#1792: `Number(x)`, `parseInt(x)` and `parseFloat(x)` cleaned
 * more than the value they return. In `const n = Number(a); const s = a + n`
 * the raw `a` still reached the sink, and so did `v` after a branch that
 * converted it on one path only, but neither was reported: the conversion was
 * credited as a sanitizer on its line for every value whose chain passed it.
 *
 * A JS/TS numeric conversion is now credited only when no chain from the use
 * back to the source carries the raw value past it. A def the control-flow
 * graph shows replaced on every path does not reach the use. Other
 * sanitizers are unchanged.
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

const reports = async (body: string, lang: 'javascript' | 'typescript' = 'javascript'): Promise<boolean> => {
  const ir = await analyze(handler(body), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === 'sql_injection');
};

beforeAll(async () => {
  await initAnalyzer();
});

const SINK = "  db.query('SELECT ' + s);";
const SINK_V = "  db.query('SELECT ' + v);";

describe('#1792: the raw value beside a numeric conversion is reported', () => {
  const REPORT: Array<[string, string]> = [
    ['Number() beside the raw value', `  const a = req.query.a;\n  const n = Number(a);\n  const s = a + n;\n${SINK}`],
    ['parseInt() beside the raw value', `  const a = req.query.a;\n  const n = parseInt(a, 10);\n  const s = a + n;\n${SINK}`],
    ['parseFloat() beside the raw value', `  const a = req.query.a;\n  const n = parseFloat(a);\n  const s = a + n;\n${SINK}`],
    ['Number.parseInt() beside the raw value', `  const a = req.query.a;\n  const n = Number.parseInt(a, 10);\n  const s = a + n;\n${SINK}`],
    ['the raw value and its conversion in one value', `  const a = req.query.a;\n  const s = a + Number(a);\n${SINK}`],
    ['a raw second declarator beside the conversion', `  const a = req.query.a;\n  const n = Number(a), s = a;\n${SINK}`],
    ['a branch that converts on one path only (braces on one line)', `  let v = req.query.a;\n  if (req.query.c) { v = Number(v); }\n${SINK_V}`],
    ['a branch that converts on one path only (block)', `  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  }\n${SINK_V}`],
    ['parseInt() on one path only', `  let v = req.query.a;\n  if (req.query.c) { v = parseInt(v, 10); }\n${SINK_V}`],
  ];
  for (const [label, body] of REPORT) {
    it(`reports ${label}`, async () => {
      expect(await reports(body)).toBe(true);
    });
  }
});

describe('#1792: what stays clean', () => {
  const CLEAN: Array<[string, string]> = [
    ['only the Number() result', "  const a = req.query.a;\n  const n = Number(a);\n  db.query('SELECT ' + n);"],
    ['only the parseInt() result', "  const a = req.query.a;\n  const n = parseInt(a, 10);\n  db.query('SELECT ' + n);"],
    ['only the parseFloat() result', "  const a = req.query.a;\n  const n = parseFloat(a);\n  db.query('SELECT ' + n);"],
    ['a conversion of the request read', "  const n = Number(req.query.a);\n  db.query('SELECT ' + n);"],
    ['v = Number(v) on the only path', `  let v = req.query.a;\n  v = Number(v);\n${SINK_V}`],
    ['v = parseFloat(v) on the only path', `  let v = req.query.a;\n  v = parseFloat(v);\n${SINK_V}`],
    ['a conversion in both arms of an if / else', `  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  } else {\n    v = parseInt(v, 10);\n  }\n${SINK_V}`],
    ['a conversion in both arms without braces', `  let v = req.query.a;\n  if (req.query.c) v = Number(v);\n  else v = parseInt(v, 10);\n${SINK_V}`],
    ['a converted value added to a constant', "  const a = req.query.a;\n  const s = 'x' + Number(a);\n  db.query('SELECT ' + s);"],
  ];
  for (const [label, body] of CLEAN) {
    it(`keeps ${label} clean`, async () => {
      expect(await reports(body)).toBe(false);
    });
  }
});
