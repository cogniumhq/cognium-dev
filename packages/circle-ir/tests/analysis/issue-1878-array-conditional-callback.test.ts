/**
 * cognium-dev#1878 — follow-up to #1866: a function in an array or a conditional
 * sink argument is still a callback for guard-line masking, so an unchecked
 * value read only inside it does not keep a sql_injection flow on the query.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jsWithoutFunctions } from '../../src/analysis/js-guard-lines.js';

const HEAD = `const express = require('express');
const db = require('./db');
const { exec } = require('child_process');
const validator = require('validator');
const z = require('zod');
const ALLOWED_TOOLS = new Set(['ls', 'pwd']);
const ALLOWED_COMMANDS = ['ls', 'pwd'];
const app = express();
`;

const handler = (body: string): string => `${HEAD}app.get('/x', (req, res) => {
  const n = req.query.n;
  const m = req.query.m;
${body}
});
`;

const SQL_GUARD = "  if (!/^[a-z]+$/.test(n)) return res.status(400).end();";
type Result = Awaited<ReturnType<typeof analyze>>;
const flowsOf = (r: Result, type: string) => (r.taint.flows ?? []).filter((f) => f.sink_type === type);

describe('cognium-dev #1878 callback in array or conditional argument', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const quiet: Array<[string, string]> = [
    [
      'a named callback in a values array',
      `${SQL_GUARD}
  const cb = (err, rows) => { res.json({ rows, m }); };
  db.query("SELECT * FROM t ORDER BY " + n, [cb]);`,
    ],
    [
      'an inline callback in a values array',
      `${SQL_GUARD}
  db.query("SELECT * FROM t ORDER BY " + n, [(err, rows) => { res.json({ rows, m }); }]);`,
    ],
    [
      'a named callback chosen by a conditional',
      `${SQL_GUARD}
  const cb = (err, rows) => { res.json({ rows, m }); };
  const useCb = true;
  db.query("SELECT * FROM t ORDER BY " + n, useCb ? cb : null);`,
    ],
    [
      'an inline callback on the true arm of a conditional',
      `${SQL_GUARD}
  const useCb = true;
  db.query("SELECT * FROM t ORDER BY " + n, useCb ? (err, rows) => {
    res.json({ rows, m });
  } : null);`,
    ],
  ];

  for (const [name, body] of quiet) {
    it(`quiet: ${name}`, async () => {
      const r = await analyze(handler(body), 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
    });
  }

  it('jsWithoutFunctions walks array and conditional callback arguments', () => {
    const strip = (stmt: string): string => jsWithoutFunctions(stmt, stmt.indexOf('db'));
    const arrayCb = strip('db.query("x" + n, [(err, rows) => { res.json({ rows, m }); }]);');
    expect(arrayCb).not.toMatch(/\bm\b/);
    const ternaryCb = strip(`db.query("x" + n, useCb ? (err, rows) => {
  res.json({ rows, m });
} : null);`);
    expect(ternaryCb).not.toMatch(/\bm\b/);
  });
});