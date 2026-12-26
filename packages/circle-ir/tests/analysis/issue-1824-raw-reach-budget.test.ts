/**
 * cognium-dev#1824 — `jsRawReachFinder` asks whether the raw request value
 * reaches a sink beside a numeric conversion. It stopped after 256
 * definitions and then credited the conversion, so a raw value on a long chain
 * was dropped. It now visits more definitions, and when it still runs out the
 * flow is kept. The walk keeps its own stack, so no chain overflows the call
 * stack (#1908 review).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = ["const express = require('express');", "const db = require('./db');", 'const app = express();'];

/** The raw `id` goes through `n` chained locals; the query also adds `parseInt(id, 10)`. */
const chained = (n: number): string => [
  ...HEAD,
  "app.get('/x', (req, res) => {",
  '  const id = req.query.id;',
  "  let v0 = 'x' + id;",
  ...Array.from({ length: n }, (_, i) => `  const v${i + 1} = v${i} + '${i}';`),
  `  const sql = 'SELECT ' + v${n} + parseInt(id, 10);`,
  '  db.query(sql);',
  '  res.end();',
  '});',
].join('\n');

/** Only the converted `id` is ever added, `n` times. */
const converted = (n: number): string => [
  ...HEAD,
  "app.get('/x', (req, res) => {",
  '  const id = parseInt(req.query.id, 10);',
  "  let sql = 'SELECT * FROM t WHERE a = ' + id;",
  ...Array.from({ length: n }, (_, i) => `  sql += ' AND c${i} = ' + id;`),
  '  db.query(sql);',
  '  res.end();',
  '});',
].join('\n');

async function sqlFlows(code: string): Promise<number> {
  const r = await analyze(code, 'app.js', 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection').length;
}

describe('#1824 a raw value on a long chain beside a numeric conversion', () => {
  // #1908 review: first in the file, so the call stack is as fresh as in a new
  // process. The walk keeps its own stack, so a chain far past its budget
  // cannot overflow the call stack.
  it('is reported through 5,000 chained locals, far past the walk budget', async () => {
    expect(await sqlFlows(chained(5000))).toBeGreaterThan(0);
  }, 120_000);

  it.each([100, 250, 300, 600])('is reported through %i chained locals', async (n) => {
    expect(await sqlFlows(chained(n))).toBeGreaterThan(0);
  });

  it('is reported when the chain is longer than the walk can follow', async () => {
    expect(await sqlFlows(chained(1100))).toBeGreaterThan(0);
  });

  it.each([100, 300, 600])('a value made only of the converted one stays clean through %i additions', async (n) => {
    expect(await sqlFlows(converted(n))).toBe(0);
  });
});
