/**
 * cognium-dev#1846 — in a loop written on one line, the data-flow chains of the
 * line tie every name read on it to every local defined on it. The cross-file
 * walk from the loop's inline source now follows a chain into a local of the
 * body only when the value is read inside that local's own assignment.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const lib = "const db = require('./db');\nexports.run = (sql) => db.query(sql);\n";
const app = (body: string): string => `const { run } = require('./lib');
const express = require('express');
const app = express();
app.get('/x', (req, res) => {
${body}
  res.end();
});
`;
async function paths(body: string): Promise<number> {
  const r = await analyzeProject([
    { code: app(body), filePath: 'app.js', language: 'javascript' },
    { code: lib, filePath: 'lib.js', language: 'javascript' },
  ]);
  return (r.taint_paths ?? []).filter((p) => p.sink?.type === 'sql_injection' && p.sink?.file === 'lib.js').length;
}

const LOOP = 'for (const [k, v] of Object.entries(req.query))';

describe('#1846 an unrelated local in a one-line loop body', () => {
  it.each([
    ['beside a local read from the loop value (the issue example)', `{ const a = v.length; const n = ledger.next(); run('SELECT ' + n); }`],
    ['beside a local built from the loop value', `{ const a = 'x' + v; const n = ledger.next(); run('SELECT ' + n); }`],
    ['beside a local read from the first name', `{ const a = k.length; const n = ledger.next(); run('SELECT ' + n); }`],
    ['in one declaration with a local read from the loop value', `{ const a = v.length, n = ledger.next(); run('SELECT ' + n); }`],
    ['set again with a fixed value', `{ const a = v.length; let n = 'a'; n = ledger.next(); run('SELECT ' + n); }`],
  ])('has no path: %s', async (_label, body) => {
    expect(await paths(`  ${LOOP} ${body}`)).toBe(0);
  });

  it.each([
    ['a local built from the loop value', `{ const n = 'x' + v; run(n); }`],
    ['a local built from a local read from the loop value', `{ const a = v.length; const n = 'x' + a; run(n); }`],
    ['a local built from a local built from the loop value', `{ const a = 'x' + v; const n = a.trim(); run(n); }`],
    ['the related local passed beside the unrelated one', `{ const a = 'x' + v; const n = ledger.next(); run('SELECT ' + n + a); }`],
    ['a template with the loop value', '{ const n = `SELECT ${v}`; run(n); }'],
    ['a later declarator built from the loop value', `{ const a = v.length, n = 'x' + v; run(n); }`],
    ['a destructured local', `{ const { x } = { x: v }; run(x); }`],
    ['a local built from the first name', `{ const n = 'x' + k; run(n); }`],
    ['a conditional value', `{ const n = v ? 'x' + v : ''; run(n); }`],
    ['a call on the loop value', `{ const n = f(v, 1); run(n); }`],
    ['a local set again from the loop value', `{ let n = 'a'; n = 'x' + v; run(n); }`],
  ])('still reports: %s', async (_label, body) => {
    expect(await paths(`  ${LOOP} ${body}`)).toBe(1);
  });

  it('still reports an outer name the loop adds to, read after it', async () => {
    expect(await paths(`  let n = ''; ${LOOP} { n += v; } run(n);`)).toBe(1);
  });
});
