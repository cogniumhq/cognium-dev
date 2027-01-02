/**
 * cognium-dev#2159: JS: a query that is written in the file, with a check, a
 * position or a chosen word of a request value in it, is no sql_injection.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const HEAD = `const db = require('mysql').createConnection({});
const app = require('express')();
const { TABLE } = require('./tables');
const WORDS = { a: 'x', b: 'y' };
`;
const handler = (body: string): string => `${HEAD}app.get('/', (req, res) => {\n  const n = req.query.n;\n  ${body}\n  res.end();\n});\n`;
const helper = (body: string): string => `${HEAD}function find(n) {\n  ${body}\n}\napp.get('/', (req, res) => {\n  find(req.query.n);\n  res.end();\n});\n`;

async function injections(code: string): Promise<number> {
  return ((await analyze(code, 'app.js', 'javascript')).taint.flows ?? []).filter(f => f.sink_type === 'sql_injection').length;
}

beforeAll(async () => { await initAnalyzer(); });

describe('#2159: a query of the file itself', () => {
  it.each([
    "n.indexOf('a')", 'typeof n', "(n === 'a')", '/a/.test(n)', "n.startsWith('a')", '!n', "(n === 'a' ? 'x' : 'y')", '(n ? 1 : 2)', 'WORDS[n]', '+n',
  ])('is quiet with %s', async value => {
    for (const code of [handler, helper]) {
      expect(await injections(code(`db.query('SELECT a FROM t ORDER BY ' + ${value});`))).toBe(0);
      expect(await injections(code(`db.query(\`SELECT a FROM t ORDER BY \${${value}}\`, (e, rows) => rows);`))).toBe(0);
    }
  });

  it('is quiet through a local and with bound values', async () => {
    expect(await injections(handler("let q = 'SELECT a FROM t';\n  if (n) q += ' ORDER BY ' + (n === 'a' ? 'x' : 'y');\n  db.query(q);"))).toBe(0);
    expect(await injections(handler("db.query('SELECT a FROM t WHERE b = ? ORDER BY ' + (n === 'a' ? 'x' : 'y'), [n]);"))).toBe(0);
  });

  it.each([
    "'SELECT a FROM t WHERE b = ' + n",
    "'SELECT a FROM t WHERE b = ' + (n === 'a' ? 'x' : n)",
    "'SELECT a FROM t WHERE b = ' + (n || 'x')",
    "'SELECT a FROM t WHERE b = ' + n.length",
    "'SELECT a FROM t WHERE b = ' + n.indexOf('a') + n",
    "'SELECT a FROM t WHERE b = ' + n.slice(1)",
    "'SELECT a FROM ' + TABLE + ' WHERE b = ' + n",
    '`SELECT a FROM t WHERE b = ${n}`',
  ])('reports %s', async query => {
    for (const code of [handler, helper]) expect(await injections(code(`db.query(${query});`))).toBeGreaterThan(0);
  });

  it('reports a local that gets the value later, and a table that the request changes', async () => {
    expect(await injections(handler("let q = 'SELECT a FROM t';\n  if (n) q += ' WHERE b = ' + n;\n  db.query(q);"))).toBeGreaterThan(0);
    expect(await injections(handler("const WORD = { a: 'x' };\n  Object.assign(WORD, req.query);\n  db.query('SELECT a FROM t ORDER BY ' + WORD[n]);"))).toBeGreaterThan(0);
  });

  it.each([
    'const more = COLS; more.push(n);', 'COLS.sort().push(n);', 'const more = COLS.sort(); more.push(n);', 'addTo(COLS, n);',
    'const o = { COLS }; o.COLS.push(n);', 'COLS.forEach((c, i, all) => { all[i] = n; });', '[1].map(addTo.bind(null, COLS));',
  ])('reports a list that is changed by another name: %s', async change => {
    expect(await injections(handler(`const COLS = ['a', 'b'];\n  ${change}\n  db.query('SELECT ' + COLS[n] + ' FROM t');`))).toBeGreaterThan(0);
  });

  it.each([
    "console.log(COLS);", "const all = [...COLS, 'c'];", 'const has = COLS.includes(n);', 'const keys = Object.keys(COLS);', 'COLS.forEach((c, i) => total(c, i));',
  ])('is quiet with a list that is only read: %s', async read => {
    expect(await injections(handler(`const COLS = ['a', 'b'];\n  ${read}\n  db.query('SELECT ' + COLS[n] + ' FROM t');`))).toBe(0);
  });
});
