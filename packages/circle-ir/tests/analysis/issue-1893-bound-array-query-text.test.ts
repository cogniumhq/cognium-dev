/**
 * cognium-dev#1893: an array of bound values makes the values safe, not the
 * query text beside them. JS/TS only.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

type Language = 'javascript' | 'typescript';

const handler = (body: string, before = ''): string => `const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
${before}
app.get('/x', async (req, res) => {
  const m = req.query.m;
  const id = req.query.id;
  const ids = req.query.ids;
  ${body}
});
`;

async function reported(code: string, language: Language): Promise<boolean> {
  const ir = await analyze(code, language === 'typescript' ? 'src/a.ts' : 'src/a.js', language);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === 'sql_injection');
}

const COLUMNS = "const COLUMNS = { name: 'name', date: 'created_at' };";
const LIST = 'db.query(`SELECT * FROM t WHERE id IN (${marks})`, [...ids]);';

describe.each<[Language]>([['javascript'], ['typescript']])('#1893 %s: a query beside an array of bound values', (language) => {
  it.each<[string, string, string?]>([
    // The table of the issue.
    ['no second argument', 'db.query("SELECT * FROM t WHERE a = " + m);'],
    ['one bound value', 'db.query("SELECT * FROM t WHERE id = ? AND a = " + m, id);'],
    ['concatenation', 'db.query("SELECT * FROM t WHERE id = ? AND a = " + m, [id]);'],
    ['template', 'db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${m}`, [id]);'],
    ['local', 'const sql = "SELECT * FROM t WHERE id = ? AND a = " + m;\n  db.query(sql, [id]);'],
    // Further forms.
    ['the value stands between two literals', `db.query("SELECT * FROM t WHERE a = '" + m + "' AND id = ?", [id]);`],
    ['no placeholder', `db.query("SELECT * FROM t WHERE a = '" + m + "'", [id]);`],
    ['the value is bound too', 'db.query("SELECT * FROM t WHERE id = ? AND a = " + m, [m]);'],
    ['the request read in place', 'db.query("SELECT * FROM t WHERE id = ? AND a = " + req.query.a, [id]);'],
    ['added to a local', 'let sql = "SELECT * FROM t WHERE id = ?";\n  sql += " AND a = " + m;\n  db.query(sql, [id]);'],
    ['the whole query', 'db.query(m, [id]);'],
    ['a function of one line', 'run(m);', 'function run(v) { return db.query(`SELECT * FROM t WHERE id = ? AND a = ${v}`, [1]); }'],
    ['a function inside the called one', 'run(m);', 'function run(v) {\n  return { find: async (key) => {\n    return db.query(`SELECT * FROM t WHERE id = ? AND a = ${v}`, [key]);\n  } };\n}'],
    ['the value comes from a function', 'const v = read(req);\n  db.query("SELECT * FROM t WHERE id = ? AND a = " + v, [id]);', 'function read(r) {\n  return r.query.a;\n}'],
    ['a function around the value in the query', "db.query('SELECT * FROM t WHERE id = ? AND a = ' + clean(m), [clean(id)]);", 'function clean(v) { return v; }'],
    ['a function that builds the query', 'db.query(build(m), [id]);', "function build(v) { return 'SELECT * FROM t WHERE id = ? AND a = ' + v; }"],
    ['the request read in place, with a result', 'const rows = await db.query("SELECT * FROM t WHERE id = ? AND a = " + req.query.a, [req.query.id]);'],
    ['with a callback', 'db.query(`SELECT ${m} FROM t WHERE id = ?`, [id], (e, rows) => { res.json(rows); });'],
    ['built in a function', 'run(m, id);', 'function run(a, id) {\n  db.query("SELECT * FROM t WHERE id = ? AND a = " + a, [id]);\n}'],
    ['given to a function', 'run("SELECT * FROM t WHERE a = " + m, id);', 'function run(sql, id) {\n  db.query(sql, [id]);\n}'],
    ['column names of the body', "const set = Object.keys(req.body).map((c) => `${c} = ?`).join(', ');\n  db.query(`UPDATE t SET ${set} WHERE id = ?`, [id]);"],
    ['a list of the values themselves', "const marks = ids.map((v) => `'${v}'`).join(',');\n  " + LIST],
    ['a copy of the values themselves', "const marks = [...ids].map((v) => v).join(',');\n  " + LIST],
    ['Array.from of the values themselves', "const marks = Array.from(ids, (v) => v).join(',');\n  " + LIST],
    ['the value repeated', "db.query('SELECT * FROM t WHERE id = ? AND a = ' + m.repeat(2), [id]);"],
    ['an arm holds the value', "const c = id ? m : 'name';\n  db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + c, [id]);"],
    ['the tested value itself', "const c = m ? m : 'name';\n  db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + c, [id]);"],
    ['the tested value itself, in place', "db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + (m ? m : 'name'), [id]);"],
    ['the first of two alternatives', "db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + (m || id && 'name'), [id]);"],
    ['the right side of &&', "db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + (id && m), [id]);"],
    ['assigned in the test', "let a;\n  const c = (a = m) ? a : 'name';\n  db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + c, [id]);"],
    ['a table that holds the value', "const T = { a: m };\n  const c = T[id];\n  db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + c, [id]);"],
    ['a table that is changed', "T.b = m;\n  db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${T[id]}`, [id]);", "const T = { a: 'a' };"],
    ['the value when the table has none', 'db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${COLUMNS[m] || m}`, [id]);', COLUMNS],
  ])('is reported: %s', async (_name, body, before) => {
    expect(await reported(handler(body, before), language)).toBe(true);
  });

  it.each<[string, string, string?]>([
    ['the value is bound', 'db.query("SELECT * FROM t WHERE a = ?", [m]);'],
    ['fixed text without a placeholder', "db.query('CALL p', [m]);"],
    ['constant query', 'const sql = "SELECT * FROM t WHERE a = ?";\n  db.query(sql, [m]);'],
    ['constant query of the file', 'db.query(SQL, [m]);', 'const SQL = "SELECT * FROM t WHERE a = ?";'],
    ['imported query', 'db.query(SQL, [m]);', "const { SQL } = require('./queries');"],
    ['member of an import', 'db.query(queries.byName, [m]);', "const queries = require('./queries');"],
    ['the query is a parameter', 'run("SELECT * FROM t WHERE a = ?", m);', 'function run(sql, v) {\n  return db.query(sql, [v]);\n}'],
    ['the query is a parameter of a method', 'new Dao().q("SELECT * FROM t WHERE a = ?", m);', 'class Dao {\n  q(sql, v) { return db.query(sql, [v]); }\n}'],
    ['the name of a variable in the text', "db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + mysql.escapeId(m), [id]);"],
    ['a list of ?', "const marks = ids.map(() => '?').join(',');\n  " + LIST],
    ['a list of ? in place', "db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, [...ids]);"],
    ['a list of ? in the query local', "const sql = `SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`;\n  db.query(sql, [...ids]);"],
    ['a list of $1, $2', "const marks = ids.map((_, i) => `$${i + 1}`).join(',');\n  " + LIST],
    ['a list of ? from a copy', "const marks = [...ids].map(() => '?').join(',');\n  " + LIST],
    ['a list of ? from the value or nothing', "const marks = (ids || []).map(() => '?').join(',');\n  " + LIST],
    ['Array(n).fill', "const marks = Array(ids.length).fill('?').join(',');\n  " + LIST],
    ['new Array(n).fill in place', "db.query(`SELECT * FROM t WHERE id IN (${new Array(ids.length).fill('?').join(',')})`, [...ids]);"],
    ['Array.from with a callback', "const marks = Array.from(ids, () => '?').join(',');\n  " + LIST],
    ['Array.from of a length', "const marks = Array.from({ length: ids.length }, (_, i) => `$${i + 1}`).join(',');\n  " + LIST],
    ['repeat', "const marks = '?,'.repeat(ids.length).slice(0, -1);\n  " + LIST],
    ['a placeholder by number', "const values = [id];\n  let sql = 'SELECT * FROM t WHERE id = $1';\n  if (m) { values.push(m); sql += ` AND a = $${values.length}`; }\n  db.query(sql, [...values]);"],
    ['checked column', "if (!['name', 'date'].includes(m)) return res.status(400).end();\n  db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${m}`, [id]);"],
    ['column from a table of the file', "const c = COLUMNS[m] || 'name';\n  db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${c}`, [id]);", COLUMNS],
    ['column from a table of the handler', `${COLUMNS}\n  const c = COLUMNS[m] || 'name';\n  db.query(\`SELECT * FROM t WHERE id = ? ORDER BY \${c}\`, [id]);`],
    ['column from a table in place', "db.query(`SELECT * FROM t WHERE id = ? ORDER BY ${COLUMNS[m] || 'name'}`, [id]);", COLUMNS],
    ['chosen order', "const dir = m === 'desc' ? 'DESC' : 'ASC';\n  db.query(`SELECT * FROM t WHERE id = ? ORDER BY a ${dir}`, [id]);"],
    ['chosen order by a call', "const dir = String(m).toLowerCase() === 'desc' ? 'DESC' : 'ASC';\n  db.query(`SELECT * FROM t WHERE id = ? ORDER BY a ${dir}`, [id]);"],
    ['chosen order in place', "db.query(`SELECT * FROM t WHERE id = ? ORDER BY a ${m ? 'DESC' : 'ASC'}`, [id]);"],
    ['a part that is only there with a value', "db.query(`SELECT * FROM t WHERE id = ? ${m && 'AND a = ?'}`, [id, m]);"],
    ['a condition that is only there with a value', "let sql = 'SELECT * FROM t WHERE id = ?';\n  if (m) sql += ' AND a = ?';\n  db.query(sql, [id, m]);"],
    ['a list of conditions', "const where = ['id = ?'];\n  const values = [id];\n  if (m) { where.push('a = ?'); values.push(m); }\n  db.query('SELECT * FROM t WHERE ' + where.join(' AND '), [...values]);"],
    ['fixed column names', "const set = ['a', 'b'].map((c) => `${c} = ?`).join(', ');\n  db.query(`UPDATE t SET ${set} WHERE id = ?`, [m, id]);"],
    ['table name of the file', 'db.query(`SELECT * FROM ${TABLE} WHERE id = ?`, [id]);', "const TABLE = 'users';"],
    ['table name of the environment', 'db.query(`SELECT * FROM ${process.env.TABLE} WHERE id = ?`, [id]);'],
    ['a call on the bound value', 'db.query(SQL, [m.trim()]);', "const { SQL } = require('./queries');"],
    ['the bound value goes through a function', 'db.query(SQL, [clean(m), clean(req.query.a)]);', "const { SQL } = require('./queries');\nfunction clean(v) { return v; }"],
    ['the bound value is read in place', 'const rows = await db.query(SQL, [req.query.m, req.query.a.trim()]);', "const { SQL } = require('./queries');"],
    ['a callback uses the value', 'db.query(SQL, [1], (e, rows) => { res.json(rows.filter((r) => r.a === m)); });', "const { SQL } = require('./queries');"],
    ['a function binds its parameter', 'run(m);', "const { COLS } = require('./cols');\nfunction run(v) {\n  return db.query(`SELECT ${COLS} FROM t WHERE a = ?`, [v]);\n}"],
    ['a function of one line binds its parameter', 'run(m);', "const { COLS } = require('./cols');\nfunction run(v) { return db.query(`SELECT ${COLS} FROM t WHERE a = ?`, [v]); }"],
    ['a function inside the called one binds its own parameter', 'run(m);', "const { COLS } = require('./cols');\nfunction run(v) {\n  return { find: async (key) => {\n    return db.query(`SELECT ${COLS} FROM t WHERE a = ?`, [key]);\n  } };\n}"],
    ['the bound value comes from a function', 'const v = read(req);\n  const rows = await db.query(COLS, [v]);', "const { COLS } = require('./cols');\nfunction read(r) {\n  return r.query.a;\n}"],
    ['number', 'const n = parseInt(m, 10);\n  db.query(`SELECT * FROM t WHERE id = ? LIMIT ${n}`, [id]);'],
    ['number in place', 'db.query(`SELECT * FROM t WHERE id = ? LIMIT ${Number(m)}`, [id]);'],
  ])('is quiet: %s', async (_name, body, before) => {
    expect(await reported(handler(body, before), language)).toBe(false);
  });
});

describe('#1893 across files', () => {
  const project = async (files: Record<string, string>): Promise<string[]> => {
    const result = await analyzeProject(Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'javascript' as const })));
    const own = result.files.flatMap(({ file, analysis }) => (analysis.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection').map(() => file));
    const cross = result.taint_paths.filter((p) => p.sink.type === 'sql_injection').map((p) => p.sink.file);
    return [...new Set([...own, ...cross])];
  };
  const DAO = `const mysql = require('mysql');
const db = mysql.createConnection({});
function run(sql, value) {
  return db.query(sql, [value]);
}
module.exports = { run };
`;
  const app = (call: string): string => `const express = require('express');
const { run } = require('./dao');
const { BY_NAME } = require('./queries');
const app = express();
app.get('/x', (req, res) => {
  const m = req.query.m;
  ${call}
  res.end();
});
`;
  const QUERIES = "const BY_NAME = 'SELECT * FROM t WHERE a = ?';\nmodule.exports = { BY_NAME };\n";

  it.each<[string, string, boolean]>([
    ['the query is built from the request', 'run("SELECT * FROM t WHERE a = " + m, 1);', true],
    ['the query is built in the call', 'run("SELECT * FROM t WHERE a = " + req.query.a, 1);', true],
    ['the bound value is read in the call', 'run(BY_NAME, req.query.a);', false],
    ['the value is bound', 'run("SELECT * FROM t WHERE a = ?", m);', false],
    ['the value is bound to an imported query', 'run(BY_NAME, m);', false],
  ])('%s', async (_name, call, want) => {
    const files = await project({ 'src/app.js': app(call), 'src/dao.js': DAO, 'src/queries.js': QUERIES });
    expect(files.length > 0).toBe(want);
  });

  it('an imported query in the call itself is quiet', async () => {
    const code = `const express = require('express');
const db = require('mysql').createConnection({});
const { BY_NAME } = require('./queries');
const app = express();
app.get('/x', (req, res) => {
  db.query(BY_NAME, [req.query.m]);
});
`;
    expect(await project({ 'src/app.js': code, 'src/queries.js': QUERIES })).toEqual([]);
  });
});

it('#1893 the sink names the query as its only dangerous argument', async () => {
  const ir = await analyze(handler('const sql = "SELECT * FROM t WHERE a = ?";\n  db.query(sql, [m]);'), 'src/a.js', 'javascript');
  expect(ir.taint.sinks.filter((s) => s.type === 'sql_injection').map((s) => s.argPositions)).toEqual([[0]]);
});

it('#1893 another language keeps the rule for an array', async () => {
  const code = `from flask import Flask, request
import sqlite3
app = Flask(__name__)
@app.route('/x')
def x():
    ids = request.args.getlist('ids')
    marks = ",".join(["?"] * len(ids))
    cur = sqlite3.connect('a.db').cursor()
    cur.execute(f"SELECT * FROM t WHERE id IN ({marks})", [*ids])
    return 'ok'
`;
  const ir = await analyze(code, 'app.py', 'python');
  expect((ir.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection')).toEqual([]);
});
