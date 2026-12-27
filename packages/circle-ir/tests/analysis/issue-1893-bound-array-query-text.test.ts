/**
 * cognium-dev#1893: an array of bound values makes the values safe, not the
 * query text beside them. JS/TS only.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

type Language = 'javascript' | 'typescript';

const handler = (body: string, before = '', after = ''): string => `const express = require('express');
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
${after}`;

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

const ORDER = "'SELECT * FROM t WHERE id = ? ORDER BY ' + ";
const by = (text: string): string => `await db.query(${ORDER}${text}, [id]);`;
const LISTS = "const SORTS = ['name', 'age'];\nconst ALLOWED = new Set(['name', 'age']);\nconst COLUMNS = { name: 'name', age: 'age' };";
const RUN = 'function run(sql, value) {\n  return db.query(sql, [value]);\n}\n';
const RUN_ROWS = 'function run(sql, value) {\n  return db.query(\n    sql,\n    [value],\n  );\n}\n';
const RUN_LINE = 'function run(sql, value) { return db.query(sql, [value]); }\n';
const ROWS = 'async function rows(sql, a, b) {\n  const [found] = await db.query(sql, [a, b]);\n  return found;\n}\n';
const LIST_BY = "async function list(order, key) { const sql = 'SELECT * FROM t WHERE id = ? ORDER BY ' + order; return db.query(sql, [key]); }\n";
const SET = "db.query(`UPDATE t SET ${cols.map((c) => c + ' = ?').join(', ')} WHERE id = ?`, [id]);";
const WHERE = "db.query('SELECT * FROM t WHERE ' + where.join(' AND '), [id]);";

describe('#1893 a request value that only chooses, counts or is checked', () => {
  // Each name, the form that is quiet, the same with the raw value in the text.
  it.each<[string, string, string]>([
    ['a choice in place', by("(req.query.d === 'desc' ? 'DESC' : 'ASC')"), by("(req.query.d === 'desc' ? 'DESC' : req.query.d)")],
    ['a choice in place in a template', "db.query(`SELECT * FROM t WHERE id = ? ${req.query.all ? '' : ' AND a = 1'}`, [id]);", "db.query(`SELECT * FROM t WHERE id = ? ${req.query.all ? req.query.all : ' AND a = 1'}`, [id]);"],
    ['a table in place', by("(COLUMNS[req.query.s] || 'name')"), by('(COLUMNS[req.query.s] || req.query.s)')],
    ['a table with an entry of its own as the default', by('(COLUMNS[m] || COLUMNS.name)'), by('(COLUMNS[m] || m)')],
    ['the table tells if the value is known', by("(COLUMNS[m] ? m : 'name')"), by("(COLUMNS[id] ? m : 'name')")],
    ['the value is a key of the table', by("(m in COLUMNS ? m : 'name')"), by("(id in COLUMNS ? m : 'name')")],
    ['a list decides in place', by("(SORTS.includes(req.query.s) ? req.query.s : 'name')"), by("(SORTS.includes(req.query.t) ? req.query.s : 'name')")],
    ['a list rejects', `if (!SORTS.includes(m)) return res.end();\n  ${by('m')}`, `if (!SORTS.includes(id)) return res.end();\n  ${by('m')}`],
    ['a set rejects', `if (!ALLOWED.has(m)) return res.end();\n  ${by('m')}`, `if (ALLOWED.has(m)) return res.end();\n  ${by('m')}`],
    ['a list rejects, with ||', `if (!id || !SORTS.includes(m)) return res.end();\n  ${by('m')}`, `if (!SORTS.includes(m) && id) return res.end();\n  ${by('m')}`],
    ['a list rejects what is read in place', `if (!SORTS.includes(req.query.s)) return res.end();\n  ${by('req.query.s')}`, `if (!SORTS.includes(req.query.s)) return res.end();\n  req.query.s = m;\n  ${by('req.query.s')}`],
    ['a list replaces', `let s = m;\n  if (!SORTS.includes(s)) s = 'name';\n  ${by('s')}`, `let s = m;\n  if (!SORTS.includes(s)) s = req.query.z;\n  ${by('s')}`],
    ['a list rejects before a new value', `let s = m;\n  if (!SORTS.includes(s)) return res.end();\n  s = 'age';\n  ${by('s')}`, `let s = m;\n  if (!SORTS.includes(s)) return res.end();\n  s = req.query.z;\n  ${by('s')}`],
    ['a list rejects by a return', `if (!SORTS.includes(m)) { res.end(); return; }\n  ${by('m')}`, `if (!SORTS.includes(m)) console.log('unknown');\n  ${by('m')}`],
    ['a list rejects in front', `if (!SORTS.includes(m)) return res.end();\n  ${by('m')}`, `${by('m')}\n  if (!SORTS.includes(m)) return res.end();`],
    ['a list of the program', `const list = ['name'];\n  if (!list.includes(m)) return res.end();\n  ${by('m')}`, `const list = ['name'];\n  list.push(id);\n  if (!list.includes(m)) return res.end();\n  ${by('m')}`],
    ['a table that is copied into', `const T = {};\n  Object.assign(T, COLUMNS);\n  ${by("(T[m] || 'name')")}`, `const T = { a: 'a' };\n  Object.assign(T, req.query);\n  ${by('T[id]')}`],
    ['a word pattern rejects', `if (!/^[a-z_]+$/.test(m)) return res.end();\n  ${by('m')}`, `if (!/[a-z_]+/.test(m)) return res.end();\n  ${by('m')}`],
    ['a placeholder by number', "const params = [id];\n  params.push(m);\n  await db.query('SELECT * FROM t WHERE id = $1 AND a = $' + params.length, [...params]);", "const params = [id];\n  params.push(m);\n  await db.query('SELECT * FROM t WHERE id = $1 AND a = ' + params[1], [...params]);"],
    ['a length', "await db.query('SELECT * FROM t WHERE id = ? AND length(a) > ' + m.length, [id]);", "await db.query('SELECT * FROM t WHERE id = ? AND length(a) > ' + m.trim(), [id]);"],
    ['keys that a set lets through', `const cols = Object.keys(req.body).filter((k) => ALLOWED.has(k));\n  ${SET}`, `const cols = Object.keys(req.body).filter((k) => !ALLOWED.has(k));\n  ${SET}`],
    ['names of the program that the body has', `const cols = [...ALLOWED].filter((k) => k in req.body);\n  ${SET}`, `const cols = Object.keys(req.body).filter((k) => k);\n  ${SET}`],
    ['keys that a loop lets through', `const where = [];\n  for (const [k, v] of Object.entries(req.query)) {\n    if (!ALLOWED.has(k)) continue;\n    where.push(k + ' = ?');\n  }\n  ${WHERE}`, `const where = [];\n  for (const [k, v] of Object.entries(req.query)) {\n    if (!ALLOWED.has(v)) continue;\n    where.push(k + ' = ?');\n  }\n  ${WHERE}`],
    ['the value beside a key that a loop lets through', `const where = [];\n  for (const k of Object.keys(req.query)) {\n    if (!ALLOWED.has(k)) continue;\n    where.push(k + ' = ?');\n  }\n  ${WHERE}`, `const where = [];\n  for (const [k, v] of Object.entries(req.query)) {\n    if (!ALLOWED.has(k)) continue;\n    where.push(k + ' = ' + v);\n  }\n  ${WHERE}`],
    ['a call over several rows', "await db.query(\n    'SELECT * FROM t WHERE a = ? ORDER BY ' +\n      (COLUMNS[m] || 'name'),\n    [\n      m,\n      req.query.z,\n    ],\n  );", "await db.query(\n    'SELECT * FROM t WHERE a = ? ORDER BY ' +\n      (COLUMNS[m] || m),\n    [\n      id,\n    ],\n  );"],
    ['conditions of a callback', `const where = [];\n  ['a', 'b'].forEach((k) => { if (req.query[k]) where.push(k + ' = ?'); });\n  ${WHERE}`, `const where = [];\n  Object.keys(req.query).forEach((k) => { where.push(k + ' = ?'); });\n  ${WHERE}`],
  ])('%s', async (_name, quiet, raw) => {
    expect(await reported(handler(quiet, LISTS), 'javascript')).toBe(false);
    expect(await reported(handler(raw, LISTS), 'javascript')).toBe(true);
  });
});

describe.each<[string, boolean, string]>([
  ['above the handler', true, ''], ['below the handler', false, ''],
  ['exported, above the handler', true, 'module.exports = { app, NAME };\n'], ['exported, below the handler', false, 'module.exports = { app, NAME };\n'],
])('#1893 a helper with a bound array %s', (_place, above, exported) => {
  // Each name, its helper, a call with a fixed text, the same with a raw one.
  it.each<[string, string, string, string]>([
    ['the query is given', RUN, "await run('SELECT * FROM t WHERE a = ?', m);", "await run('SELECT * FROM t WHERE a = ' + m, id);"],
    ['the query is given to one line', RUN_LINE, "await run('SELECT * FROM t WHERE a = ?', m);", "await run('SELECT * FROM t WHERE a = ' + m, id);"],
    ['the query is given, over several rows', RUN_ROWS, "await run(\n    'SELECT * FROM t WHERE a = ?',\n    m,\n  );", "await run(\n    'SELECT * FROM t WHERE a = ' + m,\n    id,\n  );"],
    ['the query is given in a local', RUN, "const sql = 'SELECT * FROM t WHERE a = ?';\n  await run(sql, m);", "const sql = 'SELECT * FROM t WHERE a = ' + m;\n  await run(sql, id);"],
    ['rows of a given query', ROWS, "await rows('SELECT * FROM t WHERE a = ? AND b = ?', m, id);", "await rows('SELECT * FROM t WHERE c = ? AND b = ? AND a = ' + m, id, id);"],
    ['a part of the query is given', LIST_BY, "await list('name', m);", 'await list(m, id);'],
    ['a chosen part is given', LIST_BY, "await list(m === 'a' ? 'a' : 'b', id);", "await list(m === 'a' ? 'a' : m, id);"],
  ])('%s', async (_name, helper, fixed, raw) => {
    const name = /function (\w+)/.exec(helper)?.[1] ?? '';
    const code = (call: string): string => (above ? handler(call, helper) : handler(call, '', helper)) + exported.replace('NAME', name);
    expect(await reported(code(fixed), 'javascript')).toBe(false);
    expect(await reported(code(raw), 'javascript')).toBe(true);
  });

  it('one of two calls gives a raw query', async () => {
    const calls = "await run('SELECT * FROM t WHERE a = ?', id);\n  await run('SELECT * FROM t WHERE a = ' + m, id);";
    expect(await reported((above ? handler(calls, RUN) : handler(calls, '', RUN)) + exported.replace('NAME', 'run'), 'javascript')).toBe(true);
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
const COLUMNS = { name: 'name', age: 'age' };
const SORTS = ['name', 'age'];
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

  it.each<[string, string, string, string]>([
    ['rows of a given query', ROWS, "rows('SELECT * FROM t WHERE a = ? AND b = ?', m, 1);", "rows('SELECT * FROM t WHERE c = ? AND b = ? AND a = ' + m, 1, 1);"],
    ['a part of the query is given', LIST_BY, "list('name', m);", 'list(m, 1);'],
    ['a chosen part is given', LIST_BY, "list(m === 'a' ? 'a' : 'b', 1);", "list(m === 'a' ? 'a' : m, 1);"],
    ['a part chosen by a request read in place', LIST_BY, "list(req.query.d === 'desc' ? 'DESC' : 'ASC', req.query.id);", "list(req.query.d ? req.query.d : 'ASC', req.query.id);"],
    ['a part from a table', LIST_BY, "list(COLUMNS[m] || 'name', m);", 'list(COLUMNS[m] || m, m);'],
    ['a part from a table in a local', LIST_BY, "const c = COLUMNS[req.query.s] || 'name';\n  list(c, m);", 'const c = COLUMNS[req.query.s] || m;\n  list(c, m);'],
    ['a part that a list checks', LIST_BY, 'if (!SORTS.includes(m)) return res.end();\n  list(m, 1);', 'if (SORTS.includes(m)) return res.end();\n  list(m, 1);'],
    ['the query is given to one line', RUN_LINE, "run('SELECT * FROM t WHERE a = ?', m);", "run('SELECT * FROM t WHERE a = ' + m, 1);"],
  ])('a helper of another file: %s', async (_name, helper, fixed, raw) => {
    const name = /function (\w+)/.exec(helper)?.[1] ?? '';
    const dao = `const db = require('mysql').createConnection({});\n${helper}module.exports = { ${name} };\n`;
    const files = (call: string): Record<string, string> => ({ 'src/app.js': app(call).replace('{ run }', `{ ${name} }`), 'src/dao.js': dao, 'src/queries.js': QUERIES });
    expect(await project(files(fixed))).toEqual([]);
    expect(await project(files(raw))).not.toEqual([]);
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
  const ir = await analyze(handler('db.query(build(1), [m]);', "const { build } = require('./build');\nfunction list(sql, v) { return db.query(sql, [v]); }\nmodule.exports = { list };"), 'src/a.js', 'javascript');
  expect(ir.taint.sinks.filter((s) => s.type === 'sql_injection').map((s) => s.argPositions)).toEqual([[0]]);
});

it('#1893 Python: a list of placeholders beside a list of values is quiet', async () => {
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
