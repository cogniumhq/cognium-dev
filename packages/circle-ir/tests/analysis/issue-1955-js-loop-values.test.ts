/**
 * #1955: a loop over a list of the request binds a request value to its name,
 * so a text built from it in a variable declared outside is followed below the
 * loop. The loop header has no `=`, which is what the assignment sources read.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const handler = (body: string): string => `const express = require('express');
const app = express();
const db = require('./db');
app.use(express.json());
app.post('/x', async (req, res) => {
  let sql = 'SELECT 1';
  ${body}
  db.query(sql);
  res.end();
});
`;

async function run(code: string): Promise<{ sql: boolean; loop: (string | undefined)[] }> {
  const r = await analyze(code, 'a.js', 'javascript', {});
  return {
    sql: (r.taint.flows ?? []).some((f) => !f.sanitized && f.sink_type === 'sql_injection'),
    loop: r.taint.sources.filter((s) => /^[\w$]+ of /.test(s.location)).map((s) => s.variable),
  };
}

const SET = "sql = 'SELECT ' + x;";

describe('#1955: a text built in a loop over request values is followed below the loop', () => {
  it.each([
    ['a list', `for (const x of req.query.ids) {\n    ${SET}\n  }`],
    ['a loop on one row', `for (const x of req.query.ids) { ${SET} }`],
    ['a loop without braces', `for (const x of req.query.ids) ${SET}`],
    ['the parts of a text', `for (const x of req.query.ids.split(',')) {\n    ${SET}\n  }`],
    ['the names of a query', `for (const x in req.query) {\n    ${SET}\n  }`],
    ['the items of a body', "for (const x of req.body.items) {\n    sql = 'SELECT ' + x.name;\n  }"],
    ['a loop in a loop', `for (const r of req.body.rows) {\n    for (const x of r) {\n      ${SET}\n    }\n  }`],
    ['a loop in a loop on one row', `for (const r of req.body.rows) for (const x of r) ${SET}`],
    ['an object pattern', `for (const { x } of req.body.items) {\n    ${SET}\n  }`],
    ['an array pattern', `for (const [k, x] of Object.entries(req.body)) {\n    ${SET}\n  }`],
    ['an array pattern over a list', `for (const [k, x] of req.body.rows) {\n    ${SET}\n  }`],
    ['an array pattern and another local', "for (const [k, x] of Object.entries(req.body)) {\n    const t = x.trim();\n    sql = 'SELECT ' + t;\n  }"],
    ['a name declared before', `let x;\n  for (x of req.query.ids) {\n    ${SET}\n  }`],
    ['another local in the loop', "for (const x of req.query.ids) {\n    const t = x.trim();\n    sql = 'SELECT ' + t;\n  }"],
    ['a header over rows', `for (\n    const x\n    of req.body.ids\n  ) {\n    ${SET}\n  }`],
    ['a list or nothing', `for (const x of req.body?.ids ?? []) {\n    ${SET}\n  }`],
    ['one of two lists', `for (const x of all ? ['a'] : req.query.ids) {\n    ${SET}\n  }`],
    ['a list with more in it', `for (const x of ['a', ...req.query.ids]) {\n    ${SET}\n  }`],
    ['a set', `for (const x of new Set(req.body.ids)) {\n    ${SET}\n  }`],
    ['a list of trimmed names', `for (const x of req.query.ids.split(',').map(i => i.trim()).filter(Boolean)) {\n    ${SET}\n  }`],
    ['a list read by a key', `for (const x of req.body['ids']) {\n    ${SET}\n  }`],
    ['a text of several values', `for (const x of \`\${req.query.a},\${req.query.b}\`.split(',')) {\n    ${SET}\n  }`],
  ])('reports %s', async (_name, body) => {
    expect((await run(handler(body))).sql).toBe(true);
  });

  it.each([
    ['a number made of it', "for (const x of req.query.ids) {\n    sql = 'SELECT ' + Number(x);\n  }"],
    ['a fixed list', `for (const x of ['a', 'b']) {\n    ${SET}\n  }`],
    ['a text set again below', `for (const x of req.query.ids) {\n    ${SET}\n  }\n  sql = 'SELECT 1';`],
    ['an escaped value', "for (const x of req.query.ids) {\n    sql = 'SELECT ' + db.escape(x);\n  }"],
    ['a fixed text on the first row of the loop', "for (const x of Object.keys(req.query)) {\n    const t = 'SELECT 2';\n    db.query(t);\n  }"],
    ['a loop in a comment', `// for (const x of req.query.ids)\n  for (const x of ['a']) {\n    ${SET}\n  }`],
  ])('is quiet about %s', async (_name, body) => {
    expect((await run(handler(body))).sql).toBe(false);
  });

  it.each([
    ['what a function makes of a value', 'await db.find(req.query.q)'],
    ['an entry of a table', 'TABLE[req.query.q]'],
    ['numbers', 'req.query.ids.map(Number)'],
    ['numbers of an arrow function', 'req.query.ids.map(i => parseInt(i, 10))'],
    ['escaped values', 'req.query.ids.map(i => db.escape(i))'],
    ['mapped values made of nothing given', "req.query.ids.map(() => '?')"],
    ['checked values', 'req.query.ids.filter(i => /^\\w+$/.test(i))'],
    ['mapped by a function of the program', 'req.query.ids.map(clean)'],
    ['mapped by a block', 'req.query.ids.map(i => { return clean(i); })'],
    ['made by a function', 'Array.from(req.query.ids, Number)'],
    ['the elements of a page', "document.querySelectorAll('a')"],
    ['a sum', 'req.query.a * 2'],
  ])('gives no source for %s', async (_name, list) => {
    expect((await run(handler(`for (const x of ${list}) {\n    ${SET}\n  }`))).loop).toEqual([]);
  });

  it('binds the name in the function of the loop only', async () => {
    const { loop, sql } = await run(`const db = require('./db');
function a(req, res) {
  for (const x of req.query.ids) {
    res.write('a');
  }
}
function b(x) {
  db.query('SELECT ' + x);
}
`);
    expect(loop).toEqual(['x']);
    expect(sql).toBe(false);
  });

  it.each([
    ['a loop over a fixed list', "for (const x of LIST) {\n    db.query('SELECT ' + x);\n  }"],
    ['a loop on one row', "for (const x of LIST) { db.query('SELECT ' + x); }"],
    ['a parameter', "LIST.forEach(x => db.query('SELECT ' + x));"],
    ['a local', "const x = LIST[0];\n  db.query('SELECT ' + x);"],
  ])('does not take the name in another route for the one in the loop: %s', async (_name, body) => {
    const { sql } = await run(`const db = require('./db');
const app = require('express')();
const LIST = ['a', 'b'];
app.get('/a', (req, res) => {
  const all = [];
  for (const x of req.query.ids) {
    all.push(x);
  }
  res.json(all.length);
});
app.get('/b', (req, res) => {
  ${body}
  res.end();
});
`);
    expect(sql).toBe(false);
  });
});
