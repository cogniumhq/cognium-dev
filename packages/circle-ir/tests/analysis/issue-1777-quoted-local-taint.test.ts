/**
 * #1777: a leading `'` is a sanitizer for spreadsheet cells only.
 * `"'" + name + "'"` in a local is also how a value is quoted by hand into SQL
 * or a shell command, so it must keep its taint for those sinks.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const handler = (body: string[]) => [
  "const express = require('express');",
  "const cp = require('child_process');",
  'const app = express();',
  "app.get('/x', async (req, res) => {",
  '  const name = req.query.name;',
  ...body.map((l) => `  ${l}`),
  '  res.end();',
  '});',
].join('\n');

const QUERY = "db.query('SELECT * FROM t WHERE n = ' + v);";

const flowsTo = async (body: string[], type: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const r = await analyze(handler(body), lang === 'typescript' ? 'a.ts' : 'a.js', lang);
  return r.taint.flows.filter((f) => f.sink_type === type);
};

describe(`#1777: a hand-quoted value in a local keeps its taint`, () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    ['double-quoted quote', `const v = "'" + name + "'";`],
    ['template', "const v = `'${name}'`;"],
    ['escaped quote', "const v = '\\'' + name + '\\'';"],
    ['prefix only', `const v = "'" + name;`],
    ['+= onto a local', `let v = ''; v += "'" + name + "'";`],
    ['two locals', `const w = "'" + name + "'"; const v = w + ' OR 1';`],
    ['map callback', `const v = [name].map((x) => "'" + x + "'").join(',');`],
  ])('reports sql_injection: %s', async (_name, decl) => {
    expect(await flowsTo([decl, QUERY], 'sql_injection')).not.toHaveLength(0);
    expect(await flowsTo([decl, QUERY], 'sql_injection', 'typescript')).not.toHaveLength(0);
  });

  it('reports it through a second local on its own line', async () => {
    expect(await flowsTo([`const w = "'" + name + "'";`, "const v = w + ' OR 1';", QUERY], 'sql_injection')).not.toHaveLength(0);
  });

  it('reports command_injection and xss', async () => {
    const decl = `const v = "'" + name + "'";`;
    expect(await flowsTo([decl, "cp.exec('ls ' + v);"], 'command_injection')).not.toHaveLength(0);
    expect(await flowsTo([decl, 'res.send(v);'], 'xss')).not.toHaveLength(0);
  });

  it.each([
    ['a number', `const v = "'" + Number(name) + "'";`],
    ['an SQL-escaped value', `const v = "'" + mysql.escape(name) + "'";`],
    ['a constant', `const v = "'" + 'abc' + "'";`],
  ])('stays quiet for %s in quotes', async (_name, decl) => {
    expect(await flowsTo([decl, QUERY], 'sql_injection')).toHaveLength(0);
  });

  it('still clears external_taint_escape for a spreadsheet cell, also through a second local', async () => {
    const cell = "const safe = `'${name}`;";
    const write = "require('fs').appendFileSync('/var/app/export.csv', row);";
    expect(await flowsTo([cell, "const row = safe + ',100';", write], 'external_taint_escape')).toHaveLength(0);
    expect(await flowsTo([cell, 'const row = safe;', write], 'external_taint_escape')).toHaveLength(0);
  });
});
