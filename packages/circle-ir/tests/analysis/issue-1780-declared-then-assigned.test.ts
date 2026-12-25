/**
 * #1780: `let v; v = name;` inside an arrow handler lost its flow. Constant
 * propagation does not know the locals an arrow function declares, but it
 * recorded the later assignment as "not tainted", which vetoed the flow.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const flowsOf = async (body: string[], sink = "db.query('SELECT * FROM t WHERE n = ' + v);", lang: 'javascript' | 'typescript' = 'javascript') => {
  const code = [
    "const express = require('express');",
    "const cp = require('child_process');",
    'const app = express();',
    "app.get('/x', async (req, res) => {",
    '  const name = req.query.name;',
    ...body.map((l) => `  ${l}`),
    `  ${sink}`,
    '  res.end();',
    '});',
  ].join('\n');
  const r = await analyze(code, lang === 'typescript' ? 'a.ts' : 'a.js', lang);
  return r.taint.flows.filter((f) => f.sink_type !== 'external_taint_escape').map((f) => f.sink_type);
};

describe('#1780: a variable declared first and assigned later', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each<[string, string[]]>([
    ['copy', ['let v;', 'v = name;']],
    ['concatenation', ['let v;', "v = 'a' + name + 'b';"]],
    ['template', ['let v;', 'v = `a ${name}`;']],
    ['var', ['var v;', "v = 'a' + name;"]],
    ['initialised', ["let v = '';", "v = 'a' + name;"]],
    ['null first', ['let v = null;', 'v = name;']],
    ['value on the next line', ['let v;', "v = 'a' +", '  name;']],
    ['one-line if', ['let v;', "if (x) { v = 'a' + name; }"]],
    ['if / else', ['let v;', 'if (x) {', '  v = name;', '} else {', "  v = 'c';", '}']],
    ['switch', ['let v;', "switch (x) { case 1: v = name; break; default: v = 'c'; }"]],
    ['default value', ['let v;', "v = name || 'd';"]],
    ['ternary arm', ['let v;', "v = x ? name : 'c';"]],
    ['through a const', ['const a = name.trim();', 'let v;', 'v = a;']],
    ['through two of them', ['let a;', 'let v;', 'a = name;', 'v = a;']],
  ])('reports sql_injection: %s', async (_name, body) => {
    expect(await flowsOf(body)).toContain('sql_injection');
    expect(await flowsOf(body, undefined, 'typescript')).toContain('sql_injection');
  });

  it('reports command_injection and xss', async () => {
    expect(await flowsOf(['let v;', 'v = name;'], "cp.exec('ls ' + v);")).toContain('command_injection');
    expect(await flowsOf(['let v;', 'v = name;'], 'res.send(v);')).toContain('xss');
  });

  it.each<[string, string[]]>([
    ['one-line allowlist', ["let v = 'asc';", "if (name === 'desc') v = 'desc';"]],
    ['allowlist in braces', ["let v = 'asc';", "if (name === 'desc') { v = 'desc'; }"]],
    ['allowlist over lines', ["let v = 'asc';", "if (name === 'desc') {", "  v = 'desc';", '}']],
    ['switch over constants', ["let v = 'a';", "switch (name) { case 'b': v = 'b'; }"]],
    ['ternary of constants', ['let v;', "v = name === 'desc' ? 'desc' : 'asc';"]],
    ['lookup table', ["const T = { a: 'x', b: 'y' };", 'let v;', 'v = T[name];']],
    ['number', ['let v;', 'v = Number(name);']],
    ['length', ['let v;', 'v = name.length;']],
    ['escaped', ['let v;', 'v = mysql.escape(name);']],
    ['escaped or constant', ['let v;', "if (x) { v = mysql.escape(name); } else { v = 'c'; }"]],
    ['overwritten', ['let v;', 'v = name;', "v = 'safe';"]],
  ])('stays quiet: %s', async (_name, body) => {
    expect(await flowsOf(body)).not.toContain('sql_injection');
  });

  it('does not link a same-named local of another handler', async () => {
    const code = [
      "const app = require('express')();",
      "app.get('/a', (req, res) => { const code = req.query.code; res.end(); });",
      "app.get('/b', (req, res) => {",
      "  let code;",
      "  code = 'x';",
      '  eval(code);',
      '});',
    ].join('\n');
    const r = await analyze(code, 'a.js', 'javascript');
    expect(r.taint.flows.filter((f) => f.sink_type === 'code_injection')).toHaveLength(0);
  });
});
