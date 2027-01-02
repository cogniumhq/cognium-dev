/**
 * #2155 — JS: a sink that joins two parameters of a function is reported when
 * only the second one gets request input.
 *
 * SAST regression fixture: the functions that must be found are vulnerable on purpose.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { jsJoinedNames } from '../../src/analysis/js-joined-names.js';

beforeAll(async () => {
  await initAnalyzer();
});

/** Type and first name of the flows when a handler makes `call` to `helper(label, name)` with `body`. */
async function flowsOf(body: string, call: string): Promise<string[]> {
  const code = `const { exec } = require('child_process');
const db = require('mysql').createConnection({});
const app = require('express')();

function helper(label, name) {
  ${body}
}

app.get('/', (req, res) => {
  const n = req.query.n;
  ${call};
  res.end();
});
`;
  const ir = await analyze(code, 'app.js', 'javascript');
  return (ir.taint.flows ?? []).filter(f => /^(?:command|sql)_injection$/.test(f.sink_type)).map(f => `${f.sink_type} ${f.path[0]?.variable}`);
}

const SINKS: Array<[string, string]> = [
  ['command_injection', "exec('ls ' + label + name);"],
  ['command_injection', 'exec(`ls ${label} ${name}`);'],
  ['sql_injection', "db.query('SELECT a FROM ' + label + ' WHERE b = ' + name);"],
  ['sql_injection', "db.query(`SELECT a FROM ${label} WHERE b = '${name}'`);"],
];

describe('#2155: two parameters in one sink', () => {
  it.each(SINKS)('%s names the one that gets input: %s', async (type, sink) => {
    expect(await flowsOf(sink, "helper('x', n)")).toEqual([`${type} name`]);
    expect(await flowsOf(sink, "helper('x', req.query.n)")).toEqual([`${type} name`]);
    expect(await flowsOf(sink, "helper(n, 'x')")).toEqual([`${type} label`]);
    expect(await flowsOf(sink, 'helper(n, n)')).toHaveLength(1);
    expect(await flowsOf(sink, "helper('x', 'y')")).toEqual([]);
  });

  it.each([
    'if (!/^\\w+$/.test(name)) return;',
    "if (!['a', 'b'].includes(name)) return;",
    'name = Number(name);',
    'name = parseInt(name, 10);',
    "name = name.replace(/[^a-z]/g, '');",
  ])('says nothing when that one is checked or cleaned: %s', async guard => {
    for (const [, sink] of SINKS) expect(await flowsOf(`${guard}\n  ${sink}`, "helper('x', n)")).toEqual([]);
  });
});

describe('#2155: jsJoinedNames', () => {
  it.each([
    ['`a ${b} c=\'${d}\'`', 'b d'],
    ["'ls ' + a + b", 'a b'],
    ["'x' + (a + b) + `${ c }`", 'a b c'],
    ["'$' + $a + _b", '$a _b'],
    ['a', 'a'],
    ["'ls ' + quote(a) + b.length", ''],
    ['`${quote(a)} ${{b}.x}`', ''],
    ["'a' + +b", ''],
    ['f(a + b)', ''],
    ['[a, b]', ''],
    ['{ a, b }', ''],
    ["'a + b'", ''],
    ['`not closed ${a', ''],
  ])('%s', (expression, names) => {
    expect(jsJoinedNames(expression).join(' ')).toBe(names);
  });
});
