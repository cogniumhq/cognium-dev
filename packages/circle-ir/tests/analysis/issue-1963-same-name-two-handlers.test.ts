/**
 * #1963: a handler passed to `app.get(…)` has no name, so its locals were taken
 * for those of the next handler when a source and a sink were matched by name.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const FIRST = `const n = req.query.n;
  res.json(n.length);`;

const reports = async (second: string, first = FIRST, above = ''): Promise<boolean> => {
  const r = await analyze(`const { exec } = require('child_process');
const app = require('express')();
const LIST = ['a', 'b'];
${above}
app.get('/a', (req, res) => {
  ${first}
});
app.get('/b', (req, res) => {
  ${second}
  res.json({});
});
`, 'a.js', 'javascript', {});
  return (r.taint.flows ?? []).some((f) => !f.sanitized && f.sink_type === 'command_injection');
};

describe('#1963: locals of one name in two handlers', () => {
  it.each([
    ['an element of a fixed list', "const n = LIST[0];\n  exec('ls ' + n);"],
    ['the result of a function', "const n = names();\n  exec('ls ' + n);"],
    ['one row', "const n = names(); exec('ls ' + n);"],
    ['a loop', "for (const n of LIST) {\n    exec('ls ' + n);\n  }"],
    ['a loop on one row', "for (const n of LIST) { exec('ls ' + n); }"],
    ['a callback over a list', "LIST.forEach(n => exec('ls ' + n));"],
    ['a callback over rows', "LIST.map((n) => {\n    exec('ls ' + n);\n  });"],
    ['a pattern', "const { n } = settings();\n  exec('ls ' + n);"],
    ['a call over rows', "const n = LIST[0];\n  exec(\n    'ls ' +\n    n\n  );"],
  ])('are two variables: %s', async (_name, second) => {
    expect(await reports(second)).toBe(false);
  });

  it.each([
    ['its own request value', "const n = req.query.x;\n  exec('ls ' + n);", undefined, undefined],
    ['a variable of the file', "exec('ls ' + n);", 'n = req.query.n;\n  res.json({});', 'let n;'],
    ['a use in a block', "res.write('b');", "const n = req.query.n;\n  if (req.query.a) {\n    exec('ls ' + n);\n  }", undefined],
    ['a callback over the list of the request', "res.write('b');", "const n = [].concat(req.query.n);\n  n.forEach(n => exec('ls ' + n));", undefined],
    ['a listener that another handler calls', "bus.on('run', (n) => {\n    exec('ls ' + n);\n  });", "const n = req.query.n;\n  bus.emit('run', n);\n  res.json({});", "const bus = require('./bus');"],
  ])('stays reported: %s', async (_name, second, first, above) => {
    expect(await reports(second, first, above)).toBe(true);
  });
});
