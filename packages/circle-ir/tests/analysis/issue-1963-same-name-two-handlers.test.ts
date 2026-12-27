/**
 * #1963: a handler passed to `app.get(…)` has no name, so its locals were taken
 * for those of the next handler when a source and a sink were matched by name.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { lazyJsBindings } from '../../src/analysis/js-bindings.js';
import { jsOtherVariable } from '../../src/analysis/js-other-variable.js';
import { initParser, parse } from '../../src/core/parser.js';

beforeAll(async () => {
  await initAnalyzer();
  await initParser();
});

const FIRST = `const n = req.query.n;
  res.json(n.length);`;

const reports = async (second: string, first = FIRST, above = ''): Promise<boolean> => {
  const r = await analyze(`const { exec } = require('child_process');
const app = require('express')();
const LIST = ['a', 'b'];
function fixed() { return LIST[0]; }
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
    ['its own request value in a number', "const n = Number(req.query.n);\n  exec('ls ' + n);"],
    ['a field of its own request', "const { n } = req.app;\n  const m = 'a';\n  exec('ls ' + m);"],
    ['a function of the file', "const n = fixed();\n  exec('ls ' + n);"],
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
    ['a field of the response', "const n = res.locals.n;\n  exec('ls ' + n);", 'const n = req.query.n;\n  res.locals.n = n;\n  next();', undefined],
    ['a picked field', "const { n } = res.locals;\n  exec('ls ' + n);", 'const n = req.query.n;\n  res.locals.n = n;\n  next();', undefined],
    ['a field of another name', "const n = req.item;\n  exec('ls ' + n);", 'const n = req.query.n;\n  req.item = n;\n  next();', undefined],
    ['a cache of the file', "const n = cache.get('n');\n  exec('ls ' + n);", "const n = req.query.n;\n  cache.set('n', n);\n  res.json({});", 'const cache = new Map();'],
    ['a list of the file', "for (const n of queue) {\n    exec('ls ' + n);\n  }", 'const n = req.query.n;\n  queue.push(n);\n  res.json({});', 'const queue = [];'],
    ['a variable of the file, by another name', "const n = last;\n  exec('ls ' + n);", 'const n = req.query.n;\n  last = n;\n  res.json({});', "let last = '';"],
    ['a function that gives it back', "const n = getLast();\n  exec('ls ' + n);", 'const n = req.query.n;\n  setLast(n);\n  res.json({});', "let last = '';\nfunction setLast(v) { last = v; }\nfunction getLast() { return last; }"],
    ['a field of the file behind two functions', "const n = load();\n  exec('ls ' + n);", 'const n = req.query.n;\n  save(n);\n  res.json({});', 'const box = {};\nfunction save(v) { box.x = v; }\nfunction load() { return box.x; }'],
    ['a list filled two functions away', "const n = queue[0];\n  exec('ls ' + n);", 'const n = req.query.n;\n  keep(n);\n  res.json({});', 'const queue = [];\nconst add = (v) => queue.push(v);\nconst keep = (v) => add(v);'],
    ['a field set by Object.assign', "const n = res.locals.item;\n  exec('ls ' + n);", 'const n = req.query.n;\n  Object.assign(res.locals, { item: n });\n  next();', undefined],
    ['a read of the whole request', "const n = getCmd(req);\n  exec('ls ' + n);", undefined, "const { getCmd } = require('./cmd');"],
  ])('stays reported: %s', async (_name, second, first, above) => {
    expect(await reports(second, first, above)).toBe(true);
  });
});

describe('#1963: time', () => {
  it('asks about every pair of many handlers that read one list', async () => {
    const count = 1600;
    const handlers = Array.from({ length: count }, (_, i) => i % 2
      ? `app.get('/h${i}', (req, res) => {\n  const n = req.query.n;\n});`
      : `app.get('/h${i}', (req, res) => {\n  const n = LIST[0]; exec(n);\n});`);
    const tree = await parse(['const LIST = [1];', ...handlers].join('\n'), 'javascript');
    const isOther = jsOtherVariable(lazyJsBindings(tree.rootNode));
    const start = performance.now();
    let others = 0;
    for (let source = 1; source < count; source += 2) {
      for (let sink = 0; sink < count; sink += 2) if (isOther('n', 3 * source + 3, 3 * sink + 3)) others++;
    }
    expect(others).toBe((count / 2) ** 2);
    // 640,000 pairs: one second; with a walk over the uses of `LIST` for each, 80.
    expect(performance.now() - start).toBeLessThan(15_000);
  }, 180_000);
});
