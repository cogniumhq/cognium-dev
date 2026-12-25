/**
 * An argument of `.subscribe(...)` that is no parameter (`a.b.bind(a)`) was kept
 * as a variable name and put into a pattern unescaped. The pattern did not
 * compile, and the analysis of the whole file stopped.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import { buildJavaScriptTaintedVars } from '../../../src/analysis/passes/language-sources-pass.js';

describe('subscribe callback names', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const names = (arg: string): string[] =>
    [...buildJavaScriptTaintedVars(`x.subscribe(${arg});\nconst y = ${arg.includes('=>') ? '1' : `[${arg}]`};`, 'typescript').keys()];

  it.each(['a.b.bind(a)', 'this.onData', 'handle(x)', 'this.items[0].run(q)', '"orders", handler', '...handlers'])('takes no name from %s', (arg) => {
    expect(names(arg)).toEqual([]);
  });

  it.each([
    ['row => show(row)', ['row']],
    ['row=>show(row)', ['row']],
    ['(row: Row) => show(row)', ['row']],
    ['({ name, id }) => show(name)', ['name', 'id']],
    ['(...rows) => show(rows)', ['rows']],
    ["'orders', (data) => show(data)", ['data']],
    ['`orders.${id}`, async ({ body }) => show(body)', ['body']],
    ['Topics.ORDERS, async (msg) => show(msg)', ['msg']],
    ["'orders',\n  (data) => show(data)", ['data']],
    ["'orders', (err) => log(err)", []],
  ])('takes the parameters of %s', (arg, expected) => {
    expect(names(arg)).toEqual(expected);
  });

  it('follows a name with a dollar sign', () => {
    const vars = buildJavaScriptTaintedVars('x.subscribe($row => {\n  const text = $row.name;\n  const other = my$row;\n});', 'typescript');
    expect([...vars.keys()]).toEqual(['$row', 'text']);
  });

  it.each([
    ['a rest parameter', "x.get().subscribe((...rows) => {\n  const h = rows[0].html;\n  document.getElementById('a').innerHTML = h;\n});"],
    ['a callback after a topic', "bus.subscribe('orders', (data) => {\n  document.getElementById('a').innerHTML = data;\n});"],
    ['a field of a message', "bus.subscribe('orders', (data) => {\n  document.getElementById('a').innerHTML = data.html;\n});"],
  ])('reports the page write from %s', async (_name, code) => {
    const { taint } = await analyze(code, 'src/a.ts', 'typescript');
    expect(taint.flows?.map((f) => f.sink_type)).toEqual(['xss']);
  });

  it('still reports the other findings of the file', async () => {
    const code = `const cp = require('child_process');
app.get('/', (req, res) => {
  const f = req.query.f;
  x.subscribe(a.b.bind(a));
  const y = a.b.bind(a);
  cp.exec('ls ' + f);
});
`;
    for (const language of ['javascript', 'typescript'] as const) {
      const { taint } = await analyze(code, 'src/a.ts', language);
      expect(taint.flows?.map((f) => `${f.sink_type}:${f.sink_line}`)).toEqual(['command_injection:6']);
    }
  });
});
