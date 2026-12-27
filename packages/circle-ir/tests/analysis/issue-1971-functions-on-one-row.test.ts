/**
 * #1971: every definition on a row is linked to every use on it, and the row was
 * read again for each link. 100 functions on one row did not finish in minutes.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const scan = async (functions: string[]): Promise<{ flows: string[]; time: number }> => {
  const code = `const { exec } = require('child_process');\nconst LIST = ['a'];\n${functions.join('')}\n`;
  const start = performance.now();
  const r = await analyze(code, 'app.js', 'javascript', {});
  const flows = (r.taint.flows ?? []).map(f => `${f.sink_type} ${f.source_line}>${f.sink_line}`);
  return { flows, time: performance.now() - start };
};
const many = (body: (i: number) => string): string[] =>
  Array.from({ length: 100 }, (_, i) => `function f${i}(req,res){${body(i)};res.json({})}app.get("/m${i}",f${i});`);

describe('#1971: many functions on one row', () => {
  it('finishes when all of them use one name', async () => {
    const { flows, time } = await scan(many(i => `var n=${i % 3 ? 'LIST[0]' : 'req.query.n'};exec("ls "+n)`));
    expect(flows).toEqual(['command_injection 3>3']);
    expect(time).toBeLessThan(30_000);
  }, 120_000);

  it('finishes when each has its own names', async () => {
    const { flows, time } = await scan(many(i => `var n${i}=${i % 3 ? 'LIST[0]' : 'req.query.n'};exec("ls "+n${i})`));
    expect(flows).toEqual(['command_injection 3>3']);
    expect(time).toBeLessThan(30_000);
  }, 120_000);

  it.each([
    ['the statement of the name reads the value', 'function f(req,res){var q=req.query.q;var tool="ls "+q;exec(tool)}', ['command_injection 3>3']],
    ['the name is written twice', 'function f(req,res){var q=req.query.q;var tool="ls";tool+=q;exec(tool)}', ['command_injection 3>3']],
  ])('answers as before when %s', async (_name, code, expected) => {
    expect((await scan([code])).flows).toEqual(expected);
  });
});
