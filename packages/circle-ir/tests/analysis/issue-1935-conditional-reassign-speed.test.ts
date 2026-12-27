/**
 * #1935 — many conditional reassignments of one variable that reaches a sink:
 * each check whether the variable comes from a source read the text of every
 * earlier assignment again.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const rows = (n: number, row: (i: number) => string): string => Array.from({ length: n }, (_, i) => row(i)).join('\n');
const script = (body: string): string =>
  `const { exec } = require("child_process");\nfunction f() {\n  let v = process.argv[2];\n${body}\n  exec(v);\n}\n`;

async function run(code: string): Promise<{ ms: number; lines: number[] }> {
  const start = performance.now();
  const r = await analyze(code, 'a.js', 'javascript', {});
  const lines = (r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line);
  return { ms: performance.now() - start, lines };
}

describe('#1935', () => {
  it('scans 300 conditional reassignments in the time of a few other rows', async () => {
    const other = script(rows(300, (i) => `  if (process.env.A${i}) { const w${i} = v + "${i}"; use(w${i}); }`));
    await run(other);
    const base = await run(other);
    const many = await run(script(rows(300, (i) => `  if (process.env.A${i}) { v = v + "${i}"; }`)));
    expect(many.lines).toEqual([304]);
    // About 25 times before.
    expect(many.ms).toBeLessThan(base.ms * 10 + 1000);
  }, 60_000);

  it('still finds no command in a variable set to fixed texts', async () => {
    const { lines } = await run(`const { exec } = require("child_process");\nfunction f(a) {\n  let v = "ls";\n  if (a) { v = "pwd"; }\n  use(process.argv[2]);\n  exec(v);\n}\n`);
    expect(lines).toEqual([]);
  });
});
