/**
 * Scan time of a long JS file. Every top-level name was looked for on every row
 * with patterns built anew each time, and the text of the whole file was read
 * again for each call of a helper and each `x.get(…)`. A minified row was read
 * again for each name that reaches a definition on it. The time grew with the
 * square of the length: a library of 65,000 rows took minutes.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const flowsOf = async (code: string): Promise<string[]> =>
  ((await analyze(code, 'app.js', 'javascript', {})).taint.flows ?? [])
    .map(f => `${f.sink_type} ${f.source_line}>${f.sink_line}`);

/** A handler that stores request input in the top-level `name`, and one that runs it. */
const twoHandlers = (declaration: string, write: string, use: string): string => `const { exec } = require('child_process');
${declaration}
app.post('/a', (req, res) => {
  ${write}
  res.end();
});
app.get('/b', (_, res) => {
  exec('ls ' + ${use});
  res.end();
});
`;

describe('long JS files', () => {
  it('scans 3,000 top-level names, helpers and lookups in seconds', async () => {
    const block = (i: number): string => `let count${i} = 0;
function step${i}(a) {
  count${i} = a + 1;
  const t${i} = step${i}(a);
  return table${i}.get(t${i});
}
`;
    const code = twoHandlers('let last;', 'last = req.body.dir;', 'last')
      + Array.from({ length: 3000 }, (_, i) => block(i)).join('');
    const start = performance.now();
    expect(await flowsOf(code)).toEqual(['command_injection 4>8']);
    expect(performance.now() - start).toBeLessThan(60_000);
  }, 300_000);

  it('scans a minified row that writes the same names again and again in seconds', async () => {
    const step = (i: number): string =>
      `var a=b,b=a.name.replace("x${i}","y")+c;c=JSON.stringify(a)+b;a=c.split(",").join(b);`;
    const row = `(function(){var b=location.hash,c="";${Array.from({ length: 90 }, (_, i) => step(i)).join('')}document.write(c)})();`;
    const start = performance.now();
    expect(await flowsOf(`${'\n'.repeat(8)}${row}\n`)).toEqual(['xss 9>9']);
    expect(performance.now() - start).toBeLessThan(22_000);
  }, 300_000);

  it('follows calls out of a file with 2,500 functions in seconds', async () => {
    const functions = Array.from({ length: 2500 }, (_, i) => `function f${i}(req, res) {
  const dir = req.query.dir;
  const tool = pick(${i});
  tool.run(dir);
}
`).join('');
    const start = performance.now();
    const { taint_paths } = await analyzeProject([
      { filePath: 'store.js', language: 'javascript', code: "const { exec } = require('child_process');\nexports.list = (dir) => { exec('ls ' + dir); };\n" },
      { filePath: 'app.js', language: 'javascript', code: `const store = require('./store');\nmodule.exports = (req, res) => {\n  const a = req.query.dir;\n  store.list(a);\n};\n${functions}` },
    ]);
    expect(taint_paths.some(p => p.source.file === 'app.js' && p.sink.file === 'store.js')).toBe(true);
    expect(performance.now() - start).toBeLessThan(50_000);
  }, 400_000);
});

describe('a top-level name written in one handler and run in another', () => {
  it.each([
    ['a plain name', 'let last;', 'last = req.body.dir;', 'last'],
    ['no spaces', 'let last;', 'last=req.body.dir;', 'last'],
    ['a name with $ inside', 'let a$b;', 'a$b = req.body.dir;', 'a$b'],
    ['a second write on the row', 'let first, x;\nlet last;', 'x = 1; last = req.body.dir;', 'last'],
    ['a chained write', 'let other;\nlet last;', 'other = last = req.body.dir;', 'last'],
  ])('is reported for %s', async (_name, declaration, write, use) => {
    expect((await flowsOf(twoHandlers(declaration, write, use))).map(f => f.split(' ')[0])).toContain('command_injection');
  });

  it.each([
    ['a longer name is written', 'let last;', 'let lastOne = req.body.dir;', 'last'],
    ['the name is only compared', 'let last;', 'if (req.body.dir) other(1);', 'last'],
  ])('is not reported when %s', async (_name, declaration, write, use) => {
    expect(await flowsOf(twoHandlers(declaration, write, use))).toEqual([]);
  });
});
