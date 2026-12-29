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

/**
 * How many times more CPU time the scan of the long input takes than that of the
 * short one. The seconds depend on the machine; the growth does not. A busy
 * machine can still slow down one of the two scans, so a growth over `limit`
 * counts only when it is over it three times in a row.
 */
const growth = async (scan: (size: number) => Promise<void>, short: number, long: number, limit: number): Promise<number> => {
  const time = async (size: number): Promise<number> => {
    const start = process.cpuUsage();
    await scan(size);
    const { user, system } = process.cpuUsage(start);
    return user + system;
  };
  await scan(short); // The first scan also pays for compiling the engine's code.
  let least = Infinity;
  for (let i = 0; i < 3 && least >= limit; i++) {
    const before = await time(short);
    least = Math.min(least, (await time(long)) / before);
  }
  return least;
};

describe('long JS files', () => {
  it('takes about as many times longer as there are more names, helpers and lookups', async () => {
    const block = (i: number): string => `let count${i} = 0;
function step${i}(a) {
  count${i} = a + 1;
  const t${i} = step${i}(a);
  return table${i}.get(t${i});
}
`;
    const scan = async (size: number): Promise<void> => {
      const code = twoHandlers('let last;', 'last = req.body.dir;', 'last')
        + Array.from({ length: size }, (_, i) => block(i)).join('');
      expect(await flowsOf(code)).toEqual(['command_injection 4>8']);
    };
    // About 5 for 4 times the names; 14 to 22 when every name reads the file.
    expect(await growth(scan, 750, 3000, 10)).toBeLessThan(10);
  }, 600_000);

  it('reads a minified row that writes the same names again and again once per definition', async () => {
    const step = (i: number): string =>
      `var a=b,b=a.name.replace("x${i}","y")+c;c=JSON.stringify(a)+b;a=c.split(",").join(b);`;
    const scan = async (size: number): Promise<void> => {
      const row = `(function(){var b=location.hash,c="";${Array.from({ length: size }, (_, i) => step(i)).join('')}document.write(c)})();`;
      expect(await flowsOf(`${'\n'.repeat(8)}${row}\n`)).toEqual(['xss 9>9']);
    };
    // 10 to 13 for 3 times the row; 17 to 25 when each name reads it again.
    // Rows over 10 KB are not analysed, so the step cannot be larger.
    expect(await growth(scan, 30, 90, 15)).toBeLessThan(15);
  }, 600_000);

  it('follows calls out of a file without reading it again for each function', async () => {
    const scan = async (size: number): Promise<void> => {
      const functions = Array.from({ length: size }, (_, i) => `function f${i}(req, res) {
  const dir = req.query.dir;
  const tool = pick(${i});
  tool.run(dir);
}
`).join('');
      const { taint_paths } = await analyzeProject([
        { filePath: 'store.js', language: 'javascript', code: "const { exec } = require('child_process');\nexports.list = (dir) => { exec('ls ' + dir); };\n" },
        { filePath: 'app.js', language: 'javascript', code: `const store = require('./store');\nmodule.exports = (req, res) => {\n  const a = req.query.dir;\n  store.list(a);\n};\n${functions}` },
      ]);
      expect(taint_paths.some(p => p.source.file === 'app.js' && p.sink.file === 'store.js')).toBe(true);
    };
    // 5 to 8 for 4 times the functions; over 30 when each one reads the file.
    expect(await growth(scan, 625, 2500, 16)).toBeLessThan(16);
  }, 600_000);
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
