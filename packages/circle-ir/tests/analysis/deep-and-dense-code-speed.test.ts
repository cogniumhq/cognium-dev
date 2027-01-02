/** Deep nesting and many statements cost time in step with their number, and the findings in them stay. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { maskJsLiterals } from '../../src/analysis/js-operand-text.js';
import { jsHelperReturnsNoParam, jsHelperReturnsNumber } from '../../src/analysis/js-helper-return.js';

beforeAll(async () => { await initAnalyzer(); });

const each = (n: number, f: (i: number) => string, by = ''): string => Array.from({ length: n }, (_, i) => f(i)).join(by);
/** Processor time: a busy machine makes the clock run on, not this. */
const LIMIT_CPU_MS = 10_000;
const TIMEOUT = 120_000;

/** `analyze` within the limit. */
async function analyzeInTime(...args: Parameters<typeof analyze>): ReturnType<typeof analyze> {
  const start = process.cpuUsage();
  const r = await analyze(...args);
  const { user, system } = process.cpuUsage(start);
  expect((user + system) / 1000).toBeLessThan(LIMIT_CPU_MS);
  return r;
}

describe('deep and dense code', () => {
  it('Python: nested calls', async () => {
    const code = `import os\nfrom flask import request\ndef h():\n    v = ${'f('.repeat(900)}request.args['a']${')'.repeat(900)}\n    os.system(v)\n`;
    const r = await analyzeInTime(code, 'a.py', 'python');
    expect(r.taint.flows!.filter(f => f.sink_type === 'command_injection')).toHaveLength(1);
  }, TIMEOUT);

  it('Go: nested calls', async () => {
    const code = `package main\nimport ("net/http"; "os/exec")\nfunc h(w http.ResponseWriter, r *http.Request) {\nv := ${'f('.repeat(700)}r.URL.Query().Get("a")${')'.repeat(700)}\nexec.Command("sh", "-c", v).Run()\n}\n`;
    const r = await analyzeInTime(code, 'a.go', 'go');
    expect(r.taint.flows!.filter(f => f.sink_type === 'command_injection')).toHaveLength(1);
  }, TIMEOUT);

  it('Java: nested calls', async () => {
    const code = `import javax.servlet.http.*;\npublic class A extends HttpServlet {\n  public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n    String v = ${'f('.repeat(1000)}req.getParameter("a")${')'.repeat(1000)};\n    Runtime.getRuntime().exec(v);\n  }\n}\n`;
    const r = await analyzeInTime(code, 'A.java', 'java');
    expect(r.taint.flows!.some(f => f.sink_type === 'command_injection')).toBe(true);
  }, TIMEOUT);

  it('JS: many reads and answers in one handler', async () => {
    const code = `const app = require('express')();\napp.get('/x', (req, res) => {\n${each(1100, i => `const v${i} = req.query.a${i};\nres.send(v${i});\n`)}});\n`;
    const r = await analyzeInTime(code, 'a.js', 'javascript');
    expect(r.taint.flows!.filter(f => f.sink_type === 'xss')).toHaveLength(1100);
  }, TIMEOUT);

  it('JS: a same-named constant in another scope stays quiet, the request value stays reported', async () => {
    const code = (second: string): string => `const app = require('express')();\napp.get('/x', (req, res) => {\n  const v = req.query.a;\n  save(v);\n  {\n    const v = ${second};\n    res.send(v);\n  }\n});\n`;
    const xss = async (second: string): Promise<number> =>
      (await analyze(code(second), 'a.js', 'javascript')).taint.flows!.filter(f => f.sink_type === 'xss').length;
    expect(await xss(`'fixed'`)).toBe(0);
    expect(await xss('req.query.b')).toBeGreaterThan(0);
  });
});

describe('maskJsLiterals', () => {
  it('blanks text, keeps code and offsets', () => {
    const cases: Array<[string, string | undefined]> = [
      ['a + b', 'a + b'],
      ['"a\\"b" + c', '"    " + c'],
      ["f('x', \"y'\")", "f(' ', \"  \")"],
      ['`a${b}c`', '` ${b} `'],
      ['`a${`x${y}`}b` + {}', '` ${` ${y}`} ` + {}'],
      ['`a\\`${b}`', '`   ${b}`'],
      ['"open', undefined],
      ['`open ${a}', undefined],
      ['"a\\', undefined],
    ];
    for (const [text, masked] of cases) expect(maskJsLiterals(text), text).toBe(masked);
  });
});

describe('helpers looked up by name', () => {
  it('finds the one declaration, and not a name declared twice', () => {
    const one = 'function key(x) { return "k"; }\nfunction keys(x) { return x; }\nconst size = (x) => { return Number(x); };\n';
    expect(jsHelperReturnsNoParam(one, 'key')).toBe(true);
    expect(jsHelperReturnsNoParam(one, 'keys')).toBe(false);
    expect(jsHelperReturnsNumber(one, 'size')).toBe(true);
    expect(jsHelperReturnsNumber(one, 'key')).toBe(false);
    const twice = `${one}function key(x) { return x; }\nfunction size(x) { return x; }\n`;
    expect(jsHelperReturnsNoParam(twice, 'key')).toBe(false);
    expect(jsHelperReturnsNumber(twice, 'size')).toBe(false);
  });
});
