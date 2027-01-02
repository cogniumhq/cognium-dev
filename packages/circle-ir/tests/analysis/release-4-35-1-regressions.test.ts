/**
 * Four reports that 4.35.0 lost against 4.34.0, restored in 4.35.1:
 * a request value below a template literal that holds a quote, `COMMIT_MSG` and
 * `PULL_DESCRIPTION` in a shell command, `module-side-effect` for spread headers,
 * and a second request to an address the first answer names.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const findings = async (code: string): Promise<{ type: string; severity: string }[]> => {
  const r = await analyze(code, 'a.js', 'javascript');
  return generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'a.js', code, 'javascript', r.taint.sanitizers ?? [], r.types ?? [], r.taint.flows ?? []);
};

const commandSeverities = async (code: string): Promise<string[]> =>
  (await findings(code)).filter(f => f.type === 'command_injection').map(f => f.severity);

const sideEffect = async (code: string): Promise<boolean> =>
  ((await analyze(`${code}\n`, 'a.js', 'javascript')).findings ?? []).some(f => f.rule_id === 'module-side-effect');

const HEAD = ["const { exec } = require('child_process');", "const app = require('express')();", 'let c = process.argv[2];'];
const HANDLER = "app.get('/x', (q, r) => { c = q.query.c; exec(c); r.end(); });";

describe('4.35.1: a request value below a template literal keeps its severity', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    ["a pattern with a quote", "const s = `${v.replace(/'/g, '')}`;"],
    ["a nested template with an apostrophe", "const s = `${v ? `it's` : ''}`;"],
    ['an escaped quote in a string', "const s = `${v.replace('\\'', '')}`;"],
    ['a comment with a quote', "const s = `${/* it's */ v}`;"],
    ['a string with a brace', "const s = `${v + '}'}`;"],
    ['no template literal', 'const s = v;'],
  ])('%s', async (_name, row) => {
    expect(await commandSeverities([...HEAD, row, HANDLER, ''].join('\n'))).toEqual(['critical']);
  });

  it('a value that is only the command line stays medium', async () => {
    const code = [...HEAD, "const s = `${v.replace(/'/g, '')}`;", "exec('git log ' + c);", ''].join('\n');
    expect(await commandSeverities(code)).toEqual(['medium']);
  });
});

describe('4.35.1: a commit message or a pull request description is not operator input', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each(['COMMIT_MSG', 'PULL_DESCRIPTION', 'COMMIT_MESSAGE'])('%s keeps its severity', async name => {
    const code = ["const { exec } = require('child_process');", `exec('git log ' + process.env.${name});`, ''].join('\n');
    expect(await commandSeverities(code)).toEqual(['high']);
  });

  it('an ordinary variable of the environment is still medium', async () => {
    const code = ["const { exec } = require('child_process');", "exec('git log ' + process.env.LOG_LEVEL);", ''].join('\n');
    expect(await commandSeverities(code)).toEqual(['medium']);
  });
});

describe('4.35.1: module-side-effect sees a spread', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    "const h = { t: process.env.TOK }; fetch(process.env.B + '/v1', { headers: { ...h } });",
    "const h = () => ({ t: process.env.TOK }); fetch(process.env.B + '/v1', { ...h() });",
    "const h = { t: process.env.TOK }; fetch(process.env.B + '/v1', ...h);",
    'fetch(process.env.API_BASE, { headers: { a: process.env.TOKEN } });',
  ])('fires: %s', async code => {
    expect(await sideEffect(code)).toBe(true);
  });

  it.each([
    "fetch(process.env.B + '/v1');",
    "fetch(process.env.API_BASE + '/v1', { method: 'POST' });",
    "fetch(process.env.B + '/v1', { ...{ method: 'POST' } });",
  ])('quiet: %s', async code => {
    expect(await sideEffect(code)).toBe(false);
  });

  // A spread of a name is read as a value the call may send, as in 4.34.0, even when the name holds only literals.
  it("fires: const o = { method: 'POST' }; fetch(process.env.B + '/v1', { ...o, headers: { a: 'b' } });", async () => {
    expect(await sideEffect("const o = { method: 'POST' }; fetch(process.env.B + '/v1', { ...o, headers: { a: 'b' } });")).toBe(true);
  });
});

describe('4.35.1: a second request to an address the first answer names', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const ssrf = async (code: string): Promise<string[]> =>
    (await findings(`${code}\n`)).filter(f => f.type === 'ssrf').map(f => f.severity);

  it.each([
    "fetch(process.env.API + '/items').then(r => r.json()).then(j => fetch(j.next));",
    "fetch(process.env.API + '/items')\n  .then(r => r.json())\n  .then(j => fetch(j.next));",
  ])('is ssrf high: %s', async code => {
    expect(await ssrf(code)).toEqual(['high']);
  });

  it('a response that is only read stays quiet', async () => {
    expect(await ssrf("fetch(process.env.API + '/items').then(r => r.json()).then(j => show(j.next));")).toEqual([]);
  });

  // A second request to a setting of the project's own module is a fixed address, as on main before this change.
  it('a second request to a setting of an own module, over several rows, stays quiet', async () => {
    const code = [
      "const config = require('./config');",
      "fetch(config.apiUrl + '/items')",
      '  .then(r => r.json())',
      "  .then(j => fetch(config.apiUrl + '/x'));",
    ].join('\n');
    expect(await ssrf(code)).toEqual([]);
  });
});
