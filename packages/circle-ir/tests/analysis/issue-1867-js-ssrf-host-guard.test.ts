/**
 * cognium-dev#1867 (JS/TS part) — the anchored host reject guard of Stage 15f
 * (`if (!u.startsWith('https://api.example.com/')) return …;`) cleans only the
 * value it tests and values made only of it, in its own block, as the
 * allowlist guards do since #1856. A line that also reads another request
 * value keeps its `ssrf` sink.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jsCodeLines } from '../../src/analysis/js-guard-lines.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = "const express = require('express');\nconst axios = require('axios');\nconst http = require('http');\nconst superagent = require('superagent');\nconst app = express();\n";
const START = "if (!u.startsWith('https://api.example.com/')) return res.status(400).end();";
const REGEX = "if (!/^https:\\/\\/api\\.example\\.com\\//.test(u)) return res.status(400).end();";
const handler = (body: string[]): string =>
  `${HEAD}app.get('/x', async (req, res) => {\n${body.map((l) => `  ${l}`).join('\n')}\n});\n`;

async function ssrf(code: string): Promise<Array<{ source: number; sink: number }>> {
  const r = await analyze(code, 'app.js', 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'ssrf').map((f) => ({ source: f.source_line, sink: f.sink_line }));
}

describe('#1867 JS/TS ssrf host guard', () => {
  describe('still clean', () => {
    it.each([
      ['the tested value', ['const u = req.query.u;', START, 'await axios.get(u);']],
      ['the tested value, regex guard', ['const u = req.query.u;', REGEX, 'await axios.get(u);']],
      ['a value made only of it', ['const u = req.query.u;', START, "const target = u + '/v1';", 'await axios.get(target);']],
      ['a URL built from it', ['const u = req.query.u;', "if (!u.startsWith('https://api.example.com/')) {", '  return res.status(400).end();', '}', 'const url = new URL(u);', 'await axios.get(url.href);']],
      ['the tested value, another value used on its own line', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios.get(u);', 'res.send(String(m.length));']],
      // A request value outside the URL and the options that form the target cannot move the request (#1897 review).
      ['request headers passed on', ['const u = req.query.u;', START, 'await fetch(u, { headers: req.headers });']],
      ['one request header passed on', ['const u = req.query.u;', START, 'await axios.get(u, { headers: { authorization: req.headers.authorization } });']],
      ['query parameters from the request', ['const u = req.query.u;', START, 'await axios.get(u, { params: req.query });']],
      ['a request body', ['const u = req.query.u;', START, 'await axios.post(u, { id: req.params.id });']],
      ['a body built from another value', ['const u = req.query.u;', 'const m = req.query.m;', START, "await fetch(u, { method: 'POST', body: JSON.stringify({ m }) });"]],
      ['a timeout from the request', ['const u = req.query.u;', START, 'await axios.get(u, { timeout: Number(req.query.t) });']],
      ['a body written after the call', ['const u = req.query.u;', 'const m = req.query.m;', START, "require('https').request(u, { method: 'POST' }).end(m);"]],
      ['a call on the client module', ['const u = req.query.u;', START, "require('https').get(u, (r) => r.pipe(res));"]],
      ['options given by name', ['const u = req.query.u;', 'const opts = { headers: req.headers };', START, 'await axios.get(u, opts);']],
      ['the URL in an options object', ['const u = req.query.u;', START, "await axios({ method: 'get', url: u, headers: req.headers });"]],
      // Review round 3: the target is read from the request call itself, not
      // from a later call of the chain.
      ['a superagent body', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await superagent.post(u).send({ id: m });']],
      ['a superagent body after .type()', ['const u = req.query.u;', 'const m = req.query.m;', START, "await superagent.post(u).type('json').send({ id: m });"]],
      ['a superagent header object', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await superagent.get(u).set({ x: m });']],
      ['a superagent timeout', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await superagent.get(u).timeout(Number(m));']],
      ['superagent credentials', ['const u = req.query.u;', 'const m = req.query.m;', START, "await superagent.get(u).auth(m, 'p');"]],
      ['a superagent attachment', ['const u = req.query.u;', 'const m = req.query.m;', START, "await superagent.post(u).attach('f', Buffer.from(m));"]],
      ['a call over several lines with the value only in the headers', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios.get(', '  u,', '  { headers: { x: m } },', ');']],
      // Review round 4: a line break before the method or the `(` changes nothing.
      ['the tested value, a line break before .get', ['const u = req.query.u;', START, 'await axios', '  .get(u);']],
      ['the tested value, a line break before the (', ['const u = req.query.u;', START, 'await axios.get', '  (u);']],
      ['a superagent body, a line break before .post', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await superagent', '  .post(u)', '  .send({ id: m });']],
      ['query parameters, a line break before .get', ['const u = req.query.u;', START, 'await axios', '  .get(u, { params: req.query });']],
      ['the tested value, a comment row before .get', ['const u = req.query.u;', START, 'await axios', '  // the call', '  .get(u);']],
      ['the tested value, a block comment holding another target before .get', ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios', '  /*', '  .get(u + m)', '  */', '  .get(u);']],
    ])('%s', async (_label, body) => {
      expect(await ssrf(handler(body))).toEqual([]);
    });
  });

  describe('reported', () => {
    it('the issue example: another request value on the sink line, from that value only', async () => {
      const flows = await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios.get(u + m);']));
      // `m` is read on line 8; the flow of the checked `u` (line 7) stays clean.
      expect(flows).toEqual([{ source: 8, sink: 10 }]);
    });
    it('another request value with a regex guard', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', REGEX, "await axios.get(u + '?k=' + m);"]))).not.toEqual([]);
    });
    it('a request read in place beside the checked value', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', START, 'await fetch(u + req.query.p);']))).not.toEqual([]);
    });
    it('a local made of the checked value and another one', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, 'const target = u + m;', 'await axios.get(target);']))).not.toEqual([]);
    });
    it('another value as the host in the options', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, 'await require(\'https\').request({ host: m, path: u });']))).not.toEqual([]);
    });
    it('a request value as the base URL in the options', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', START, 'await axios.get(u, { baseURL: req.query.b });']))).not.toEqual([]);
    });
    it('two URLs on one line, one of them unchecked', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, 'await Promise.all([axios.get(u), axios.get(m)]);']))).not.toEqual([]);
    });
    // Review round 3: a call written over several lines.
    it.each([
      ['the URL argument', ['await axios.get(', '  u + m,', ');']],
      ['the path option', ['http.get({', '  hostname: u,', "  path: '/' + m,", '});']],
      ['the host option, with a callback and .end()', ['http.request({', '  host: m,', '  path: u,', '}, (r) => r.resume()).end();']],
    ])('another value in the target of a call over several lines: %s', async (_label, call) => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, ...call]))).not.toEqual([]);
    });
    // Review round 4: a line break before the method, before the `(`, inside
    // the arguments, or after `await`; the call is read with the lines that
    // go on with its statement.
    it.each([
      ['axios, before .get', ['await axios', '  .get(u + m);']],
      ['axios, before .get, then .then', ['axios', '  .get(u + m)', '  .then((r) => res.json(r.data));']],
      ['superagent, before .get', ['await superagent', '  .get(u + m);']],
      ['superagent, before .get, then .set', ['await superagent', '  .get(u + m)', "  .set('x-id', 'a');"]],
      ['an assignment, before .get', ['const r = await axios', '  .get(u + m);', 'res.json(r.data);']],
      ['before the (', ['await axios.get', '  (u + m);']],
      ['await alone on its line', ['await', '  axios.get(u + m);']],
      ['the host option, before .request', ["await require('https')", '  .request({ host: m, path: u });']],
      ['a comment row before .get', ['await axios', '  // the call', '  .get(u + m);']],
      ['an empty row before .get', ['await axios', '', '  .get(u + m);']],
      ['a block comment row before .get', ['await axios', '  /* the call */', '  .get(u + m);']],
      ['a block comment over rows without stars before .get', ['await axios', '  /*', '    the call', '    goes out', '  */', '  .get(u + m);']],
      ['a block comment holding code before .get', ['await axios', '  /*', '  .get(u);', '  res.end();', '  */', '  .get(u + m);']],
      ['a block comment that closes on the row of .get', ['await axios', '  /* a', '     b */ .get(u + m);']],
    ])('another value in the target with a line break: %s', async (_label, call) => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, ...call]))).not.toEqual([]);
    });
    it('the checked name set again from the request', async () => {
      expect(await ssrf(handler(['let u = req.query.u;', START, 'u = req.query.v;', 'await axios.get(u);']))).not.toEqual([]);
    });
    it('the same name in another handler, with no guard', async () => {
      const code = `${HEAD}app.get('/x', async (req, res) => {\n  const u = req.query.u;\n  ${START}\n  await axios.get(u);\n});\n`
        + "app.get('/y', async (req, res) => {\n  const u = req.query.u;\n  await axios.get(u);\n});\n";
      expect((await ssrf(code)).some((f) => f.source === 12 && f.sink === 13)).toBe(true);
    });
  });

  // #1897 review: a regex literal holding `/*` above the guard is no comment;
  // the rows below it stay code.
  describe('a regex literal with /* in it above', () => {
    const REGEXES = [
      String.raw`const trimSlash = (s) => String(s).replace(/\/*$/, '');`,
      String.raw`const lead = /^\/*/;`,
      String.raw`const tag = (s) => /<\/*(?:applet|embed)/i.test(s);`,
      String.raw`const slashOrStar = /[/*]/;`,
    ];
    const withTop = (top: string, body: string[]): string => `${top}\n${handler(body)}`;
    it.each(REGEXES)('another value in the target is reported: %s', async (top) => {
      expect(await ssrf(withTop(top, ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios.get(u + m);']))).not.toEqual([]);
      expect(await ssrf(withTop(top, ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios', '  // the call', '  .get(u + m);']))).not.toEqual([]);
    });
    it.each(REGEXES)('the tested value stays clean: %s', async (top) => {
      expect(await ssrf(withTop(top, ['const u = req.query.u;', START, 'await axios.get(u);']))).toEqual([]);
    });
    it('a block comment below it is still a comment', async () => {
      expect(await ssrf(withTop(REGEXES[0]!, ['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios', '  /*', '  .get(u + m)', '  */', '  .get(u);']))).toEqual([]);
    });
    it('a division before a block comment leaves the comment out', async () => {
      expect(await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', 'const half = u.length / 2;', START, 'await axios', '  /*', '  .get(u + m)', '  */', '  .get(u);']))).toEqual([]);
    });
    it.each(REGEXES)('the rows below it stay code: %s', (top) => {
      expect(jsCodeLines([top, 'const a = 1;', '/* gone */ const b = 2;'])).toEqual([top.replace(/'[^']*'/g, "''"), 'const a = 1;', '           const b = 2;']);
    });
    it('a regex that does not close on its row leaves the row as written', () => {
      expect(jsCodeLines(['x = /[/*', 'const a = 1;'])[1]).toBe('const a = 1;');
    });
    it.each(REGEXES)('the other value in a script block beside a pattern check is reported: %s', async (top) => {
      const code = `${top}\nconst app = require('express')(); const escapeHtml = require('escape-html');\n`
        + "app.get('/x', (req, res) => {\n  const n = req.query.n;\n  const m = req.query.m;\n"
        + "  if (!/^[a-z]+$/.test(n)) return res.status(400).end();\n"
        + "  res.send(`<p>${n}</p>\n<script>var x = ${escapeHtml(m)};</script>`);\n});\n";
      const r = await analyze(code, 'app.js', 'javascript');
      expect((r.taint.flows ?? []).some((f) => f.sink_type === 'xss')).toBe(true);
    });
    it('the other value beside a pattern check of a command is reported', async () => {
      const code = String.raw`const trimSlash = (s) => String(s).replace(/\/*$/, '');` + "\n"
        + "const app = require('express')();\nconst { exec } = require('child_process');\n"
        + "app.get('/x', (req, res) => {\n  const n = req.query.n;\n  const m = req.query.m;\n"
        + "  if (!/^[a-z]+$/.test(n)) return res.status(400).end();\n  exec('ls ' + n + ' ' +\n    m);\n});\n";
      const r = await analyze(code, 'app.js', 'javascript');
      expect((r.taint.flows ?? []).some((f) => f.sink_type === 'command_injection')).toBe(true);
    });
  });

  // #1897 review: a quoted option key is read like a bare one, a URL wrapped
  // in `new Request(…)` or `new URL(…)` is read through, and `prefixUrl` and
  // a spread count for the target.
  describe('quoted keys, wrapped URLs, prefixUrl and spreads', () => {
    const guarded = (call: string): string => "const got = require('got');\n" + handler(['const u = req.query.u;', 'const m = req.query.m;', 'const k = req.query.k;', START, call]);
    it.each([
      ['a quoted path key beside request headers', "require('https').request({ 'path': u, 'headers': req.headers }).end();"],
      ['quoted keys in double quotes', 'require(\'https\').request({ "path": u, "headers": req.headers }).end();'],
      ['a quoted fixed hostname', "require('https').request({ 'hostname': 'api.example.com', 'path': u, 'headers': req.headers }).end();"],
      ['new Request with request headers', 'await fetch(new Request(u, { headers: req.headers }));'],
      ['new Request with headers and a method', "await fetch(new Request(u, { headers: req.headers, method: 'POST' }));"],
      ['new Request of new URL', 'await fetch(new Request(new URL(u), { headers: req.headers }));'],
      ['a spread of fixed options', "require('https').request({ ...{ method: 'GET' }, path: u, headers: req.headers }).end();"],
    ])('still clean: %s', async (_label, call) => {
      expect(await ssrf(guarded(call))).toEqual([]);
    });
    it.each([
      ['another value under a quoted key', "require('https').request({ 'path': m, 'headers': req.headers }).end();"],
      ['another value added under a quoted key', "require('https').request({ 'path': u + m }).end();"],
      ['another value under a quoted host key over rows', "require('https').request(\n    {\n      'path': u,\n      'host': m,\n    }).end();"],
      ['a computed key', "require('https').request({ [k]: m, path: u }).end();"],
      ['a spread of the request', "require('https').request({ ...req.query, path: u }).end();"],
      ['a spread of a parsed value', "require('https').request({ ...JSON.parse(m), path: u }).end();"],
      ['new Request of another value', 'await fetch(new Request(u + m, { headers: req.headers }));'],
      ['new URL with another base', 'await fetch(new URL(m, u));'],
      ['prefixUrl from the request', 'await got(u, { prefixUrl: req.query.p });'],
      ['a quoted prefixUrl from the request', "await got(u, { 'prefixUrl': req.query.p });"],
      ['hostname from the request', 'await got(u, { hostname: req.query.h });'],
    ])('reported: %s', async (_label, call) => {
      expect(await ssrf(guarded(call))).not.toEqual([]);
    });
  });
});
