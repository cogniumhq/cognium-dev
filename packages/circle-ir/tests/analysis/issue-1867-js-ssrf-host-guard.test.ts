/**
 * cognium-dev#1867 (JS/TS part) — the anchored host reject guard of Stage 15f
 * (`if (!u.startsWith('https://api.example.com/')) return …;`) cleans only the
 * value it tests and values made only of it, in its own block, as the
 * allowlist guards do since #1856. A line that also reads another request
 * value keeps its `ssrf` sink.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = "const express = require('express');\nconst axios = require('axios');\nconst app = express();\n";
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
    ])('%s', async (_label, body) => {
      expect(await ssrf(handler(body))).toEqual([]);
    });
  });

  describe('reported', () => {
    it('the issue example: another request value on the sink line, from that value only', async () => {
      const flows = await ssrf(handler(['const u = req.query.u;', 'const m = req.query.m;', START, 'await axios.get(u + m);']));
      // `m` is read on line 6; the flow of the checked `u` (line 5) stays clean.
      expect(flows).toEqual([{ source: 6, sink: 8 }]);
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
    it('the checked name set again from the request', async () => {
      expect(await ssrf(handler(['let u = req.query.u;', START, 'u = req.query.v;', 'await axios.get(u);']))).not.toEqual([]);
    });
    it('the same name in another handler, with no guard', async () => {
      const code = `${HEAD}app.get('/x', async (req, res) => {\n  const u = req.query.u;\n  ${START}\n  await axios.get(u);\n});\n`
        + "app.get('/y', async (req, res) => {\n  const u = req.query.u;\n  await axios.get(u);\n});\n";
      expect((await ssrf(code)).some((f) => f.source === 10 && f.sink === 11)).toBe(true);
    });
  });
});
