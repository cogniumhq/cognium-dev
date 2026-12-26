/**
 * cognium-dev#1771: names bound by an object or array pattern in a JS/TS
 * `for…of` / `for…in` header had no definition in the data-flow graph. When
 * an in-place update called a sanitizer, the walk back from it kept only the
 * names used outside the sanitizer call; a destructured name had no
 * definition, so the walk never reached the request value, and a raw value
 * beside an escaped one was missed.
 *
 * Each pattern name now has a definition on the loop line, linked to the
 * value the loop iterates.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

const route = (body: string, sink = 'res.send(h);'): string => `const express = require('express');
const escapeHtml = require('escape-html');
const app = express();
app.get('/x', (req, res) => {
  let h = '';
${body}
  ${sink}
});
`;

const xss = async (code: string, lang: 'javascript' | 'typescript' = 'javascript') =>
  ((await analyze(code, lang === 'javascript' ? 'r.js' : 'r.ts', lang)).taint.flows ?? []).filter((f) => f.sink_type === 'xss');

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1771: a raw destructured loop value beside an escaped one', () => {
  const REPORT: Array<[string, string, ('javascript' | 'typescript')?]> = [
    ['an array pattern (the issue)', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;'],
    ['an object pattern', '  for (const { name, bio } of req.body.items) h += escapeHtml(name) + bio;'],
    ['a renamed property', '  for (const { name: n, bio: b } of req.body.items) h += escapeHtml(n) + b;'],
    ['a nested pattern', '  for (const { user: { name, bio } } of req.body.items) h += escapeHtml(name) + bio;'],
    ['a default value', "  for (const { name, bio = '' } of req.body.items) h += escapeHtml(name) + bio;"],
    ['a rest element', '  for (const [k, ...rest] of req.body.rows) h += escapeHtml(k) + rest;'],
    ['a let pattern', '  for (let [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;'],
    ['a braced body', '  for (const [k, v] of Object.entries(req.query)) {\n    h += escapeHtml(k) + v;\n  }'],
    ['TypeScript', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;', 'typescript'],
  ];
  for (const [label, body, lang] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await xss(route(body), lang)).length).toBeGreaterThan(0);
    });
  }

  it('reports a push into a list', async () => {
    const body = "  const parts = [];\n  for (const [k, v] of Object.entries(req.query)) parts.push(escapeHtml(k) + v);";
    expect((await xss(route(body, "res.send(parts.join(''));"))).length).toBeGreaterThan(0);
  });

  const CLEAN: Array<[string, string]> = [
    ['both array-pattern values escaped', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + escapeHtml(v);'],
    ['both object-pattern values escaped', '  for (const { name, bio } of req.body.items) h += escapeHtml(name) + escapeHtml(bio);'],
    ['a pattern over a literal list', "  for (const [k, v] of [['a', 'b']]) h += k + v;"],
  ];
  for (const [label, body] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await xss(route(body))).toEqual([]);
    });
  }
});

describe('#1771: the data-flow graph of a destructured loop variable', () => {
  it('defines each pattern name on the loop line, linked to the iterated value', async () => {
    const ir = await analyze(route('  for (const [k, { v }] of Object.entries(req.query)) h += v;'), 'r.js', 'javascript');
    const loopDefs = ir.dfg.defs.filter((d) => d.line === 6 && (d.variable === 'k' || d.variable === 'v'));
    expect(loopDefs.map((d) => d.variable).sort()).toEqual(['k', 'v']);
    const req = ir.dfg.uses.find((u) => u.line === 6 && u.variable === 'req');
    expect(req?.def_id).not.toBeNull();
    const chains = ir.dfg.chains ?? [];
    for (const d of loopDefs) expect(chains.some((c) => c.from_def === req!.def_id && c.to_def === d.id)).toBe(true);
    const v = ir.dfg.uses.find((u) => u.line === 6 && u.variable === 'v');
    expect(v?.def_id).toBe(loopDefs.find((d) => d.variable === 'v')!.id);
  });
});

describe('#1771: a destructured loop value passed to another file', () => {
  const lib = "const db = require('./db');\nexports.run = (sql) => db.query(sql);\n";
  const app = (body: string) => `const { run } = require('./lib');
const express = require('express');
const app = express();
app.get('/x', (req, res) => {
${body}
  res.end();
});
`;
  const paths = async (body: string) => {
    const r = await analyzeProject([
      { code: app(body), filePath: 'app.js', language: 'javascript' },
      { code: lib, filePath: 'lib.js', language: 'javascript' },
    ]);
    return (r.taint_paths ?? []).filter((p) => p.sink?.type === 'sql_injection' && p.sink?.file === 'lib.js');
  };
  // Each pattern name has a definition now; the cross-file walk follows all of
  // them from an inline source in the loop header, not only the first.
  it('still reports the second pattern name passed on the loop line', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) run('SELECT ' + v);")).toHaveLength(1);
  });
  it('still reports a local built from the second pattern name', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) { const s = 'SELECT ' + v; run(s); }")).toHaveLength(1);
  });
});

