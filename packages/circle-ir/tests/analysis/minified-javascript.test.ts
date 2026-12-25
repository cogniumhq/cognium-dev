/** Minified JavaScript is build output: no taint and no findings, but credentials stay. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const FLOW = `app.get('/x', (req, res) => {
  res.send('<b>' + req.query.name + '</b>');
  eval(req.query.code);
});
`;
// Hand-written code with one long line of data.
const LONG = `${FLOW}var t=[${'1,'.repeat(2600)}1];\n`;

describe('minified JavaScript', () => {
  it('reports the flows of ordinary code', async () => {
    const r = await analyze(FLOW, 'server.js', 'javascript');
    expect(r.taint.flows?.length).toBeGreaterThan(0);
    expect(r.meta.minified).toBeUndefined();
  });

  it('reports hand-written code beside a long line of data', async () => {
    expect((await analyze(LONG, 'server.js', 'javascript')).taint.flows?.length).toBeGreaterThan(0);
  });

  it.each([
    ['a .min.js name', FLOW, 'static/lib.min.js'],
    ['a -min.js name', FLOW, 'static/lib-min.js'],
  ])('has none for %s', async (_name, code, file) => {
    const r = await analyze(code, file, 'javascript');
    expect(r.meta.minified).toBe(true);
    expect(r.taint.flows ?? []).toEqual([]);
    expect(r.taint.sinks).toEqual([]);
    expect(r.findings ?? []).toEqual([]);
  });

  it('keeps a credential', async () => {
    const r = await analyze(`var k="${'AKIA' + 'Z7Q4XW2N9PLRT5VB'}";${FLOW}`, 'static/app.min.js', 'javascript');
    expect((r.findings ?? []).map((f) => f.rule_id)).toEqual(['hardcoded-credential']);
  });

  it('is no end of a path from another file', async () => {
    const lib = 'function show(t){document.body.innerHTML=t}module.exports={show};';
    const page = `const { show } = require('./lib.min.js');\nshow(new URLSearchParams(location.search).get('q'));\n`;
    const r = await analyzeProject([
      { code: page, filePath: 'page.js', language: 'javascript' },
      { code: lib, filePath: 'lib.min.js', language: 'javascript' },
    ]);
    expect(r.taint_paths).toEqual([]);
  });
});
