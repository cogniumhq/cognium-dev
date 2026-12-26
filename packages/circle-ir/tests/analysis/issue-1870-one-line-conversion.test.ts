/**
 * cognium-dev#1870 — a JS/TS handler written on one line: a numeric conversion
 * (or another covering sanitizer) that sets a name before the sink cleans that
 * name there, as it does when the statements stand on separate lines.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = 'const express = require("express"); const app = express();\n';
const oneLine = (body: string): string => `${HEAD}app.get("/x/:id", (req, res) => { ${body} });\n`;

async function xss(code: string): Promise<number> {
  const r = await analyze(code, 'h.js', 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').length;
}

describe('#1870 a conversion in a one-line handler', () => {
  it.each([
    ['Number, the issue example', 'const id = Number(req.params.id); res.send("<b>" + id + "</b>");'],
    ['parseInt', 'const id = parseInt(req.params.id, 10); res.send("<b>" + id + "</b>");'],
    ['parseFloat in a template', 'const id = parseFloat(req.params.id); res.send(`<b>${id}</b>`);'],
    ['an HTML encoder', 'const s = escapeHtml(req.query.s); res.send("<p>" + s + "</p>");'],
  ])('is not reported: %s', async (_name, body) => {
    expect(await xss(oneLine(body))).toBe(0);
  });

  it('is not reported on separate lines either', async () => {
    const code = `${HEAD}app.get("/x/:id", (req, res) => {\n  const id = Number(req.params.id);\n  res.send("<b>" + id + "</b>");\n});\n`;
    expect(await xss(code)).toBe(0);
  });

  it('is not reported for a second one-line handler that uses the same name', async () => {
    const code = `${HEAD}app.get("/x/:id", (req, res) => { const id = Number(req.params.id); res.send("<b>" + id + "</b>"); });\n`
      + 'app.get("/y/:id", (req, res) => { const id = parseInt(req.params.id, 10); res.send("<b>" + id + "</b>"); });\n';
    expect(await xss(code)).toBe(0);
  });

  it.each([
    ['the raw value in the sink', 'res.send("<b>" + req.params.id + "</b>");'],
    ['the raw value beside a converted copy', 'const id = Number(req.params.id); res.send("<b>" + req.params.id + "</b>");'],
    ['the raw value beside the converted name', 'const id = Number(req.params.id); res.send("<b>" + id + req.params.id + "</b>");'],
    ['another request value beside the converted name', 'const id = Number(req.params.id); const n = req.query.n; res.send("<b>" + id + n + "</b>");'],
    ['a converted value joined with a raw one', 'const id = Number(req.params.id) + req.query.x; res.send("<b>" + id + "</b>");'],
    ['the converted name set again from the request', 'let id = Number(req.params.id); id = req.query.y; res.send("<b>" + id + "</b>");'],
    ['a raw local beside the converted name', 'const raw = req.params.id; const id = Number(raw); res.send("<b>" + id + raw + "</b>");'],
  ])('is still reported: %s', async (_name, body) => {
    expect(await xss(oneLine(body))).toBeGreaterThan(0);
  });
});
