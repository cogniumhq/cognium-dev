/**
 * cognium-dev#2048 S1 — sink-filter step 6a must not rebuild sanitizer word
 * checks per source name on large JS files (URLSearchParams + encoded writes).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

function scaledUrlSearchParams(n: number): string {
  const read = 'new URLSearchParams(location.search)';
  return Array.from({ length: n }, (_, i) => (
    `function f${i}(form) {\n`
    + `  const data${i} = ${read};\n`
    + `  const v${i} = data${i}.get("next");\n`
    + `  window.location.href = "/go/${i}?u=" + encodeURIComponent(v${i});\n`
    + '}\n'
  )).join('');
}

const redirectLines = async (code: string): Promise<number[]> =>
  ((await analyze(code, 'page.js', 'javascript')).findings ?? [])
    .filter((f) => f.rule_id === 'open_redirect')
    .map((f) => f.line);

describe('#2048 sink-filter step 6a scaling', () => {
  it('still reports open redirect when the address bar flows straight to location.href', async () => {
    const code = `const data = new URLSearchParams(location.search);\nconst v = data.get("next");\nlocation.href = v;\n`;
    expect(await redirectLines(code)).toEqual([3]);
  });

  it('does not stall on ≥200 URLSearchParams functions with encodeURIComponent writes', async () => {
    const code = scaledUrlSearchParams(220);
    const t0 = performance.now();
    await analyze(code, 'scaled-page.js', 'javascript');
    const ms = performance.now() - t0;
    expect(ms).toBeLessThan(12_000);
  }, 30_000);

  it('keeps encodeURIComponent as a safe write when no raw source meets the sink', async () => {
    const code = `const params = new URLSearchParams(location.search);\nconst next = params.get("next");\nlocation.href = encodeURIComponent(next);\n`;
    const result = await analyze(code, 'safe-page.js', 'javascript');
    const xss = result.taint.flows.filter(f => f.sink_type === 'xss');
    expect(xss.length).toBe(0);
  });

  it('sanitizer filter still keeps XSS when only one operand is escaped (#641 / S2)', async () => {
    const code = `import express from 'express';\nconst app = express();\napp.get('/', (req, res) => {\n  const a = req.query.a;\n  const b = req.query.b;\n  res.send('<p>' + escapeHtml(a) + b + '</p>');\n});\n`;
    const result = await analyze(code, 'xss-mixed.js', 'javascript');
    const xss = result.taint.flows.filter((f) => f.sink_type === 'xss');
    expect(xss.length).toBeGreaterThan(0);
  });
});