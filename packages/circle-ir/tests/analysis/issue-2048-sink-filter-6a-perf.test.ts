/**
 * cognium-dev#2048 S1 — sink-filter step 6a must not rebuild sanitizer word
 * checks per source name on large JS files (URLSearchParams + encoded writes).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

function scaledEncodedWrites(n: number, read: string): string {
  return Array.from({ length: n }, (_, i) => (
    `function f${i}(form) {\n`
    + `  const data${i} = ${read};\n`
    + `  const v${i} = data${i}.get("next");\n`
    + `  window.location.href = "/go/${i}?u=" + encodeURIComponent(v${i});\n`
    + '}\n'
  )).join('');
}

function scaledUrlSearchParams(n: number): string {
  return scaledEncodedWrites(n, 'new URLSearchParams(location.search)');
}

function scaledRawRedirect(n: number, read: string): string {
  return Array.from({ length: n }, (_, i) => (
    `function f${i}(form) {\n`
    + `  const data${i} = ${read};\n`
    + `  const v${i} = data${i}.get("next");\n`
    + `  location.href = v${i};\n`
    + '}\n'
  )).join('');
}

async function analyzeMs(code: string, file = 'scaled-page.js'): Promise<number> {
  const t0 = performance.now();
  await analyze(code, file, 'javascript');
  return performance.now() - t0;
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

describe('#2048 S3 near-linear scaling (both dom reads)', () => {
  /** #2054: 3× when doubling 640→1280 catches true quadratic regressions. */
  const maxDoubleRatio = 3;

  it('URLSearchParams encoded writes: doubling functions is sub-quadratic', async () => {
    const base = 640;
    const tBase = await analyzeMs(scaledUrlSearchParams(base), 'usp-base.js');
    const tDouble = await analyzeMs(scaledUrlSearchParams(base * 2), 'usp-double.js');
    expect(tDouble).toBeLessThan(tBase * maxDoubleRatio);
  }, 90_000);

  it('FormData encoded writes: doubling functions is sub-quadratic', async () => {
    const read = 'new FormData(form)';
    const base = 640;
    const tBase = await analyzeMs(scaledEncodedWrites(base, read), 'fd-base.js');
    const tDouble = await analyzeMs(scaledEncodedWrites(base * 2, read), 'fd-double.js');
    expect(tDouble).toBeLessThan(tBase * maxDoubleRatio);
  }, 90_000);

  it('raw redirect finding count scales with sink count, not filter work', async () => {
    const read = 'new URLSearchParams(location.search)';
    const countRedirects = async (n: number) => {
      const result = await analyze(scaledRawRedirect(n, read), `raw-${n}.js`, 'javascript');
      return (result.findings ?? []).filter((f) => f.rule_id === 'open_redirect').length;
    };
    const small = await countRedirects(24);
    const large = await countRedirects(48);
    expect(large).toBe(small * 2);
    expect(small).toBeGreaterThan(0);
  });
});