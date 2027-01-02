import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function xssSinkLines(code: string): Promise<number[]> {
  const r = await analyze(code, 'page.js', 'javascript');
  return [
    ...new Set(
      (r.taint.flows ?? [])
        .filter((f) => f.sink_type === 'xss')
        .map((f) => f.sink_line),
    ),
  ].sort((a, b) => a - b);
}

describe('issue #2044 — FormData + javascript: location.href', () => {
  it('reports XSS when encodeURIComponent wraps a form field in a javascript: href', async () => {
    const code = `document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
  window.location.href = "javascript:" + encodeURIComponent(v.s);
});
`;
    const lines = await xssSinkLines(code);
    expect(lines).toContain(3);
  });

  it('still credits encodeURIComponent for a normal https href', async () => {
    const code = `document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
  window.location.href = "https://example.com/?q=" + encodeURIComponent(v.s);
});
`;
    const lines = await xssSinkLines(code);
    expect(lines).toEqual([]);
  });
});