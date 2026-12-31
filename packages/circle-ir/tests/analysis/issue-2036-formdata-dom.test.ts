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

describe('issue #2036 — FormData field values as DOM input', () => {
  it('registers FormData-derived fields as dom_input', async () => {
    const code = `document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
});
`;
    const r = await analyze(code, 'page.js', 'javascript');
    expect(r.taint.sources.some((s) => s.variable === 'v' && s.type === 'dom_input')).toBe(true);
  });

  it('reports XSS when form fields reach innerHTML', async () => {
    const code = `document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
  document.getElementById("o").innerHTML = v.subject;
});
`;
    const lines = await xssSinkLines(code);
    expect(lines).toContain(3);
  });

  it('stays quiet when the sink is textContent', async () => {
    const code = `document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
  document.getElementById("o").textContent = v.subject;
});
`;
    const lines = await xssSinkLines(code);
    expect(lines).toEqual([]);
  });

  it('stays quiet for empty FormData used only as a POST body', async () => {
    const code = `function upload(url) {
  var fd = new FormData();
  return fetch(url, { method: "POST", body: fd });
}
`;
    const r = await analyze(code, 'page.js', 'javascript');
    expect(r.taint.sources.filter((s) => s.type === 'dom_input')).toEqual([]);
    const lines = await xssSinkLines(code);
    expect(lines).toEqual([]);
  });
});