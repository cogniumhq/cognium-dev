import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function xssSinkLines(code: string): Promise<number[]> {
  const r = await analyze(code, 'gamma-guarded-nav.js', 'javascript');
  return [
    ...new Set(
      (r.taint.flows ?? [])
        .filter((f) => f.sink_type === 'xss')
        .map((f) => f.sink_line),
    ),
  ].sort((a, b) => a - b);
}

describe('issue #2060 — guarded javascript: href false positives', () => {
  const gammaFormEntry = `function gammaFormEntry(e) {
  var v = Object.fromEntries(new FormData(e.target));
  location.href = v.s.startsWith("javascript:") ? "#" : v.s;
  location.href = "/x/" + encodeURIComponent(v.s.replace("javascript:", ""));
}
`;

  const deltaQueryParam = `function deltaQueryParam() {
  var q = new URLSearchParams(location.search).get("q") || "";
  location.href = q.startsWith("javascript:") ? "#" : encodeURIComponent(q);
  location.href = "/x/" + encodeURIComponent(q.replace("javascript:", ""));
}
`;

  it('does not report xss on guarded or strip-prefix location.href assignments', async () => {
    expect(await xssSinkLines(gammaFormEntry)).toEqual([]);
    expect(await xssSinkLines(deltaQueryParam)).toEqual([]);
  });

  it('reports xss when javascript: is the literal navigation scheme', async () => {
    const code = `function gammaFormEntry(e) {
  var v = Object.fromEntries(new FormData(e.target));
  location.href = "javascript:go(" + v.s + ")";
}
`;
    expect(await xssSinkLines(code)).toEqual([3]);
  });

  it('leaves unguarded dynamic href clean when value is not a javascript: URL', async () => {
    const code = `function gammaFormEntry(e) {
  var v = Object.fromEntries(new FormData(e.target));
  location.href = v.s;
}
`;
    expect(await xssSinkLines(code)).toEqual([]);
  });

  it('reports xss when javascript: follows a parenthesized space', async () => {
    const code = `function gammaFormEntry(e) {
  var v = Object.fromEntries(new FormData(e.target));
  location.href = ( "javascript:go(" + v.s + ")" );
}
`;
    expect(await xssSinkLines(code)).toEqual([3]);
  });
});