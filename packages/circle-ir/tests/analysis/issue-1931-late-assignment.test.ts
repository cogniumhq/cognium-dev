/**
 * #1931 — a value read with `URLSearchParams.get()` and assigned to a variable
 * that was declared before.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const PARAMS = 'const params = new URLSearchParams(location.search);\nconst next = params.get("next");\n';
const WRITE = '\ndocument.body.innerHTML = html;';

async function xss(code: string): Promise<Array<Array<string>>> {
  const r = await analyze(code, 'a.js', 'javascript', {});
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss' && !f.sanitized).map((f) => f.path.map((s) => s.variable));
}

describe('#1931 a variable assigned after its declaration', () => {
  it.each([
    ['joined text', 'let html = "";\nhtml = "<b>" + next + "</b>";'],
    ['without a first value', 'let html;\nhtml = "<b>" + next + "</b>";'],
    ['the value alone', 'let html = "";\nhtml = next;'],
    ['a template', 'let html = "";\nhtml = `<b>${next}</b>`;'],
    ['in a condition', 'let html = "";\nif (next) {\n  html = "<b>" + next + "</b>";\n}'],
    ['through a second one', 'let a = "";\na = next;\nlet html = "";\nhtml = "<b>" + a;'],
  ])('is followed: %s', async (_name, body) => {
    expect(await xss(PARAMS + body + WRITE)).toHaveLength(1);
    expect(await xss(`function f() {\n${PARAMS}${body}${WRITE}\n}`)).toHaveLength(1);
  });

  it('names the variable the value is read into first', async () => {
    const [path] = await xss(`${PARAMS}let html = "";\nhtml = "<b>" + next;${WRITE}`);
    expect(path![0]).not.toBe('html');
    expect(path![path!.length - 1]).toBe('html');
  });

  it.each([
    ['a sanitized value', 'let html = "";\nhtml = DOMPurify.sanitize(next);'],
    ['a number', 'let html = "";\nhtml = "<b>" + Number(next);'],
    ['another value', 'let html = "";\nhtml = "<b>" + title;\nuse(next);'],
    ['a choice between fixed texts', 'let html = "";\nhtml = next ? "<b>a</b>" : "<b>b</b>";'],
  ])('is quiet with %s', async (_name, body) => {
    expect(await xss(`function f() {\n${PARAMS}${body}${WRITE}\n}`)).toEqual([]);
  });
});
