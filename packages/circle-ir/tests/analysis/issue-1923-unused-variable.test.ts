/**
 * #1923 — a JS/TS variable that gets its value in a block and is read after
 * it is used, at the top of a file and inside a function.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { jsAssignmentMayBeSkipped } from '../../src/analysis/passes/unused-variable-pass.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function unused(code: string): Promise<string[]> {
  const r = await analyze(code, 'a.js', 'javascript', {});
  return (r.findings ?? []).filter((f) => f.rule_id === 'unused-variable').map((f) => `${(f.evidence as { variable: string }).variable}@${f.line}`);
}

const inFunction = (code: string): string => `function f(a, xs) {\n${code}\n}\nmodule.exports = f;`;

describe.each([
  ['at the top of the file', (code: string) => code],
  ['inside a function', inFunction],
])('#1923 unused-variable %s', (_where, wrap) => {
  it.each([
    ['set in both arms', 'let host, port;\nif (a) {\n  host = 1;\n  port = 2;\n} else {\n  host = 3;\n  port = 4;\n}\nuse(host, port);'],
    ['set in one arm', 'let color;\nif (a) { color = false; } else if (b) { color = true; }\nuse(color);'],
    ['with a value that one arm replaces', 'let cmd = "ls";\nif (a) {\n  cmd = "ps";\n}\nuse(cmd);'],
    ['with a value that one statement replaces', 'let cmd = "ls";\nif (a) cmd = "ps";\nuse(cmd);'],
    ['with a value that a loop replaces', 'let last = null;\nfor (const x of xs) {\n  last = x.id;\n}\nuse(last);'],
    ['a loop variable declared before', 'var key;\nfor (key in xs) {\n  use(xs[key]);\n}'],
    ['declared in both arms', 'if (a) {\n  var url = "a";\n} else {\n  var url = "b";\n}\nuse(url);'],
  ])('is quiet about a variable %s', async (_name, code) => {
    expect(await unused(wrap(code))).toEqual([]);
  });

  it.each([
    ['a value replaced before any read', 'let cmd = "ls";\ncmd = "ps";\nuse(cmd);', 'cmd'],
    ['a value replaced in the block that reads it', 'if (a) {\n  let cmd = "ls";\n  cmd = "ps";\n  use(cmd);\n}', 'cmd'],
    ['a variable that is never read', 'const cmd = "ls";\nuse(a);', 'cmd'],
  ])('still reports %s', async (_name, code, variable) => {
    expect((await unused(wrap(code))).map((f) => f.split('@')[0])).toEqual([variable]);
  });
});

describe('jsAssignmentMayBeSkipped', () => {
  const at = (code: string, first: string, later: string): boolean => {
    const place = (text: string): { line: number; column: number } => {
      const i = code.indexOf(text);
      const before = code.slice(0, i).split('\n');
      return { line: before.length, column: before[before.length - 1]!.length };
    };
    return jsAssignmentMayBeSkipped(code)(place(first), place(later));
  };
  it.each([
    ['a block that has ended', 'if (a) {\n  x = 1;\n}\nuse(x);', true],
    ['a block that has ended on the same line', 'if (a) { x = 1; } use(x);', true],
    ['the block of the read', 'if (a) {\n  x = 1;\n  use(x);\n}', false],
    ['a block around the read', '{\n  x = 1;\n  if (a) { use(x); }\n}', false],
    ['the statement of an if, a row below', 'if (a)\n  x = 1;\nuse(x);', true],
    ['the statement of an else', 'if (a) y(); else x = 1;\nuse(x);', true],
    ['a plain statement', 'y();\nx = 1;\nuse(x);', false],
    ['a brace in a string', 'y("{");\nx = 1;\nuse(x);', false],
    ['a block that does not end', 'if (a) {\n  x = 1;\nuse(x);', false],
  ])('%s', (_name, code, skipped) => {
    expect(at(code, 'x = 1', 'use(x)')).toBe(skipped);
  });
});
