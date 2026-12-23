/**
 * cognium-dev#1305 R2 — two regexes in the taint matcher that run over every
 * scanned line / method text backtracked quadratically. They are linear now.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { jsArrowExpressionBody } from '../../src/analysis/taint-matcher.js';

describe('#1305 R2 linear taint-matcher scans', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('finds the expression body of a trailing arrow function', () => {
    expect(jsArrowExpressionBody('(a, b) => a + b')).toBe('a + b');
    expect(jsArrowExpressionBody('x =>   x.trim()  ')).toBe('x.trim()');
    expect(jsArrowExpressionBody('(a) => { return a; }')).toBeUndefined();
    expect(jsArrowExpressionBody('(a) => f(() => { g(); }) ?? (b) => b')).toBe('b');
    expect(jsArrowExpressionBody('(a) => ')).toBeUndefined();
    expect(jsArrowExpressionBody('function f(a) { return a; }')).toBeUndefined();
    expect(jsArrowExpressionBody('+ => a')).toBeUndefined();
  });

  it('a long line of whitespace after an arrow does not stall the scan', async () => {
    const pad = ' '.repeat(40_000);
    const code = `const f = (a) =>${pad}a${pad}\nconst g = ((((((((${'('.repeat(20_000)}${pad}\nexport { f, g };\n`;
    const t0 = Date.now();
    await analyze(code, 'pad.js', 'javascript');
    expect(Date.now() - t0).toBeLessThan(10_000);
  });
});
