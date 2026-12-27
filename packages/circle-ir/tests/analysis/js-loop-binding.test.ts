/**
 * cognium-dev#1771: `jsLoopBindingAt` tells a name a `for (… of|in …)` header
 * binds from an assignment on the same line.
 */
import { describe, it, expect } from 'vitest';
import { jsLoopBindingAt } from '../../src/analysis/js-loop-binding.js';

const at = (line: string, name: string, nth = 0) => {
  let col = -1;
  for (let i = 0; i <= nth; i++) col = line.indexOf(name, col + 1);
  return jsLoopBindingAt(line, col);
};

describe('jsLoopBindingAt', () => {
  it('finds a const pattern name and the end of the header', () => {
    const line = '  for (const [k, v] of Object.entries(q)) { run(v); }';
    expect(at(line, 'v')).toEqual({ headerEnd: line.indexOf(')) {') + 2, blockScoped: true });
  });
  it('marks let as block-scoped and var / bare targets as not', () => {
    expect(at('for (let v of xs) f(v);', 'v')?.blockScoped).toBe(true);
    expect(at('for (var v in xs) f(v);', 'v')?.blockScoped).toBe(false);
    expect(at('for ({ name } of xs) f(name);', 'name')?.blockScoped).toBe(false);
    expect(at('for await (const v of xs) f(v);', 'v')?.blockScoped).toBe(true);
  });
  it('is undefined for a name in the iterated value or the body', () => {
    expect(at('for (const v of xs(v)) f(v);', 'v', 1)).toBeUndefined();
    expect(at('for (const v of xs) f(v);', 'v', 1)).toBeUndefined();
  });
  it('is undefined for a declaration that is not a loop binding', () => {
    expect(at('const v = run();', 'v')).toBeUndefined();
    expect(at('for (let i = 0; i < n; i++) {}', 'i')).toBeUndefined();
    expect(jsLoopBindingAt('for (const v of xs) {}', undefined)).toBeUndefined();
  });
  it('has no header end when the header does not close on the line', () => {
    expect(at('for (const [k, v] of Object.entries(', 'v')).toEqual({ headerEnd: undefined, blockScoped: true });
  });
  it('skips parentheses inside strings in the header', () => {
    const line = "for (const v of f(')')) g(v);";
    expect(at(line, 'v')?.headerEnd).toBe(line.indexOf(')) g') + 2);
  });
});
