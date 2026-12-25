/**
 * cognium-dev#1718 — C# literal masking for the sink-argument token scan.
 */
import { describe, it, expect } from 'vitest';
import { maskCSharpStringLiteralsForTokenScan as mask } from '../../../src/analysis/passes/csharp-string-mask.js';

const tokens = (s: string) => mask(s).match(/[\p{L}\p{N}_]+/gu) ?? [];

describe('maskCSharpStringLiteralsForTokenScan', () => {
  it.each([
    ['regular', '"SELECT a WHERE path = @path"'],
    ['regular with escaped quote', '"a \\" path"'],
    ['verbatim', '@"SELECT a WHERE path = @path"'],
    ['verbatim with doubled quote', '@"a "" path"'],
    ['raw one-line', '"""SELECT a WHERE path = @path"""'],
    ['raw with inner quotes', '""""a """ path""""'],
    ['empty', '""'],
    ['char', "'p'"],
    ['escaped char', "'\\''"],
  ])('blanks a %s literal', (_name, lit) => {
    expect(tokens(lit)).toEqual([]);
  });

  it('keeps holes of regular, verbatim and raw interpolations', () => {
    expect(tokens('$"x {path} y"')).toEqual(['path']);
    expect(tokens('$@"x {path} ""q"" y"')).toEqual(['path']);
    expect(tokens('@$"x {path} y"')).toEqual(['path']);
    expect(tokens('$"""x {_table} WHERE path = @path"""')).toEqual(['_table']);
    expect(tokens("$\"\"\"WHERE path = '{path}'\"\"\"")).toEqual(['path']);
  });

  it('treats {{ }} as literal braces and honours $$ raw holes', () => {
    expect(tokens('$"{{path}} {id}"')).toEqual(['id']);
    expect(tokens('$$"""{path} {{id}}"""')).toEqual(['id']);
  });

  it('masks literals nested in a hole and keeps the code around them', () => {
    expect(tokens('$"IN ({string.Join(", ", names)})"')).toEqual(['string', 'Join', 'names']);
    expect(tokens('$"{(a ? "}" : b)}"')).toEqual(['a', 'b']);
    expect(tokens('"SELECT " + id + " FROM t"')).toEqual(['id']);
  });

  it('leaves non-literal code untouched', () => {
    expect(mask('foo(bar, baz)')).toBe('foo(bar, baz)');
    expect(tokens('user@domain')).toEqual(['user', 'domain']);
  });

  it('stays linear on a long run of $ with no quote', () => {
    const input = '$'.repeat(100_000);
    const t0 = performance.now();
    expect(mask(input)).toBe(input);
    expect(mask('x ' + '@$'.repeat(50_000) + ' y')).toContain('y');
    expect(performance.now() - t0).toBeLessThan(200);
  });

  it('does not overflow on deeply nested interpolations', () => {
    const depth = 3000;
    const input = '$"{'.repeat(depth) + 'path' + '}"'.repeat(depth);
    expect(() => mask(input)).not.toThrow();
    expect(tokens(input)).toContain('path');
  });

  it('still masks a literal nested a few levels deep', () => {
    expect(tokens('$"{F($"{G("text")}")}"')).toEqual(['F', 'G']);
  });
});
