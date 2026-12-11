import { describe, it, expect } from 'vitest';
import { stabilizeTypeScriptConditionalDefaults } from '../../src/core/ts-grammar-workarounds.js';

describe('stabilizeTypeScriptConditionalDefaults', () => {
  it('does not parenthesize a conditional type alias value (#1585)', () => {
    const code =
      'export type DeepPartial<T> = T extends object ? { [K in keyof T]?: DeepPartial<T[K]> } : T;';
    expect(stabilizeTypeScriptConditionalDefaults(code)).toBe(code);
  });

  it('still parenthesizes a conditional type-parameter default (#1193)', () => {
    const code =
      '<O extends Partial<Options> = Partial<Options>, R = O extends { sync: true } ? Shell<true> : Shell>(opts: O): R';
    const out = stabilizeTypeScriptConditionalDefaults(code);
      expect(out).toContain('R = (O extends { sync: true }');
      expect(out).toMatch(/Shell<true>\s*:\s*Shell\)>\(opts: O\): R$/);
    expect(out).toContain('Partial<Options> = Partial<Options>');
  });
});