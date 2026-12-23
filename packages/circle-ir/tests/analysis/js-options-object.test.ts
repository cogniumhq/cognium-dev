import { describe, it, expect } from 'vitest';
import {
  jsEnvReadOnlyInOptionsArg,
  jsLineAssignsEnvOptionsCall,
  jsObjectLiteralProps,
} from '../../src/analysis/js-options-object.js';

describe('js-options-object', () => {
  it('recognises an env read that is only an options field', () => {
    expect(jsEnvReadOnlyInOptionsArg(' openStore({ dbPath, pin: process.env.PIN })')).toBe(true);
    expect(jsEnvReadOnlyInOptionsArg('new Client({ "port": Number(process.env.PORT ?? 80) })')).toBe(true);
    expect(jsEnvReadOnlyInOptionsArg('await connect({ url: process.env.DB })')).toBe(true);
    expect(jsEnvReadOnlyInOptionsArg('process.env.PIN')).toBe(false);
    expect(jsEnvReadOnlyInOptionsArg('open(process.env.PIN, { a: 1 })')).toBe(false);
    expect(jsEnvReadOnlyInOptionsArg('open({ a: 1 }, process.env.PIN)')).toBe(false);
    expect(jsEnvReadOnlyInOptionsArg('open({ a: 1 })')).toBe(false);
    expect(jsLineAssignsEnvOptionsCall('const store = openStore({ pin: process.env.PIN });')).toBe(true);
    expect(jsLineAssignsEnvOptionsCall('let x: Store = openStore({ pin: process.env.PIN });')).toBe(true);
    expect(jsLineAssignsEnvOptionsCall('const pin = process.env.PIN;')).toBe(false);
    expect(jsLineAssignsEnvOptionsCall('openStore({ pin: process.env.PIN });')).toBe(false);
  });

  it('splits an object literal into its top-level fields', () => {
    expect(jsObjectLiteralProps(`{ a, b: f(x, y), 'c': [1, 2], "d": { e: 1 }, ...rest, g = 1 }`)).toEqual([
      ['a', 'a'], ['b', 'f(x, y)'], ['c', '[1, 2]'], ['d', '{ e: 1 }'], ['...', 'rest'], ['g', 'g'],
    ]);
    expect(jsObjectLiteralProps(`{ s: 'a,}b' }`)).toEqual([['s', `'a,}b'`]]);
    expect(jsObjectLiteralProps('{}')).toEqual([]);
    expect(jsObjectLiteralProps('x')).toBeUndefined();
    expect(jsObjectLiteralProps('{ m() { return 1; } }')).toBeUndefined();
    expect(jsObjectLiteralProps('{ [k]: 1 }')).toBeUndefined();
    expect(jsObjectLiteralProps('{ a: (1 }')).toBeUndefined();
  });
});
