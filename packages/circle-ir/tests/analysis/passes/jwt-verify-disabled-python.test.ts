/**
 * `jwt-verify-disabled` (CWE-347) on Python: `decode` of PyJWT under every
 * name a file can give it.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

const lines = async (code: string[]): Promise<number[]> =>
  ((await analyze([...code, ''].join('\n'), 'auth.py', 'python')).findings ?? [])
    .filter(f => f.rule_id === 'jwt-verify-disabled').map(f => f.line);

const OFF = 'options={"verify_signature": False}';

describe('jwt-verify-disabled: Python', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    ['import jwt', 'jwt.decode'],
    ['from jwt import decode', 'decode'],
    ['from jwt import encode, decode as read', 'read'],
    ['import jwt as pyjwt', 'pyjwt.decode'],
    ['from jose import jwt as tokens', 'tokens.decode'],
    ['from jose.jwt import decode', 'decode'],
  ])('%s', async (imp, call) => {
    expect(await lines([imp, 'def f(t):', `    return ${call}(t, ${OFF}).get("id")`])).toEqual([3]);
    expect(await lines([imp, 'def f(t):', `    return ${call}(t, KEY, algorithms=["HS256"])`])).toEqual([]);
  });

  it.each([
    ['from base64 import decode', 'decode'],
    ['from .tokens import decode', 'decode'],
    ['from jwt import decode as read', 'decode'],
    ['import codecs as c', 'c.decode'],
  ])('not another decode: %s', async (imp, call) => {
    expect(await lines([imp, 'def f(t):', `    return ${call}(t, ${OFF})`])).toEqual([]);
  });
});
