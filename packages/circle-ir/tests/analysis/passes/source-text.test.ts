import { describe, it, expect } from 'vitest';
import { identifierWords } from '../../../src/analysis/passes/_source-text.js';

describe('identifierWords', () => {
  it.each([
    ['dbPassword_v2', ['db', 'password', 'v2']],
    ['DB_PASSWORD', ['db', 'password']],
    ['HTMLPage', ['html', 'page']],
    ['userJWT', ['user', 'jwt']],
    ['pwd1Hash', ['pwd1', 'hash']],
    ['x-csrf.token', ['x', 'csrf', 'token']],
    ['$_', []],
    ['', []],
  ])('%s', (name, words) => {
    expect(identifierWords(name)).toEqual(words);
  });
});
