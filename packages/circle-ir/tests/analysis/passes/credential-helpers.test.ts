/**
 * Coverage for the shared credential/crypto helpers (Sprint 28).
 *
 * These helpers decide whether plaintext-storage (CWE-256),
 * cleartext-transport (CWE-523), weak-hash (CWE-916) and weak-encoding
 * (CWE-261) fire: every branch here is a finding-vs-suppression decision.
 */

import { describe, it, expect } from 'vitest';
import {
  isCredentialIdentifier,
  argLooksLikeCredential,
  stripQuotes,
  literalAt,
  isHashFunctionCall,
  priorHashOf,
} from '../../../src/analysis/passes/_credential-helpers.js';
import type { CallInfo, ArgumentInfo } from '../../../src/types/index.js';

function arg(position: number, over: Partial<ArgumentInfo> = {}): ArgumentInfo {
  return { position, expression: '', ...over };
}

function call(over: Partial<CallInfo> = {}): CallInfo {
  return {
    method_name: 'm',
    receiver: null,
    arguments: [],
    location: { line: 1, column: 1 },
    ...over,
  };
}

describe('isCredentialIdentifier', () => {
  it('matches credential keywords', () => {
    expect(isCredentialIdentifier('password')).toBe(true);
    expect(isCredentialIdentifier('userPasswd')).toBe(true);
    expect(isCredentialIdentifier('dbPwd')).toBe(true);
    expect(isCredentialIdentifier('client_secret')).toBe(true);
    expect(isCredentialIdentifier('apiKey')).toBe(true);
    expect(isCredentialIdentifier('api-key')).toBe(true);
    expect(isCredentialIdentifier('auth_token')).toBe(true);
    expect(isCredentialIdentifier('private_key')).toBe(true);
    expect(isCredentialIdentifier('access-key')).toBe(true);
    expect(isCredentialIdentifier('credentialStore')).toBe(true);
  });

  it('rejects nullish, short, and non-credential names', () => {
    expect(isCredentialIdentifier(null)).toBe(false);
    expect(isCredentialIdentifier(undefined)).toBe(false);
    expect(isCredentialIdentifier('')).toBe(false);
    expect(isCredentialIdentifier('id')).toBe(false);
    expect(isCredentialIdentifier('username')).toBe(false);
  });
});

describe('argLooksLikeCredential', () => {
  it('rejects a missing argument', () => {
    expect(argLooksLikeCredential(undefined)).toBe(false);
  });

  it('matches on the bare variable name', () => {
    expect(argLooksLikeCredential(arg(0, { variable: 'password', expression: 'password' }))).toBe(true);
  });

  it('matches on the expression head with a method-call tail stripped', () => {
    expect(argLooksLikeCredential(arg(0, { expression: 'password.getBytes()' }))).toBe(true);
    expect(argLooksLikeCredential(arg(0, { variable: 'x', expression: 'pw.encode()' }))).toBe(false);
  });

  it('rejects blank and non-credential expressions', () => {
    expect(argLooksLikeCredential(arg(0, { variable: 'x', expression: '   ' }))).toBe(false);
    expect(argLooksLikeCredential(arg(0, { variable: 'username', expression: 'username' }))).toBe(false);
  });

  it('handles an argument without an expression', () => {
    expect(argLooksLikeCredential(arg(0, { variable: 'username' }))).toBe(false);
    expect(argLooksLikeCredential(arg(0, {}))).toBe(false);
  });

  it('treats malformed IR with missing fields as non-credential', () => {
    // `expression` is required by the type but nullish-tolerant at runtime:
    // a missing expression must fail open (no credential claim).
    const noExpr = arg(0, { variable: 'x', expression: undefined as unknown as string });
    expect(argLooksLikeCredential(noExpr)).toBe(false);
    const noFields = call({
      arguments: [arg(0, { literal: undefined, expression: undefined as unknown as string })],
    });
    expect(literalAt(noFields, 0)).toBeNull();
  });
});

describe('stripQuotes', () => {
  it('strips double, single, and backtick quotes with whitespace', () => {
    expect(stripQuotes('"secret"')).toBe('secret');
    expect(stripQuotes("  'abc'  ")).toBe('abc');
    expect(stripQuotes('`tok`')).toBe('tok');
  });

  it('leaves unquoted and mismatched text alone', () => {
    expect(stripQuotes('plain')).toBe('plain');
    expect(stripQuotes('"open')).toBe('"open');
  });
});

describe('literalAt', () => {
  it('returns the quoted literal at the position', () => {
    const c = call({ arguments: [arg(0, { expression: '"s3cr3t"', literal: '"s3cr3t"' })] });
    expect(literalAt(c, 0)).toBe('s3cr3t');
  });

  it('reads a literal-only argument without an expression', () => {
    const c = call({ arguments: [arg(0, { literal: '"tok"' })] });
    expect(literalAt(c, 0)).toBe('tok');
  });

  it('falls back to the raw literal when no quote prefix matches', () => {
    const c = call({ arguments: [arg(1, { expression: 'x', literal: 'tok' })] });
    expect(literalAt(c, 1)).toBe('tok');
  });

  it('returns null when no argument sits at the position', () => {
    expect(literalAt(call({ arguments: [] }), 0)).toBeNull();
  });

  it('returns null for a non-literal, non-quoted expression', () => {
    const c = call({ arguments: [arg(0, { expression: 'password' })] });
    expect(literalAt(c, 0)).toBeNull();
  });
});

describe('isHashFunctionCall', () => {
  it('recognises bcrypt and argon2 across languages', () => {
    expect(isHashFunctionCall(call({ method_name: 'hashpw', receiver: 'BCrypt' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'hashpw', receiver: 'bcrypt' }))).toBe(true);
    // Not a bcrypt-namespaced receiver, but the generic hash-name rule still fires.
    expect(isHashFunctionCall(call({ method_name: 'hash', receiver: 'org.mindrot.bcrypt' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'hashSync', receiver: 'x.bcrypt' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'GenerateFromPassword', receiver: 'bcrypt' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'hash', receiver: 'argon2' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'PasswordHash', receiver: 'lib.argon2' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'verify', receiver: 'bcrypt' }))).toBe(false);
  });

  it('recognises hashlib, passlib, and PBKDF2HMAC/derive', () => {
    expect(isHashFunctionCall(call({ method_name: 'sha256', receiver: 'hashlib' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'hash', receiver: 'passlib.hash' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'PBKDF2HMAC', receiver: 'hazmat' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'derive', receiver: 'kdf' }))).toBe(true);
  });

  it('recognises Node crypto, MessageDigest, DigestUtils, SecretKeyFactory, PBEKeySpec', () => {
    expect(isHashFunctionCall(call({ method_name: 'createHash', receiver: 'crypto' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'pbkdf2Sync', receiver: 'crypto' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'scrypt', receiver: 'crypto' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'randomBytes', receiver: 'crypto' }))).toBe(false);
    expect(isHashFunctionCall(call({ method_name: 'digest', receiver: 'MessageDigest' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'update', receiver: 'java.security.MessageDigest' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'md5Hex', receiver: 'DigestUtils' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'generateSecret', receiver: 'SecretKeyFactory' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'getInstance', receiver: 'x.SecretKeyFactory' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'PBEKeySpec', receiver: 'x' }))).toBe(true);
  });

  it('recognises Go hash packages and generic hash names', () => {
    expect(isHashFunctionCall(call({ method_name: 'Sum', receiver: 'sha256' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'New', receiver: 'crypto/sha512' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'Write', receiver: 'sha256' }))).toBe(false);
    expect(isHashFunctionCall(call({ method_name: 'scryptSync', receiver: 'other' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'pbkdf2', receiver: 'other' }))).toBe(true);
    expect(isHashFunctionCall(call({ method_name: 'execute', receiver: 'stmt' }))).toBe(false);
  });

  it('treats missing method/receiver fields as non-hash calls', () => {
    const noMethod = call({ method_name: undefined as unknown as string, receiver: null });
    expect(isHashFunctionCall(noMethod)).toBe(false);
    // A null receiver still reaches the generic hash-name rule.
    expect(isHashFunctionCall(call({ method_name: 'hash' }))).toBe(true);
  });
});

describe('priorHashOf', () => {
  it('finds a prior hash of the variable by name or expression head', () => {
    const prior = [
      call({ method_name: 'digest', receiver: 'MessageDigest', arguments: [arg(0, { variable: 'password' })] }),
      call({ method_name: 'execute', receiver: 'stmt', arguments: [arg(0, { variable: 'q' })] }),
    ];
    expect(priorHashOf('password', prior)).toBe(true);
    expect(priorHashOf('other', prior)).toBe(false);
    const viaExpr = [call({ method_name: 'sha256', receiver: 'hashlib', arguments: [arg(0, { expression: 'password.encode()' })] })];
    expect(priorHashOf('password', viaExpr)).toBe(true);
    expect(priorHashOf('password', [])).toBe(false);
    // A non-hash call mentioning the variable does not count as protection.
    const nonHash = [call({ method_name: 'execute', receiver: 'stmt', arguments: [arg(0, { variable: 'password' })] })];
    expect(priorHashOf('password', nonHash)).toBe(false);
    // A hash call with a missing expression field cannot be attributed.
    const noExpr = [
      call({
        method_name: 'sha256',
        receiver: 'hashlib',
        arguments: [arg(0, { expression: undefined as unknown as string })],
      }),
    ];
    expect(priorHashOf('password', noExpr)).toBe(false);
  });
});
