/**
 * `jwt-verify-disabled` (CWE-347) on Go (#1712 S2): golang-jwt / jwt-go
 * `ParseUnverified`, and `Parse` / `ParseWithClaims` with an inline key
 * function that never checks the signing method or that allows `alg: none`.
 *
 * Fixtures in `tests/fixtures/jwt-verify-disabled-go/`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../../fixtures/jwt-verify-disabled-go');
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');

type R = Awaited<ReturnType<typeof analyze>>;
const jwtFindings = (r: R) => (r.findings ?? []).filter(f => f.rule_id === 'jwt-verify-disabled');

const goFile = (imp: string, body: string) => `package auth\n\nimport ${imp}\n\nfunc f(raw string, key []byte) {\n${body}\n}\n`;

describe('jwt-verify-disabled: Go (#1712)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('vulnerable.go: one CWE-347 finding per FLAG line', async () => {
    const code = fixture('vulnerable.go');
    const expected = code.split('\n').flatMap((l, i) => (l.includes('// FLAG') ? [i + 1] : []));
    expect(expected.length).toBe(4);
    const f = jwtFindings(await analyze(code, 'vulnerable.go', 'go'));
    expect(f.map(x => x.line).sort((a, b) => a - b)).toEqual(expected);
    const lines = code.split('\n');
    for (const x of f) {
      expect(x.cwe).toBe('CWE-347');
      const src = lines[x.line - 1];
      if (src.includes('ParseUnverified') || src.includes('UnsafeAllowNoneSignatureType')) {
        // Verification really is off: critical.
        expect(x.severity).toBe('critical');
        expect(x.level).toBe('error');
        expect(x.message).toContain('signature verification disabled');
      } else {
        // Unchecked key function: signature still verified, algorithm not pinned.
        expect(x.severity).toBe('medium');
        expect(x.level).toBe('warning');
        expect(x.message).toContain('JWT signing algorithm not pinned');
        expect(x.message).toContain('token.Method');
        expect(x.message).toContain('WithValidMethods');
        expect(x.message).not.toContain('verification disabled');
      }
    }
    expect(f.filter(x => x.severity === 'medium')).toHaveLength(1);
  });

  it('fixed.go: no finding', async () => {
    expect(jwtFindings(await analyze(fixture('fixed.go'), 'fixed.go', 'go'))).toEqual([]);
  });

  it.each([
    '"github.com/dgrijalva/jwt-go"',
    '"github.com/golang-jwt/jwt/v4"',
    '"github.com/form3tech-oss/jwt-go"',
  ])('ParseUnverified with %s', async (imp) => {
    const code = goFile(imp, '\tp := new(jwt.Parser)\n\tp.ParseUnverified(raw, jwt.MapClaims{})');
    expect(jwtFindings(await analyze(code, 'a.go', 'go')).map(x => x.line)).toEqual([7]);
  });

  it('aliased import: jwtlib.Parse with an unchecked key function', async () => {
    const code = goFile('jwtlib "github.com/golang-jwt/jwt/v5"',
      '\tjwtlib.Parse(raw, func(t *jwtlib.Token) (interface{}, error) { return key, nil })');
    expect(jwtFindings(await analyze(code, 'a.go', 'go')).map(x => x.line)).toEqual([6]);
  });

  it('ParseUnverified without a JWT import is not reported', async () => {
    const code = goFile('"example.com/tokens"', '\tp := tokens.New()\n\tp.ParseUnverified(raw)');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('a key function that only returns an error is not reported', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tjwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return nil, errDisabled })');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('a key function passed by name is not inspected', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"', '\tjwt.Parse(raw, keyFunc)');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('a variadic opts... after the key function abstains', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tjwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil }, opts...)');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('a non-literal option variable abstains', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tjwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil }, pinOpt)');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('NewParser(opts...) abstains', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tjwt.NewParser(opts...).Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil })');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('literal options without WithValidMethods still report (medium)', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tjwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil }, jwt.WithLeeway(5))');
    const f = jwtFindings(await analyze(code, 'a.go', 'go'));
    expect(f.map(x => [x.line, x.severity])).toEqual([[6, 'medium']]);
  });

  it('an oversized inline key function is not scanned', async () => {
    const filler = '\t\t_ = 0\n'.repeat(700);
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      `\tjwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {\n${filler}\t\treturn key, nil\n\t})`);
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('a non-JWT Parse with a func argument is not reported', async () => {
    const code = goFile('"github.com/golang-jwt/jwt/v5"',
      '\tcfg.Parse(raw, func(s string) (interface{}, error) { return key, nil })');
    expect(jwtFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });
});
