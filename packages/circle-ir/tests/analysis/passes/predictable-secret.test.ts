/**
 * `predictable-secret` (CWE-330): a non-cryptographic generator used for a
 * value the code itself names as a secret. `weak-random` keeps the rest.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import type { SupportedLanguage } from '../../../src/types/index.js';
import { namesSecret, statementTargets } from '../../../src/analysis/passes/predictable-secret-pass.js';

async function rules(code: string, language: SupportedLanguage, file = 'src/app.x'): Promise<string[]> {
  const r = await analyze(code, file, language);
  return (r.findings ?? []).filter((f) => f.rule_id === 'predictable-secret' || f.rule_id === 'weak-random').map((f) => `${f.rule_id}:${f.line}`);
}

describe('predictable-secret', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('reads the names a statement gives a value', () => {
    expect(statementTargets('resetToken = f()')).toEqual(['resetToken']);
    expect(statementTargets('session.setValue("csrf-token", r.nextInt(9))')).toEqual(['csrf-token']);
    expect(statementTargets("jwt({ secret: '' + Math.random() })")).toEqual(['secret']);
    expect(namesSecret(['token', 'refresh', 'jitter'])).toBe(false);
    expect(namesSecret(['reset', 'code'])).toBe(true);
    expect(namesSecret(['session'])).toBe(false);
  });

  it.each([
    ['Java field over two lines', 'java', 'class A {\n  static final String JWT_SECRET =\n    WORDS[new Random().nextInt(5)];\n}', 3],
    ['Java string key', 'java', 'class A {\n  void f(Store s) { Random r = new Random();\n    s.setValue("csrf-token", r.nextInt(65536));\n  }\n}', 3],
    ['Java generator in a method that makes a reset', 'java', 'class A {\n  String createPasswordReset(String u) {\n    Random random = new Random();\n    return mix(random, u);\n  }\n}', 3],
    ['Java id of a session class', 'java', 'class SessionProvider {\n  private static long id = new Random().nextLong();\n}', 2],
    ['JavaScript object key', 'javascript', "const guard = check({ secret: '' + Math.random() })", 1],
    ['JavaScript variable', 'javascript', 'const otp = Math.floor(Math.random() * 10000)', 1],
    ['Python variable', 'python', 'import random\nreset_token = random.randint(0, 99999)\n', 2],
  ] as Array<[string, SupportedLanguage, string, number]>)('reports a %s, once', async (_n, language, code, line) => {
    expect((await rules(code, language)).filter((r) => r.endsWith(`:${line}`))).toEqual([`predictable-secret:${line}`]);
  });

  it('gives one finding for a method that draws several numbers', async () => {
    const code = 'function createCaptcha () {\n  const a = Math.random() * 10\n  const b = Math.random() * 10\n  return a + b\n}';
    expect((await rules(code, 'javascript')).filter((r) => r.startsWith('predictable-secret'))).toEqual(['predictable-secret:2']);
  });

  it.each([
    ['retry delay of a token call', 'javascript', 'const tokenRetryDelay = Math.random() * 100'],
    ['dice', 'javascript', 'const roll = Math.floor(Math.random() * 6)'],
    ['choice in a session class', 'java', 'class SessionProvider {\n  boolean f() { return ThreadLocalRandom.current().nextDouble() < 0.5; }\n}'],
    ['shuffle in a method that checks a password', 'java', 'class A {\n  boolean validatePassword(String p) { int i = new Random().nextInt(3); return i > 1; }\n}'],
  ] as Array<[string, SupportedLanguage, string]>)('leaves a %s to weak-random', async (_n, language, code) => {
    const r = await rules(code, language);
    expect(r.filter((x) => x.startsWith('predictable-secret'))).toEqual([]);
    expect(r.length).toBeGreaterThan(0);
  });

  it.each([
    ['field', 'class A {\n  private static final Random RNG = new SecureRandom();\n  void f(byte[] token) { RNG.nextBytes(token); }\n}'],
    ['field declared below its use', 'class A {\n  void f(byte[] token) { RNG.nextBytes(token); }\n  private final Random RNG = SecureRandom.getInstanceStrong();\n}'],
    ['local variable', 'class A {\n  int f() { Random r = new java.security.SecureRandom();\n    int token = r.nextInt(9999);\n    return token;\n  }\n}'],
  ])('leaves a SecureRandom kept in a %s of type Random', async (_n, code) => {
    expect(await rules(`import java.util.Random;\nimport java.security.SecureRandom;\n${code}`, 'java')).toEqual([]);
  });

  it('reports a weak local next to a secure one of the same name', async () => {
    const code = 'import java.util.Random;\nimport java.security.SecureRandom;\nclass A {\n  int f() { Random r = new SecureRandom();\n    return r.nextInt(9);\n  }\n  int g() { Random r = new Random();\n    int token = r.nextInt(9999);\n    return token;\n  }\n}';
    expect(await rules(code, 'java')).toContain('predictable-secret:8');
  });

  it.each([
    '// r = new SecureRandom() is too slow',
    '/* r = new SecureRandom(); */',
  ])('does not take a comment for the value: %s', async (comment) => {
    const code = `import java.util.Random;\nclass A {\n  int f() { Random r = new Random();\n    ${comment}\n    int token = r.nextInt(9999);\n    return token;\n  }\n}`;
    expect(await rules(code, 'java')).toEqual(['predictable-secret:5']);
  });

  it('leaves SecureRandom and test files', async () => {
    expect(await rules('class A {\n  int pinCode = new SecureRandom().nextInt(9999);\n}', 'java')).toEqual([]);
    expect((await rules('const otp = Math.random()', 'javascript', 'test/otp.test.js')).filter((r) => r.startsWith('predictable-secret'))).toEqual([]);
  });
});
