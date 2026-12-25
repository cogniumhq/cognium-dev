/**
 * `sensitive-data-in-log` (CWE-532) on Java, Python and Go (#1712 S1).
 *
 * Fixtures in `tests/fixtures/sensitive-data-in-log-<lang>/`: every `FLAG`
 * line of the vulnerable file gives exactly one finding; the fixed file, with
 * the secrets masked, hashed, counted or dropped, gives none.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import { logApi, secretsLogged } from '../../../src/analysis/passes/sensitive-data-in-log-pass.js';
import type { CallInfo } from '../../../src/types/index.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const fixture = (dir: string, name: string) => readFileSync(resolve(FIXTURES, dir, name), 'utf8');

type R = Awaited<ReturnType<typeof analyze>>;
const logFindings = (r: R) => (r.findings ?? []).filter(f => f.rule_id === 'sensitive-data-in-log');
const flagLines = (code: string) => code.split('\n').flatMap((l, i) => (/(\/\/|#) FLAG\b/.test(l) ? [i + 1] : []));

const call = (receiver: string | null, method_name: string): CallInfo =>
  ({ method_name, receiver, arguments: [], location: { line: 1, column: 0 } } as unknown as CallInfo);

const CASES: Array<{ lang: 'java' | 'python' | 'go'; dir: string; vuln: string; fixed: string; count: number }> = [
  { lang: 'java', dir: 'sensitive-data-in-log-java', vuln: 'Vulnerable.java', fixed: 'Fixed.java', count: 5 },
  { lang: 'python', dir: 'sensitive-data-in-log-python', vuln: 'vulnerable.py', fixed: 'fixed.py', count: 5 },
  { lang: 'go', dir: 'sensitive-data-in-log-go', vuln: 'vulnerable.go', fixed: 'fixed.go', count: 6 },
];

describe('sensitive-data-in-log: Java / Python / Go fixtures (#1712)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  for (const c of CASES) {
    it(`${c.lang}: ${c.vuln} gives one CWE-532 finding per FLAG line`, async () => {
      const code = fixture(c.dir, c.vuln);
      const expected = flagLines(code);
      expect(expected.length).toBe(c.count);
      const f = logFindings(await analyze(code, c.vuln, c.lang));
      expect(f.map(x => x.line).sort((a, b) => a - b)).toEqual(expected);
      for (const x of f) {
        expect(x.cwe).toBe('CWE-532');
        expect(x.severity).toBe('medium');
      }
    });

    it(`${c.lang}: ${c.fixed} gives no finding`, async () => {
      const f = logFindings(await analyze(fixture(c.dir, c.fixed), c.fixed, c.lang));
      expect(f).toEqual([]);
    });
  }

  it('python: print() is not a log call', async () => {
    const code = 'def f(password):\n    print("pw", password)\n';
    expect(logFindings(await analyze(code, 'a.py', 'python'))).toEqual([]);
  });

  it('go: fmt.Println is not a log call', async () => {
    const code = 'package main\n\nimport "fmt"\n\nfunc f(password string) {\n\tfmt.Println("pw", password)\n}\n';
    expect(logFindings(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('other languages stay out of scope', async () => {
    const code = 'fn f(password: &str) { log::info!("{}", password); }\n';
    expect(logFindings(await analyze(code, 'a.rs', 'rust'))).toEqual([]);
  });
});

describe('sensitive-data-in-log: per-language expression shapes', () => {
  it.each([
    ['java', 'user.getPassword()', ['getPassword()']],
    ['java', 'String.valueOf(apiKey)', ['apiKey']],
    ['java', 'String.format("t=%s u=%s", accessToken, user)', ['accessToken']],
    ['python', 'f"key={api_key!r}"', ['api_key']],
    ['python', 'f"{password=}"', ['password']],
    ['python', 'f"""multi {client_secret:>8}"""', ['client_secret']],
    ['python', '"pw=%s" % password', ['password']],
    ['python', '"%s %s" % (user, password)', ['password']],
    ['python', '"{}".format(refresh_token)', ['refresh_token']],
    ['python', 'extra={"pw": password}', ['password']],
    ['python', '"pw={p}".format(p=password)', ['password']],
    ['python', 'repr(private_key)', ['private_key']],
    ['python', 'os.environ["DB_PASSWORD"]', ['DB_PASSWORD']],
    ['go', 'cfg.APIKey', ['APIKey']],
    ['go', 'fmt.Sprintf("pw=%s", string(password))', ['password']],
    ['go', 'zap.String("token", cfg.AccessToken)', ['AccessToken']],
    ['go', 'slog.Any("key", signingKey)', ['signingKey']],
    ['go', 'logrus.Fields{"password": password}', ['password']],
  ])('%s: %s logs %j', (lang, expr, names) => {
    expect(secretsLogged(expr, lang)).toEqual(names);
  });

  it.each([
    ['java', 'password.length()'],
    ['java', 'user.getPasswordPolicy()'],
    ['java', 'user.getPasswordHash()'],
    ['java', 'user.getToken()'],
    ['java', 'Digests.sha256(password)'],
    ['python', 'f"key={mask(api_key)}"'],
    ['python', 'f"len={len(password)}"'],
    ['python', 'f"{password[:4]}"'],
    ['python', 'f"{{password}}"'],
    ['python', '"pw: %d" % token_count'],
    ['python', 'bool(password)'],
    ['python', 'password_policy'],
    ['python', 'password == other'],
    ['python', 'exc_info=password'],
    ['python', 'stack_info=api_key'],
    ['go', '`raw ${password}`'],
    ['go', 'len(password)'],
    ['go', 'redact(cfg.APIKey)'],
    ['go', 'cfg.ClientSecret != ""'],
    ['go', 'zap.Int("password_min_length", cfg.PasswordMinLength)'],
  ])('%s: %s logs nothing', (lang, expr) => {
    expect(secretsLogged(expr, lang)).toEqual([]);
  });

  it.each([
    ['java', 'LOG', 'info'], ['java', 'LOGGER', 'severe'], ['java', 'this.logger', 'debug'], ['java', 'log', 'finest'],
    ['python', 'logging', 'info'], ['python', 'self.logger', 'exception'], ['python', 'log', 'warning'],
    ['go', 'log', 'Printf'], ['go', 'logrus', 'WithField'], ['go', 'slog', 'InfoContext'], ['go', 'zap.S()', 'Infof'],
    ['go', 'SugaredLogger', 'Errorw'], ['go', 'Logger', 'Info'],
  ])('%s: %s.%s is a log call', (lang, r, m) => {
    expect(logApi(call(r, m), lang)).not.toBeNull();
  });

  it.each([
    ['java', 'System.out', 'println'], ['java', 'Math', 'log'], ['java', 'LOG', 'isDebugEnabled'],
    ['python', 'math', 'log'], ['python', 'logging', 'getLogger'], ['python', null, 'print'],
    ['go', 'fmt', 'Println'], ['go', 'fmt', 'Errorf'], ['go', 'math', 'Log'], ['go', 't', 'Logf'],
    ['go', null, 'Printf'], ['rust', 'log', 'info'],
  ])('%s: %s.%s is not a log call', (lang, r, m) => {
    expect(logApi(call(r, m), lang)).toBeNull();
  });
});
