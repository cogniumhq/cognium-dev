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
import { consoleApi, isShortPasswordName, logApi, secretsLogged } from '../../../src/analysis/passes/sensitive-data-in-log-pass.js';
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

describe('sensitive-data-in-log: console, short names, named reads and loggers without a variable', () => {
  beforeAll(async () => { await initAnalyzer(); });
  const lines = async (code: string, file: string, lang: 'java' | 'python' | 'go' | 'javascript') =>
    logFindings(await analyze(code, file, lang)).map(f => f.line).sort((a, b) => a - b);

  it('java: System.out and System.err are the console of a service', async () => {
    const body = (rows: string) => `class A {\n void f(String password, String user) {\n${rows}\n }\n}\n`;
    const rows = 'System.out.println("pw " + password);\nSystem.err.printf("%s", password);\nout.println(password);\nSystem.out.println("password sent to " + user);';
    expect(await lines(body(rows), 'A.java', 'java')).toEqual([3, 4]);
    expect(await lines(`import picocli.CommandLine;\n${body(rows)}`, 'A.java', 'java')).toEqual([]);
    expect(await lines(body(rows), 'src/test/java/ATest.java', 'java')).toEqual([]);
  });

  it('python: print and sys.stdout.write, not in a command line tool', async () => {
    const code = 'import sys\ndef f(password, user):\n    print("pw", password)\n    sys.stdout.write(password)\n    print("password of", user)\n    print(len(password), mask(password))\n';
    expect(await lines(code, 'a.py', 'python')).toEqual([3, 4]);
    expect(await lines(`import argparse\n${code}`, 'a.py', 'python')).toEqual([]);
    // A logger is a log in a command line tool too.
    expect(await lines('import argparse, logging\ndef f(password):\n    logging.info("pw %s", password)\n', 'a.py', 'python')).toEqual([3]);
  });

  it('go: fmt.Print* and fmt.Fprint* to the standard streams', async () => {
    const code = (imports: string) => `package main\n\nimport (${imports})\n\nfunc f(w io.Writer, password string, r *http.Request) {\n\tfmt.Println("pw", password)\n\tfmt.Fprintf(os.Stderr, "%s", password)\n\tfmt.Fprintf(w, "%s", password)\n\tfmt.Println("passwd", r.Form["passwd"], r.FormValue("name"))\n\tfmt.Println(password != "")\n}\n`;
    expect(await lines(code('"fmt"; "os"; "net/http"'), 'a.go', 'go')).toEqual([6, 7, 9]);
    expect(await lines(code('"flag"; "fmt"; "os"; "net/http"'), 'a.go', 'go')).toEqual([]);
  });

  it('go: zerolog fields', async () => {
    const code = 'package main\n\nimport "github.com/rs/zerolog/log"\n\nfunc f(password, user string) {\n\tlog.Info().Str("user", user).Str("pw", password).Msg("in")\n\tb.Str("pw", password)\n}\n';
    expect(await lines(code, 'a.go', 'go')).toEqual([6]);
  });

  it('short names count next to a password named in full', async () => {
    const code = (rows: string) => `class A {\n void f(HttpServletRequest request, String newPass, String firstPass) {\n${rows}\n }\n}\n`;
    const log = 'log.debug("new " + newPass);\nlog.debug("first " + firstPass);';
    expect(await lines(code(`${log}\nString p = request.getParameter("password");`), 'A.java', 'java')).toEqual([3]);
    expect(await lines(code(log), 'A.java', 'java')).toEqual([]);
    const js = 'const pwd = process.cwd();\nconsole.log(pwd);\nconst password = read();\n';
    expect(await lines(js, 'a.js', 'javascript')).toEqual([]);
    expect(await lines(js.replace('process.cwd()', 'req.body.pwd'), 'a.js', 'javascript')).toEqual([2]);
  });

  it.each([['newPass', true], ['db_pwd', true], ['pass', true], ['firstPass', false], ['testPass', false], ['bypass', false], ['hasPass', false], ['passCount', false]])(
    'short name %s: %s', (name, is) => { expect(isShortPasswordName(name)).toBe(is); });

  it.each([
    ['java', 'request.getParameter("password")', ['password']],
    ['java', 'System.getenv("DB_PASSWORD")', ['DB_PASSWORD']],
    ['python', 'request.form.get("password", "")', ['password']],
    ['python', 'os.environ.get("API_KEY")', ['API_KEY']],
    ['go', 'r.FormValue("passwd")', ['passwd']],
    ['go', 'r.Header.Get("Authorization")', ['Authorization']],
    ['typescript', 'req.get("authorization")', ['authorization']],
    ['typescript', 'i18n.get("password")', []],
    ['python', 'messages.get("password")', []],
    ['java', 'request.getParameter("passwordHint")', []],
    ['java', 'mask(request.getParameter("password"))', []],
    ['java', 'request.getParameter("password").length()', []],
  ])('%s: named read %s logs %j', (lang, expr, names) => {
    expect(secretsLogged(expr, lang)).toEqual(names);
  });

  it.each([
    ['java', 'LoggerFactory.getLogger(A.class)', 'info', true], ['python', 'logging.getLogger(__name__)', 'info', true],
    ['python', 'structlog.get_logger()', 'info', true], ['javascript', 'winston', 'info', true], ['java', 'getLogger(A.class).atInfo()', 'info', false],
  ])('%s: %s.%s is a log call: %s', (lang, r, m, is) => {
    expect(logApi(call(r, m), lang) !== null).toBe(is);
  });

  it.each([['java', 'System.out', 'flush'], ['java', 'response.out', 'println'], ['python', 'sys.stdin', 'write'], ['python', 'doc', 'print'], ['go', 'fmt', 'Sprintln'], ['rust', 'fmt', 'Println']])(
    '%s: %s.%s is not console output', (lang, r, m) => { expect(consoleApi(call(r, m), lang)).toBeNull(); });
});
