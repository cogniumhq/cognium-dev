/**
 * `hardcoded-credential-value` (CWE-798): a literal the code itself uses as a
 * password, key or token, too short or plain for the `scan-secrets` gates.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import type { SupportedLanguage } from '../../../src/types/index.js';
import { credentialKind, isCredentialValue } from '../../../src/analysis/passes/hardcoded-credential-value-pass.js';

async function lines(code: string, language: SupportedLanguage, file = language === 'java' ? 'src/Login.java' : 'src/login.ts'): Promise<number[]> {
  const r = await analyze(code, file, language);
  return (r.findings ?? []).filter((f) => f.rule_id === 'hardcoded-credential').map((f) => f.line).sort((a, b) => a - b);
}
const inClass = (body: string): string => `class Login {\n${body}\n}`;

describe('hardcoded-credential-value', () => {
  beforeAll(async () => { await initAnalyzer(); });

  describe('names and values', () => {
    it.each([['DB_PASSWORD', 'password'], ['userPwd', 'password'], ['answer_pwd1', 'password'], ['JWT_SECRET', 'key'], ['apiKey', 'key']])('%s holds a %s', (n, k) => {
      expect(credentialKind(n)).toBe(k);
    });
    it.each(['PASSWORD_PARAM', 'tokenUrl', 'SECRET_NAME', 'passwordEncoder', 'accessTokenType', 'key', 'monkey', 'compass'])('%s does not hold a credential', (n) => {
      expect(credentialKind(n)).toBeNull();
    });
    it.each(['password', 'spring.datasource.password', 'required', '****', 'your-password', '${DB_PASSWORD}', 'https://x.test/1', 'app.acme.test/backup-orchard', 'a b1'])('%s is not a password value', (v) => {
      expect(isCredentialValue(v, 'password')).toBe(false);
    });
    it('a key has to look mixed, a password does not', () => {
      expect(isCredentialValue('winter', 'password')).toBe(true);
      expect(isCredentialValue('winter', 'key')).toBe(false);
      expect(isCredentialValue('winter-2041-north', 'key')).toBe(true);
    });
  });

  describe('Java', () => {
    it.each([
      ['named value', 'static final String DB_PASSWORD = "winter24";'],
      ['named value on the next line', 'static final String DB_PASSWORD =\n"winter24";', 3],
      ['encoded key', 'static final String SIGNING_SECRET = Base64Codec.encode("orchard");'],
      ['literal.equals(password)', 'boolean ok(String password) { return "orchard".equals(password); }'],
      ['password.equals(literal)', 'boolean ok(String password) { return password.equals("orchard"); }'],
      ['comparison without case', 'boolean ok(String password) { return password.equalsIgnoreCase("orchard"); }'],
      ['getter compared', 'boolean ok(Form f) { return f.getPassword().equals("orchard"); }'],
      ['map entry', 'void init(Map<String, String> m) { m.put("password", "orchard"); }'],
      ['list of passwords', 'static final String[] PASSWORDS = {"orchard", "meadow", "river"};'],
    ] as Array<[string, string, number?]>)('reports a %s', async (_n, body, line = 2) => {
      expect(await lines(inClass(body), 'java')).toEqual([line]);
    });

    it.each([
      ['value from the environment', 'static final String DB_PASSWORD = System.getenv("DB_PASSWORD");'],
      ['parameter name', 'static final String PASSWORD_PARAM = "pass1";'],
      ['slot name', 'static final String PASSWORD = "password";'],
      ['property key', 'static final String PASSWORD = "app.db.password";'],
      ['path', 'static final String BACKUP_PASSWORD = "vault/orchard";'],
      ['token type', 'static final String TOKEN = "access";'],
      ['empty check', 'boolean ok(String password) { return "".equals(password); }'],
      ['other comparison', 'boolean ok(String color) { return "orchard".equals(color); }'],
      ['list of field names', 'static final String[] SECRETS = {"password", "apiToken", "secret"};'],
      ['comment', '// String DB_PASSWORD = "winter24";'],
    ])('leaves a %s', async (_n, body) => {
      expect(await lines(inClass(body), 'java')).toEqual([]);
    });

    it('leaves test files', async () => {
      expect(await lines(inClass('static final String DB_PASSWORD = "winter24";'), 'java', 'src/test/java/LoginTest.java')).toEqual([]);
    });
  });

  describe('JavaScript / TypeScript', () => {
    it.each([
      ['named value', "const adminPassword = 'orchard'"],
      ['class field', "class A {\n  readonly testPassword = 'orchard'\n}", 2],
      ['comparison', "if (req.body.password === 'orchard') next()"],
      ['negated comparison', "if (password !== 'orchard') return deny()"],
      ['password whose name starts with an action', "const resetPassword = 'orchard1'"],
      ['sign-in body', "login({ email: mail, password: 'orchard' })"],
      ['wallet phrase', "const mnemonic = 'apple brave cloud drift eagle flame grape house ivory joker knife lemon'"],
    ] as Array<[string, string, number?]>)('reports a %s', async (_n, code, line = 1) => {
      expect(await lines(code, 'typescript')).toEqual([line]);
    });

    it.each([
      ['type check', "if (typeof password === 'string') next()"],
      ['route name', "export const RESET_PASSWORD = 'user/reset'"],
      ['action type', "export const FORGOT_PASSWORD = 'forgot'"],
      ['form state', "if (resetPassword === 'success') go()"],
      ['form description without an account', "const form = { password: 'orchard' }"],
      ['validation rule', "const rules = { email: 'required', password: 'required' }"],
      ['visibility group', "const groups = { email: 'members', password: 'private' }"],
      ['label', "const labels = { username: 'Username', password: 'Password' }"],
      ['empty form', "const model = { email: '', password: '' }"],
      ['input type', "if (input.type === 'password') hide()"],
    ])('leaves a %s', async (_n, code) => {
      expect(await lines(code, 'typescript')).toEqual([]);
    });

    it('leaves translation files', async () => {
      expect(await lines("export default { username: 'Nutzer', password: 'Kennwort' }", 'typescript', 'src/i18n/de.ts')).toEqual([]);
    });
    it('reports a line once when another layer already did', async () => {
      const code = "import jwt from 'jsonwebtoken'\nconst dbPassword = 'k9$Lm2!qRz7Wx'; jwt.sign(p, 'orchard1')";
      expect(await lines(code, 'typescript')).toEqual([2]);
    });
  });
});

describe('names of settings are not credentials', () => {
  it.each(['OID4VP_CREDENTIAL_NAMES', 'OAUTH2_CLIENT_SECRET'])('%s', (value) => {
    expect(isCredentialValue(value, 'key')).toBe(false);
    expect(isCredentialValue(value, 'password')).toBe(false);
  });
});
