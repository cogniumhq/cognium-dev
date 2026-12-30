/** Texts beside a credential word that are no credential, and near misses that are. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const found = async (code: string, file = 'src/account.ts', language = 'typescript') =>
  ((await analyze(code + '\n', file, language as 'typescript')).findings ?? []).filter(f => f.rule_id.startsWith('hardcoded-credential')).length;

describe('hardcoded credentials: what is none', () => {
  it.each([
    ['an alphabet', "const KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'"],
    ['an alphabet for base32', "const SECRET_SET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'"],
    ['one without look-alikes', "const passwordSet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'"],
    ['one with signs', "const pwdChars = 'abcdefghkmnpqrstuvwxyzABCDEFHJKLMNPQRSTUVWXYZ23456789_*=?#!()+'"],
    ['a state', "if (options.withoutPassword === 'invite') invite()"],
    ['a state on the other side', "const auto = state.skipPassword !== 'always'"],
    ['a description', "const docs = {\n  currentPassword: 'Current account password.',\n  newPassword: 'New password to set for the account.',\n}"],
    ['the key of an annotation', "const BACKUP_PASSWORD_ANNOTATION = \"migration.example.com/backup-password\""],
    ['a variable a tool fills in', "const url = 'postgres://app:$DB_PASSWORD@db:5432/app'"],
  ])('%s', async (_name, code) => {
    expect(await found(code)).toBe(0);
  });

  it('a message, in Go', async () => {
    expect(await found('package api\n\nconst unmatchedUsernameAndPasswordError = "unmatched username and password"', 'api/auth.go', 'go')).toBe(0);
  });

  it('a connection string with a shell variable', async () => {
    expect(await found('dsn="postgresql://postgres:$database_password@127.0.0.1:$port/app"', 'e2e.sh', 'bash')).toBe(0);
  });
});

describe('hardcoded credentials: names, routes and examples', () => {
  /** Put together here, so that no scanner of repositories takes this file for a leak. */
  const awsExample = 'AKIA' + 'IOSFODNN7' + 'EXAMPLE';
  const jwtHead = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.';
  const jwtExample = jwtHead + 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ' + '.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c';
  const jwtOther = jwtHead + 'eyJzdWIiOiI4ODEyIiwicm9sZSI6ImFkbWluIn0' + '.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c';

  it.each([
    ['the key of a translation', 'export const a = <Trans i18nKey="accountSettingsConfirmRemovalDescription" />', 'src/a.tsx'],
    ['one with a number', 'export const a = <Trans i18nKey="accountSettingsFrequentQuestionAnswer12" />', 'src/a.tsx'],
    ['the name of a stored setting', "const LAST_SEEN_KEY = 'dashboardWelcomeBannerLastShownAt'", 'src/a.ts'],
    ['the example token of the JWT tutorials', `const docs = { example: '${jwtExample}' }`, 'src/a.ts'],
    ['a route', "const REMOVE_PASSWORD = '/api/v1/accounts/remove-password'", 'src/a.ts'],
    ['a route with a parameter', "const paths = { user_set_password: 'accounts/:id/set-password/' }", 'src/a.ts'],
    ['a pattern for addresses', "const re = /(?:tcp:\\/\\/)?(?:[^@/]*@)?(?:\\[[^\\]]*\\]|[^:/@]*)(?::(\\d+))?/", 'src/a.ts'],
    ['a pattern in a text', "const re = '(?:tcp://)?(?:[^@/]*@)?(?:[[^]]*]|[^:/@]*)(?::([0-9]+))?/?'", 'src/a.ts'],
    ['a password struck out', "const shown = 'https://user:********@example.com/x'", 'src/a.ts'],
  ])('%s', async (_name, code, file) => {
    expect(await found(code, file)).toBe(0);
  });

  it('Rust: the name under which a value is kept', async () => {
    expect(await found('const AUTH_TOKEN_STORE_KEY: &str = "auth_token";', 'src/auth.rs', 'rust')).toBe(0);
    expect(await found('const CSRF_TOKEN_HEADER: &str = "X-CSRF-Token";', 'src/auth.rs', 'rust')).toBe(0);
    expect(await found('const ADMIN_TOKEN: &str = "admin-token";', 'src/auth.rs', 'rust')).toBeGreaterThan(0);
    expect(await found('const AUTH_TOKEN_STORE_KEY: &str = "zK81pQvLm2";', 'src/auth.rs', 'rust')).toBeGreaterThan(0);
  });

  it.each([
    ['a drawn key without a digit', "const API_KEY = 'qZxLmBsVtRkYnWcHdJfGpTaQrEuXoNiSvKe'"],
    ['a password in words', "const DB_PASSWORD_VALUE = 'correctHorseBatteryStapleWinterSun'"],
    ['a secret in words', "const JWT_SECRET = 'correctHorseBatteryStapleWinterSun7x'"],
    ['the example key of AWS, which may stand in for one', `const id = { accessKeyId: '${awsExample}' }`],
    ['a token that is no example', `const t = { example: '${jwtOther}' }`],
    ['a password that starts with a slash', "const adminPassword = '/Winter/2024/sun-Shine'"],
    ['a password with a star', "const url = 'https://user:*Wint3r*@example.com/x'"],
  ])('stays reported: %s', async (_name, code) => {
    expect(await found(code)).toBeGreaterThan(0);
  });
});

describe('hardcoded credentials: what stays reported', () => {
  it.each([
    ['a password in alphabetical order', "const adminPassword = 'abcdefgh1234'"],
    ['a random key', "const API_KEY = 'q7Zx2LmB9sVt4RkY8nWc3HdJ6fGp1TaQ'"],
    ['a random key without a repeated character', "const SECRET_KEY = 'aQ3xZ7bL1mR9cVk5TnW2dYhJ8sPg4FeUt6Kq'"],
    ['a comparison with a password', "if (options.password === 'invite') invite()"],
    ['a password in an odd field', "if (withoutPassword === 'Wint3r!2024') open()"],
    ['a passphrase', "const dbPassword = 'correct Horse battery Staple'"],
    ['a passphrase that holds the word secret', "const DB_PASSWORD = 'this is my secret password'"],
    ['a sentence with a number in it', "const adminPassword = 'my Password is Winter24'"],
    ['a path in place of a name', "const apiSecret = 'k8.corp.net/Xy12zT9qLm4'"],
    ['a password that starts with a dollar', "const url = 'postgres://app:$ecret99x@db:5432/app'"],
    ['a password in a connection string', "const url = 'postgres://app:Wint3r99x@db:5432/app'"],
  ])('%s', async (_name, code) => {
    expect(await found(code)).toBeGreaterThan(0);
  });

  it('a connection string the shell does not fill in', async () => {
    expect(await found("dsn='postgresql://postgres:$ecret99x@127.0.0.1/app'", 'e2e.sh', 'bash')).toBeGreaterThan(0);
    expect(await found('dsn="postgresql://postgres:Wint3r99x@127.0.0.1/app"', 'e2e.sh', 'bash')).toBeGreaterThan(0);
  });
});
