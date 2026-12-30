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
