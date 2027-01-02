import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'hardcoded-credential-csharp-go';
const on = { hardcodedCredentialCsharpGo: true };
const cs = (body: string): string => ['class Account {', '  void Run() {', body, '  }', '}', ''].join('\n');
const go = (body: string): string => ['package main', 'func run() {', body, '}', ''].join('\n');
const scan = async (lang: 'csharp' | 'go', body: string, file?: string, extra = {}) => {
  const code = lang === 'go' ? go(body) : cs(body);
  return (await analyze(code, file ?? (lang === 'go' ? 'internal/account/account.go' : 'src/Account/Login.cs'), lang, { ...on, ...extra })).findings ?? [];
};
const hits = async (lang: 'csharp' | 'go', body: string, file?: string) => (await scan(lang, body, file)).filter((f) => f.rule_id === RULE);

describe('HardcodedCredentialCsharpGoPass (pass 154, CWE-798, opt-in)', () => {
  it('is off by default and respects disabledPasses', async () => {
    const code = cs('const string password = "winter24";');
    expect(((await analyze(code, 'src/Account/Login.cs', 'csharp')).findings ?? []).filter((f) => f.rule_id === RULE)).toHaveLength(0);
    expect((await scan('csharp', 'string password = "winter24";', undefined, { disabledPasses: [RULE] })).filter((f) => f.rule_id === RULE)).toHaveLength(0);
  });

  it.each([
    'const string password = "winter24";',
    'var Password = @"winter24";',
    'var settings = new Settings { Password = "winter24" };',
    'var settings = new Dictionary<string, string> { ["password"] = "winter24" };',
    'if (user.Password == "winter24") { return; }',
    'if ("winter24" != user.Password) { return; }',
    'if (user.Password.Equals("winter24")) { return; }',
    'var password = Environment.GetEnvironmentVariable("DB_PASSWORD") ?? "winter24";',
    'Connect(password: "winter24");',
    'var apiKey = "abc123def456";',
    'string password = """winter24""";',
  ])('reports C#: %s', async (body) => {
    const found = await hits('csharp', body);
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-798');
    expect(found[0]!.line).toBe(3);
    expect(JSON.stringify(found[0])).not.toContain('winter24');
    expect(JSON.stringify(found[0])).not.toContain('abc123def456');
  });

  it.each([
    'password := "winter24"',
    'var password string = "winter24"',
    'var password = ' + String.fromCharCode(96) + 'winter24' + String.fromCharCode(96),
    'cfg := Config{Password: "winter24"}',
    'cfg := map[string]string{"password": "winter24"}',
    'if user.Password == "winter24" { return }',
    'if "winter24" == user.Password { return }',
    'var secretKey []byte = []byte("abc123def456")',
  ])('reports Go: %s', async (body) => {
    expect(await hits('go', body)).toHaveLength(1);
  });

  it('reports a Go package constant', async () => {
    const r = await analyze('package main\nconst AdminPassword = "winter24"\n', 'internal/account/account.go', 'go', on);
    expect((r.findings ?? []).filter((f) => f.rule_id === RULE)).toHaveLength(1);
  });

  it.each([
    '// string password = "winter24";',
    '/* string password = "winter24"; */',
    'var password = configuration["Db:Password"];',
    'var password = "";',
    'var password = "<your-password>";',
    'var password = "****";',
    'var passwordLabel = "EnterPassword";',
    'var message = "password = winter24";',
    'var label = condition ? password : " winter24";',
    'var label = condition ? password : "anonymous";',
    'var password = "winter" + suffix;',
    'var password = $"winter{suffix}";',
    'var username = "winter24";',
  ])('ignores C#: %s', async (body) => {
    expect(await hits('csharp', body)).toHaveLength(0);
  });

  it.each([
    '// password := "winter24"',
    'password := os.Getenv("DB_PASSWORD")',
    'password := ""',
    'passwordLabel := "EnterPassword"',
    'password := "winter" + suffix',
    'type User struct { Password string ' + String.fromCharCode(96) + 'json:"password"' + String.fromCharCode(96) + ' }',
  ])('ignores Go: %s', async (body) => {
    expect(await hits('go', body)).toHaveLength(0);
  });

  it('skips tests and other languages', async () => {
    expect(await hits('go', 'password := "winter24"', 'internal/account/account_test.go')).toHaveLength(0);
    const r = await analyze('const password = "winter24";', 'src/account.js', 'javascript', on);
    expect((r.findings ?? []).filter((f) => f.rule_id === RULE)).toHaveLength(0);
  });
});
