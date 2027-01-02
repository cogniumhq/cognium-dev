/**
 * QE coverage-grower tests for Pass #90 scan-secrets.
 *
 * Focus: FP-guard branches in the named-credential layer (Layer 1b),
 * connection-string fallbacks, entropy-layer span suppression and
 * dedup, demo-path downgrade, and the seed/Django source-config path
 * reached through ScanSecretsPass.run().
 *
 * All credentials below are fabricated.
 */
import { describe, it, expect } from 'vitest';
import { CodeGraph } from '../../../src/graph/code-graph.js';
import {
  ScanSecretsPass,
  scanSourceConfigIssues,
} from '../../../src/analysis/passes/scan-secrets-pass.js';
import type { CircleIR, SastFinding } from '../../../src/types/index.js';
import type { PassContext } from '../../../src/graph/analysis-pass.js';
import type { TaintConfig } from '../../../src/types/config.js';

const REAL = 'Xk9#mQ2vLp7Rt4Wz!2024';
const ENTROPY = 'aB3xK9mQ2vLp7Rt4WzXy60nJhF8dGs1k';
const ENTROPY2 = 'bC4yL0nR3wMq8Su5XzY61oKihF9eJq';
const ENTROPY3 = 'cD5zM1oS4xNr9Tv6YaZ72pLjhG8eKr';

function makeIR(file: string, language: CircleIR['meta']['language'] = 'typescript'): CircleIR {
  return {
    meta: { circle_ir: '3.0', file, language, loc: 10, hash: '' },
    types: [], calls: [],
    cfg: { blocks: [], edges: [] },
    dfg: { defs: [], uses: [], chains: [] },
    taint: { sources: [], sinks: [], sanitizers: [] },
    imports: [], exports: [], unresolved: [],
    enriched: {} as CircleIR['enriched'],
  };
}

function runPass(
  file: string,
  code: string,
  language: CircleIR['meta']['language'] = 'typescript',
  priorFindings: SastFinding[] = [],
): SastFinding[] {
  const ir = makeIR(file, language);
  const findings: SastFinding[] = [...priorFindings];
  const ctx: PassContext = {
    graph: new CodeGraph(ir),
    code,
    language: ir.meta.language,
    config: { sources: [], sinks: [], sanitizers: [] } as TaintConfig,
    getResult: () => { throw new Error('not used'); },
    hasResult: () => false,
    addFinding: (f) => findings.push(f),
    getFindings: () => findings,
  };
  new ScanSecretsPass().run(ctx);
  return findings.slice(priorFindings.length);
}

function scanText(file: string, code: string, prior: readonly SastFinding[] = []): SastFinding[] {
  const out: SastFinding[] = [];
  new ScanSecretsPass().scanText(file, code, prior, (f) => out.push(f));
  return out;
}

describe('scan-secrets QE: Layer 1b FP guards reject non-credentials', () => {
  const quiet: Array<[string, string]> = [
    ['dynamic process.env value', 'api_key = "${process.env.SECRET}"\n'],
    ['dynamic os.environ value', 'api_secret = "os.environXYZabc123"\n'],
    ['too-short value', 'my_password = "ab1"\n'],
    ['all-same-char value', 'my_password = "xxxxxxxxxxxx"\n'],
    ['value equal to its own name', 'LicenseReportPassword = "LicenseReportPassword"\n'],
    ['namespace URI value', 'password_url = "https://corp.internal/password"\n'],
    ['single character class', 'api_secret = "abcdefghijkl"\n'],
    ['plain identifier', 'client_secret = "aBcDeFgHiJkL"\n'],
    ['short numeric value', 'api_token = "123456789012"\n'],
    ['env-slot repetition', 'EnvClientSecret = "APP_CLIENT_SECRET"\n'],
    ['character alphabet', 'api_secret = "ABCDEFGHIJKLMNOPQRSTUVWX"\n'],
    ['sentence about a credential', 'my_password = "Current account password."\n'],
    ['credential route', 'api_token = "/api/v1/users/reset-password"\n'],
  ];
  for (const [name, code] of quiet) {
    it(`is quiet for ${name}`, () => {
      expect(runPass('app.py', code, 'python')).toEqual([]);
    });
  }

  it('still flags a real mixed-class credential assignment', () => {
    const out = runPass('app.py', `my_password = "${REAL}"\n`, 'python');
    expect(out.map((f) => [f.line, f.rule_id, f.severity, f.level])).toEqual([
      [1, 'hardcoded-credential', 'high', 'error'],
    ]);
    expect(out[0].message).toContain('my_password');
  });
});

describe('scan-secrets QE: connection-string credentials', () => {
  it('flags a literal password in a MySQL go-sql-driver DSN', () => {
    const out = runPass('main.go', 'dsn = "app:Winter24x@tcp(db:3306)/shop"\n', 'go');
    expect(out).toHaveLength(1);
    expect(out[0].rule_id).toBe('hardcoded-credential');
    expect(out[0].evidence?.kind).toBe('connection-string');
    expect(String(out[0].evidence?.scheme)).toContain('MySQL');
  });

  it('flags a JDBC URL password', () => {
    const out = runPass('app.py', 'url = "jdbc:mysql://db/shop?user=app&password=Winter24x!"\n', 'python');
    expect(out).toHaveLength(1);
    expect(out[0].evidence?.scheme).toBe('JDBC');
  });

  it('flags a libpq keyword password inside a string literal', () => {
    const out = runPass('app.js', 'const s = "host=db user=app password=Winter24x dbname=shop";\n');
    expect(out).toHaveLength(1);
    expect(out[0].evidence?.scheme).toBe('PostgreSQL');
  });

  it('does not flag a pattern-shaped userinfo as a connection credential', () => {
    expect(runPass('app.py', 'x = "postgres://user(?:x):Sup3rSecret99@host/db"\n', 'python')).toEqual([]);
  });

  it('does not flag an all-digits password segment (a port)', () => {
    expect(runPass('app.py', 'x = "host://user:8080@host"\n', 'python')).toEqual([]);
  });
});


describe('scan-secrets QE: connection-string pattern and dedup edges', () => {
  it('does not flag a connection password that is pattern text', () => {
    expect(runPass('app.py', 'x = "postgres://user:pass[^x]word99@host/db"\n', 'python')).toEqual([]);
  });

  it('deduplicates a connection credential already reported on the line', () => {
    const prior: SastFinding = {
      id: 'prior-conn', pass: 'other', category: 'security',
      rule_id: 'hardcoded-credential', cwe: 'CWE-798',
      severity: 'high', level: 'error', message: 'prior',
      file: 'app.py', line: 1, snippet: '', fix: '',
    };
    expect(runPass('app.py', 'x = "postgres://user:Sup3rSecret99@host/db"\n', 'python', [prior])).toEqual([]);
  });

  it('deduplicates an entropy finding already reported for the line', () => {
    const prior: SastFinding = {
      id: 'prior-ent', pass: 'other', category: 'security',
      rule_id: 'hardcoded-credential-entropy', cwe: 'CWE-798',
      severity: 'high', level: 'warning', message: 'prior',
      file: 'app.js', line: 1, snippet: '', fix: '',
    };
    expect(scanText('app.js', `const token_value = "${ENTROPY}";\n`, [prior])).toEqual([]);
  });

  it('rejects a 36-char all-same-char entropy candidate', () => {
    expect(scanText('app.js', `const token_value = "${'a'.repeat(36)}";\n`)).toEqual([]);
  });
});

describe('scan-secrets QE: entropy layer spans, floor and dedup', () => {
  it('flags a high-entropy literal assigned to a token-named field', () => {
    const out = scanText('app.js', `const token_value = "${ENTROPY}";\n`);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[1, 'hardcoded-credential-entropy']]);
  });

  it('applies the 32-char floor to a 26-char candidate', () => {
    expect(scanText('app.js', 'const token_value = "aB3xK9mQ2vLp7Rt4WzXy60nJ";\n')).toEqual([]);
  });

  it('emits at most one entropy finding per line', () => {
    const out = scanText('app.js', `const token_value = "${ENTROPY}", token_other = "${ENTROPY2}";\n`);
    expect(out.filter((f) => f.rule_id === 'hardcoded-credential-entropy')).toHaveLength(1);
  });

  it('suppresses entropy literals inside a multi-line annotation', () => {
    const code = `@Original(\n key="${ENTROPY}"\n)\nconst token_value = "${ENTROPY}";\n`;
    const out = scanText('App.java', code);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[4, 'hardcoded-credential-entropy']]);
  });

  it('keeps tracking a nested annotation argument with an escaped quote', () => {
    const code = String.raw`@Anno(key="a\"b", other="${ENTROPY}")` + '\n' + `const token_value = "${ENTROPY}";\n`;
    const out = scanText('App.java', code);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[2, 'hardcoded-credential-entropy']]);
  });

  it('tracks nesting depth in an annotation argument', () => {
    const code = `@Anno(x=(1+2), key="${ENTROPY}")\nconst token_value = "${ENTROPY}";\n`;
    const out = scanText('App.java', code);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[2, 'hardcoded-credential-entropy']]);
  });

  it('suppresses entropy literals in a multi-line string-array table', () => {
    const code = `const X = [\n "${ENTROPY}",\n "${ENTROPY2}",\n "${ENTROPY3}"\n];\nconst token_value = "${ENTROPY}";\n`;
    const out = scanText('app.js', code);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[6, 'hardcoded-credential-entropy']]);
  });

  it('suppresses entropy literals in a nested array with an escaped quote', () => {
    const code = `const X = [["a\\"b", "${ENTROPY}", "${ENTROPY2}"]];\nconst token_value = "${ENTROPY}";\n`;
    const out = scanText('app.js', code);
    expect(out.map((f) => [f.line, f.rule_id])).toEqual([[2, 'hardcoded-credential-entropy']]);
  });

  it('is quiet for example comments and test-call lines', () => {
    expect(scanText('app.js', `// example const token_value = "${ENTROPY}";\n`)).toEqual([]);
    expect(scanText('app.js', `expect(token_value).toBe("${ENTROPY}");\n`)).toEqual([]);
  });

  it('rejects all-same-char and bare-hash (64 hex) candidates', () => {
    expect(scanText('app.js', 'const token_value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";\n')).toEqual([]);
    expect(scanText('app.js', 'const token_value = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";\n')).toEqual([]);
  });

  it('flags a 36-char hex literal (above the bare-hash lengths)', () => {
    const out = scanText('app.js', 'const token_value = "0123456789abcdef0123456789abcdef0123";\n');
    expect(out.map((f) => f.rule_id)).toEqual(['hardcoded-credential-entropy']);
  });

  it('does not downgrade entropy findings on a demo path', () => {
    const out = scanText('demo/app.js', `const token_value = "${ENTROPY}";\n`);
    expect(out.map((f) => [f.severity, f.level, f.rule_id])).toEqual([
      ['high', 'warning', 'hardcoded-credential-entropy'],
    ]);
  });
});

describe('scan-secrets QE: dedup against prior findings and demo downgrade', () => {
  const prior = (file: string): SastFinding => ({
    id: 'prior-1', pass: 'other', category: 'security',
    rule_id: 'hardcoded-credential', cwe: 'CWE-798',
    severity: 'critical', level: 'error', message: 'prior',
    file, line: 1, snippet: '', fix: '',
  });

  it('skips a provider hit already reported for the same file and line', () => {
    const code = 'const k = "AKIAIOSFODNN7EXAMPLE";\n';
    expect(runPass('app.js', code, 'typescript', [prior('app.js')])).toEqual([]);
  });

  it('ignores prior findings for a different file', () => {
    const code = 'const k = "AKIAIOSFODNN7EXAMPLE";\n';
    const out = runPass('app.js', code, 'typescript', [prior('other.js')]);
    expect(out.map((f) => f.rule_id)).toEqual(['hardcoded-credential']);
  });

  it('downgrades a high named credential on a demo path to low/note', () => {
    const out = runPass('demo/app.js', `const my_password = "${REAL}";\n`);
    expect(out.map((f) => [f.severity, f.level])).toEqual([['low', 'note']]);
  });

  it('does not downgrade a critical provider key on a demo path', () => {
    const out = runPass('demo/app.js', 'const k = "AKIAIOSFODNN7EXAMPLE";\n');
    expect(out.map((f) => [f.severity, f.level])).toEqual([['critical', 'error']]);
  });
});

describe('scan-secrets QE: source-config issues via run() and directly', () => {
  it('reports Django weak hasher and pickled signed-cookie session risks', () => {
    const hasher = "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\nINSTALLED_APPS=[]\n";
    expect(scanSourceConfigIssues('mysite/settings.py', hasher).map((f) => [f.line, f.rule_id, f.cwe])).toEqual([
      [1, 'django-weak-password-hasher', 'CWE-916'],
    ]);
    const pickled = "SESSION_SERIALIZER='django.contrib.sessions.serializers.PickleSerializer'\nSESSION_ENGINE='django.contrib.sessions.backends.signed_cookies'\n";
    expect(scanSourceConfigIssues('mysite/settings.py', pickled).map((f) => [f.line, f.rule_id])).toEqual([
      [1, 'insecure-deserialization-config'],
    ]);
  });

  it('does not duplicate a seed-password finding already reported as a credential on the same line', () => {
    const code = `const my_password = "${REAL}"; await hashPassword("${REAL}");\n`;
    const out = runPass('src/db/seed.ts', code, 'typescript');
    expect(out.filter((f) => f.line === 1).map((f) => f.rule_id)).toEqual(['hardcoded-credential']);
  });

  it('skips masked, placeholder and space-padded seed passwords and over-long lines', () => {
    expect(scanSourceConfigIssues('src/db/seed.ts', 'const h = bcrypt.hashSync("********", 10);\n')).toEqual([]);
    expect(scanSourceConfigIssues('src/db/seed.ts', 'const h = bcrypt.hashSync("your-pass-here", 10);\n')).toEqual([]);
    expect(scanSourceConfigIssues('src/db/seed.ts', 'const h = bcrypt.hashSync(" demo1234", 10);\n')).toEqual([]);
    const longLine = 'bcrypt.hashSync("' + 'Demo1234'.repeat(140) + '")\n';
    expect(longLine.length).toBeGreaterThan(1000);
    expect(scanSourceConfigIssues('src/db/seed.ts', longLine)).toEqual([]);
  });

  it('still scans lines after an over-long line in a seed file', () => {
    const code = '//x\n' + 'a'.repeat(1001) + '\nconst h = bcrypt.hashSync("demo-pass-1", 10);\n';
    expect(scanSourceConfigIssues('src/db/seed.ts', code).map((f) => [f.line, f.rule_id])).toEqual([
      [3, 'hardcoded-seed-password'],
    ]);
  });

  it('redacts the literal in seed-password findings', () => {
    const [f] = scanSourceConfigIssues('src/db/seed.ts', 'const h = bcrypt.hashSync("demo-pass-1", 10);\n');
    expect(f.rule_id).toBe('hardcoded-seed-password');
    expect(f.snippet).toBe('<redacted>');
    expect(f.snippet).not.toContain('demo-pass-1');
  });
});
