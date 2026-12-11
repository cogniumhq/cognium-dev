/**
 * RealVuln study fixes 2 and 3.
 *
 * Fix 2: application config files (`*.yml`, `*.properties`, compose files,
 * `.env`) reach `analyzeProject` as `resources` and are scanned for hardcoded
 * credentials / keys and insecure session, cookie, actuator and debug
 * settings; source files are scanned for seed / demo password literals and
 * Django settings issues.
 *
 * Fix 3: project-level precision gates — framing headers are decided per
 * project, Spring4Shell needs a vulnerable Spring version, `ldap3`
 * `Connection.add/delete` needs an `ldap3` import — and the
 * `security-headers-disabled` rule reports where framing protection is
 * switched off.
 *
 * Every credential below is fabricated.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import {
  configLiteralValue, durationSeconds, isScannableConfigResource, scanConfigResource,
} from '../../src/analysis/config-secrets.js';
import { scanSourceConfigIssues } from '../../src/analysis/passes/scan-secrets-pass.js';
import {
  parseVersion, springBootFixed, springFrameworkFixed, springVersionVerdict,
} from '../../src/analysis/project-noise-gates.js';
import { HEADERS_DISABLED_RE } from '../../src/analysis/passes/security-headers-pass.js';

const hits = (fs: Array<{ line: number; rule_id: string; cwe?: string }>) => fs.map(f => [f.line, f.rule_id, f.cwe]);

describe('fix 2: config-file scanning (scanConfigResource)', () => {
  it('flags literal and ${ENV:default} credentials, keys and insecure settings in application.yml', () => {
    const yml = [
      'spring:',                                                       // 1
      '  datasource:',                                                 // 2
      '    username: app',                                             // 3
      '    password: ${SPRING_DATASOURCE_PASSWORD:support_desk_local_dev}', // 4
      '  session:',                                                    // 5
      '    timeout: 12h',                                              // 6
      'server:',                                                       // 7
      '  servlet:',                                                    // 8
      '    session:',                                                  // 9
      '      cookie:',                                                 // 10
      '        secure: false',                                         // 11
      '        http-only: false',                                      // 12
      'management:',                                                   // 13
      '  endpoints:',                                                  // 14
      '    web:',                                                      // 15
      '      exposure:',                                               // 16
      "        include: '*'",                                          // 17
      'jwt:',                                                          // 18
      '  secret: c2VjcmV0LWtleS1mb3ItZGV2',                            // 19
      '  expiration: 86400',                                           // 20
      'app:',                                                          // 21
      '  token-validity-seconds: 86400',                               // 22
      '  api-key: ${API_KEY}',                                         // 23
      'debug: true',                                                   // 24
    ].join('\n');
    expect(hits(scanConfigResource('svc/src/main/resources/application.yml', yml))).toEqual([
      [4, 'hardcoded-credential', 'CWE-798'],
      [6, 'session-timeout-excessive', 'CWE-613'],
      [11, 'insecure-cookie-config', 'CWE-614'],
      [12, 'cookie-httponly-disabled', 'CWE-1004'],
      [17, 'actuator-exposed', 'CWE-200'],
      [19, 'hardcoded-credential', 'CWE-798'],
      [24, 'debug-enabled-config', 'CWE-215'],
    ]);
  });

  it('never puts the secret value in the snippet', () => {
    const [f] = scanConfigResource('app/application.properties', 'spring.datasource.password=Sup3rS3cret!\n');
    expect(f.rule_id).toBe('hardcoded-credential');
    expect(f.snippet).not.toContain('Sup3rS3cret');
  });

  it('reads compose environment maps and lists, and .env files', () => {
    const compose = [
      'services:',
      '  api:',
      '    environment:',
      '      SESSION_SIGNING_KEY: local-compose-signing-key-123',
      '      - DB_PASSWORD=supersecret1',
      '      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-postgres}',
      '      REDIS_PASSWORD: ${REDIS_PASSWORD}',
    ].join('\n');
    expect(hits(scanConfigResource('docker-compose.yml', compose))).toEqual([
      [4, 'hardcoded-credential', 'CWE-798'],
      [5, 'hardcoded-credential', 'CWE-798'],
      [6, 'hardcoded-credential', 'CWE-798'],
    ]);
    expect(hits(scanConfigResource('backend/.env', 'DATABASE_URL=postgres://db\nJWT_SECRET=dev-secret-change\nDEBUG=true\nSTRIPE_KEY=\n'))).toEqual([
      [2, 'hardcoded-credential', 'CWE-798'],
      [3, 'debug-enabled-config', 'CWE-215'],
    ]);
  });

  it('reads sa-token / properties session lifetimes in seconds, -1 as never', () => {
    const props = 'sa-token.timeout=2592000\nsa-token.active-timeout=-1\nserver.servlet.session.timeout=1800\nlogging.level.root=debug\nspring.jpa.show-sql=true\n';
    expect(hits(scanConfigResource('app/application.properties', props))).toEqual([
      [1, 'session-timeout-excessive', 'CWE-613'],
      [2, 'session-timeout-excessive', 'CWE-613'],
      [5, 'debug-enabled-config', 'CWE-215'],
    ]);
  });

  it('skips i18n, example, template, test and CI files, and lockfiles', () => {
    for (const p of [
      'src/main/resources/messages_fr.properties', 'src/main/resources/messages.properties',
      '.env.example', 'config/application.yml.template', 'src/test/resources/application.yml',
      '.github/workflows/ci.yml', 'pnpm-lock.yaml', 'docs/openapi.yaml', 'src/main/resources/application-test.yml',
    ]) {
      expect(isScannableConfigResource(p), p).toBe(false);
    }
    for (const p of ['src/main/resources/application.yml', 'docker-compose.yml', '.env', '.env.local', 'config/app.properties']) {
      expect(isScannableConfigResource(p), p).toBe(true);
    }
    expect(scanConfigResource('src/main/resources/messages_fr.properties', 'password=Mot de passe\n')).toEqual([]);
  });

  it('does not report references, placeholders or non-secret credential-named keys', () => {
    const yml = [
      'security:',
      '  password: ${DB_PASSWORD}',
      '  secret: your_secret_here',
      '  token-expiration: 3600',
      '  password-encoder: bcrypt',
      '  api-key-header: X-Api-Key',
      '  client-secret: spring.security.client-secret',
      '  token: true',
      '  secret-key: <your-secret-key>',
      '  max-tokens: 393216',
      '  apiKey: sk-??',
      '  access-token: ________',
    ].join('\n');
    expect(scanConfigResource('app/application.yml', yml)).toEqual([]);
  });

  it('literal and duration helpers', () => {
    expect(configLiteralValue('${X:abc123}')).toBe('abc123');
    expect(configLiteralValue('${X:-abc123}')).toBe('abc123');
    expect(configLiteralValue('${X}')).toBeNull();
    expect(configLiteralValue('"quoted-pass1"')).toBe('quoted-pass1');
    expect(configLiteralValue('null')).toBeNull();
    expect(durationSeconds('12h')).toBe(43200);
    expect(durationSeconds('30d')).toBe(2592000);
    expect(durationSeconds('PT12H')).toBe(43200);
    expect(durationSeconds('-1')).toBe(Infinity);
    expect(durationSeconds('abc')).toBeNull();
  });
});

describe('fix 2: config resources through analyzeProject', () => {
  beforeAll(async () => { await initAnalyzer(); });
  const app = [{ filePath: 'svc/src/main/java/App.java', code: 'public class App { public static void main(String[] a) {} }\n', language: 'java' as const }];

  it('reports config findings as resource_findings, and honours disabledPasses', async () => {
    const res = new Map([['svc/src/main/resources/application.yml', 'spring:\n  datasource:\n    password: hunter2hunter2\n']]);
    const r = await analyzeProject(app, { resources: res });
    expect(hits(r.resource_findings ?? [])).toEqual([[3, 'hardcoded-credential', 'CWE-798']]);
    expect(r.resource_findings?.[0].category).toBe('security');
    const off = await analyzeProject(app, { resources: res, disabledPasses: ['scan-secrets'] });
    expect(off.resource_findings).toBeUndefined();
  });
});

describe('fix 2: seed / demo passwords and Django settings (scanSourceConfigIssues)', () => {
  it('flags a literal password fed to a hash call, anywhere', () => {
    const ts = 'const admin = await prisma.user.create({ data: { email: "a@b.c", passwordHash: await hashPassword("Password123!") } });\n';
    expect(hits(scanSourceConfigIssues('src/db/seed.ts', ts))).toEqual([[1, 'hardcoded-seed-password', 'CWE-798']]);
    expect(hits(scanSourceConfigIssues('src/services/users.ts', 'const h = bcrypt.hashSync("demo-pass-1", 10);\n'))).toEqual([[1, 'hardcoded-seed-password', 'CWE-798']]);
    expect(hits(scanSourceConfigIssues('app/models.py', "u.set_password('Admin@123')\n"))).toEqual([[1, 'hardcoded-seed-password', 'CWE-798']]);
    expect(hits(scanSourceConfigIssues('src/main/java/x/DataLoader.java', 'user.setPassword(passwordEncoder.encode("admin123"));\n'))).toEqual([[1, 'hardcoded-seed-password', 'CWE-798']]);
  });

  it('flags password literals only in seed-like files, and never in tests or for variables', () => {
    const seed = "users = [\n  { email: 'demo@x.io', password: 'DemoPass#1' },\n]\n";
    expect(hits(scanSourceConfigIssues('scripts/seed_data.py', seed))).toEqual([[2, 'hardcoded-seed-password', 'CWE-798']]);
    expect(scanSourceConfigIssues('app/forms.py', seed)).toEqual([]);
    expect(scanSourceConfigIssues('tests/test_auth.py', "hash_password('Password123!')\n")).toEqual([]);
    expect(scanSourceConfigIssues('src/auth.ts', 'const h = await hashPassword(body.password);\n')).toEqual([]);
  });

  it('flags DEBUG, SECRET_KEY and cookie flags in a Django settings module', () => {
    const settings = [
      "SECRET_KEY = 'django-insecure-abc123def456'",
      'DEBUG = True',
      "INSTALLED_APPS = ['django.contrib.admin']",
      'SESSION_COOKIE_SECURE = False',
      'SESSION_COOKIE_HTTPONLY = False',
      'SESSION_COOKIE_AGE = 60 * 60 * 24 * 30',
    ].join('\n');
    expect(hits(scanSourceConfigIssues('mysite/settings.py', settings))).toEqual([
      [1, 'hardcoded-crypto-key', 'CWE-321'],
      [2, 'django-debug-enabled', 'CWE-215'],
      [4, 'insecure-cookie-config', 'CWE-614'],
      [5, 'cookie-httponly-disabled', 'CWE-1004'],
      [6, 'session-timeout-excessive', 'CWE-613'],
    ]);
    // Not a Django settings module (no INSTALLED_APPS / MIDDLEWARE / ...).
    expect(scanSourceConfigIssues('tools/settings.py', 'DEBUG = True\n')).toEqual([]);
    // Read from the environment with a safe default.
    expect(scanSourceConfigIssues('mysite/settings.py', "DEBUG = os.getenv('DEBUG') == '1'\nSECRET_KEY = os.environ['SECRET_KEY']\nMIDDLEWARE = []\n")).toEqual([]);
  });

  it('runs inside ScanSecretsPass during analyze()', async () => {
    await initAnalyzer();
    const r = await analyze('const admin = { password: await hashPassword("Password123!") };\n', 'src/db/seed.ts', 'typescript');
    expect((r.findings ?? []).some(f => f.rule_id === 'hardcoded-seed-password' && f.cwe === 'CWE-798' && f.category === 'security')).toBe(true);
  });
});

describe('fix 3: security-headers-disabled', () => {
  it('matches the ways framing protection is switched off', () => {
    for (const l of [
      '        .headers(headers -> headers.disable())',
      '        .headers().frameOptions().disable()',
      '        .headers(h -> h.frameOptions(f -> f.disable()))',
      '        .headers(h -> h.frameOptions(HeadersConfigurer.FrameOptionsConfig::disable))',
      '        .headers(AbstractHttpConfigurer::disable)',
      '  app.use(helmet({ frameguard: false }));',
      '@xframe_options_exempt',
      '    response["Content-Security-Policy"] = ""',
      "    response.headers['X-Frame-Options'] = 'ALLOWALL'",
      "    del response['X-Frame-Options']",
    ]) expect(HEADERS_DISABLED_RE.test(l), l).toBe(true);
    for (const l of [
      '        .headers(h -> h.frameOptions(f -> f.sameOrigin()))',
      '        .csrf(csrf -> csrf.disable())',
      "    response['X-Frame-Options'] = 'DENY'",
    ]) expect(HEADERS_DISABLED_RE.test(l), l).toBe(false);
  });

  it('reports the disabling line in a Spring Security config', async () => {
    await initAnalyzer();
    const java = [
      'package x;',
      '@Configuration',
      '@EnableWebSecurity',
      'public class SecurityConfig {',
      '  @Bean',
      '  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {',
      '    http.csrf(c -> c.disable())',
      '        .headers(headers -> headers.disable());',
      '    return http.build();',
      '  }',
      '}',
    ].join('\n');
    const r = await analyze(java, 'src/main/java/x/SecurityConfig.java', 'java');
    const f = (r.findings ?? []).filter(x => x.rule_id === 'security-headers-disabled');
    expect(f.map(x => [x.line, x.cwe, x.category])).toEqual([[8, 'CWE-1021', 'security']]);
  });
});

describe('fix 3: project-level framing gate', () => {
  beforeAll(async () => { await initAnalyzer(); });
  const handler = (n: number) => ({
    filePath: `api/routes/r${n}.js`,
    code: `const express = require('express');\nconst app = express();\napp.get('/r${n}', (req, res) => { res.send('ok'); });\nmodule.exports = app;\n`,
    language: 'javascript' as const,
  });
  const rule = (r: Awaited<ReturnType<typeof analyzeProject>>, id: string) =>
    r.files.flatMap(f => (f.analysis.findings ?? []).filter(x => x.rule_id === id).map(x => x.file));

  it('keeps one missing-x-frame-options per project, not one per handler file', async () => {
    const single = await analyze(handler(1).code, handler(1).filePath, 'javascript');
    // Precondition: the per-file rule fires on this handler shape.
    expect((single.findings ?? []).some(f => f.rule_id === 'missing-x-frame-options')).toBe(true);
    const r = await analyzeProject([handler(1), handler(2), handler(3)]);
    expect(rule(r, 'missing-x-frame-options')).toEqual(['api/routes/r1.js']);
  });

  it('drops it when the project installs a framing defence anywhere', async () => {
    const server = { filePath: 'api/server.js', code: "const helmet = require('helmet');\nconst app = require('./routes/r1');\napp.use(helmet());\n", language: 'javascript' as const };
    const r = await analyzeProject([handler(1), handler(2), server]);
    expect(rule(r, 'missing-x-frame-options')).toEqual([]);
    expect(rule(r, 'missing-csp-frame-ancestors')).toEqual([]);
  });
});

describe('fix 3: Spring4Shell version gate', () => {
  beforeAll(async () => { await initAnalyzer(); });
  const pom = (v: string) => `<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>${v}</version></parent><properties><java.version>17</java.version></properties></project>`;

  it('version predicates', () => {
    expect(parseVersion('5.3.20.RELEASE')).toEqual([5, 3, 20]);
    expect(springFrameworkFixed([5, 3, 18])).toBe(true);
    expect(springFrameworkFixed([5, 3, 17])).toBe(false);
    expect(springFrameworkFixed([5, 2, 20])).toBe(true);
    expect(springFrameworkFixed([4, 3, 9])).toBe(false);
    expect(springBootFixed([2, 6, 6])).toBe(true);
    expect(springBootFixed([2, 6, 5])).toBe(false);
    expect(springBootFixed([2, 5, 12])).toBe(true);
    expect(springBootFixed([3, 2, 0])).toBe(true);
    expect(springBootFixed([1, 5, 22])).toBe(false);
  });

  it('reads Maven parents, properties and Gradle plugins', () => {
    expect(springVersionVerdict(new Map([['pom.xml', pom('2.7.18')]]))).toBe('fixed');
    expect(springVersionVerdict(new Map([['pom.xml', pom('2.5.6')]]))).toBe('vulnerable');
    expect(springVersionVerdict(new Map([['pom.xml', pom('2.5.6').replace('17', '1.8')]]))).toBe('fixed');
    expect(springVersionVerdict(new Map([['pom.xml', '<project><properties><spring.version>5.3.10</spring.version></properties><dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId><version>${spring.version}</version></dependency></project>']]))).toBe('vulnerable');
    expect(springVersionVerdict(new Map([['build.gradle.kts', 'plugins { id("org.springframework.boot") version "3.3.1" }']]))).toBe('fixed');
    expect(springVersionVerdict(new Map([['application.yml', 'x: 1']]))).toBe('unknown');
    expect(springVersionVerdict(undefined)).toBe('unknown');
  });

  const controller = {
    filePath: 'src/main/java/x/UserController.java',
    code: [
      'package x;',
      'import org.springframework.stereotype.Controller;',
      'import org.springframework.web.bind.annotation.PostMapping;',
      '@Controller',
      'public class UserController {',
      '  @PostMapping("/users")',
      '  public String create(UserForm form) { return "ok"; }',
      '}',
    ].join('\n'),
    language: 'java' as const,
  };
  const s4s = (r: Awaited<ReturnType<typeof analyzeProject>>) => r.files.flatMap(f => (f.analysis.findings ?? []).filter(x => x.rule_id === 'spring4shell'));

  it('drops spring4shell on a fixed Spring Boot and keeps it on a vulnerable or unknown one', async () => {
    const unknown = await analyzeProject([controller]);
    // Precondition: the per-file rule fires on this controller.
    expect(s4s(unknown).length).toBeGreaterThan(0);
    const fixed = await analyzeProject([controller], { resources: new Map([['pom.xml', pom('3.1.5')]]) });
    expect(s4s(fixed)).toEqual([]);
    const vulnerable = await analyzeProject([controller], { resources: new Map([['pom.xml', pom('2.6.3')]]) });
    expect(s4s(vulnerable).length).toBe(s4s(unknown).length);
  });
});

describe('fix 3: ldap3 sinks need an ldap3 import', () => {
  beforeAll(async () => { await initAnalyzer(); });
  it('does not treat SQLAlchemy db.add / db.delete as LDAP injection', async () => {
    const py = [
      'from flask import request',
      'from app.db import db',
      'from app.models import User',
      '',
      'def create():',
      '    name = request.args.get("name")',
      '    user = User(name=name)',
      '    db.add(user)',
      '    db.delete(user)',
    ].join('\n');
    const r = await analyze(py, 'app/views.py', 'python');
    expect(r.taint.flows.filter(f => f.sink_type === 'ldap_injection')).toEqual([]);
  });

  it('still reports ldap3 Connection.add with tainted input', async () => {
    const py = [
      'from flask import request',
      'from ldap3 import Connection, Server',
      '',
      'def create():',
      '    dn = request.args.get("dn")',
      '    conn = Connection(Server("ldap://x"))',
      '    conn.add(dn)',
    ].join('\n');
    const r = await analyze(py, 'app/ldapviews.py', 'python');
    expect(r.taint.flows.some(f => f.sink_type === 'ldap_injection' && f.sink_line === 7)).toBe(true);
  });
});
