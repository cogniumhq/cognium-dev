/**
 * precision phase 2 — CWE-307 login brute-force rule (project-login-rate-limit.ts)
 * and the Python LDAP receiver check.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import {
  scanProjectLoginRateLimit, projectHasLoginDefence, isProjectResourceFile,
} from '../../src/index.js';

const src = (o: Record<string, string>) => new Map(Object.entries(o));
const scan = (o: Record<string, string>, res: Record<string, string> = {}) =>
  scanProjectLoginRateLimit(src(o), src(res)).map(f => [f.file, f.line, f.cwe, (f.evidence as { kind: string }).kind]);

const FASTAPI = [
  'from fastapi import APIRouter',
  'router = APIRouter()',
  '',
  '@router.post("/login")',
  'def login(payload: LoginIn):',
  '    return {"ok": True}',
  '',
  '@router.get("/me")',
  'def me():',
  '    return {}',
].join('\n');

describe('CWE-307 login brute-force rule', () => {
  it('reports a FastAPI login with no limiter once, at the decorator (the def below collapses into it)', () => {
    expect(scan({ 'app/routers/auth.py': FASTAPI })).toEqual([['app/routers/auth.py', 4, 'CWE-307', 'py-route']]);
  });

  it('abstains when the project has a rate limiter, lockout or throttle anywhere', () => {
    expect(scan({ 'app/routers/auth.py': FASTAPI, 'app/main.py': 'from slowapi import Limiter\n' })).toEqual([]);
    expect(scan({ 'app/routers/auth.py': FASTAPI }, { 'requirements.txt': 'fastapi\ndjango-axes==6.0\n' })).toEqual([]);
    expect(scan({ 'app/routers/auth.py': FASTAPI, 'app/users.py': 'def check():\n    if user.failed_attempts > 5: raise Locked()\n' })).toEqual([]);
    expect(projectHasLoginDefence(src({ 'a.py': 'x = 1\n' }), src({ 'package.json': '{"dependencies":{"express-rate-limit":"^7"}}' }))).toBe(true);
    expect(projectHasLoginDefence(src({ 'a.py': 'x = 1\n' }), src({ 'package.json': '{"dependencies":{"express":"^4"}}' }))).toBe(false);
  });

  it('flags password-reset, OTP and registration POST routes too, and ignores GET routes', () => {
    const py = [
      '@router.post("/password-reset/confirm")', 'def confirm(p):', '    pass', '',
      '@router.post("/otp/verify")', 'def otp(p):', '    pass', '',
      '@router.post("/register")', 'def reg(p):', '    pass', '',
      '@router.get("/login")', 'def login_page():', '    pass', '',
    ].join('\n');
    expect(scan({ 'auth.py': py }).map(r => r[1])).toEqual([1, 5, 9]);
  });

  it('Express: flags a server route, not a client call, and not when express-rate-limit is a dependency', () => {
    const server = "const router = require('express').Router();\nrouter.post('/login', async (req, res) => { res.json({}); });\n";
    const client = "export const login = (email, password) => api.post('/auth/login', { email, password });\n";
    expect(scan({ 'server/routes/auth.js': server, 'web/src/api.ts': client })).toEqual([['server/routes/auth.js', 2, 'CWE-307', 'js-route']]);
    expect(scan({ 'server/routes/auth.js': server }, { 'package.json': '{"dependencies":{"express-rate-limit":"7"}}' })).toEqual([]);
  });

  it('JS/TS: flags the line that verifies a submitted password, not helpers or a password change', () => {
    const code = [
      'export async function verifyPassword(password, hash) {',
      '  return bcrypt.compare(password, hash);',
      '}',
      'export async function login(email, password) {',
      '  const user = await find(email);',
      '  if (!user || !(await verifyPassword(password, user.passwordHash))) throw new Error("bad");',
      '}',
      'export async function changePassword(user, currentPassword) {',
      '  if (!(await verifyPassword(currentPassword, user.passwordHash))) throw new Error("bad");',
      '}',
    ].join('\n');
    expect(scan({ 'src/actions.ts': code })).toEqual([['src/actions.ts', 6, 'CWE-307', 'js-verify']]);
  });

  it('JS/TS: a password check right below a login route is that route\'s, not a second finding', () => {
    const code = "router.post('/login', async (req, res) => {\n  const ok = await bcrypt.compare(req.body.password, user.hash);\n});\n";
    expect(scan({ 'routes/auth.js': code }).map(r => r[3])).toEqual(['js-route']);
  });

  it('Spring: @PostMapping("/login") is flagged; GET mappings, class prefixes and annotation text are not', () => {
    const java = [
      '@RestController',
      '@RequestMapping("/api/auth")',
      'public class AuthController {',
      '  @PostMapping("/login")',
      '  public Token login(@RequestBody Login b) { return null; }',
      '',
      '  @GetMapping("/login")',
      '  public String page() { return "login"; }',
      '',
      '  @PostMapping(value = "/items", produces = "application/json")',
      '  @ApiOperation(value = "Verify the token of an item")',
      '  public Item add() { return null; }',
      '}',
    ].join('\n');
    expect(scan({ 'src/main/java/AuthController.java': java })).toEqual([['src/main/java/AuthController.java', 4, 'CWE-307', 'spring']]);
  });

  it('Spring Security formLogin() is a login endpoint', () => {
    const java = 'class C { void f(HttpSecurity http) throws Exception {\n http.formLogin(Customizer.withDefaults());\n } }';
    expect(scan({ 'src/main/java/Sec.java': java }).map(r => r[3])).toEqual(['form-login']);
  });

  it('Django: LoginView / PasswordResetView URLs, including a path( split over two lines', () => {
    const urls = [
      'urlpatterns = [',
      '    path("login/", LoginView.as_view(), name="login"),',
      '    path("about/", AboutView.as_view()),',
      '    path("team/", TeamView.as_view()),',
      '    path(',
      '        "password/reset/",',
      '        PasswordResetView.as_view(),',
      '    ),',
      ']',
    ].join('\n');
    expect(scan({ 'accounts/urls.py': urls }).map(r => r[1])).toEqual([2, 5]);
  });

  it('skips tests, vendored code and examples', () => {
    expect(scan({ 'tests/test_auth.py': FASTAPI, 'node_modules/x/auth.py': FASTAPI, 'examples/app/auth.py': FASTAPI })).toEqual([]);
  });

  it('absolute paths: only the part below the project root decides what is skipped', () => {
    const f = scanProjectLoginRateLimit(src({ '/tmp/test/proj/app/auth.py': FASTAPI }), undefined, '/tmp/test/proj');
    expect(f).toHaveLength(1);
    expect(f[0].file).toBe('/tmp/test/proj/app/auth.py');
    expect(f[0].category).toBe('security');
    expect(f[0].rule_id).toBe('login-no-rate-limit');
  });

  it('package.json / requirements / pyproject are project resources (read for limiter dependencies)', () => {
    for (const p of ['package.json', 'api/requirements.txt', 'requirements-dev.txt', 'pyproject.toml', 'Pipfile']) {
      expect(isProjectResourceFile(p), p).toBe(true);
    }
    expect(isProjectResourceFile('package-lock.json')).toBe(false);
  });

  it('analyzeProject reports it in resource_findings, and the pass can be disabled', async () => {
    await initAnalyzer();
    const files = [{ code: FASTAPI, filePath: 'app/routers/auth.py', language: 'python' as const }];
    const on = await analyzeProject(files, { resources: new Map() });
    expect((on.resource_findings ?? []).filter(f => f.rule_id === 'login-no-rate-limit')).toHaveLength(1);
    const off = await analyzeProject(files, { resources: new Map(), disabledPasses: ['login-rate-limit'] });
    expect((off.resource_findings ?? []).filter(f => f.rule_id === 'login-no-rate-limit')).toHaveLength(0);
    const limited = await analyzeProject(files, { resources: new Map([['requirements.txt', 'slowapi\n']]) });
    expect((limited.resource_findings ?? []).filter(f => f.rule_id === 'login-no-rate-limit')).toHaveLength(0);
  });
});

describe('precision phase 2: Python LDAP sinks need an LDAP receiver', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const ldapSinks = async (code: string) => {
    const ir = await analyze(code, 'app.py', 'python');
    return (ir.taint?.sinks ?? []).filter(s => s.type === 'ldap_injection');
  };

  it('SQLAlchemy db.add / session.delete are not LDAP sinks, even in a file that imports ldap3', async () => {
    const code = [
      'from ldap3 import Server, Connection',
      'from flask import request',
      'def save(db, session):',
      '    name = request.args.get("name")',
      '    db.add(name)',
      '    session.delete(name)',
      '    db.modify(name)',
    ].join('\n');
    expect(await ldapSinks(code)).toHaveLength(0);
  });

  it('without an ldap3 import, conn.add / conn.delete are not LDAP sinks', async () => {
    const code = 'from flask import request\ndef f(conn):\n    n = request.args.get("n")\n    conn.add(n)\n    conn.delete(n)\n';
    expect(await ldapSinks(code)).toHaveLength(0);
  });

  it('an annotated parameter, a with-block and an assigned Connection keep their LDAP sinks', async () => {
    const code = [
      'from ldap3 import Server, Connection',
      'from flask import request',
      'def one(conn: Connection):',
      '    uid = request.args.get("uid")',
      '    conn.search("dc=x", "(uid=" + uid + ")")',
      'def two():',
      '    uid = request.args.get("uid")',
      '    with Connection(Server("ldap://x")) as conn:',
      '        conn.search("dc=x", "(uid=" + uid + ")")',
      'def three():',
      '    uid = request.args.get("uid")',
      '    conn = Connection(Server("ldap://x"))',
      '    conn.add(uid)',
    ].join('\n');
    expect((await ldapSinks(code)).map(s => s.line)).toEqual(expect.arrayContaining([5, 9, 13]));
  });

  it('a conn that is a database connection is not an LDAP sink even when ldap3 is imported', async () => {
    const code = [
      'from ldap3 import Server, Connection',
      'from flask import request',
      'def f(engine):',
      '    name = request.args.get("name")',
      '    conn = engine.connect()',
      '    conn.add(name)',
      '    conn.delete(name)',
    ].join('\n');
    expect(await ldapSinks(code)).toHaveLength(0);
  });

  it('an ldap3 Connection built in the file still has LDAP sinks', async () => {
    const code = [
      'from ldap3 import Server, Connection',
      'from flask import request',
      'def f():',
      '    conn = Connection(Server("ldap://x"))',
      '    uid = request.args.get("uid")',
      '    conn.search("dc=x", "(uid=" + uid + ")")',
    ].join('\n');
    expect((await ldapSinks(code)).some(s => s.line === 6)).toBe(true);
  });
});
