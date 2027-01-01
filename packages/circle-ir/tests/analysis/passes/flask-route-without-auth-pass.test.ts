import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'flask-route-without-auth';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { flaskRouteWithoutAuth: true };
const run = async (code: string, file = 'app/notes/views.py') => hits(await analyze(code, file, 'python', on));

const HEAD = [
  'from flask import Blueprint, request, abort, session, g',
  'from flask_login import login_required, current_user',
  'bp = Blueprint("notes", __name__)',
  '',
];

const notes = [
  ...HEAD,
  '@bp.get("/notes/<int:nid>")',
  '@login_required',
  'def show(nid):',
  '    return load(nid)',
  '',
  '@bp.route("/notes/<int:nid>", methods=["DELETE"])',
  'def remove(nid):',
  '    db.delete(nid)',
  '    return "", 204',
  '',
].join('\n');

describe('FlaskRouteWithoutAuthPass (pass 143, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(notes, 'app/notes/views.py', 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(notes, 'app/notes/views.py', 'python', { ...on, disabledPasses: [RULE] });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a DELETE route beside a route with @login_required', async () => {
    const f = await run(notes);
    expect(f.map((x) => x.line)).toEqual([10]);
    expect(f[0].cwe).toBe('CWE-306');
    expect(f[0].severity).toBe('high');
    expect(f[0].evidence).toMatchObject({ route: 'DELETE /notes/<int:nid>', guardedSibling: 'GET /notes/<int:nid>' });
  });

  it('reads shortcuts, methods lists, GET and POST together, and guards of other libraries', async () => {
    const code = [
      'from flask import Flask',
      'from flask_jwt_extended import jwt_required',
      'app = Flask(__name__)',
      '@app.route("/a", methods=["GET", "POST"])',
      '@jwt_required()',
      'def a(): ...',
      '@app.post("/b")',
      '@auth.login_required',
      'def b(): ...',
      '@app.put("/c/<id>")',
      '@roles_required("admin")',
      'def c(id): ...',
      '@app.route("/d", methods=("GET", "POST"))',
      'def d(): ...',
      '@app.patch("/e/<id>")',
      'def e(id): ...',
      '@app.route("/f")',
      'def f(): ...',
      '',
    ].join('\n');
    const f = await run(code, 'app.py');
    expect(f.map((x) => x.line)).toEqual([13, 15]);
    expect(f[0].evidence).toMatchObject({ route: 'POST /d' });
  });

  it('reads a decorator over several lines and a guard above the route', async () => {
    const code = [
      ...HEAD,
      '@login_required',
      '@bp.route(',
      '    "/notes",',
      '    methods=["POST"],',
      ')',
      'def create():',
      '    return save(request.form)',
      '',
      '@bp.route(',
      '    "/notes/<int:nid>/archive",',
      '    methods=["POST"],',
      ')',
      'def archive(nid):',
      '    return mark(nid)',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([13]);
  });

  it('stays quiet when no route is guarded, or only GET routes lack a guard', async () => {
    const none = [...HEAD, '@bp.get("/a")', 'def a(): ...', '@bp.post("/b")', 'def b(): ...', ''].join('\n');
    expect(await run(none)).toHaveLength(0);
    const gets = [
      ...HEAD,
      '@bp.post("/a")',
      '@login_required',
      'def a(): ...',
      '@bp.get("/b/<id>")',
      'def b(id): ...',
      '@bp.route("/c")',
      'def c(): ...',
      '',
    ].join('\n');
    expect(await run(gets)).toHaveLength(0);
  });

  it('skips the file with a before_request hook', async () => {
    for (const hook of ['@bp.before_request\ndef guard():\n    pass\n', '@bp.before_app_request\ndef g2(): ...\n', 'bp.before_request(require_login)\n']) {
      expect(await run(notes + hook)).toHaveLength(0);
    }
  });

  it('stays quiet when the route has an unknown decorator, and reports past a harmless one', async () => {
    const unknown = notes.replace('def remove(nid):', '@owner_only\ndef remove(nid):');
    expect((await run(unknown)).length).toBe(0);
    const harmless = notes.replace('def remove(nid):', '@limiter.limit("5/minute")\n@csrf.exempt\ndef remove(nid):');
    expect((await run(harmless)).map((x) => x.line)).toEqual([10]);
  });

  it('stays quiet when the handler checks the caller itself', async () => {
    for (const check of [
      '    if not current_user.is_authenticated: abort(401)',
      '    if "user_id" not in session: return redirect("/login")',
      '    uid = session.get("user_id")',
      '    if g.user is None: return None',
      '    verify_jwt_in_request()',
      '    token = request.headers.get("Authorization")',
      '    abort(403)',
      '    return {"error": "no"}, 401',
      '    if "password" not in data: return bad_request("password")',
    ]) {
      const code = notes.replace('    db.delete(nid)', `${check}\n    db.delete(nid)`);
      expect(await run(code), check).toHaveLength(0);
    }
  });

  it('stays quiet for public paths by name', async () => {
    for (const p of ['/login', '/register', '/auth/token', '/signup', '/forgot-password', '/reset-password/<token>', '/webhooks/stripe', '/health', '/verify/<code>', '/setup']) {
      const code = notes.replace('@bp.route("/notes/<int:nid>", methods=["DELETE"])', `@bp.route("${p}", methods=["POST"])`);
      expect(await run(code), p).toHaveLength(0);
    }
  });

  it('compares routes on the same receiver only', async () => {
    const code = [
      ...HEAD,
      'admin = Blueprint("admin", __name__)',
      '@admin.get("/stats")',
      '@admin_required',
      'def stats(): ...',
      '@bp.post("/comments")',
      'def comment(): ...',
      '@admin.post("/cache/clear")',
      'def clear(): ...',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([11]);
  });

  it('skips test files and Python that does not name flask', async () => {
    expect(await run(notes, 'tests/test_views.py')).toHaveLength(0);
    expect(await run(notes.replace(/flask/g, 'quart'))).toHaveLength(0);
  });

  // 900 pairs: the analyzer suppresses a file with more than 1,000 findings (saturated-file).
  it('stays fast on a file of many routes', async () => {
    const parts = [...HEAD];
    for (let i = 0; i < 900; i++) {
      parts.push(`@bp.get("/r${i}/<id>")`, '@login_required', `def g${i}(id): ...`);
      parts.push(`@bp.post("/r${i}")`, `def p${i}(): ...`);
    }
    const code = parts.join('\n') + '\n';
    const t0 = Date.now();
    const f = await run(code);
    const ms = Date.now() - t0;
    expect(f).toHaveLength(900);
    expect(ms).toBeLessThan(30000);
  });
});
