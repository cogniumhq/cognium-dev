import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'fastapi-route-without-auth';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { fastapiRouteWithoutAuth: true };
const run = async (code: string, file = 'app/routers/items.py') => hits(await analyze(code, file, 'python', on));

const HEAD = [
  'from typing import Annotated',
  'from fastapi import APIRouter, Depends, HTTPException, Security',
  'from app.deps import get_current_user, get_db',
  'router = APIRouter()',
  '',
];

const items = [
  ...HEAD,
  '@router.get("/items/{item_id}")',
  'def read_item(item_id: int, user: User = Depends(get_current_user)):',
  '    return load(item_id)',
  '',
  '@router.delete("/items/{item_id}")',
  'def delete_item(item_id: int, db=Depends(get_db)):',
  '    db.delete(item_id)',
  '',
].join('\n');

describe('FastapiRouteWithoutAuthPass (pass 142, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(items, 'app/routers/items.py', 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(items, 'app/routers/items.py', 'python', { ...on, disabledPasses: [RULE] });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a delete route beside a route guarded by Depends(get_current_user)', async () => {
    const f = await run(items);
    expect(f.map((x) => x.line)).toEqual([10]);
    expect(f[0].cwe).toBe('CWE-306');
    expect(f[0].severity).toBe('high');
    expect(f[0].evidence).toMatchObject({ route: 'DELETE /items/{item_id}', guardedSibling: 'GET /items/{item_id}' });
  });

  it('reads guards in Annotated, in dependencies=[...], Security(...) and a file-level alias', async () => {
    const code = [
      ...HEAD,
      'CurrentUser = Annotated[User, Depends(get_current_user)]',
      '',
      '@router.get("/a")',
      'async def a(user: Annotated[User, Depends(get_current_user)]): ...',
      '@router.post("/b", dependencies=[Depends(verify_token)])',
      'async def b(): ...',
      '@router.put("/c")',
      'async def c(user=Security(oauth2_scheme, scopes=["items"])): ...',
      '@router.patch("/d/{id}")',
      'async def d(id: int, user: CurrentUser): ...',
      '@router.post("/e")',
      'async def e(payload: Item): ...',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([16]);
  });

  it('reads a security scheme bound in the file and its credentials type', async () => {
    const code = [
      'from fastapi import FastAPI, Depends',
      'from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer',
      'app = FastAPI()',
      'security = HTTPBasic()',
      'bearer = HTTPBearer(auto_error=True)',
      '@app.get("/me")',
      'def me(credentials: HTTPBasicCredentials = Depends(security)): ...',
      '@app.post("/a")',
      'def a(c=Depends(bearer)): ...',
      '@app.post("/b")',
      'def b(c=Depends(security)): ...',
      '@app.delete("/c/{id}")',
      'def c(id: int): ...',
      '',
    ].join('\n');
    const f = await run(code, 'main.py');
    expect(f.map((x) => x.line)).toEqual([12]);
    expect(f[0].evidence).toMatchObject({ guardedSibling: 'GET /me' });
  });

  it('counts a current_user parameter or a Current…User type as a guard (an imported alias)', async () => {
    const code = [
      'from fastapi import APIRouter, Depends',
      'from app.api.deps import CurrentUser, SessionDep',
      'router = APIRouter()',
      '@router.get("/")',
      'def list_items(session: SessionDep, current_user: CurrentUser): ...',
      '@router.put("/{id}")',
      'def update_item(session: SessionDep, u: CurrentUser, id: int): ...',
      '@router.delete("/{id}")',
      'def delete_item(session: SessionDep, id: int): ...',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([8]);
  });

  it('stays quiet when no route is guarded, or the only routes are GETs', async () => {
    const none = [...HEAD, '@router.get("/a")', 'def a(): ...', '@router.post("/b")', 'def b(): ...', ''].join('\n');
    expect(await run(none)).toHaveLength(0);
    const gets = [
      ...HEAD,
      '@router.get("/a")',
      'def a(u=Depends(get_current_user)): ...',
      '@router.get("/b/{id}")',
      'def b(id: int): ...',
      '',
    ].join('\n');
    expect(await run(gets)).toHaveLength(0);
  });

  it('does not take a database or settings dependency for a guard', async () => {
    const code = [
      ...HEAD,
      '@router.get("/a")',
      'def a(db=Depends(get_db), session=Depends(get_session), s=Depends(get_settings)): ...',
      '@router.post("/b")',
      'def b(db=Depends(get_db)): ...',
      '',
    ].join('\n');
    expect(await run(code)).toHaveLength(0);
  });

  it('does not take a name that ends in a noun of data for a guard, though an authentication word comes first', async () => {
    for (const dep of ['get_token_count', 'verify_signature_format', 'admin_settings', 'token_usage', 'get_scope_list', 'role_cache', 'getTokenCount']) {
      const code = [
        ...HEAD,
        '@router.get("/a")',
        `def a(x=Depends(${dep})): ...`,
        '@router.post("/b")',
        'def b(db=Depends(get_db)):',
        '    db.add(1)',
        '',
      ].join('\n');
      expect(await run(code), dep).toHaveLength(0);
    }
    // Guards are still guards.
    // A noun only at the end of a word is not the last word: `verify_account`, `verify_jwt_blocklist`, `verifyAccount`.
    for (const dep of ['verify_token', 'get_current_admin', 'require_scope', 'valid_api_key', 'verify_account', 'verifyAccount', 'verify_jwt_blocklist', 'check_token_version']) {
      const code = items.replace('Depends(get_current_user)', `Depends(${dep})`);
      expect((await run(code)).map((x) => x.line), dep).toEqual([10]);
    }
  });

  it('skips the file when the router, the app or include_router takes dependencies', async () => {
    for (const ctor of [
      'router = APIRouter(prefix="/items", dependencies=[Depends(get_current_user)])',
      'app = FastAPI(dependencies=[Depends(verify_key)])',
      'app.include_router(router, dependencies=[Depends(get_current_user)])',
    ]) {
      const code = items.replace('router = APIRouter()', `router = APIRouter()\n${ctor}`);
      expect(await run(code)).toHaveLength(0);
    }
  });

  it('skips the file with an authentication middleware or an HTTP middleware that answers 401', async () => {
    const mw = items + 'app.add_middleware(AuthenticationMiddleware, backend=JWTBackend())\n';
    expect(await run(mw)).toHaveLength(0);
    const http = items + [
      '@app.middleware("http")',
      'async def check(request, call_next):',
      '    if not request.headers.get("x-key"):',
      '        return JSONResponse(status_code=401, content={})',
      '    return await call_next(request)',
      '',
    ].join('\n');
    expect(await run(http)).toHaveLength(0);
    const session = items + 'app.add_middleware(SessionMiddleware, secret_key=KEY)\n';
    expect((await run(session)).map((x) => x.line)).toEqual([10]);
  });

  it('stays quiet when the route has another decorator or the handler checks the caller', async () => {
    const deco = items.replace('@router.delete("/items/{item_id}")', '@router.delete("/items/{item_id}")\n@requires("authenticated")');
    expect(await run(deco)).toHaveLength(0);
    const deco2 = items.replace('@router.delete("/items/{item_id}")', '@login_required\n@router.delete("/items/{item_id}")');
    expect(await run(deco2)).toHaveLength(0);
    for (const check of [
      '    if request.state.user is None: raise HTTPException(status_code=401)',
      '    if not request.session.get("uid"): return None',
      '    raise HTTPException(status.HTTP_403_FORBIDDEN)',
      '    token = request.headers.get("Authorization")',
    ]) {
      const code = items.replace('    db.delete(item_id)', `${check}\n    db.delete(item_id)`);
      expect(await run(code)).toHaveLength(0);
    }
  });

  it('stays quiet for public paths by name', async () => {
    for (const p of ['/login', '/token', '/auth/refresh', '/signup', '/users/register', '/forgot-password', '/password-recovery/{email}', '/reset-password/', '/webhooks/stripe', '/health']) {
      const code = items.replace('@router.delete("/items/{item_id}")', `@router.post("${p}")`);
      expect(await run(code), p).toHaveLength(0);
    }
  });

  it('compares routes on the same router only', async () => {
    const code = [
      ...HEAD,
      'admin = APIRouter()',
      '@admin.get("/stats")',
      'def stats(u=Depends(require_admin)): ...',
      '@router.post("/comments")',
      'def comment(body: Comment): ...',
      '@admin.post("/reset-cache")',
      'def reset(): ...',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([11]);
  });

  it('reads a multi-line signature and decorator, and async def', async () => {
    const code = [
      ...HEAD,
      '@router.get(',
      '    "/orders/{oid}",',
      '    response_model=Order,',
      ')',
      'async def get_order(',
      '    oid: int,',
      '    user: User = Depends(get_current_active_user),',
      '):',
      '    return await load(oid)',
      '',
      '@router.post(',
      '    "/orders",',
      '    status_code=201,',
      ')',
      'async def create_order(',
      '    order: OrderIn,',
      '    db=Depends(get_db),',
      '):',
      '    return await save(order)',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([16]);
  });

  it('skips test files and non-FastAPI Python', async () => {
    expect(await run(items, 'tests/test_items.py')).toHaveLength(0);
    const flask = items.replace(/fastapi/g, 'flask');
    expect(await run(flask)).toHaveLength(0);
  });

  // 900 pairs: the analyzer suppresses a file with more than 1,000 findings (saturated-file).
  it('stays fast on a file of many routes', async () => {
    const parts = [...HEAD];
    for (let i = 0; i < 900; i++) {
      parts.push(`@router.get("/r${i}/{id}")`, `def g${i}(id: int, u=Depends(get_current_user)): ...`);
      parts.push(`@router.post("/r${i}")`, `def p${i}(body: B): ...`);
    }
    const code = parts.join('\n') + '\n';
    const t0 = Date.now();
    const f = await run(code);
    const ms = Date.now() - t0;
    expect(f).toHaveLength(900);
    expect(ms).toBeLessThan(30000);
  });
});
