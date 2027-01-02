import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'fastapi-cors-allow-list';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { fastapiCorsAllowList: true };
const run = async (code: string, file = 'app/main.py') => hits(await analyze(code, file, 'python', on));

const HEAD = [
  'from fastapi import FastAPI',
  'from fastapi.middleware.cors import CORSMiddleware',
  'app = FastAPI()',
];
const src = (...lines: string[]) => [...HEAD, ...lines, ''].join('\n');
const mw = (args: string) => src(`app.add_middleware(CORSMiddleware, ${args})`);

describe('FastapiCorsAllowListPass (pass 149, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(mw('allow_origins=["*"]'), 'app/main.py', 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(mw('allow_origins=["*"]'), 'app/main.py', 'python', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports allow_origins holding "*", medium, and high with allow_credentials=True', async () => {
    const h = await run(mw('allow_origins=["*"]'));
    expect(h).toHaveLength(1);
    expect(h[0].cwe).toBe('CWE-942');
    expect(h[0].line).toBe(4);
    expect(h[0].severity).toBe('medium');
    expect(await run(mw("allow_origins=('*',)"))).toHaveLength(1);
    expect(await run(mw('allow_origins="*"'))).toHaveLength(1);
    expect(await run(mw('allow_origins=["https://a.example.com", "*"]'))).toHaveLength(1);
    const c = await run(mw('allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"]'));
    expect(c).toHaveLength(1);
    expect(c[0].severity).toBe('high');
    expect(c[0].evidence).toMatchObject({ allowCredentials: true });
  });

  it('reports an allow_origin_regex that matches every origin', async () => {
    expect(await run(mw('allow_origin_regex=".*"'))).toHaveLength(1);
    expect(await run(mw('allow_origin_regex=r"^.*$"'))).toHaveLength(1);
    expect(await run(mw("allow_origin_regex='https?://.*'"))).toHaveLength(1);
    expect(await run(mw('allow_origin_regex=r"https://.*\\.example\\.com"'))).toHaveLength(0);
  });

  it('reports a scheme followed by nothing but a wildcard (every https origin)', async () => {
    const h = await run(mw('allow_origin_regex="https://.*", allow_credentials=True'));
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    expect(String(h[0].evidence?.reason)).toContain('matches every origin');
    expect(await run(mw('allow_origin_regex=r"^http://.+$"'))).toHaveLength(1);
    expect(await run(mw('allow_origin_regex="(https?://)?.+"'))).toHaveLength(1);
    // a scheme with a real host after it stays quiet
    expect(await run(mw('allow_origin_regex="https://app.example.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"https://[a-z]+\\.example\\.com"'))).toHaveLength(0);
  });

  it('reports a host wildcard not closed by an escaped dot (evilexample.com passes)', async () => {
    const h = await run(mw('allow_origin_regex=".*.(restaurant.com|deliveryservice.com)", allow_credentials=True'));
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    expect(String(h[0].evidence?.reason)).toContain('ends in the allowed name');
    expect(await run(mw('allow_origin_regex=r".*example\\.com"'))).toHaveLength(1);
    expect(await run(mw('allow_origin_regex="https://.*example.com"'))).toHaveLength(1);
    expect(await run(mw('allow_origin_regex=r"^https?://.+example\\.com$"'))).toHaveLength(1);
    // closed by an escaped dot, or an optional subdomain group: quiet
    expect(await run(mw('allow_origin_regex=r"https://.*\\.example\\.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=".*\\\\.example\\\\.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"https://(.*\\.)?example\\.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"https://app\\.example\\.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=ORIGIN_RE'))).toHaveLength(0);
  });

  it('tells a look-alike name from a label under the owner\'s own domain (T2, #2125)', async () => {
    // every host it admits is a subdomain of example.com: quiet
    expect(await run(mw('allow_origin_regex=r"https://.*-preview\\.example\\.com"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"^https://.+-pr-[0-9]+\\.example\\.co\\.uk$"'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"https://.*[.]example[.]com"'))).toHaveLength(0);
    // a shared host or a country second level: anyone registers there
    const shared = await run(mw('allow_origin_regex=r"https://.*--site\\.netlify\\.app", allow_credentials=True'));
    expect(shared).toHaveLength(1);
    expect(shared[0].severity).toBe('high');
    expect(await run(mw('allow_origin_regex=r"https://.*example\\.co\\.uk"'))).toHaveLength(1);
    // unescaped dots can stand for a letter: evil-previewxexample.com
    expect(await run(mw('allow_origin_regex="https://.*-preview.example.com"'))).toHaveLength(1);
  });

  it('reads CORSMiddleware written out from its module, and a wildcard in a group', async () => {
    const dotted = [
      'import fastapi.middleware.cors',
      'from fastapi import FastAPI',
      'app = FastAPI()',
      'app.add_middleware(fastapi.middleware.cors.CORSMiddleware, allow_origins=["*"])',
      '',
    ].join('\n');
    expect(await run(dotted)).toHaveLength(1);
    const module = [
      'from fastapi.middleware import cors',
      'app.add_middleware(cors.CORSMiddleware, allow_origins=["*"])',
      '',
    ].join('\n');
    expect(await run(module)).toHaveLength(1);
    const aliased = [
      'import starlette.middleware.cors as sc',
      'app.add_middleware(sc.CORSMiddleware, allow_origins=["*"])',
      '',
    ].join('\n');
    expect(await run(aliased)).toHaveLength(1);
    // a module of another name is still not read
    expect(await run(['import mylib.cors as cors', 'app.add_middleware(cors.CORSMiddleware, allow_origins=["*"])', ''].join('\n'))).toHaveLength(0);
    expect(await run(mw('allow_origin_regex=r"https://(.*)"'))).toHaveLength(1);
  });

  it('reads Starlette Middleware(...), CORSMiddleware(app, ...), starlette imports and aliases', async () => {
    const starlette = [
      'from starlette.applications import Starlette',
      'from starlette.middleware import Middleware',
      'from starlette.middleware.cors import CORSMiddleware',
      'middleware = [Middleware(CORSMiddleware, allow_origins=["*"])]',
      'app = Starlette(middleware=middleware)',
      '',
    ].join('\n');
    const s = await run(starlette);
    expect(s).toHaveLength(1);
    expect(s[0].line).toBe(4);
    expect(await run(src('wrapped = CORSMiddleware(app, allow_origins=["*"])'))).toHaveLength(1);
    const alias = [
      'from fastapi import FastAPI',
      'from fastapi.middleware.cors import CORSMiddleware as Cors',
      'app = FastAPI()',
      'app.add_middleware(Cors, allow_origins=["*"])',
      '',
    ].join('\n');
    expect(await run(alias)).toHaveLength(1);
  });

  it('is quiet without origins, for explicit origins and for values it cannot read', async () => {
    expect(await run(mw('allow_methods=["*"], allow_headers=["*"]'))).toHaveLength(0);
    expect(await run(mw('allow_origins=["https://app.example.com"], allow_credentials=True'))).toHaveLength(0);
    expect(await run(mw('allow_origins=["http://localhost:3000", "https://*.example.com"]'))).toHaveLength(0);
    expect(await run(mw('allow_origins=origins'))).toHaveLength(0);
    expect(await run(mw('allow_origins=settings.BACKEND_CORS_ORIGINS'))).toHaveLength(0);
    expect(await run(mw('allow_origins=[str(o) for o in settings.ORIGINS]'))).toHaveLength(0);
    expect(await run(mw('allow_origins=os.environ["ORIGINS"].split(",")'))).toHaveLength(0);
    expect(await run(mw('**cors_options'))).toHaveLength(0);
  });

  it('counts only CORSMiddleware imported from fastapi or starlette, never a local class or text', async () => {
    const local = [
      'from fastapi import FastAPI',
      'class CORSMiddleware:',
      '    pass',
      'app = FastAPI()',
      '# app.add_middleware(CORSMiddleware, allow_origins=["*"])',
      'NOTE = "app.add_middleware(CORSMiddleware, allow_origins=[\'*\'])"',
      'app.add_middleware(CORSMiddleware, allow_origins=["*"])',
      '',
    ].join('\n');
    expect(await run(local)).toHaveLength(0);
    expect(await run(src('app.add_middleware(GZipMiddleware, allow_origins=["*"])'))).toHaveLength(0);
    // An apostrophe in a string before the call does not hide it.
    expect(await run(src('MSG = "don\'t"', 'app.add_middleware(CORSMiddleware, allow_origins=["*"])'))).toHaveLength(1);
  });

  it('is quiet in tests and other languages', async () => {
    expect(await run(mw('allow_origins=["*"]'), 'tests/test_main.py')).toHaveLength(0);
    expect(hits(await analyze('app.use(cors({ origin: "*" }));\n', 'app/server.js', 'javascript', on))).toHaveLength(0);
  });

  it('stays fast on a large file', async () => {
    const lines = [...HEAD];
    for (let i = 0; i < 400; i++) lines.push(`app.add_middleware(CORSMiddleware, allow_origins=["https://a${i}.example.com"])`);
    lines.push('app.add_middleware(CORSMiddleware, allow_origins=["*"])', '');
    const t0 = Date.now();
    const h = await run(lines.join('\n'));
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(ms).toBeLessThan(30000);
  });
});
