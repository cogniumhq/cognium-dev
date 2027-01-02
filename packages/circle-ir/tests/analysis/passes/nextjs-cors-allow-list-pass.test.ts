import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'nextjs-cors-allow-list';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { nextjsCorsAllowList: true };
const run = async (code: string, file: string) =>
  hits(await analyze(code, file, /\.m?js$|\.cjs$/.test(file) ? 'javascript' : 'typescript', on));

const config = [
  '/** @type {import("next").NextConfig} */',
  'const nextConfig = {',
  '  async headers() {',
  '    return [',
  '      {',
  "        source: '/api/:path*',",
  '        headers: [',
  "          { key: 'Access-Control-Allow-Credentials', value: 'true' },",
  "          { key: 'Access-Control-Allow-Origin', value: '*' },",
  "          { key: 'Access-Control-Allow-Methods', value: 'GET,POST' },",
  '        ],',
  '      },',
  '    ];',
  '  },',
  '};',
  'module.exports = nextConfig;',
  '',
].join('\n');

const route = [
  'export async function OPTIONS() {',
  '  return new Response(null, {',
  '    status: 204,',
  "    headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET' },",
  '  });',
  '}',
  '',
].join('\n');

describe('NextjsCorsAllowListPass (pass 153, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(config, 'next.config.js', 'javascript'))).toHaveLength(0);
    expect(hits(await analyze(route, 'app/api/notes/route.ts', 'typescript'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(config, 'next.config.js', 'javascript', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports a next.config headers() entry with value "*", at its line, in either key order and config form', async () => {
    const h = await run(config, 'next.config.js');
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(9);
    expect(h[0].cwe).toBe('CWE-942');
    expect(h[0].severity).toBe('medium');
    expect(h[0].evidence).toMatchObject({ shape: 'config' });
    const reversed = config.replace("{ key: 'Access-Control-Allow-Origin', value: '*' }", '{ value: "*", key: "access-control-allow-origin" }');
    expect(await run(reversed, 'next.config.mjs')).toHaveLength(1);
    expect(await run(config.replace('module.exports = nextConfig;', 'export default nextConfig;'), 'next.config.ts')).toHaveLength(1);
  });

  it('reports a response header object in route files, middleware, pages/api and files importing next/server', async () => {
    const h = await run(route, 'app/api/notes/route.ts');
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(4);
    expect(h[0].evidence).toMatchObject({ shape: 'response' });
    const mw = "import { NextResponse } from 'next/server';\nexport function middleware() {\n  return NextResponse.next({ headers: { \"Access-Control-Allow-Origin\": \"*\" } });\n}\n";
    expect(await run(mw, 'src/middleware.ts')).toHaveLength(1);
    expect(await run(route, 'pages/api/notes.js')).toHaveLength(1);
    expect(await run("import { NextResponse } from 'next/server';\n" + route, 'lib/cors.ts')).toHaveLength(1);
  });

  it('is quiet for named origins, values from variables, and the call form left to cors-wildcard-origin', async () => {
    expect(await run(config.replace("value: '*' }", "value: 'https://app.example.com' }"), 'next.config.js')).toHaveLength(0);
    expect(await run(config.replace("value: '*' }", 'value: process.env.ALLOWED_ORIGIN }'), 'next.config.js')).toHaveLength(0);
    expect(await run(route.replace("'Access-Control-Allow-Origin': '*'", "'Access-Control-Allow-Origin': origin"), 'app/api/notes/route.ts')).toHaveLength(0);
    const call = "export async function GET() {\n  const res = Response.json({});\n  res.headers.set('Access-Control-Allow-Origin', '*');\n  return res;\n}\n";
    expect(await run(call, 'app/api/notes/route.ts')).toHaveLength(0);
    // A value '*' of another key in the same entry does not count.
    expect(await run(config.replace("{ key: 'Access-Control-Allow-Origin', value: '*' }", "{ key: 'Access-Control-Allow-Origin', value: 'https://a.example.com', note: '*' }"), 'next.config.js')).toHaveLength(0);
  });

  it('is not fooled by quotes in comments, regular expressions or other strings', async () => {
    const noisy = [
      "// don't: 'Access-Control-Allow-Origin': '*'",
      "const re = /'/g;",
      "const help = \"set 'Access-Control-Allow-Origin': '*' only in dev\";",
      route,
    ].join('\n');
    const h = await run(noisy, 'app/api/notes/route.ts');
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(7);
    const onlyText = "/* { key: 'Access-Control-Allow-Origin', value: '*' } */\nconst s = \"{ key: 'Access-Control-Allow-Origin', value: '*' }\";\nmodule.exports = {};\n";
    expect(await run(onlyText, 'next.config.js')).toHaveLength(0);
  });

  it('is quiet in other files and in tests', async () => {
    expect(await run(route, 'lib/cors.ts')).toHaveLength(0);
    expect(await run(config, 'config/headers.js')).toHaveLength(0);
    expect(await run(route, 'app/api/notes/route.test.ts')).toHaveLength(0);
    expect(await run(route, '__tests__/app/api/notes/route.ts')).toHaveLength(0);
  });

  it('stays fast on a large config', async () => {
    const parts = ['module.exports = { async headers() { return ['];
    for (let i = 0; i < 800; i++) parts.push(`  { source: '/p${i}', headers: [{ key: 'Access-Control-Allow-Origin', value: 'https://a${i}.example.com' }] },`);
    parts.push("  { source: '/open', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }] },", ']; } };', '');
    const t0 = Date.now();
    const h = await run(parts.join('\n'), 'next.config.js');
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(ms).toBeLessThan(30000);
  });
});
