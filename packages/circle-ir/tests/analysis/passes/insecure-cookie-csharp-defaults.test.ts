/**
 * insecure-cookie (pass 19), the opt-in C# shape (issue #2123):
 * ASP.NET Core `Response.Cookies.Append(name, value)` with no options, or with
 * an inline `new CookieOptions { … }` that leaves `Secure` / `HttpOnly` unset.
 * Off by default behind `AnalyzerOptions.csharpCookieDefaults`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const on = { csharpCookieDefaults: true };
type Findings = NonNullable<Awaited<ReturnType<typeof analyze>>['findings']>;
const cookie = (fs: Findings | undefined) =>
  (fs ?? []).filter((f) => f.rule_id === 'insecure-cookie' || f.rule_id === 'insecure-cookie-httponly');
const cwes = (fs: Findings) => fs.map((f) => f.cwe).sort();

const ctl = (body: string[], usings = ['using Microsoft.AspNetCore.Http;', 'using Microsoft.AspNetCore.Mvc;']) => [
  ...usings,
  'public class AuthController : Controller {',
  '  public IActionResult Login(string token) {',
  ...body.map((l) => `    ${l}`),
  '    return Ok();',
  '  }',
  '}',
  '',
].join('\n');
const run = async (code: string, opts: object = on, file = 'Controllers/AuthController.cs') =>
  cookie((await analyze(code, file, 'csharp', opts)).findings);

describe('insecure-cookie, C# Cookies.Append defaults (opt-in, #2123)', () => {
  it('emits nothing for the shape when the option is omitted (default unchanged)', async () => {
    expect(await run(ctl(['Response.Cookies.Append("sid", token);']), {})).toHaveLength(0);
    expect(await run(ctl(['Response.Cookies.Append("sid", token, new CookieOptions { HttpOnly = true });']), {})).toHaveLength(0);
  });

  it('keeps the explicit `= false` finding exactly as it is, with or without the option', async () => {
    const code = ctl(['Response.Cookies.Append("sid", token, new CookieOptions { Secure = false, HttpOnly = true });']);
    const off = await run(code, {});
    const onF = await run(code);
    expect(cwes(off)).toEqual(['CWE-614']);
    expect(onF.map((f) => f.id)).toEqual(off.map((f) => f.id));
  });

  it('reports Append(name, value) with no options: no Secure (CWE-614) and no HttpOnly (CWE-1004), at its line', async () => {
    const h = await run(ctl(['Response.Cookies.Append("sid", token);']));
    expect(cwes(h)).toEqual(['CWE-1004', 'CWE-614']);
    expect(h.every((f) => f.line === 5 && f.severity === 'medium')).toBe(true);
    expect(h[0].evidence).toMatchObject({ options_present: false });
    expect(cwes(await run(ctl(['HttpContext.Response.Cookies.Append("sid", token);'])))).toEqual(['CWE-1004', 'CWE-614']);
  });

  it('reports only the flag an inline CookieOptions leaves unset', async () => {
    expect(cwes(await run(ctl(['Response.Cookies.Append("sid", token, new CookieOptions { HttpOnly = true });'])))).toEqual(['CWE-614']);
    expect(cwes(await run(ctl(['Response.Cookies.Append("sid", token, new() { Secure = true });'])))).toEqual(['CWE-1004']);
    expect(cwes(await run(ctl(['Response.Cookies.Append("sid", token, new CookieOptions());'])))).toEqual(['CWE-1004', 'CWE-614']);
    // an explicit false for one flag and the other unset: each reported once, by its own reader
    const mixed = await run(ctl(['Response.Cookies.Append("sid", token, new CookieOptions { Secure = false });']));
    expect(cwes(mixed)).toEqual(['CWE-1004', 'CWE-614']);
    expect(new Set(mixed.map((f) => f.id)).size).toBe(2);
  });

  it('is quiet when both flags are set, whatever their order or line breaks', async () => {
    expect(await run(ctl(['Response.Cookies.Append("sid", token, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict });']))).toHaveLength(0);
    expect(await run(ctl([
      'Response.Cookies.Append("sid", token, new CookieOptions',
      '{',
      '    Secure = true,',
      '    HttpOnly = true,',
      '});',
    ]))).toHaveLength(0);
  });

  it('abstains on options it cannot read, a cookie policy in the file, Delete, and other receivers', async () => {
    expect(await run(ctl(['Response.Cookies.Append("sid", token, _cookieOptions);']))).toHaveLength(0);
    expect(await run(ctl(['Response.Cookies.Append("sid", token, BuildOptions());']))).toHaveLength(0);
    expect(await run(ctl(['Response.Cookies.Delete("sid");']))).toHaveLength(0);
    expect(await run(ctl(['list.Append("sid", token);', 'sb.Cookies.Append("a", "b");']))).toHaveLength(0);
    const policy = ctl([
      'Response.Cookies.Append("sid", token);',
      'var p = new CookiePolicyOptions { Secure = CookieSecurePolicy.Always, HttpOnly = HttpOnlyPolicy.Always };',
    ]);
    expect(await run(policy)).toHaveLength(0);
  });

  it('needs ASP.NET Core: a using that is only in a comment does not count', async () => {
    expect(await run(ctl(['Response.Cookies.Append("sid", token);'], ['// using Microsoft.AspNetCore.Http;']))).toHaveLength(0);
    expect(await run(ctl(['Response.Cookies.Append("sid", token);'], ['using System.Web;']))).toHaveLength(0);
    expect(cwes(await run(ctl(['Response.Cookies.Append("sid", token);'], ['global using Microsoft.AspNetCore.Http;'])))).toEqual(['CWE-1004', 'CWE-614']);
    // a policy named only in a comment does not silence it
    expect(await run(ctl(['// see CookiePolicyOptions in Program.cs', 'Response.Cookies.Append("sid", token);']))).toHaveLength(2);
  });

  it('is quiet in tests and other languages', async () => {
    expect(await run(ctl(['Response.Cookies.Append("sid", token);']), on, 'tests/AuthControllerTests.cs')).toHaveLength(0);
    const js = cookie((await analyze('Response.Cookies.Append("sid", token);\n', 'app.js', 'javascript', on)).findings);
    expect(js).toHaveLength(0);
  });

  it('stays fast on a large file', async () => {
    // 400 calls, two findings each: under the engine's cap of 1,000 findings in one file.
    const body = Array.from({ length: 400 }, (_, i) => `Response.Cookies.Append("c${i}", token);`);
    const t = performance.now();
    const h = await run(ctl(body));
    const ms = performance.now() - t;
    expect(h).toHaveLength(800);
    expect(ms).toBeLessThan(10_000);
  });
});
