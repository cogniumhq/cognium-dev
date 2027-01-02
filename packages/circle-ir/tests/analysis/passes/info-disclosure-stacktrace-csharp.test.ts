import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

// The C# shape of info-disclosure-stacktrace (CWE-209), off by default (#2145).
const RULE = 'info-disclosure-stacktrace';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { csharpStackTraceExposure: true };
const FILE = 'src/Api/Controllers/OrdersController.cs';
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'csharp', on));

const controller = (body: string, usings = 'using Microsoft.AspNetCore.Mvc;') => [
  usings,
  'public class OrdersController : ControllerBase {',
  '    public IActionResult Create(Order o) {',
  '        try { _svc.Add(o); return Ok(); }',
  ...body.split('\n').map((l) => `        ${l}`),
  '    }',
  '}',
  '',
].join('\n');
const caught = (ret: string, type = 'Exception', v = 'ex') => controller(`catch (${type} ${v}) {\n    _logger.LogError(${v}, "failed");\n    ${ret}\n}`);

describe('info-disclosure-stacktrace, C# shape (CWE-209, opt-in)', () => {
  it('emits nothing when the option is omitted, and respects disabledPasses', async () => {
    const code = caught('return StatusCode(500, ex.StackTrace);');
    expect(hits(await analyze(code, FILE, 'csharp'))).toHaveLength(0);
    expect(hits(await analyze(code, FILE, 'csharp', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports a caught exception\'s stack trace in a controller result, at its line', async () => {
    const h = await run(caught('return StatusCode(500, ex.StackTrace);'));
    expect(h).toHaveLength(1);
    expect(h[0].cwe).toBe('CWE-209');
    expect(h[0].severity).toBe('medium');
    expect(h[0].line).toBe(7);
    expect(h[0].evidence).toMatchObject({ api: 'StatusCode(ex.StackTrace)' });
    expect(await run(caught('return BadRequest(e.ToString());', 'DbUpdateException', 'e'))).toHaveLength(1);
    expect(await run(caught('return Problem(detail: exception.ToString());', 'System.Exception', 'exception'))).toHaveLength(1);
    expect(await run(caught('return Content($"error: {ex}");'))).toHaveLength(1);
    expect(await run(caught('return StatusCode(500, "error: " + ex);'))).toHaveLength(1);
    expect(await run(caught('return BadRequest(ex.InnerException?.StackTrace);'))).toHaveLength(1);
    expect(await run(caught('return new ObjectResult(new { error = ex.Message, trace = ex.StackTrace }) { StatusCode = 500 };'))).toHaveLength(1);
  });

  it('reports minimal APIs and middleware, with no explicit using', async () => {
    const minimal = [
      'var app = WebApplication.Create(args);',
      'app.MapGet("/x", () => {',
      '    try { return Results.Ok(); }',
      '    catch (Exception ex) { return Results.Problem(ex.StackTrace); }',
      '});',
      'app.Use(async (context, next) => {',
      '    try { await next(); }',
      '    catch (Exception ex) when (ex is not OperationCanceledException) {',
      '        context.Response.StatusCode = 500;',
      '        await context.Response.WriteAsync(ex.ToString());',
      '    }',
      '});',
      '',
    ].join('\n');
    const h = await run(minimal, 'src/Api/Program.cs');
    expect(h.map((f) => f.line)).toEqual([4, 10]);
  });

  it('is quiet for the message alone, loggers, other names and values it cannot tie to the catch', async () => {
    expect(await run(caught('return StatusCode(500, ex.Message);'))).toHaveLength(0);
    expect(await run(caught('return StatusCode(500, new { error = "failed", id = HttpContext.TraceIdentifier });'))).toHaveLength(0);
    expect(await run(caught('return StatusCode(500, other.StackTrace);'))).toHaveLength(0);
    expect(await run(caught('return StatusCode(500, ex.StackTraceHash);'))).toHaveLength(0);
    // Outside the catch block: a variable of the same name is not the caught exception.
    const outside = controller('catch (Exception ex) { _logger.LogError(ex, "failed"); }\nvar ex2 = Build();\nreturn Ok(ex2.ToString());');
    expect(await run(outside)).toHaveLength(0);
  });

  it('is quiet for a developer-only page', async () => {
    expect(await run(caught('if (_env.IsDevelopment()) return StatusCode(500, ex.ToString());'))).toHaveLength(0);
    expect(await run(caught('if (_env.IsDevelopment()) {\n    return StatusCode(500, ex.ToString());\n}\nreturn StatusCode(500);'))).toHaveLength(0);
    expect(await run(caught('return StatusCode(500, _env.IsDevelopment() ? ex.ToString() : "error");'))).toHaveLength(0);
    // Negated, the branch is production: reported.
    expect(await run(caught('if (!_env.IsDevelopment()) return StatusCode(500, ex.ToString());'))).toHaveLength(1);
  });

  it('is quiet in comments, files that are not ASP.NET Core, tests and other languages', async () => {
    expect(await run(caught('// return StatusCode(500, ex.StackTrace);\nreturn StatusCode(500);'))).toHaveLength(0);
    const plain = [
      'public class Tool {',
      '    public string Run() {',
      '        try { return Work(); }',
      '        catch (Exception ex) { return Content(ex.ToString()); }',
      '    }',
      '}',
      '',
    ].join('\n');
    expect(await run(plain, 'src/Tool/Tool.cs')).toHaveLength(0);
    expect(await run(caught('return StatusCode(500, ex.StackTrace);'), 'tests/Api.Tests/OrdersControllerTests.cs')).toHaveLength(0);
    const java = 'class A { void f(HttpServletResponse response) { try { g(); } catch (Exception ex) { ok(ex.toString()); } } }\n';
    const j = await analyze(java, 'A.java', 'java', on);
    const jOff = await analyze(java, 'A.java', 'java');
    expect(hits(j).map((f) => f.line)).toEqual(hits(jOff).map((f) => f.line));
  });

  it('leaves the other languages as they are with the option on', async () => {
    const js = "app.get('/x', (req, res) => { try { f(); } catch (err) { res.send(err.stack); } });\n";
    const a = hits(await analyze(js, 'src/app.js', 'javascript'));
    const b = hits(await analyze(js, 'src/app.js', 'javascript', on));
    expect(a).toHaveLength(1);
    expect(b.map((f) => f.id)).toEqual(a.map((f) => f.id));
  });

  it('stays fast on a large controller', async () => {
    const actions = Array.from({ length: 400 }, (_, i) => [
      `    public IActionResult A${i}() {`,
      '        try { return Ok(); }',
      `        catch (Exception ex) { return StatusCode(500, ex.StackTrace); }`,
      '    }',
    ].join('\n'));
    const code = ['using Microsoft.AspNetCore.Mvc;', 'public class Big : ControllerBase {', ...actions, '}', ''].join('\n');
    const t = performance.now();
    const h = await run(code, 'src/Api/Controllers/Big.cs');
    expect(h).toHaveLength(400);
    expect(performance.now() - t).toBeLessThan(20000);
  });
});
