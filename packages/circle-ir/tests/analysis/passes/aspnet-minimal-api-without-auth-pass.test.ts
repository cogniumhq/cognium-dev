import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'aspnet-minimal-api-without-auth';
const on = { aspnetMinimalApiWithoutAuth: true };
const program = (body: string, setup = ''): string => [
  'var builder = WebApplication.CreateBuilder(args);',
  setup,
  'var app = builder.Build();',
  'app.MapGet("/private", () => "ok").RequireAuthorization();',
  body,
  'app.Run();',
  '',
].join('\n');
const run = async (body: string, setup = '', options: Record<string, unknown> = on, file = 'src/Service/Program.cs') =>
  ((await analyze(program(body, setup), file, 'csharp', options as any)).findings ?? []).filter((f) => f.rule_id === RULE);

describe('AspnetMinimalApiWithoutAuthPass (pass 155, CWE-306, opt-in)', () => {
  it('is off by default and respects disabledPasses', async () => {
    const body = 'app.MapPost("/orders", () => Results.Ok());';
    expect(await run(body, '', {})).toHaveLength(0);
    expect(await run(body, '', { ...on, disabledPasses: [RULE] })).toHaveLength(0);
  });

  it.each([
    'app.MapPost("/orders", () => Results.Ok());',
    'app.MapPut("/orders/{id}", (int id) => Results.Ok());',
    'app.MapPatch("/orders/{id}", (int id) => Results.Ok());',
    'app.MapDelete("/orders/{id}", (int id) => { return Results.Ok(); }).WithName("DeleteOrder");',
    'app.MapMethods("/orders", new[] { "POST" }, () => Results.Ok());',
    'app.MapGet("/admin/users", () => Results.Ok());',
    'var group = app.MapGroup("/orders");\ngroup.MapPost("/", () => Results.Ok());',
    'app.MapGroup("/orders").MapPost("/", () => Results.Ok());',
    'app.MapPost("/orders", () => Results.Ok()); // .RequireAuthorization()',
  ])('reports %s', async (body) => {
    const found = await run(body);
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-306');
  });

  it.each([
    'app.MapPost("/orders", () => Results.Ok()).RequireAuthorization();',
    'app.MapPost("/orders", () => Results.Ok())\n  .WithName("Create")\n  .RequireAuthorization<string>();',
    'app.MapPost("/orders", () => Results.Ok()).AllowAnonymous();',
    'app.MapPost("/orders", [Authorize] () => Results.Ok());',
    'app.MapPost("/orders", [AuthorizeAttribute] () => Results.Ok());',
    'app.MapPost("/orders", [AllowAnonymous] () => Results.Ok());',
    'app.MapPost("/login", () => Results.Ok());',
    'app.MapPost("/webhooks/payment", () => Results.Ok());',
    'app.MapGet("/orders", () => Results.Ok());',
    'var group = app.MapGroup("/orders").RequireAuthorization();\ngroup.MapPost("/", () => Results.Ok());',
    'var group = app.MapGroup("/orders");\nvar child = group.MapGroup("/items");\nchild.MapPost("/", () => Results.Ok());\ngroup.RequireAuthorization();',
    'app.MapGroup("/orders").RequireAuthorization().MapPost("/", () => Results.Ok());',
    'app.MapPost("/orders", () => Results.Ok()).AddEndpointFilter<AuditFilter>();',
    'app.MapPost("/orders", (ClaimsPrincipal user) => Results.Ok());',
    'var endpoint = app.MapPost("/orders", () => Results.Ok());\nendpoint.RequireAuthorization();',
    '// app.MapPost("/orders", () => Results.Ok());',
    'app.MapPost("/orders", CreateOrder);',
  ])('ignores %s', async (body) => {
    expect(await run(body)).toHaveLength(0);
  });

  it('treats authorization attributes on handlers as guards', async () => {
    const code = [
      'var app = WebApplication.CreateBuilder().Build();',
      'app.MapPost("/a", [Authorize] () => Results.Ok());',
      'app.MapPost("/b", [AuthorizeAttribute] () => Results.Ok());',
      'app.MapPost("/c", [AllowAnonymous] () => Results.Ok());',
      'app.MapPost("/d", () => Results.Ok());',
    ].join(String.fromCharCode(10));
    const found = ((await analyze(code, 'src/Service/Program.cs', 'csharp', on as any)).findings ?? []).filter((f) => f.rule_id === RULE);
    expect(found.map((f) => f.line)).toEqual([5]);
  });

  it('respects a global fallback policy', async () => {
    expect(await run('app.MapPost("/orders", () => Results.Ok());',
      'builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());')).toHaveLength(0);
  });

  it('does not guess about a route group received from another file', async () => {
    const code = [
      'static class Endpoints {',
      ' static void Map(RouteGroupBuilder group) {',
      '  group.MapGet("/private", () => "ok").RequireAuthorization();',
      '  group.MapPost("/orders", () => "ok");',
      ' }',
      '}',
    ].join('\n');
    expect(((await analyze(code, 'src/Service/Endpoints.cs', 'csharp', on)).findings ?? []).filter((f) => f.rule_id === RULE)).toHaveLength(0);
  });

  it('stays quiet when the file shows no authorization requirement', async () => {
    const code = 'var app = WebApplication.CreateBuilder().Build();\napp.MapPost("/orders", () => "ok");\n';
    expect(((await analyze(code, 'src/Service/Program.cs', 'csharp', on)).findings ?? []).filter((f) => f.rule_id === RULE)).toHaveLength(0);
  });
});
