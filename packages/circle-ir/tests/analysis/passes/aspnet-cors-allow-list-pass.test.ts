import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'aspnet-cors-allow-list';
const FILE = 'src/Api/Program.cs';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { aspnetCorsAllowList: true };
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'csharp', on));

const program = (policy: string): string => [
  'var builder = WebApplication.CreateBuilder(args);',
  'builder.Services.AddControllers();',
  'builder.Services.AddCors(options =>',
  '{',
  '    options.AddPolicy("web", policy =>',
  '    {',
  `        ${policy}`,
  '    });',
  '});',
  'var app = builder.Build();',
  'app.UseCors("web");',
  'app.MapControllers();',
  'app.Run();',
  '',
].join('\n');

describe('AspnetCorsAllowListPass (pass 152, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(program('policy.AllowAnyOrigin();'), FILE, 'csharp'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(program('policy.AllowAnyOrigin();'), FILE, 'csharp', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports AllowAnyOrigin and WithOrigins("*") at their line, medium even with credentials', async () => {
    const any = await run(program('policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();'));
    expect(any).toHaveLength(1);
    expect(any[0].line).toBe(7);
    expect(any[0].cwe).toBe('CWE-942');
    expect(any[0].severity).toBe('medium');
    const star = await run(program('policy.WithOrigins("*").AllowCredentials();'));
    expect(star).toHaveLength(1);
    expect(star[0].severity).toBe('medium');
    const inline = await run('var app = WebApplication.CreateBuilder(args).Build();\napp.UseCors(b => b.AllowAnyOrigin());\n');
    expect(inline).toHaveLength(1);
    expect(inline[0].line).toBe(2);
  });

  it('reports an always-true SetIsOriginAllowed, high only with AllowCredentials', async () => {
    const alone = await run(program('policy.SetIsOriginAllowed(origin => true).AllowAnyHeader();'));
    expect(alone).toHaveLength(1);
    expect(alone[0].severity).toBe('medium');
    for (const p of [
      'policy.SetIsOriginAllowed(_ => true).AllowCredentials();',
      'policy.AllowCredentials().SetIsOriginAllowed((string o) => true);',
      'policy.SetIsOriginAllowed(_ => { return true; });\n        policy.AllowAnyHeader().AllowCredentials();',
      'policy.SetIsOriginAllowed(delegate { return true; })\n              .AllowAnyMethod()\n              .AllowCredentials();',
    ]) {
      const h = await run(program(p));
      expect(h, p).toHaveLength(1);
      expect(h[0].severity, p).toBe('high');
      expect(h[0].evidence).toMatchObject({ allowCredentials: true });
    }
  });

  it('does not lend credentials across policies', async () => {
    const code = program('policy.SetIsOriginAllowed(_ => true);').replace(
      '});\nvar app',
      '    options.AddPolicy("strict", other => other.WithOrigins("https://a.example.com").AllowCredentials());\n});\nvar app',
    );
    const h = await run(code);
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('medium');
  });

  it('is quiet for explicit origins, other predicates and configuration', async () => {
    expect(await run(program('policy.WithOrigins("https://app.example.com", "https://admin.example.com").AllowCredentials();'))).toHaveLength(0);
    expect(await run(program('policy.SetIsOriginAllowed(origin => new Uri(origin).Host == "localhost");'))).toHaveLength(0);
    expect(await run(program('policy.SetIsOriginAllowed(IsAllowed).AllowCredentials();'))).toHaveLength(0);
    expect(await run(program('policy.WithOrigins(builder.Configuration.GetSection("Cors:Origins").Get<string[]>()!);'))).toHaveLength(0);
    expect(await run(program('policy.WithOrigins("https://*.example.com").SetIsOriginAllowedToAllowWildcardSubdomains();'))).toHaveLength(0);
  });

  it('is quiet for development-only policies', async () => {
    const devName = program('policy.AllowAnyOrigin();').replace('AddPolicy("web"', 'AddPolicy("DevCors"');
    expect(await run(devName)).toHaveLength(0);
    const devBlock = [
      'var builder = WebApplication.CreateBuilder(args);',
      'var app = builder.Build();',
      'if (app.Environment.IsDevelopment())',
      '{',
      '    app.UseCors(p => p.AllowAnyOrigin());',
      '}',
      'if (builder.Environment.IsDevelopment())',
      '    app.UseCors(p => p.SetIsOriginAllowed(_ => true).AllowCredentials());',
      '',
    ].join('\n');
    expect(await run(devBlock)).toHaveLength(0);
    const prodBlock = devBlock.replace('if (app.Environment.IsDevelopment())', 'if (!app.Environment.IsDevelopment())');
    expect(await run(prodBlock)).toHaveLength(1);
  });

  it('is quiet for files that do not configure CORS, text, tests and other languages', async () => {
    expect(await run('class Rules { void F(Builder b) { b.AllowAnyOrigin(); } }\n')).toHaveLength(0);
    expect(await run(program('// policy.AllowAnyOrigin();\n        var s = "policy.AllowAnyOrigin()";'))).toHaveLength(0);
    expect(await run(program('policy.AllowAnyOrigin();'), 'tests/Api.Tests/ProgramTests.cs')).toHaveLength(0);
    expect(hits(await analyze('app.use(cors());\n', 'app/server.js', 'javascript', on))).toHaveLength(0);
  });

  it('stays fast on a file with many policies', async () => {
    const parts = ['var builder = WebApplication.CreateBuilder(args);', 'builder.Services.AddCors(options =>', '{'];
    for (let i = 0; i < 400; i++) parts.push(`    options.AddPolicy("p${i}", p => p.WithOrigins("https://a${i}.example.com").AllowCredentials());`);
    parts.push('    options.AddPolicy("open", p => p.SetIsOriginAllowed(_ => true).AllowCredentials());', '});', '');
    const t0 = Date.now();
    const h = await run(parts.join('\n'));
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(h[0].severity).toBe('high');
    expect(ms).toBeLessThan(30000);
  });
});
