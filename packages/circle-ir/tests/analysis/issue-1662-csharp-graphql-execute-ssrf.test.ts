/**
 * cognium-dev #1662 — C# false positives:
 *
 * 1. GraphQL `ExecuteAsync` (HotChocolate `IRequestExecutor`, GraphQL.NET
 *    `IDocumentExecuter`) matched the classless Dapper `ExecuteAsync` SQL sink.
 * 2. `HttpClient.SendAsync` of an `HttpRequestMessage` whose URI is a
 *    compile-time constant, with taint only on `Content` / headers, was SSRF.
 *
 * True-positive twins (Dapper `ExecuteAsync`, `DbCommand.ExecuteReaderAsync`,
 * tainted request URI, `GetStringAsync(url)`, tainted `BaseAddress`) must
 * still fire.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const run = (code: string, file = 'C.cs') => analyze(code, file, 'csharp');

type Result = Awaited<ReturnType<typeof run>>;

const findingsOf = (r: Result, file: string, type: string) =>
  generateFindings(
    r.taint.sources, r.taint.sinks, r.dfg, file,
    undefined, 'csharp', r.taint.sanitizers ?? [], r.types, r.taint.flows,
  ).filter(f => f.type === type);

const sqlFlows = (r: Result) =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'sql_injection' && !f.sanitized);

const ssrfSinks = (r: Result) =>
  (r.taint.sinks ?? []).filter(s => s.type === 'ssrf');

const ssrfFlows = (r: Result) =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'ssrf' && !f.sanitized);

describe('#1662 C# GraphQL ExecuteAsync is not sql_injection', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('HotChocolate IRequestExecutor.ExecuteAsync is not sql_injection', async () => {
    const code = `
using HotChocolate.Execution;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class GraphQLController : ControllerBase
{
    private readonly IRequestExecutor _executor;
    public GraphQLController(IRequestExecutor executor) { _executor = executor; }

    [HttpPost("graphql")]
    public async Task<IActionResult> Post([FromBody] GraphQLRequest request)
    {
        var result = await _executor.ExecuteAsync(request.Query);
        return Ok(result);
    }
}
`;
    const r = await run(code, 'GraphQLController.cs');
    expect((r.taint.sinks ?? []).filter(s => s.type === 'sql_injection')).toHaveLength(0);
    expect(sqlFlows(r)).toHaveLength(0);
    expect(findingsOf(r, 'GraphQLController.cs', 'sql_injection')).toHaveLength(0);
  });

  it('GraphQL.NET IDocumentExecuter.ExecuteAsync is not sql_injection', async () => {
    const code = `
using GraphQL;
public class QueryRunner
{
    private readonly IDocumentExecuter _executer;
    public QueryRunner(IDocumentExecuter executer) { _executer = executer; }
    public async Task Run(string query)
    {
        await _executer.ExecuteAsync(query);
    }
}
`;
    const r = await run(code, 'QueryRunner.cs');
    expect((r.taint.sinks ?? []).filter(s => s.type === 'sql_injection')).toHaveLength(0);
    expect(sqlFlows(r)).toHaveLength(0);
  });

  it('typed IRequestExecutor without a using is still not sql_injection', async () => {
    const code = `
public class GraphQLController
{
    private readonly IRequestExecutor _executor;
    public GraphQLController(IRequestExecutor executor) { _executor = executor; }
    public async Task Post(string query)
    {
        await _executor.ExecuteAsync(query);
    }
}
`;
    const r = await run(code);
    expect(sqlFlows(r)).toHaveLength(0);
    expect((r.taint.sinks ?? []).filter(s => s.type === 'sql_injection')).toHaveLength(0);
  });

  it('Dapper conn.ExecuteAsync(sql + x) still fires', async () => {
    const code = `
using Dapper;
using System.Data;
public class Repo
{
    private readonly IDbConnection conn;
    public Repo(IDbConnection conn) { this.conn = conn; }
    public async Task Run(string x)
    {
        await conn.ExecuteAsync("SELECT * FROM t WHERE n = '" + x + "'");
    }
}
`;
    const r = await run(code, 'Repo.cs');
    expect(sqlFlows(r).length).toBeGreaterThan(0);
    expect(findingsOf(r, 'Repo.cs', 'sql_injection').length).toBeGreaterThan(0);
  });

  it('DbCommand.ExecuteReaderAsync still fires', async () => {
    const code = `
using System.Data.Common;
public class Repo
{
    public void Run(DbCommand cmd, string x)
    {
        cmd.CommandText = "SELECT * FROM t WHERE n = '" + x + "'";
        cmd.ExecuteReaderAsync();
    }
}
`;
    const r = await run(code, 'Repo.cs');
    expect(sqlFlows(r).length).toBeGreaterThan(0);
  });

  it('Dapper ExecuteAsync still fires in a file that also imports GraphQL', async () => {
    const code = `
using GraphQL;
using Dapper;
using System.Data;
public class Mixed
{
    private readonly IDocumentExecuter _executer;
    private readonly IDbConnection conn;
    public async Task Run(string query, string x)
    {
        await _executer.ExecuteAsync(query);
        await conn.ExecuteAsync("SELECT * FROM t WHERE n = '" + x + "'");
    }
}
`;
    const r = await run(code, 'Mixed.cs');
    const sql = sqlFlows(r);
    const lines = code.split('\n');
    const gqlLine = lines.findIndex(l => l.includes('_executer.ExecuteAsync')) + 1;
    const dapperLine = lines.findIndex(l => l.includes('conn.ExecuteAsync')) + 1;
    expect(sql.some(f => f.sink_line === gqlLine)).toBe(false);
    expect(sql.some(f => f.sink_line === dapperLine)).toBe(true);
  });
});

describe('#1662 C# constant-endpoint HttpRequestMessage is not ssrf', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('const TokenEndpoint with tainted body is not ssrf', async () => {
    const code = `
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class AuthController : ControllerBase
{
    private readonly HttpClient _backchannel;
    public AuthController(HttpClient backchannel) { _backchannel = backchannel; }

    private const string TokenEndpoint = "https://login.example.com/oauth2/token";

    [HttpGet("callback")]
    public async Task<IActionResult> Callback([FromQuery] string code, CancellationToken ct)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, TokenEndpoint);
        request.Content = new FormUrlEncodedContent(new[] { new KeyValuePair<string, string>("code", code) });
        var response = await _backchannel.SendAsync(request, ct);
        return Ok(await response.Content.ReadAsStringAsync());
    }
}
`;
    const r = await run(code, 'AuthController.cs');
    expect(ssrfSinks(r)).toHaveLength(0);
    expect(ssrfFlows(r)).toHaveLength(0);
    expect(findingsOf(r, 'AuthController.cs', 'ssrf')).toHaveLength(0);
  });

  it('literal request URI with tainted Content is not ssrf', async () => {
    const code = `
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    private readonly HttpClient _backchannel;
    public async Task Fetch(string code)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "https://login.example.com/oauth2/token");
        request.Content = new StringContent(code);
        await _backchannel.SendAsync(request);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfSinks(r)).toHaveLength(0);
    expect(findingsOf(r, 'C.cs', 'ssrf')).toHaveLength(0);
  });

  it('constant URI with taint only on a header is not ssrf', async () => {
    const code = `
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    private readonly HttpClient _backchannel;
    public async Task Fetch(string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/v1");
        request.Headers.Add("Authorization", token);
        await _backchannel.SendAsync(request);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfSinks(r)).toHaveLength(0);
    expect(findingsOf(r, 'C.cs', 'ssrf')).toHaveLength(0);
  });

  it('constant BaseAddress plus a relative request URI is not ssrf', async () => {
    const code = `
using System;
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    public async Task Fetch(string code)
    {
        var client = new HttpClient { BaseAddress = new Uri("https://api.internal.example.com/") };
        var request = new HttpRequestMessage(HttpMethod.Post, "oauth/token");
        request.Content = new StringContent(code);
        await client.SendAsync(request);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfSinks(r)).toHaveLength(0);
    expect(findingsOf(r, 'C.cs', 'ssrf')).toHaveLength(0);
  });

  it('tainted HttpRequestMessage URI still fires', async () => {
    const code = `
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    private readonly HttpClient _backchannel;
    public async Task Fetch(string url)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        await _backchannel.SendAsync(request);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfFlows(r).length).toBeGreaterThan(0);
    expect(findingsOf(r, 'C.cs', 'ssrf').length).toBeGreaterThan(0);
  });

  it('GetStringAsync(url) still fires', async () => {
    const code = `
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    public async Task Fetch(string url)
    {
        await new HttpClient().GetStringAsync(url);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfFlows(r).length).toBeGreaterThan(0);
  });

  it('tainted BaseAddress still fires', async () => {
    const code = `
using System;
using System.Net.Http;
using System.Threading.Tasks;
public class D
{
    public async Task<string> L(string input)
    {
        var c = new HttpClient { BaseAddress = new Uri(input) };
        var r = await c.GetAsync("lookup/1");
        return await r.Content.ReadAsStringAsync();
    }
}
`;
    const r = await run(code, 'D.cs');
    expect(ssrfSinks(r).length).toBeGreaterThan(0);
    expect(ssrfFlows(r).length).toBeGreaterThan(0);
  });

  it('RequestUri reassigned from input still fires', async () => {
    const code = `
using System;
using System.Net.Http;
using System.Threading.Tasks;
public class C
{
    private readonly HttpClient c;
    public async Task Fetch(string url)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "https://login.example.com/x");
        request.RequestUri = new Uri(url);
        await c.SendAsync(request);
    }
}
`;
    const r = await run(code, 'C.cs');
    expect(ssrfSinks(r).length).toBeGreaterThan(0);
    expect(findingsOf(r, 'C.cs', 'ssrf').length).toBeGreaterThan(0);
  });
});
