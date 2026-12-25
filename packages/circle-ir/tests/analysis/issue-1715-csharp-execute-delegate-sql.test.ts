/**
 * cognium-dev #1715 (slice S1) — classless `Execute*` SQL sinks when arg 0 is a
 * lambda/delegate, not SQL text (Polly, EF execution strategy, generic helpers).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const run = (code: string) => analyze(code, 'C.cs', 'csharp');

const sqlFlows = (r: Awaited<ReturnType<typeof run>>) =>
  (r.taint?.flows ?? []).filter((f) => f.sink_type === 'sql_injection' && !f.sanitized);

describe('#1715 C# Execute* with delegate arg is not sql_injection (S1)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('Polly ExecuteAsync with lambda is clean', async () => {
    const code = `
using Polly;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class Api : ControllerBase {
  private readonly IAsyncPolicy _policy;
  public Api(IAsyncPolicy policy) { _policy = policy; }

  [HttpGet]
  public async Task<IActionResult> Get([FromQuery] string id) {
    await _policy.ExecuteAsync(() => Load(id));
    return Ok();
  }
  private int Load(string id) => 1;
}`;
    const r = await run(code);
    expect(sqlFlows(r)).toHaveLength(0);
  });

  it('EF CreateExecutionStrategy().ExecuteAsync with async lambda is clean', async () => {
    const code = `
using Microsoft.EntityFrameworkCore;

public class Svc {
  private readonly DbContext _db;
  public Svc(DbContext db) { _db = db; }

  public async Task Run(string id) {
    var strategy = _db.Database.CreateExecutionStrategy();
    await strategy.ExecuteAsync(async () => { await Load(id); });
  }
  private Task Load(string id) => Task.CompletedTask;
}`;
    const r = await run(code);
    expect(sqlFlows(r)).toHaveLength(0);
  });

  it('Dapper ExecuteAsync with tainted SQL string still fires', async () => {
    const code = `
using Dapper;
using System.Data.SqlClient;

public class Repo {
  private readonly SqlConnection _c;
  public Repo(SqlConnection c) { _c = c; }

  public async Task Del(string id) {
    await _c.ExecuteAsync("DELETE FROM t WHERE id='" + id + "'");
  }
}`;
    const r = await run(code);
    expect(sqlFlows(r).length).toBeGreaterThan(0);
  });

  it('EF ExecuteSqlRawAsync with tainted string still fires', async () => {
    const code = `
using Microsoft.EntityFrameworkCore;

public class Svc {
  private readonly DbContext _db;
  public Svc(DbContext db) { _db = db; }

  public Task Run(string id) =>
    _db.Database.ExecuteSqlRawAsync("DELETE FROM t WHERE id='" + id + "'");
}`;
    const r = await run(code);
    expect(sqlFlows(r).length).toBeGreaterThan(0);
  });

  const dapper = (stmt: string) => `
using Dapper;
using System.Linq;
using System.Data.SqlClient;

public class Repo {
  private readonly SqlConnection _c;
  public Repo(SqlConnection c) { _c = c; }

  public async Task Del(string id, string[] ids) {
    ${stmt}
  }
}`;

  it.each([
    ['named-argument SQL text', `await _c.ExecuteAsync("CALL purge(p_id => '" + id + "')");`],
    ['Select lambda inside concatenation', `await _c.ExecuteAsync("DELETE FROM t WHERE id IN (" + string.Join(",", ids.Select(i => i)) + ") OR id='" + id + "'");`],
    ['PL/SQL block with named argument', `_c.Execute("BEGIN pkg.del(p => " + id + "); END;");`],
  ])('Dapper Execute* whose SQL text contains => still fires: %s', async (_name, stmt) => {
    const r = await run(dapper(stmt));
    expect(sqlFlows(r).length).toBeGreaterThan(0);
  });
});
