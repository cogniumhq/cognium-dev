/**
 * cognium-dev #1715 (slice S2) — a receiverless (or `this.`) `Execute*` call
 * that resolves to a method declared in the same file is the project's own
 * helper, not the ADO.NET / Dapper SQL sink (csredis generic helper, FluentFTP
 * command wrapper, evolve transaction wrapper). Every row of the issue table is
 * checked on both `taint.flows` and `generateFindings`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const sqlResults = async (code: string) => {
  const file = 'C.cs';
  const ir = await analyze(code, file, 'csharp');
  const t = ir.taint ?? ({} as NonNullable<typeof ir.taint>);
  const flows = (t.flows ?? []).filter((f) => f.sink_type === 'sql_injection' && !f.sanitized);
  const findings = generateFindings(
    t.sources ?? [], t.sinks ?? [], ir.dfg, file, code, 'csharp',
    t.sanitizers ?? [], ir.types ?? [], t.flows ?? [],
  ).filter((f) => f.type === 'sql_injection');
  return { flows, findings };
};

const expectClean = async (code: string) => {
  const { flows, findings } = await sqlResults(code);
  expect(flows).toHaveLength(0);
  expect(findings).toHaveLength(0);
};

const expectFires = async (code: string) => {
  const { flows, findings } = await sqlResults(code);
  expect(flows.length).toBeGreaterThan(0);
  expect(findings.length).toBeGreaterThan(0);
};

describe('#1715 C# Execute* that resolves to an own method is not sql_injection (S2)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('Polly ExecuteAsync with a lambda stays clean', async () => {
    await expectClean(`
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
}`);
  });

  it('EF execution strategy ExecuteAsync with an async lambda stays clean', async () => {
    await expectClean(`
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class Api : ControllerBase {
  private readonly DbContext _db;
  public Api(DbContext db) { _db = db; }

  [HttpGet]
  public async Task<IActionResult> Get([FromQuery] string id) {
    var strategy = _db.Database.CreateExecutionStrategy();
    await strategy.ExecuteAsync(async () => { await Load(id); });
    return Ok();
  }
  private Task Load(string id) => Task.CompletedTask;
}`);
  });

  it('own generic ExecuteScalar(key, delegate) helper is clean', async () => {
    await expectClean(`
using System;

public class RedisClient {
  private T ExecuteScalar<T>(string key, Func<object, string, T> handler) => handler(null, key);

  public long ZCard(string key) => ExecuteScalar(key, (c, k) => 1L);
  public string Get(string key) => this.ExecuteScalar(key, (c, k) => k);
}`);
  });

  it('own Execute("MKD " + path) declared in the same class is clean', async () => {
    await expectClean(`
using System.IO;

public class FtpClient {
  private readonly StreamWriter _writer;

  public FtpReply Execute(string command) {
    _writer.WriteLine(command);
    return new FtpReply();
  }

  public bool CreateDirectory(string path) {
    var reply = Execute("MKD " + path);
    return reply != null;
  }

  public void DeleteFile(string path) {
    this.Execute("DELE " + path);
  }
}
public class FtpReply {}`);
  });

  it('own Execute(() => { ... }) transaction wrapper is clean', async () => {
    await expectClean(`
using System;

public class Migrator {
  private void Execute(Action action) { action(); }

  public void Save(string version) {
    Execute(() => { InternalSave(version); });
  }
  private void InternalSave(string version) { }
}`);
  });

  it('Dapper _c.ExecuteAsync with concatenated SQL still fires', async () => {
    await expectFires(`
using Dapper;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class Api : ControllerBase {
  private readonly SqlConnection _c;
  public Api(SqlConnection c) { _c = c; }

  [HttpDelete]
  public async Task<IActionResult> Del([FromQuery] string id) {
    await _c.ExecuteAsync("DELETE FROM t WHERE id='" + id + "'");
    return Ok();
  }
}`);
  });

  it('EF Database.ExecuteSqlRawAsync with concatenated SQL still fires', async () => {
    await expectFires(`
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class Api : ControllerBase {
  private readonly DbContext _db;
  public Api(DbContext db) { _db = db; }

  [HttpDelete]
  public async Task<IActionResult> Del([FromQuery] string id) {
    await _db.Database.ExecuteSqlRawAsync("DELETE FROM t WHERE id='" + id + "'");
    return Ok();
  }
}`);
  });

  it('receiverless Execute that is NOT declared in the file still fires (Dapper extension via using static)', async () => {
    await expectFires(`
using Dapper;
using System.Data.SqlClient;

public class Repo : SqlConnection {
  public void Del(string id) {
    Execute("DELETE FROM t WHERE id='" + id + "'");
  }
}`);
  });

  // An own wrapper that runs its argument as SQL is still the SQL sink at the
  // call site: the inline concatenation is the injection.
  const ctrl = (wrapper: string, call: string) => `
using Dapper;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class Api : ControllerBase {
  private readonly SqlConnection _c;
  public Api(SqlConnection c) { _c = c; }
${wrapper}
  [HttpDelete]
  public IActionResult Del([FromQuery] string id) {
    ${call}
    return Ok();
  }
}`;

  it.each([
    ['Dapper wrapper, receiverless call', 'private int Execute(string sql) { return _c.Execute(sql); }', `Execute("DELETE FROM t WHERE id='" + id + "'");`],
    ['Dapper wrapper, this. call', 'private int Execute(string sql) { return _c.Execute(sql); }', `this.Execute("DELETE FROM t WHERE id='" + id + "'");`],
    [
      'CommandText wrapper',
      'private int Execute(string sql) { var cmd = _c.CreateCommand(); cmd.CommandText = sql; return cmd.ExecuteNonQuery(); }',
      `Execute("DELETE FROM t WHERE id='" + id + "'");`,
    ],
    [
      'SqlCommand wrapper',
      'private int ExecuteScalar(string sql) { using (var cmd = new SqlCommand(sql, _c)) { return (int)cmd.ExecuteScalar(); } }',
      `ExecuteScalar("SELECT n FROM t WHERE id='" + id + "'");`,
    ],
    [
      'only an Execute(Action) overload is declared',
      'private void Execute(System.Action a) { a(); }',
      `this.Execute("DELETE FROM t WHERE id='" + id + "'");`,
    ],
  ])('own SQL wrapper still fires: %s', async (_name, wrapper, call) => {
    await expectFires(ctrl(wrapper, call));
  });

  it('own SQL wrapper in a plain repository class still fires', async () => {
    await expectFires(`
using System.Data.SqlClient;

public class Repo {
  private readonly SqlConnection _c;
  public Repo(SqlConnection c) { _c = c; }

  private int Execute(string sql) {
    using (var cmd = new SqlCommand(sql, _c)) { return cmd.ExecuteNonQuery(); }
  }

  public void Delete(string id) {
    Execute("DELETE FROM t WHERE id='" + id + "'");
  }
}`);
  });

  it('receiverless call to an Execute(Action)-only class with a SQL string still fires', async () => {
    await expectFires(`
using Dapper;
using System;
using System.Data.SqlClient;

public class Repo : SqlConnection {
  private void Execute(Action a) { a(); }

  public void Delete(string id) {
    Execute("DELETE FROM t WHERE id='" + id + "'");
  }
}`);
  });
});
