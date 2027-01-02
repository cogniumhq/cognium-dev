/**
 * C#: `Execute` and `ExecuteAsync` on a receiver that is no database, or on a
 * method of the class itself, run no SQL (#2104).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const sql = async (code: string) => {
  const r = await analyze(code, 'C.cs', 'csharp');
  return {
    sinks: r.taint.sinks.filter(s => s.type === 'sql_injection').map(s => s.method),
    flows: (r.taint.flows ?? []).filter(f => f.sink_type === 'sql_injection'),
  };
};
const go = (members: string, body: string, head = '') => `${head}
class C {
  ${members}
  public void Go(string n) {
    ${body}
  }
}`;
const DELETE = `"delete from t where n='" + n + "'"`;

describe('C#: Execute on something that is no database (#2104)', () => {
  it.each([
    ['a host in a field', 'class Session { IHost Host; public async Task Run(string text) { var r = await Host.ExecuteAsync(text); } }'],
    ['the class itself', 'class T { int Execute(string code) { return code.Length; } public int Go(string reference) { return Execute($"#r {reference}"); } }'],
    ['a user interface', 'class P { IUi _ui; public void Go(string title) { _ui.Execute(title, "loading", true); } }'],
    ['this.field', go('IUi _ui;', 'this._ui.Execute(n);')],
    ['a property', go('public SourceGenerator Generator { get; set; }', 'Generator.Execute(n);')],
    ['a parameter', 'class C { public void Go(IHost host, string n) { host.Execute(n); } }'],
    ['a parameter of the class', 'class C(IHost host) { public void Go(string n) { host.Execute(n); } }'],
    ['a local', go('', 'var g = new SourceGenerator(); g.Execute(n);')],
    ['a typed loop variable', go('List<IPhase> phases;', 'foreach (IPhase p in phases) { p.Execute(n); }')],
    ['a pattern', go('object o;', 'if (o is IPhase p) { p.Execute(n); }')],
    ['a nullable generic type', go('Runner<int>? runner;', 'runner.Execute(n);')],
    ['an overload that calls another one', `
class C {
  int Execute(string code) { return Execute(code, 1); }
  int Execute(string code, int level) {
    return level == 0 ? Execute(code) : code.Length;
  }
  public int Go(string n) {
    return Execute("#r " + n);
  }
}`],
    ['a type of the file that names its parameter otherwise', `interface IGateway { int Execute(string command); }
${go('IGateway gw;', 'gw.Execute(n);')}`],
    ['another class of the file with a connection of that name', `
class A {
  IHost db;
  public void Go(string n) { db.Execute(n); }
}
class B { IDbConnection db; }`],
  ])('none: %s', async (_, code) => {
    expect(await sql(code)).toEqual({ sinks: [], flows: [] });
  });

  it.each([
    ['Dapper', `using Dapper; using System.Data;
class D { IDbConnection db; public void Go(string n) { db.Execute(${DELETE}); } }`],
    ['Dapper, this.field', go('IDbConnection db;', `this.db.Execute(${DELETE});`)],
    ['a receiver of unknown type', go('', 'var conn = Open(); conn.Execute(n);')],
    ['an unknown local over a field of that name', go('IHost conn;', 'var conn = Open(); conn.Execute(n);')],
    ['an unknown loop variable over a field of that name', go('IHost conn;', 'foreach (var conn in All()) { conn.Execute(n); }')],
    ['an unknown lambda parameter over a field of that name', go('IHost conn;', 'With(conn => conn.Execute(n));')],
    ['a connection of the project', go('TenantConnection db;', 'db.Execute(n);')],
    ['a database library', go('PetaPoco.Database db;', 'db.Execute(n);')],
    ['a session', go('ISession s;', 's.Execute(n);')],
    ['a repository', go('IUserRepository users;', 'users.Execute(n);')],
    ['a type parameter', 'class C<TConn> { TConn db; public void Go(string n) { db.Execute(n); } }'],
    ['SQL text in the call', go('IRunner r;', `r.Execute(${DELETE});`)],
    ['SQL text in a local', go('IRunner r;', `var text = $"update t set n='{n}'"; r.Execute(text);`)],
    ['SQL text over several lines', go('IRunner r;', 'var text = @"\n select *\n from t\n where n = \'" + n + "\'"; r.Execute(text);')],
    ['a value named sql', 'class C { IRunner r; public void Go(string sql) { r.Execute(sql); } }'],
    ['a property of unknown type', go('IHost h;', 'h.Connection.Execute(n);')],
    ['a type of the file that names its parameter sql', `interface IGateway { int Execute(string sql); }
${go('IGateway gw;', 'gw.Execute(n);')}`],
    ['a class of the file that runs its text as SQL', `
class Runner {
  IDbConnection db;
  public int Execute(string text) {
    return db.Execute(text);
  }
}
class C {
  Runner r;
  public void Go(string n) {
    r.Execute(n);
  }
}`],
    ['an own overload that hands its text to SQL', `
class C {
  IDbConnection db;
  int Execute(string text) {
    return Execute(text, 1);
  }
  int Execute(string text, int level) {
    return db.Execute(text);
  }
  public void Go(string n) {
    Execute(n + "x");
  }
}`],
    ['overloads that call each other, one with SQL', `
class C {
  IDbConnection db;
  int Execute(string text, int level) {
    return level == 0 ? Execute(text) : db.Execute(text);
  }
  int Execute(string text) {
    return Execute(text, 1);
  }
  public void Go(string n) {
    Execute(n + "x");
  }
}`],
  ])('kept: %s', async (_, code) => {
    const found = await sql(code);
    expect(found.sinks).not.toEqual([]);
    expect(found.flows).not.toEqual([]);
  });

  it('ExecuteReader, ExecuteScalar and ExecuteNonQuery are judged as before', async () => {
    expect((await sql(go('IHost h;', 'h.ExecuteReader(n); h.ExecuteNonQuery(n);'))).sinks).toEqual(['ExecuteReader', 'ExecuteNonQuery']);
  });
});
