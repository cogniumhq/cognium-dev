/**
 * cognium-dev#2127: a SQL call whose text is fixed in the source and whose
 * values travel as parameters is not an injection, however the text is written:
 * inline, in a `const` or a local, in a `CommandDefinition`, or as an
 * interpolation of a type's constant. Text that holds an outside value stays
 * reported, also when parameters are passed beside it.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const W = 'WHERE actor = @actor';
const RAW = '"""';

const store = (body: string, members = '', header = 'public class Store'): string => `using Dapper;
using System.Data;
${header} {
    ${members}
    public void Run(IDbConnection connection, string actor) {
        ${body}
    }
}`;

async function sqlFlows(code: string): Promise<number> {
  const r = await analyze(code, 'Store.cs', 'csharp');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection').length;
}

describe('C#: SQL text fixed in the source (#2127)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const quiet: Array<[string, string, string?]> = [
    ['Execute, literal', `connection.Execute("UPDATE b SET x = 1 ${W}", new { actor });`],
    ['ExecuteScalar<T>, literal', `connection.ExecuteScalar<long>("SELECT 1 FROM b ${W}", new { actor });`],
    ['ExecuteScalarAsync<T>, literal', `connection.ExecuteScalarAsync<long>("SELECT 1 FROM b ${W}", new { actor });`],
    ['const local', `const string sql = "UPDATE b SET x = 1 ${W}"; connection.Execute(sql, new { actor });`],
    ['local written once', `var sql = "UPDATE b SET x = 1 ${W}";\n connection.Execute(sql, new { actor });`],
    [
      'local extended with fixed text',
      `var sql = "SELECT 1 FROM b WHERE 1 = 1";\n if (actor != null) sql += " AND actor = @actor";\n connection.Query<Row>(sql, new { actor });`,
    ],
    ['CommandDefinition', `connection.Execute(new CommandDefinition("UPDATE b SET x = 1 ${W}", new { actor }));`],
    [
      'CommandDefinition, named arguments',
      `connection.Execute(new CommandDefinition(parameters: new { actor }, commandText: "UPDATE b SET x = 1 ${W}"));`,
    ],
    [
      'CommandDefinition in a local',
      `var command = new CommandDefinition("UPDATE b SET x = 1 ${W}", new { actor });\n connection.Execute(command);`,
    ],
    ['constant of a type', `connection.ExecuteScalarAsync<long>($"SELECT {Row.Columns} FROM b ${W}", new { actor });`],
    ['raw string', `connection.ExecuteScalarAsync<long>(${RAW}\n  SELECT 1\n  FROM b ${W}\n  ${RAW}, new { actor });`],
    [
      'interpolated raw string',
      `connection.QueryAsync<Row>($${RAW}\n  SELECT {Row.Columns}\n  FROM b ${W}\n  ${RAW}, new { actor });`,
    ],
    [
      'concatenation with a const field',
      `connection.Query<Row>("SELECT " + Cols + " FROM b ${W}", new { actor });`,
      'private const string Cols = "a, b";',
    ],
    ['choice between two texts', `connection.Query<Row>(actor == "x" ? "SELECT 1 FROM b ${W}" : "SELECT 2 FROM b ${W}", new { actor });`],
    [
      'CommandText from a type constant',
      `using var cmd = connection.CreateCommand();\n cmd.CommandText = $"SELECT {Row.Columns} FROM b ${W}";\n cmd.Parameters.AddWithValue("@actor", actor);\n cmd.ExecuteScalar();`,
    ],
  ];
  it.each(quiet)('is quiet: %s', async (_name, body, members) => {
    expect(await sqlFlows(store(body, members))).toBe(0);
  });

  const reported: Array<[string, string, string?]> = [
    ['concatenation', `connection.Execute("UPDATE b SET x = 1 WHERE n = '" + actor + "'");`],
    ['concatenation beside parameters', `connection.Execute("UPDATE b SET x = 1 WHERE n = '" + actor + "'", new { actor });`],
    ['ExecuteScalar, concatenation', `connection.ExecuteScalar<long>("SELECT 1 FROM b WHERE n = '" + actor + "'", new { actor });`],
    ['interpolated raw string', `connection.ExecuteScalarAsync<long>($${RAW}SELECT 1 FROM b WHERE n = '{actor}' ${RAW});`],
    [
      'a list built from outside values',
      `var ids = string.Join(",", actor.Split(','));\n connection.Execute($"UPDATE b SET x = 1 WHERE n IN ({ids})", new { actor });`,
    ],
    [
      'local extended with an outside value',
      `var sql = "SELECT 1 FROM b";\n sql += " WHERE n = '" + actor + "'";\n connection.Execute(sql, new { actor });`,
    ],
    [
      'local replaced by an outside value',
      `var sql = "SELECT 1 FROM b";\n sql = "SELECT 1 FROM b WHERE n = '" + actor + "'";\n connection.Execute(sql, new { actor });`,
    ],
    ['interpolated local', `var where = $"n = '{actor}'";\n connection.Query<Row>($"SELECT 1 FROM b WHERE {where}", new { actor });`],
    ['CommandDefinition', `connection.Execute(new CommandDefinition("SELECT 1 FROM b WHERE n = '" + actor + "'", new { actor }));`],
    [
      'CommandDefinition in a local',
      `var command = new CommandDefinition("SELECT 1 FROM b WHERE n = '" + actor + "'", new { actor });\n connection.Execute(command);`,
    ],
    ['the text itself', `connection.Execute(actor);`],
    [
      'command object, argument is not text',
      `var cmd = new SqlCommand("SELECT 1 FROM b WHERE n = '" + actor + "'", connection);\n cmd.ExecuteReader(CommandBehavior.CloseConnection);`,
    ],
    ['command object, CommandText', `using var cmd = connection.CreateCommand();\n cmd.CommandText = "SELECT 1 FROM b WHERE n = '" + actor + "'";\n cmd.ExecuteScalar();`],
  ];
  it.each(reported)('is reported: %s', async (_name, body, members) => {
    expect(await sqlFlows(store(body, members))).toBeGreaterThan(0);
  });

  // `Filter.Name` is fixed only when `Filter` can be nothing but a type.
  const read = 'connection.Query<Row>($"SELECT 1 FROM b WHERE n = \'{Filter.Name}\'", new { actor });';
  const notAType: Array<[string, string, string?, string?]> = [
    ['a property', read, 'public F Filter { get; set; }'],
    ['a field', read, 'private F Filter;'],
    ['a local', `var Filter = Parse(actor);\n ${read}`],
    ['a constructor parameter', read, '', 'public class Store(F Filter)'],
    ['a member of a base class', read, '', 'public class Store : ControllerBase'],
    ['a member of another part', read, '', 'public partial class Store'],
  ];
  it.each(notAType)('keeps the sink when the name is %s', async (_name, body, members, header) => {
    const r = await analyze(store(body, members, header), 'Store.cs', 'csharp');
    expect(r.taint.sinks.some((s) => s.type === 'sql_injection')).toBe(true);
  });

  it('drops the sink when the name can only be a type, also in a class with interfaces', async () => {
    const r = await analyze(store(read, '', 'public class Store : IStore, IDisposable'), 'Store.cs', 'csharp');
    expect(r.taint.sinks.some((s) => s.type === 'sql_injection')).toBe(false);
  });
});
