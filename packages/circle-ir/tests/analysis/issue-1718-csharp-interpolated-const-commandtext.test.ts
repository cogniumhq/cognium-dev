/**
 * cognium-dev #1718 — parameterized ADO.NET `CommandText` written as a
 * verbatim, raw or interpolated string. Each row of the issue table is run on
 * the same SQLite reader shape and checked on `taint.flows` and
 * `generateFindings`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const reader = (commandText: string, extra = '') => `
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;

public class D {
    private SQLiteConnection _c;
    private const string _table = "files";

    public void Read(string path, IEnumerable<string> paths)
    {
        using (SQLiteCommand command = _c.CreateCommand())
        {
${extra}
            command.CommandText = ${commandText};
            command.Parameters.Add(new SQLiteParameter("@path", path));
            using (var reader = command.ExecuteReader()) { }
        }
    }
}`;

const sqlResults = async (code: string) => {
  const file = 'D.cs';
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
  expect(flows.length + findings.length).toBeGreaterThan(0);
  expect(findings.length).toBeGreaterThan(0);
};

const TQ = '"""';

describe('#1718 C# parameterized CommandText literal forms', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it.each([
    ['regular literal', `"SELECT a FROM files WHERE path = @path"`],
    ['verbatim literal', `@"SELECT a FROM files WHERE path = @path"`],
    ['one-line raw literal', `${TQ}SELECT a FROM files WHERE path = @path${TQ}`],
    [
      'multi-line raw literal',
      `${TQ}\n                SELECT a FROM files\n                WHERE path = @path\n                ${TQ}`,
    ],
  ])('%s is clean', async (_name, text) => {
    await expectClean(reader(text));
  });

  it('interpolated raw literal whose only hole is a const field is clean', async () => {
    await expectClean(reader(`$${TQ}SELECT a FROM {_table} WHERE path = @path${TQ}`));
  });

  it('interpolated regular literal whose holes are a const field and a const local is clean', async () => {
    await expectClean(reader(
      `$"SELECT {col} FROM {_table} WHERE path = @path"`,
      '            const string col = "a";',
    ));
  });

  it('IN list of generated @p{i} placeholders is clean', async () => {
    await expectClean(reader(
      `$"SELECT a FROM files WHERE path IN ({string.Join(", ", names)})"`,
      '            var names = paths.Select((_, i) => $"@p{i}");',
    ));
  });

  it('interpolated raw literal with the value quoted into the SQL still fires', async () => {
    await expectFires(reader(`$${TQ}SELECT a FROM files WHERE path = '{path}'${TQ}`));
  });

  it('concatenated value still fires', async () => {
    await expectFires(reader(`"SELECT a FROM files WHERE path = '" + path + "'"`));
  });

  it('interpolated literal mixing a const field and the value still fires', async () => {
    await expectFires(reader(`$"SELECT a FROM {_table} WHERE path = '{path}'"`));
  });

  it('IN list joined from the values themselves still fires', async () => {
    await expectFires(reader(
      `$"SELECT a FROM files WHERE path IN ({string.Join(", ", names)})"`,
      '            var names = paths.Select(p => $"\'{p}\'");',
    ));
  });
});

describe('#1718 constant-hole edge cases', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a parameter that shadows the const field still fires', async () => {
    await expectFires(`
using System.Data.SQLite;
public class D {
    private SQLiteConnection _c;
    private const string _table = "files";
    public void Read(string _table)
    {
        using (SQLiteCommand command = _c.CreateCommand())
        {
            command.CommandText = $"SELECT a FROM {_table} WHERE path = @path";
            using (var reader = command.ExecuteReader()) { }
        }
    }
}`);
  });

  it('a Select lambda that uses the element, not only the index, still fires', async () => {
    await expectFires(reader(
      `$"SELECT a FROM files WHERE path IN ({string.Join(", ", names)})"`,
      '            var names = paths.Select((p, i) => $"\'{p}\'");',
    ));
  });

  it('constructor form with a const-only interpolation is clean', async () => {
    await expectClean(`
using System.Data.SqlClient;
public class D {
    private SqlConnection _c;
    private const string Table = "files";
    public void Read(string path)
    {
        var cmd = new SqlCommand($"SELECT a FROM {Table} WHERE path = @path", _c);
        cmd.Parameters.AddWithValue("@path", path);
        cmd.ExecuteReader();
    }
}`);
  });
});

describe('#1718 shadowing and rebinding keep the finding', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const shell = (method: string) => `
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;

public class D {
    private SQLiteConnection _c;
    private const string _table = "files";
${method}
    private void Fill(ref IEnumerable<string> xs) { }
}`;

  it('a local function reading the outer parameter that shadows the const field still fires', async () => {
    await expectFires(shell(`
    public void Read(string _table)
    {
        void Run()
        {
            using (SQLiteCommand command = _c.CreateCommand())
            {
                command.CommandText = $"SELECT a FROM {_table} WHERE path = @path";
                using (var reader = command.ExecuteReader()) { }
            }
        }
        Run();
    }`));
  });

  it('a for-loop variable that shadows the const field still fires', async () => {
    await expectFires(shell(`
    public void Read(string path)
    {
        for (var _table = path; _table != null; _table = null)
        {
            using (SQLiteCommand command = _c.CreateCommand())
            {
                command.CommandText = $"SELECT a FROM {_table} WHERE path = @path";
                using (var reader = command.ExecuteReader()) { }
            }
        }
    }`));
  });

  it('a foreach variable that shadows the const field still fires', async () => {
    await expectFires(shell(`
    public void Read(string path, IEnumerable<string> paths)
    {
        foreach (var _table in paths)
        {
            using (SQLiteCommand command = _c.CreateCommand())
            {
                command.CommandText = $"SELECT a FROM {_table} WHERE path = @path";
                using (var reader = command.ExecuteReader()) { }
            }
        }
    }`));
  });

  it.each([
    ['passed by ref after the index-only Select', '            Fill(ref names);'],
    ['reassigned by tuple deconstruction', '            (names, _) = (paths, 1);'],
    ['reassigned directly', '            names = paths;'],
  ])('a placeholder list %s still fires', async (_name, rebind) => {
    await expectFires(reader(
      `$"SELECT a FROM files WHERE path IN ({string.Join(", ", names)})"`,
      `            IEnumerable<string> names = paths.Select((_, i) => $"@p{i}");\n${rebind}`,
    ));
  });
});
