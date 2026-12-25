/**
 * cognium-dev #1717 — C#: a receiver variable named `serializer` /
 * `formatter` matched the class-scoped CWE-502 sinks (`BinaryFormatter`,
 * `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`,
 * `ObjectStateFormatter`) by name, even when its resolved `receiver_type`
 * was an unrelated class. Those formatter classes are sealed, so a resolved
 * receiver type now decides; the name heuristic applies only when the type
 * is unresolved (or is a base type such as `IFormatter`).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const FILE = 'SqlNullableBigIntSerializer.cs';

const deserSinks = (r: Result) =>
  (r.taint.sinks ?? []).filter((s) => s.type === 'deserialization');

const deserFlows = (r: Result) =>
  (r.taint.flows ?? []).filter((f) => f.sink_type === 'deserialization' && !f.sanitized);

const deserFindings = (r: Result, file: string) =>
  generateFindings(
    r.taint.sources, r.taint.sinks, r.dfg, file,
    undefined, 'csharp', r.taint.sanitizers ?? [], r.types, r.taint.flows,
  ).filter((f) => f.type === 'deserialization');

const formatterPassFindings = (r: Result) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'unsafe-formatter-deserialize');

/** The issue's class shape: only the field's type and name change. */
const fieldShape = (type: string, name: string) => `
public class SqlNullableBigIntSerializer : Serializer<long?> {
    private readonly ${type} ${name} = new ${type}();
    public override long? Deserialize(byte[] bytes)
    {
        return bytes.IsNull() ? (long?)null : ${name}.Deserialize(bytes);
    }
}
`;

describe('#1717 C# CWE-502 sinks follow the resolved receiver type', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const clean: Array<[string, string]> = [
    ['SqlBigIntSerializer', 'serializer'],
    ['SqlBigIntSerializer', 'inner'],
    ['BigIntDecoder', 'serializer'],
    ['BigIntDecoder', 'formatter'],
    ['BigIntDecoder', 'decoder'],
    ['BigIntDecoder', '_serializer'],
  ];

  for (const [type, name] of clean) {
    it(`${type} ${name}.Deserialize(bytes) is not deserialization`, async () => {
      const r = await analyze(fieldShape(type, name), FILE, 'csharp');
      const call = r.calls.find((c) => c.method_name === 'Deserialize' && c.receiver === name);
      expect(call?.receiver_type).toBe(type);
      expect(deserSinks(r)).toHaveLength(0);
      expect(deserFlows(r)).toHaveLength(0);
      expect(deserFindings(r, FILE)).toHaveLength(0);
      expect(formatterPassFindings(r)).toHaveLength(0);
    });
  }

  for (const name of ['f', 'formatter']) {
    it(`BinaryFormatter ${name}.Deserialize(bytes) still fires`, async () => {
      const r = await analyze(fieldShape('BinaryFormatter', name), FILE, 'csharp');
      const sinks = deserSinks(r);
      expect(sinks).toHaveLength(1);
      expect(sinks[0]!.cwe).toBe('CWE-502');
      expect(sinks[0]!.line).toBe(6);
      expect(deserFindings(r, FILE).length).toBeGreaterThan(0);
    });
  }

  it('var formatter = new BinaryFormatter(); formatter.Deserialize(...) still fires', async () => {
    const code = `
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
public class Loader {
    public static object FromBytes(byte[] data)
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(new MemoryStream(data));
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([8]);
    expect(deserFlows(r).length).toBeGreaterThan(0);
    expect(deserFindings(r, 'Loader.cs').length).toBeGreaterThan(0);
  });

  it('other sealed formatter sinks also follow the resolved type', async () => {
    for (const [type, name] of [
      ['NetDataContractSerializer', 'serializer'],
      ['SoapFormatter', 'formatter'],
      ['LosFormatter', 'formatter'],
      ['ObjectStateFormatter', 'formatter'],
    ] as const) {
      const r = await analyze(fieldShape(type, name), FILE, 'csharp');
      expect(deserSinks(r).map((s) => s.line), type).toEqual([6]);
    }
  });

  it('a receiver declared as the IFormatter base type keeps the name match', async () => {
    const code = `
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
public class Loader {
    public static object FromBytes(byte[] data)
    {
        IFormatter formatter = new BinaryFormatter();
        return formatter.Deserialize(new MemoryStream(data));
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([9]);
  });

  it('a using alias of BinaryFormatter still fires', async () => {
    const code = `
using System.IO;
using BF = System.Runtime.Serialization.Formatters.Binary.BinaryFormatter;
public class Loader {
    public static object Read(Stream s)
    {
        BF formatter = new BF();
        return formatter.Deserialize(s);
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([8]);
  });

  it('a using alias of BinaryFormatter fires whatever the variable is called', async () => {
    const code = `
using System.IO;
using BF = System.Runtime.Serialization.Formatters.Binary.BinaryFormatter;
public class Loader {
    public static object Read(Stream s)
    {
        BF b = new BF();
        return b.Deserialize(s);
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([8]);
  });

  it('a using alias of an unrelated type stays clean', async () => {
    const code = `
using System.IO;
using Codec = Acme.Encoding.BigIntDecoder;
public class Loader {
    public static object Read(Stream s)
    {
        Codec formatter = new Codec();
        return formatter.Deserialize(s);
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r)).toHaveLength(0);
  });
});

describe('depends on #1726 calls.ts fix', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('var formatter = GetFormatter(new Config()) returning BinaryFormatter fires', async () => {
    const code = `
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
public class Config { }
public class Loader {
    private static BinaryFormatter GetFormatter(Config c) { return new BinaryFormatter(); }
    public static object Read(Stream stream)
    {
        var formatter = GetFormatter(new Config());
        return formatter.Deserialize(stream);
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([10]);
  });

  it('var formatter = CreateFormatter() fires when another method has a DateFormatter formatter local', async () => {
    const code = `
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
public class Loader {
    private static BinaryFormatter CreateFormatter() { return new BinaryFormatter(); }
    public static string Stamp()
    {
        DateFormatter formatter = new DateFormatter();
        return formatter.Format();
    }
    public static object Read(Stream s)
    {
        var formatter = CreateFormatter();
        return formatter.Deserialize(s);
    }
}
`;
    const r = await analyze(code, 'Loader.cs', 'csharp');
    expect(deserSinks(r).map((s) => s.line)).toEqual([14]);
  });
});
