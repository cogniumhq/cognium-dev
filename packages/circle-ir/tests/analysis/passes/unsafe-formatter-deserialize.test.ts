/**
 * cognium-dev #1664 — C# BinaryFormatter (and sibling BCL formatters)
 * `.Deserialize(` / `.UnsafeDeserialize(` report CWE-502 at medium when no
 * taint flow already covers that line. Complements the CWE-502 taint sink,
 * which fires only when a source reaches the stream.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';
import { generateFindings } from '../../../src/analysis/findings.js';

const RULE = 'unsafe-formatter-deserialize';

type Analysis = Awaited<ReturnType<typeof analyze>>;

const ruleFindings = (r: Analysis) =>
  (r.findings ?? []).filter((f) => f.rule_id === RULE);

const cwe502OnLine = (r: Analysis, file: string, code: string, line: number) => {
  const pattern = ruleFindings(r).filter((f) => f.line === line && f.cwe === 'CWE-502');
  const taint = generateFindings(
    r.taint.sources,
    r.taint.sinks,
    r.dfg,
    file,
    code,
    'csharp',
    r.taint.sanitizers,
    r.types,
    r.taint.flows,
  ).filter((f) => f.cwe === 'CWE-502' && f.line === line);
  return { pattern, taint, total: pattern.length + taint.length };
};

const lineOf = (code: string, needle: string): number => {
  const idx = code.split('\n').findIndex((l) => l.includes(needle));
  if (idx < 0) throw new Error(`needle not found: ${needle}`);
  return idx + 1;
};

const FILE_STREAM = `
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
public class Cache<T> {
    private List<T> ReadChunk(string name)
    {
        using (var fs = File.OpenRead(name))
        {
            var formatter = new BinaryFormatter();
            var items = (List<T>)formatter.Deserialize(fs);
            File.Delete(name);
            return items;
        }
    }
}
`;

const PIPE_STREAM = `
using System.IO.Pipes;
using System.Runtime.Serialization.Formatters.Binary;
public class PipeReader {
    private NamedPipeServerStream _pipe;
    public object Receive()
    {
        var bf = new BinaryFormatter();
        return bf.Deserialize(_pipe);
    }
}
`;

describe('unsafe-formatter-deserialize (#1664)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('reports one CWE-502 at medium on Deserialize of a file stream with no taint source', async () => {
    const r = await analyze(FILE_STREAM, 'Cache.cs', 'csharp');
    const line = lineOf(FILE_STREAM, 'formatter.Deserialize(fs)');
    const found = ruleFindings(r);
    expect(found).toHaveLength(1);
    expect(found[0]?.cwe).toBe('CWE-502');
    expect(found[0]?.severity).toBe('medium');
    expect(found[0]?.level).toBe('warning');
    expect(found[0]?.line).toBe(line);
    expect(cwe502OnLine(r, 'Cache.cs', FILE_STREAM, line).total).toBe(1);
  });

  it('reports one CWE-502 at medium on Deserialize of a NamedPipeServerStream field', async () => {
    const r = await analyze(PIPE_STREAM, 'PipeReader.cs', 'csharp');
    const line = lineOf(PIPE_STREAM, 'bf.Deserialize(_pipe)');
    const found = ruleFindings(r);
    expect(found).toHaveLength(1);
    expect(found[0]?.cwe).toBe('CWE-502');
    expect(found[0]?.severity).toBe('medium');
    expect(found[0]?.line).toBe(line);
    expect(cwe502OnLine(r, 'PipeReader.cs', PIPE_STREAM, line).total).toBe(1);
  });

  it('does not emit a second finding when a taint CWE-502 already covers the Deserialize line', async () => {
    const code = `
using System.IO;
using Microsoft.AspNetCore.Mvc;
public class C : Controller {
  public object M() {
    var s = Request.Query["b"];
    var ms = new MemoryStream(System.Convert.FromBase64String(s));
    var bf = new BinaryFormatter();
    return bf.Deserialize(ms);
  }
}`;
    const r = await analyze(code, 'C.cs', 'csharp');
    const line = lineOf(code, 'bf.Deserialize(ms)');
    expect((r.taint.flows ?? []).some((f) => f.sink_type === 'deserialization' && f.sink_line === line)).toBe(true);
    expect(ruleFindings(r)).toHaveLength(0);
    const merged = cwe502OnLine(r, 'C.cs', code, line);
    expect(merged.taint.length).toBeGreaterThan(0);
    expect(merged.taint.every((f) => f.severity === 'high' || f.severity === 'critical')).toBe(true);
    expect(merged.pattern).toHaveLength(0);
    expect(merged.total).toBe(merged.taint.length);
  });

  it('does not report BinaryFormatter.Serialize alone', async () => {
    const code = `
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
public class C {
  public void M(object o) {
    var bf = new BinaryFormatter();
    bf.Serialize(new MemoryStream(), o);
  }
}`;
    const r = await analyze(code, 'C.cs', 'csharp');
    expect(ruleFindings(r)).toHaveLength(0);
    expect((r.findings ?? []).filter((f) => f.cwe === 'CWE-502')).toHaveLength(0);
  });

  it.each([
    'BinaryFormatter',
    'SoapFormatter',
    'LosFormatter',
    'NetDataContractSerializer',
    'ObjectStateFormatter',
  ])('reports %s.Deserialize at medium when the stream is untainted', async (cls) => {
    const code = `
using System.IO;
public class C {
  public object M() {
    using (var fs = File.OpenRead("chunk.bin")) {
      var f = new ${cls}();
      return f.Deserialize(fs);
    }
  }
}`;
    const r = await analyze(code, 'C.cs', 'csharp');
    const found = ruleFindings(r);
    expect(found).toHaveLength(1);
    expect(found[0]?.severity).toBe('medium');
    expect(found[0]?.line).toBe(lineOf(code, 'f.Deserialize(fs)'));
  });

  it('reports BinaryFormatter.UnsafeDeserialize', async () => {
    const code = `
using System.IO;
public class C {
  public object M() {
    using (var fs = File.OpenRead("chunk.bin")) {
      var f = new BinaryFormatter();
      return f.UnsafeDeserialize(fs, null);
    }
  }
}`;
    const r = await analyze(code, 'C.cs', 'csharp');
    const found = ruleFindings(r);
    expect(found).toHaveLength(1);
    expect(found[0]?.line).toBe(lineOf(code, 'f.UnsafeDeserialize'));
    expect(found[0]?.severity).toBe('medium');
  });

  it('reports inline new BinaryFormatter().Deserialize', async () => {
    const code = `
using System.IO;
public class C {
  public object M() {
    using (var fs = File.OpenRead("chunk.bin")) {
      return new BinaryFormatter().Deserialize(fs);
    }
  }
}`;
    const r = await analyze(code, 'C.cs', 'csharp');
    expect(ruleFindings(r)).toHaveLength(1);
    expect(ruleFindings(r)[0]?.line).toBe(lineOf(code, 'new BinaryFormatter().Deserialize'));
  });

  it('does not flag JsonSerializer.Deserialize', async () => {
    const code = `
public class C {
  public object M(string json) { return JsonSerializer.Deserialize(json); }
}`;
    expect(ruleFindings(await analyze(code, 'C.cs', 'csharp'))).toHaveLength(0);
  });

  it('skips test and generated paths', async () => {
    expect(ruleFindings(await analyze(FILE_STREAM, 'tests/Cache.cs', 'csharp'))).toHaveLength(0);
    expect(ruleFindings(await analyze(FILE_STREAM, 'generated/Cache.cs', 'csharp'))).toHaveLength(0);
  });

  it('is C#-only and honours disabledPasses', async () => {
    const java = `public class C { void s() { formatter.Deserialize(fs); } }`;
    expect(ruleFindings(await analyze(java, 'C.java', 'java'))).toHaveLength(0);
    const r = await analyze(FILE_STREAM, 'Cache.cs', 'csharp', {
      disabledPasses: ['unsafe-formatter-deserialize'],
    });
    expect(ruleFindings(r)).toHaveLength(0);
  });
});
