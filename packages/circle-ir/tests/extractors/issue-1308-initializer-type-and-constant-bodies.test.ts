/**
 * #1308 — the rest of the Java extraction work:
 *
 *   - code outside methods (`<init>` / `<clinit>`) also names its type with
 *     `in_type`, since every type in a file shares those two names;
 *   - an enum constant's own body is declared, as a class named after the
 *     constant that extends the enum;
 *   - records are in the default output, now that the cross-file resolver no
 *     longer binds a call on an imported library class to a project method of
 *     the same name;
 *   - a record's implicit accessors and an enum constant's body are not
 *     reported by `missing-public-doc`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initParser, parse } from '../../src/core/parser.js';
import { extractCalls } from '../../src/core/extractors/calls.js';
import { extractTypes } from '../../src/core/extractors/types.js';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

const INIT = `package app;
class Outer {
  static final String KEY = System.getenv("KEY");
  String url = build(KEY);
  static { register(); }
  { warm(); }
  static class Inner {
    static int n = count();
    { innerInit(); }
    void m() { inMethod(); }
  }
  enum Op {
    ADD(arg()) {
      int v = bodyField();
      { bodyInit(); }
      int apply(int a, int b) { return plus(a, b); }
    },
    SUB(arg2());
    static int z = enumStatic();
    int apply(int a, int b) { return 0; }
  }
}`;

describe('#1308 in_type on calls outside methods', () => {
  beforeAll(async () => {
    await initParser();
  });

  const callsOf = async () => {
    const calls = extractCalls(await parse(INIT, 'java'), undefined, 'java');
    return (name: string) => {
      const c = calls.find(x => x.method_name === name);
      return [c?.in_method, c?.in_type];
    };
  };

  it('names the type of a field initializer or an initializer block', async () => {
    const at = await callsOf();
    expect(at('getenv')).toEqual(['<clinit>', 'Outer']);
    expect(at('build')).toEqual(['<init>', 'Outer']);
    expect(at('register')).toEqual(['<clinit>', 'Outer']);
    expect(at('warm')).toEqual(['<init>', 'Outer']);
  });

  it('gives a nested type its nesting path', async () => {
    const at = await callsOf();
    expect(at('count')).toEqual(['<clinit>', 'Outer.Inner']);
    expect(at('innerInit')).toEqual(['<init>', 'Outer.Inner']);
    expect(at('enumStatic')).toEqual(['<clinit>', 'Outer.Op']);
  });

  it('puts an enum constant\'s arguments in the enum and its body in the constant', async () => {
    const at = await callsOf();
    expect(at('arg')).toEqual(['<clinit>', 'Outer.Op']);
    expect(at('arg2')).toEqual(['<clinit>', 'Outer.Op']);
    expect(at('bodyField')).toEqual(['<init>', 'Outer.Op.ADD']);
    expect(at('bodyInit')).toEqual(['<init>', 'Outer.Op.ADD']);
  });

  it('leaves calls in methods without in_type', async () => {
    const at = await callsOf();
    expect(at('inMethod')).toEqual(['m', undefined]);
    expect(at('plus')).toEqual(['apply', undefined]);
  });
});

describe('#1308 enum constant bodies are declared', () => {
  beforeAll(async () => {
    await initParser();
  });

  it('declares a body as a class named after the constant that extends the enum', async () => {
    const types = extractTypes(await parse(INIT, 'java'), undefined, 'java');
    const add = types.find(t => t.name === 'ADD');
    expect(add).toMatchObject({ kind: 'class', extends: 'Op', package: 'app', is_enum_constant: true, start_line: 13, end_line: 17 });
    expect(add!.methods.map(m => [m.name, m.start_line])).toEqual([['apply', 16]]);
    expect(add!.fields.map(f => f.name)).toEqual(['v']);
    // A constant without a body declares nothing, and the enum keeps only its own members.
    expect(types.find(t => t.name === 'SUB')).toBeUndefined();
    expect(types.find(t => t.name === 'Op')!.methods.map(m => m.start_line)).toEqual([20]);
  });

  it('nests the body under the enum with navigationTypes', async () => {
    const types = extractTypes(await parse(INIT, 'java'), undefined, 'java', { navigationTypes: true });
    expect(types.find(t => t.name === 'ADD')?.enclosing_type).toBe('Outer.Op');
  });
});

const RECORD = `package app;

/** An endpoint. */
public record Endpoint(String host, int port) {
    public Endpoint {
        if (port < 0) throw new IllegalArgumentException(host);
    }

    /** Its URL. */
    public String url() {
        return host + ":" + port;
    }
}
`;

describe('#1308 records in the default output', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('declares a record, its components and its methods without navigationTypes', async () => {
    const types = extractTypes(await parse(RECORD, 'java'), undefined, 'java');
    const rec = types.find(t => t.name === 'Endpoint');
    expect(rec).toMatchObject({ kind: 'class', is_record: true, start_line: 4 });
    expect(rec!.fields.map(f => f.name)).toEqual(['host', 'port']);
    expect(rec!.methods.map(m => m.name).sort()).toEqual(['Endpoint', 'host', 'port', 'url']);
  });

  it('does not ask for docs on implicit accessors', async () => {
    const ir = await analyze(RECORD, 'src/app/Endpoint.java', 'java');
    const docs = (ir.findings ?? []).filter(f => f.rule_id === 'missing-public-doc');
    // Only the compact constructor is undocumented; `host()` / `port()` are written nowhere.
    expect(docs.map(f => f.line)).toEqual([5]);
  });

  it('does not ask for docs on an enum constant body', async () => {
    const code = `package app;
/** Ops. */
public enum Op {
    ADD {
        public int apply(int a, int b) { return a + b; }
    };
    /** Applies. */
    public abstract int apply(int a, int b);
}
`;
    const ir = await analyze(code, 'src/app/Op.java', 'java');
    expect((ir.findings ?? []).filter(f => f.rule_id === 'missing-public-doc')).toEqual([]);
  });
});

describe('#1308 name-only resolution skips imported library classes', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const RECORD_WITH_SINK = `package app.repo;
import java.io.File;
public class Traces {
  record Exclusion(String path) {
    public boolean matches(String candidate) {
      return new File(candidate).delete();
    }
  }
}
`;

  const controller = (call: string) => `package app.web;
import org.springframework.http.HttpMethod;
import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.HttpServletRequest;
@RestController
public class Intercept {
  @GetMapping("/x")
  public String completed(@RequestParam String value, HttpServletRequest request) {
    if (${call}) { return "a"; }
    return "b";
  }
}
`;

  const pathsFor = async (call: string) => {
    const result = await analyzeProject([
      { code: RECORD_WITH_SINK, filePath: 'app/repo/Traces.java', language: 'java' },
      { code: controller(call), filePath: 'app/web/Intercept.java', language: 'java' },
    ]);
    return result.taint_paths.filter(p => p.sink.file === 'app/repo/Traces.java');
  };

  it('does not bind HttpMethod.POST.matches(…) to the record\'s matches', async () => {
    expect(await pathsFor('HttpMethod.POST.matches(request.getMethod())')).toEqual([]);
  });

  it('still binds a call on an unknown receiver by name', async () => {
    // The guard is only for a class the file imports from outside the
    // project; an untyped receiver keeps the name-only fallback.
    expect((await pathsFor('unknownThing.matches(value)')).length).toBeGreaterThan(0);
  });
});

describe('#1308 a String receiver is no other class', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('does not match path.equals(…) on a String to a path sink class', async () => {
    const code = `package app;
public class X {
  public boolean same(String path, String other) {
    return path.equals(other);
  }
}`;
    const ir = await analyze(code, 'X.java', 'java');
    expect(ir.taint.sinks.filter(s => s.line === 4)).toEqual([]);
  });
});
