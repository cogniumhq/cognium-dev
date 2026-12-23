import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

/**
 * Regression lock for issue #1654 — CliMainReflectionSuppressPass
 * dropped every reflection sink in a Java file with `main`, including
 * a library `Class.forName` fed by a non-argv parameter.
 *
 * The pass now suppresses only reflection whose taint comes from
 * `main`'s `args`. Fixtures below are fabricated.
 */
describe('#1654 cli-main reflection suppress is argv-only', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('library class with demo main + Class.forName(tag) reports CWE-94', async () => {
    const code = `
public class TagLoader {
    public static void main(String[] args) throws Exception {
        System.out.println("demo");
    }

    public Class<?> findTagClass(String tag, ClassLoader loader) throws Exception {
        return Class.forName(tag, true, loader);
    }
}
`;
    const ir = await analyze(code, 'TagLoader.java', 'java');
    const sinks = (ir.taint.sinks ?? []).filter(
      (s) => s.method === 'forName' && (s.cwe === 'CWE-94' || s.cwe === 'CWE-094'),
    );
    expect(sinks.length).toBeGreaterThan(0);
    const flows = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'code_injection');
    expect(flows.length).toBeGreaterThan(0);
    expect(flows.some((f) => f.source_type === 'interprocedural_param')).toBe(true);
  });

  it('CLI main + Class.forName(args[0]) stays suppressed', async () => {
    const code = `
public class LoaderCli {
    public static void main(String[] args) throws Exception {
        Class<?> c = Class.forName(args[0]);
        c.getDeclaredConstructor().newInstance();
    }
}
`;
    const ir = await analyze(code, 'LoaderCli.java', 'java');
    const sinks = (ir.taint.sinks ?? []).filter(
      (s) =>
        s.type === 'code_injection' &&
        (s.method === 'forName' || s.method === 'newInstance' || s.method === 'getDeclaredConstructor'),
    );
    expect(sinks).toHaveLength(0);
    const flows = (ir.taint.flows ?? []).filter(
      (f) => f.sink_type === 'code_injection' || f.sink_type === 'deserialization',
    );
    expect(flows).toHaveLength(0);
  });

  it('ANTLR TestRig argv → constructor field → loadClass stays suppressed', async () => {
    const code = `
public class TestRig {
    public static void main(String[] args) throws Exception {
        TestRig testRig = new TestRig(args);
        testRig.process();
    }

    private String grammarName;

    public TestRig(String[] args) {
        this.grammarName = args[0];
    }

    public void process() throws Exception {
        String lexerName = grammarName + "Lexer";
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        Class<?> lexerClass = cl.loadClass(lexerName);
        java.lang.reflect.Constructor<?> lexerCtor = lexerClass.getConstructor(String.class);
        Object lexer = lexerCtor.newInstance((Object) null);
        java.lang.reflect.Method run = lexerClass.getMethod("run");
        run.invoke(lexer);
    }
}
`;
    const ir = await analyze(code, 'TestRig.java', 'java');
    const sinks = (ir.taint.sinks ?? []).filter(
      (s) =>
        s.type === 'code_injection' &&
        (s.method === 'loadClass' ||
          s.method === 'newInstance' ||
          s.method === 'forName' ||
          s.method === 'invoke'),
    );
    expect(sinks).toHaveLength(0);
  });

  it('same file: argv forName dropped, library-parameter forName kept', async () => {
    const code = `
public class MixedLoader {
    public static void main(String[] args) throws Exception {
        Class.forName(args[0]);
    }

    public Class<?> load(String className) throws Exception {
        return Class.forName(className);
    }
}
`;
    const ir = await analyze(code, 'MixedLoader.java', 'java');
    const forName = (ir.taint.sinks ?? []).filter((s) => s.method === 'forName');
    expect(forName).toHaveLength(1);
    expect(forName[0]?.code ?? '').toContain('className');
    const flows = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'code_injection');
    expect(flows.some((f) => f.sink_line === forName[0]?.line)).toBe(true);
  });

  it('a parameter that shadows an argv-fed field still reports CWE-94', async () => {
    const code = `
public class TagLoader {
    private String name;

    public TagLoader(String name) {
        this.name = name;
    }

    public static void main(String[] args) throws Exception {
        new TagLoader(args[0]).describe();
    }

    void describe() { System.out.println(name); }

    public Class<?> load(String name) throws Exception {
        return Class.forName(name);
    }
}
`;
    const ir = await analyze(code, 'TagLoader.java', 'java');
    const forNameLine = code.split('\n').findIndex((l) => l.includes('Class.forName(name)')) + 1;
    const sinks = (ir.taint.sinks ?? []).filter((s) => s.method === 'forName');
    expect(sinks.map((s) => s.line)).toEqual([forNameLine]);
  });

  it('an argv-fed field read without a shadowing name stays suppressed', async () => {
    const code = `
public class TagLoaderCli {
    private String name;

    public TagLoaderCli(String name) {
        this.name = name;
    }

    public static void main(String[] args) throws Exception {
        new TagLoaderCli(args[0]).load();
    }

    Class<?> load() throws Exception {
        return Class.forName(name);
    }

    Class<?> loadQualified(String name) throws Exception {
        return Class.forName(this.name);
    }
}
`;
    const ir = await analyze(code, 'TagLoaderCli.java', 'java');
    const sinks = (ir.taint.sinks ?? []).filter((s) => s.method === 'forName');
    expect(sinks).toHaveLength(0);
  });
});
