/**
 * Java: values that are no input of the program (java-source-evidence.ts,
 * container-built classes), and same-file calls that carry nothing.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';
import { dropTestToProductionTaintPaths } from '../../src/analysis/test-to-production-taint-gate.js';
import type { TaintPath } from '../../src/types/index.js';

beforeAll(async () => { await initAnalyzer(); });

const file = (body: string, imports = '', head = 'public class A'): string =>
  `package app;\n${imports}\n${head} {\n${body}\n}\n`;
async function sources(code: string, type: string): Promise<number[]> {
  return (await analyze(code, 'A.java', 'java')).taint.sources.filter(s => s.type === type).map(s => s.line);
}
async function flows(code: string, type: string, from = ''): Promise<string[]> {
  const lines = code.split('\n');
  return ((await analyze(code, 'A.java', 'java')).taint.flows ?? [])
    .filter(f => f.sink_type === type && !f.sanitized && lines[f.source_line - 1].includes(from)).map(f => lines[f.sink_line - 1].trim());
}

describe('Java: settings of the virtual machine', () => {
  it('is quiet on user.dir and reports a property of the operator', async () => {
    expect(await sources(file('  String a() { return System.getProperty("user.dir"); }'), 'env_input')).toEqual([]);
    expect(await sources(file('  String a() { return System.getProperty("app.dir"); }'), 'env_input')).toHaveLength(1);
  });
});

describe('Java: a table the class fills itself', () => {
  const imports = 'import java.util.*;';
  it.each([
    ['a private field with its own map', '  private final Map<String, String> jobs = new HashMap<>();\n  String a(String k) { return jobs.get(k); }'],
    ['a fixed table in a servlet', '  private static final Map<String, String> params = Map.of("a", "b");\n  void doGet(HttpServletRequest r) { String a = params.get("a"); }'],
    ['a thread local called params', '  ThreadLocal<String> params = new ThreadLocal<>();\n  String a() { return params.get(); }'],
    ['a list', '  String a(List<String> params, int i) { return params.get(i); }'],
  ])('is quiet on %s', async (_n, body) => {
    expect(await sources(file(body, imports), 'plugin_param')).toEqual([]);
  });
  it.each([
    ['a map handed in', '  String a(Map<String, String> params) { return params.get("k"); }'],
    ['a table a servlet fills', '  private final Map<String, String> params = new HashMap<>();\n  void doGet(HttpServletRequest r) { params.put("a", r.getParameter("a")); String a = params.get("a"); }'],
    ['a map of unknown origin', '  Map<String, String> params;\n  String a() { return params.get("k"); }'],
  ])('reports %s', async (_n, body) => {
    expect((await sources(file(body, imports), 'plugin_param')).length).toBeGreaterThan(0);
  });
});

describe('Java: a class made by a container gets its services from it', () => {
  const body = (ctor: string): string => `  private final String root;\n  ${ctor}\n  public A(String root) { this.root = root; }\n  public String getRoot() { return root; }\n  public Object load() throws Exception { return new java.io.FileInputStream(root); }`;
  const own = async (code: string): Promise<string[]> => (await analyze(code, 'A.java', 'java')).taint.sources.map(s => s.type);
  it('is quiet on the parameters of an injected constructor', async () => {
    expect(await own(file(body('@Inject'), 'import jakarta.inject.Inject;'))).not.toContain('constructor_field');
    expect(await own(file(body(''), 'import org.springframework.stereotype.Service;', '@Service\npublic class A'))).not.toContain('constructor_field');
    expect(await flows(file(body('@Inject'), 'import jakarta.inject.Inject;'), 'path_traversal')).toEqual([]);
  });
  it('reports those of a constructor anyone calls', async () => {
    expect(await own(file(body('')))).toContain('constructor_field');
  });
});

describe('Java: a source and a call in one file need a tie', () => {
  const imports = 'import javax.servlet.http.*;\nimport java.sql.*;';
  it('is quiet when the two methods share nothing', async () => {
    const code = file([
      '  String name(HttpServletRequest request) {\n    String q = request.getParameter("q");\n    System.out.println(q);\n    return q;\n  }',
      '  public void start(Statement s, String q) throws Exception {\n    run(s, q);\n  }',
      '  void run(Statement s, String sql) throws Exception { s.executeQuery(sql); }',
    ].join('\n'), imports);
    expect(await flows(code, 'sql_injection', 'getParameter')).toEqual([]);
  });
  it('reports the value handed down through a call', async () => {
    const code = file([
      '  void doGet(HttpServletRequest request, Statement s) throws Exception {\n    String q = request.getParameter("q");\n    run(s, q);\n  }',
      '  void run(Statement s, String sql) throws Exception { s.executeQuery(sql); }',
    ].join('\n'), imports);
    expect((await flows(code, 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('is quiet when the callee runs a text of its own', async () => {
    const code = (sql: string): string => file([
      '  void doGet(HttpServletRequest request, Statement s) throws Exception {\n    String q = request.getParameter("q");\n    run(s, q);\n  }',
      `  void run(Statement s, String name) throws Exception {\n    String sql = ${sql};\n    s.executeQuery(sql);\n  }`,
    ].join('\n'), imports);
    expect(await flows(code('buildQuery()'), 'sql_injection', 'getParameter')).toEqual([]);
    expect((await flows(code('"select * from t where n = \'" + name + "\'"'), 'sql_injection', 'getParameter')).length).toBeGreaterThan(0);
  });
});

describe('Java across files: a getter is not every method of its name', () => {
  const project = async (store: string, use: string): Promise<string[]> => {
    const files: Array<{ filePath: string; code: string; language: 'java' }> = [
      { filePath: 'src/main/java/app/Handled.java', language: 'java', code: 'package app;\npublic class Handled {\n  private final String object;\n  public Handled(String object) { this.object = object; }\n  public String getObject() { return object; }\n}\n' },
      { filePath: 'src/main/java/app/Files2.java', language: 'java', code: 'package app;\nimport java.io.*;\npublic class Files2 {\n  public Object open(String name) throws Exception { return new FileInputStream(name); }\n}\n' },
      { filePath: 'src/main/java/app/Use.java', language: 'java', code: `package app;\npublic class Use extends Base {\n  public Object run(Files2 files) throws Exception {\n    String device = ${use};\n    return files.open(device);\n  }\n}\n` },
    ];
    if (store) files.push({ filePath: 'src/main/java/app/Other.java', language: 'java', code: store });
    const r = await analyzeProject(files);
    return (r.taint_paths ?? []).filter(p => p.source.type === 'constructor_field' && p.source.file.endsWith('Handled.java') && p.sink.file.endsWith('Files2.java')).map(p => p.sink.type);
  };
  it('is quiet when the number of arguments differs', async () => {
    expect(await project('', 'storage.getObject("device", 7)')).toEqual([]);
  });
  it('is quiet when several types declare the getter and the receiver is unknown', async () => {
    expect(await project('package app;\npublic class Other {\n  public String getObject() { return "a"; }\n}\n', 'event().getObject()')).toEqual([]);
  });
  it('reports the only getter of that name', async () => {
    expect((await project('', 'event().getObject()')).length).toBeGreaterThan(0);
  });
});

describe('Java and Go tests: a value a test makes up reaches no product code', () => {
  const path = (from: string): TaintPath => ({ path_exists: true, source: { file: from }, sink: { file: 'src/main/java/app/Files.java' } }) as unknown as TaintPath;
  it.each(['src/test/java/app/AnyTest.java', 'server/src/integrationTest/java/app/Setup.java', 'server/api_test.go'])('drops a path from %s', (from) => {
    expect(dropTestToProductionTaintPaths([path(from)])).toEqual([]);
  });
  it.each(['src/main/java/app/Test.java', 'server/api.go', 'server/contest.go'])('keeps a path from %s', (from) => {
    expect(dropTestToProductionTaintPaths([path(from)])).toHaveLength(1);
  });
});
