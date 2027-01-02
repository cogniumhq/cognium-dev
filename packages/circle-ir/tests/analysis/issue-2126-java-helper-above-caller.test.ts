/**
 * #2126: a request value handed to a helper of the same class reaches the sink
 * in the helper, wherever the helper is declared. An escape noted on the sink's
 * line must not stand in for the sink.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { javaParametersHandedAValue } from '../../src/analysis/java-param-reach.js';

const HEAD = 'import javax.servlet.http.*;\nimport java.sql.*;\npublic class A extends HttpServlet {\n';
const caller = (call: string): string => `  public void doGet(HttpServletRequest q, HttpServletResponse r) throws Exception {
    String n = q.getParameter("n");
    ${call}
  }
`;
const helper = (body: string, head = 'private void run(String cmd)'): string => `  ${head} throws Exception {
    ${body}
  }
`;

async function flowsOf(...members: string[]): Promise<string[]> {
  const code = `${HEAD}${members.join('')}}\n`;
  const lines = code.split('\n');
  const ir = await analyze(code, 'src/main/java/A.java', 'java');
  return (ir.taint.flows ?? []).map(f =>
    `${f.source_type} ${f.sink_type} ${lines[f.source_line - 1].trim()} -> ${lines[f.sink_line - 1].trim()}`);
}

const EXEC = 'Runtime.getRuntime().exec(cmd);';
const FOUND = [`http_param command_injection String n = q.getParameter("n"); -> ${EXEC}`];

describe('#2126 Java: a helper declared above its caller', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('is followed like one declared below', async () => {
    expect(await flowsOf(helper(EXEC), caller('run(n);'))).toEqual(FOUND);
    expect(await flowsOf(caller('run(n);'), helper(EXEC))).toEqual(FOUND);
  });

  it('is followed when it is static or called on this', async () => {
    expect(await flowsOf(helper(EXEC, 'private static void run(String cmd)'), caller('run(n);'))).toEqual(FOUND);
    expect(await flowsOf(helper(EXEC), caller('this.run(n);'))).toEqual(FOUND);
  });

  it('is followed through a second helper', async () => {
    const through = helper('run(text);', 'private void pass(String text)');
    expect(await flowsOf(helper(EXEC), through, caller('pass(n);'))).toEqual(FOUND);
    expect(await flowsOf(through, helper(EXEC), caller('pass(n);'))).toEqual(FOUND);
  });

  it('is followed into a query text and a shell command', async () => {
    const query = 'DriverManager.getConnection("x").createStatement().executeQuery("select * from t where a=\'" + cmd + "\'");';
    expect(await flowsOf(helper(query), caller('run(n);')))
      .toEqual([`http_param sql_injection String n = q.getParameter("n"); -> ${query}`]);
    const shell = 'Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});';
    expect(await flowsOf(helper(shell), caller('run(n);')))
      .toEqual([`http_param command_injection String n = q.getParameter("n"); -> ${shell}`]);
  });

  it('stays quiet when the helper gets, or runs, something else', async () => {
    expect(await flowsOf(helper(EXEC), caller('run("date"); log(n);'), helper('', 'private void log(String s)'))).toEqual([]);
    expect(await flowsOf(helper('Runtime.getRuntime().exec("date");'), caller('run(n);'))).toEqual([]);
  });

  it('stays quiet when the parameter the sink runs gets a written out argument', async () => {
    const two = helper(EXEC, 'private void run(String cmd, String label)');
    for (const call of ['run("date", n);', 'run("da" + "te", n);', 'run(null, n);']) {
      expect(await flowsOf(two, caller(call)), call).toEqual([]);
      expect(await flowsOf(caller(call), two), call).toEqual([]);
    }
    expect(await flowsOf(two, caller('run(n, "label");'))).toEqual(FOUND);
  });

  it('gives the rest of the arguments to the last parameter', async () => {
    const ir = await analyze(`class A {
  void all() {
    run("ls", name);
    run("ls", "-l");
    run(name, "-l", 'c', 1.5, -1);
    run(A.class, null);
  }
}
`, 'A.java', 'java');
    const run = { name: 'run', startLine: 9, endLine: 9, parameters: [{ name: 'a', position: 0 }, { name: 'b', position: 1 }] };
    const handed = [3, 4, 5, 6].map(line => javaParametersHandedAValue(ir.calls, line, run));
    expect(handed).toEqual([[1], null, [0], [0]]);
    const rest = { ...run, parameters: run.parameters.slice(0, 1) };
    expect(javaParametersHandedAValue(ir.calls, 3, rest)).toEqual([0]);
    // No such call on the line: every parameter may have got a value.
    expect(javaParametersHandedAValue(ir.calls, 1, run)).toEqual([0, 1]);
  });

  it('takes the call that hands the value on when another one does not', async () => {
    const twice = caller('run("date"); \n    run(n);');
    expect(await flowsOf(helper(EXEC), twice)).toEqual(FOUND);
    expect(await flowsOf(twice, helper(EXEC))).toEqual(FOUND);
    // Two calls on one line are not told apart.
    expect(await flowsOf(helper(EXEC), caller('run("date"); run(n);'))).toEqual(FOUND);
  });

  it('stays quiet when the query takes the value as a parameter', async () => {
    const bound = 'PreparedStatement p = DriverManager.getConnection("x").prepareStatement("select * from t where a=?"); p.setString(1, cmd); p.executeQuery();';
    expect((await flowsOf(helper(bound), caller('run(n);'))).filter(f => f.includes('sql_injection'))).toEqual([]);
  });
});
