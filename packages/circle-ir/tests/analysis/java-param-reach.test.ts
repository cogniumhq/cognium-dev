/**
 * Java: a request value handed to a helper is left out only when the helper's
 * sink cannot get it. The helpers are private and the source line is compared:
 * the finding of the parameter alone would hide a lost one.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const IMPORTS = 'package app;\nimport javax.servlet.http.*;\nimport java.sql.*;\nimport java.util.*;\nimport java.util.concurrent.*;\n';

/** Does the request read on the line with `getParameter` reach a sink? */
async function requestReaches(code: string): Promise<boolean> {
  const r = await analyze(code, 'A.java', 'java');
  const lines = code.split('\n');
  return (r.taint.flows ?? []).some(f => !f.sanitized && (lines[f.source_line - 1] ?? '').includes('getParameter'));
}

const helper = (body: string, more = ''): string => `${IMPORTS}public class A {
  Statement st;
  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String n = request.getParameter("n");
    run(n, 1);
  }
  private void run(String name, int k) throws Exception {
    ${body}
  }
${more}}
`;

describe('Java: a value handed to a private helper', () => {
  it.each([
    ['an array written in braces', 'String[] cmd = { "sh", "-c", name };\n    Runtime.getRuntime().exec(cmd);'],
    ['a new array', 'String[] cmd = new String[] { "sh", "-c", name };\n    Runtime.getRuntime().exec(cmd);'],
    ['a variable that starts with a capital', 'String SQL = "select * from a where n = \'" + name + "\'";\n    st.executeQuery(SQL);'],
    ['the value of a switch', 'String q = switch (k) {\n      case 1 -> "select " + name;\n      default -> "select 1";\n    };\n    st.executeQuery(q);'],
    ['a lambda with a block', 'String q = Optional.of("select ").map(x -> { return x + name; }).get();\n    st.executeQuery(q);'],
    ['a field of a local object', 'Query q = new Query();\n    q.text = "select " + name;\n    st.executeQuery(q.text);', '  static class Query { String text; }\n'],
    ['an output argument behind a call', 'StringBuilder out = new StringBuilder("select ");\n    Texts.escape(name.trim(), out);\n    st.executeQuery(out.toString());'],
  ])('is followed through %s', async (_what, body, more = '') => {
    expect(await requestReaches(helper(body, more))).toBe(true);
  });

  it('is left out when the sink reads a text of its own', async () => {
    expect(await requestReaches(helper('String q = "select 1";\n    log.add(name);\n    st.executeQuery(q);'))).toBe(false);
  });
});

describe('Java: a value kept in a field by another method', () => {
  it.each([
    ['a constructor', `static class Task implements Runnable {
    private final String cmd;
    Task(String c) { this.cmd = c; }
    public void run() { launch(cmd); }
    private void launch(String c) { try { Runtime.getRuntime().exec(c); } catch (Exception e) { } }
  }`, 'String n = request.getParameter("n");\n    pool.submit(new Task(n));'],
    ['a constructor called in a return', `static class Task implements Runnable {
    private final String cmd;
    Task(String c) { this.cmd = c; }
    public void run() { launch(cmd); }
    private void launch(String c) { try { Runtime.getRuntime().exec(c); } catch (Exception e) { } }
  }`, 'return pool.submit(new Task(request.getParameter("n")));'],
    ['a setter', `private String cmd;
  void setCmd(String c) { this.cmd = c; }
  public void doPost(HttpServletRequest q, HttpServletResponse r) throws Exception { launch(cmd); }
  private void launch(String c) throws Exception { Runtime.getRuntime().exec(c); }`, 'setCmd(request.getParameter("n"));'],
  ])('is followed through %s', async (_what, members, body) => {
    const type = body.startsWith('return') ? 'Object' : 'void';
    const code = `${IMPORTS}public class A {\n  ExecutorService pool;\n  public ${type} doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    ${body}\n  }\n  ${members}\n}\n`;
    expect(await requestReaches(code)).toBe(true);
  });
});
