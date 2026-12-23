/**
 * cognium-dev#1700 — Java: a source that is another method's `return` value reaches
 * a helper's sink only when that method is called on the path to the helper.
 * The yamlbeans `YamlReader` shape: `get(alias) { return anchors.get(alias); }`
 * was credited to `findTagClass(tag)` -> `Class.forName(tag, …)`, though nothing on
 * the `read` -> `chooseType` -> `findTagClass` chain calls `get`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const H = `import java.util.*;
import java.io.*;
import javax.servlet.http.*;
`;

async function flows(code: string) {
  const lines = code.split('\n');
  const ir = await analyze(code, 'T.java', 'java');
  return ir.taint.flows.map(f => ({
    type: f.source_type,
    source: (lines[f.source_line - 1] ?? '').trim(),
    sink: (lines[f.sink_line - 1] ?? '').trim(),
  }));
}

describe('#1700 a returned source must be called on the path to the sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('an accessor nothing calls is not credited to a helper\'s sink', async () => {
    const fs = await flows(H + `public class Reader {
  private Map<String, Object> anchors = new HashMap<>();
  public Object get(String alias) {
    return anchors.get(alias);
  }
  public Object read(Event ev) throws Exception {
    String tag = ev.tag;
    return chooseType(tag);
  }
  private Class<?> chooseType(String tag) throws Exception {
    tag = tag.replace("!", "");
    return findTagClass(tag, getClass().getClassLoader());
  }
  protected Class<?> findTagClass(String tag, ClassLoader cl) throws Exception {
    return Class.forName(tag, true, cl);
  }
}`);
    expect(fs.some(f => f.source === 'return anchors.get(alias);')).toBe(false);
    // The helper's own parameter still reaches its sink.
    expect(fs.some(f => f.type === 'interprocedural_param' && f.sink.startsWith('return Class.forName'))).toBe(true);
  });

  it('a request value stored in a field by another handler still reaches the helper', async () => {
    const fs = await flows(H + `public class S extends HttpServlet {
  private String name;
  protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    name = req.getParameter("name");
  }
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    emit(resp.getWriter(), name);
  }
  private void emit(PrintWriter w, String s) {
    w.println(s);
  }
}`);
    expect(fs.some(f => f.type === 'http_param' && f.sink === 'w.println(s);')).toBe(true);
  });
});
