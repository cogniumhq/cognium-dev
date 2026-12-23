/**
 * cognium-dev#387 — Java: `generateFindings` drops a def-use-chain pairing at a
 * sink no flow reaches when every chain from the source to the sink passes
 * through a same-file helper the taint layer resolved as clean for that sink
 * (`taint.method_returns`). Unresolved helpers, chains that bypass the helper
 * and values also carried by a field or another object keep the pairing.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const run = async (code: string, file: string, withSummaries = true) => {
  const ir = await analyze(code, file, 'java');
  const t = ir.taint;
  const findings = generateFindings(
    t.sources ?? [], t.sinks ?? [], ir.dfg, file, code, 'java',
    t.sanitizers ?? [], ir.types ?? [], t.flows ?? [], undefined,
    withSummaries ? t.method_returns : undefined,
  );
  return { ir, flows: t.flows ?? [], findings };
};

const servlet = (body: string, helpers: string, imports = '') => `import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
${imports}
public class Probe extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
${body}
    }
${helpers}
}
`;

const SQL_SINK = `        String sql = "SELECT * FROM users WHERE name = '" + bar + "'";
        try {
            java.sql.Statement st = java.sql.DriverManager.getConnection("jdbc:x").createStatement();
            st.execute(sql);
        } catch (java.sql.SQLException e) { throw new IOException(e); }`;

const sqlRows = (fs: Array<{ type: string }>) => fs.filter(f => f.type === 'sql_injection');

describe('#387 — Java same-file helper returns in generateFindings', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('drops the pairing when the helper always returns a constant', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = doSomething(param);
${SQL_SINK}`,
      `    private static String doSomething(String param) {
        String bar;
        int num = 106;
        bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;
        return "fixed";
    }`,
    );
    const { ir, flows, findings } = await run(code, 'Probe.java');
    expect(flows.filter(f => f.sink_type === 'sql_injection')).toEqual([]);
    expect(ir.taint.method_returns).toContainEqual(expect.objectContaining({ method: 'doSomething', returns: 'constant' }));
    expect(sqlRows(findings)).toEqual([]);
    // Without the summaries the chain still produces the unbacked row.
    const legacy = await run(code, 'Probe.java', false);
    expect(sqlRows(legacy.findings).length).toBeGreaterThan(0);
    expect(sqlRows(legacy.findings).every(f => f.verification?.flow_backed === false)).toBe(true);
  });

  it('drops the pairing when an inner-class helper returns a safe list element', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = new Test().doSomething(request, param);
${SQL_SINK}`,
      `    private class Test {
        public String doSomething(HttpServletRequest request, String param) {
            String bar = "alsosafe";
            java.util.List<String> valuesList = new java.util.ArrayList<String>();
            valuesList.add("safe");
            valuesList.add(param);
            valuesList.add("moresafe");
            valuesList.remove(0);
            bar = valuesList.get(1);
            return bar;
        }
    }`,
    );
    const { ir, findings } = await run(code, 'Probe.java');
    expect(ir.taint.method_returns).toContainEqual(expect.objectContaining({ method: 'doSomething', returns: 'param_independent' }));
    expect(sqlRows(findings)).toEqual([]);
    expect(sqlRows((await run(code, 'Probe.java', false)).findings).length).toBeGreaterThan(0);
  });

  it('drops an xss pairing through an HTML-escaping helper, but not a sql one', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = escape(param);
        response.getWriter().println(bar);
${SQL_SINK}`,
      `    private static String escape(String value) {
        return org.apache.commons.text.StringEscapeUtils.escapeHtml4(value);
    }`,
    );
    const { ir, findings } = await run(code, 'Probe.java');
    expect(ir.taint.method_returns).toContainEqual(expect.objectContaining({ method: 'escape', returns: 'html_encoded' }));
    expect(findings.filter(f => f.type === 'xss')).toEqual([]);
    // An HTML encoder does not clean SQL: that pairing stays.
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });

  it('keeps the pairing when the helper is a library call (unresolved)', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = org.owasp.benchmark.helpers.Utils.doSomething(param);
${SQL_SINK}`,
      '',
    );
    const { findings } = await run(code, 'Probe.java');
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });

  it('keeps the pairing when the helper can be overridden from another file', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = doSomething(param);
${SQL_SINK}`,
      `    protected String doSomething(String param) {
        return "fixed";
    }`,
    );
    const { findings } = await run(code, 'Probe.java');
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });

  it('keeps the pairing when a chain bypasses the helper', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = doSomething(param);
        if (param.length() > 3) bar = param;
${SQL_SINK}`,
      `    private static String doSomething(String param) {
        return "fixed";
    }`,
    );
    const { findings } = await run(code, 'Probe.java');
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });

  it('keeps the pairing when the value is also carried by a field', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        this.last = param;
        String bar = doSomething(param);
${SQL_SINK}`,
      `    private String last;
    private static String doSomething(String param) {
        return "fixed";
    }`,
    );
    const { findings } = await run(code, 'Probe.java');
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });

  it('does not resolve a helper whose return reads a field', async () => {
    const code = servlet(
      `        String param = request.getParameter("name");
        String bar = doSomething(param);
${SQL_SINK}`,
      `    private String cached = "x";
    private String doSomething(String param) {
        String v = cached;
        return v;
    }`,
    );
    const { ir, findings } = await run(code, 'Probe.java');
    expect(ir.taint.method_returns ?? []).not.toContainEqual(expect.objectContaining({ method: 'doSomething', returns: 'param_independent' }));
    expect(sqlRows(findings).length).toBeGreaterThan(0);
  });
});

describe('#387 — a sanitized flow does not back a sink', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('reads flow_backed: false when only a sanitized flow reaches the sink', () => {
    const findings = generateFindings(
      [{ type: 'http_param', location: 'request.getParameter("q")', severity: 'high', line: 3, confidence: 1, variable: 'q' }],
      [{ type: 'sql_injection', cwe: 'CWE-89', location: 'st.execute(q)', line: 4, confidence: 1 }],
      {
        defs: [{ id: 1, variable: 'q', line: 3, kind: 'local' }],
        uses: [{ id: 1, variable: 'q', line: 4, def_id: 1 }],
        chains: [],
      },
      'V.java', undefined, undefined, [], [],
      [{ source_line: 3, sink_line: 4, source_type: 'http_param', sink_type: 'sql_injection', path: [], confidence: 1, sanitized: true }],
    );
    expect(findings.length).toBe(1);
    expect(findings[0].verification?.flow_backed).toBe(false);
  });
});
