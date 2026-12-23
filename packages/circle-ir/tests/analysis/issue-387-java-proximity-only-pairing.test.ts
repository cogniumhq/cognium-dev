/**
 * cognium-dev#387 (slice) — Java: `generateFindings` no longer emits a pairing
 * accepted only by proximity (no def-use chain from the source's binding, no
 * flow) at a sink no flow reaches. The request value never appears at the sink.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const analyzeJava = async (code: string, file: string) => {
  const ir = await analyze(code, file, 'java');
  const t = ir.taint ?? ({} as NonNullable<typeof ir.taint>);
  return { ir, t };
};

const run = async (code: string, file: string) => {
  const { ir, t } = await analyzeJava(code, file);
  const findings = generateFindings(
    t.sources ?? [], t.sinks ?? [], ir.dfg, file, code, 'java',
    t.sanitizers ?? [], ir.types ?? [], t.flows ?? [],
  );
  return { flows: t.flows ?? [], findings };
};

// The request value goes to an audit helper; the writer prints a value from
// a different helper that never sees it.
const BANNER = `import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class BannerServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String visitor = request.getParameter("visitor");
        String banner = currentBanner();
        response.getWriter().println(banner);
        audit(visitor);
    }

    private String currentBanner() {
        return "Welcome";
    }

    private void audit(String who) {
    }
}
`;

// Same shape, but the request value is what gets printed.
const ECHO = `import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class EchoServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String visitor = request.getParameter("visitor");
        String banner = currentBanner();
        response.getWriter().println(visitor);
        audit(banner);
    }

    private String currentBanner() {
        return "Welcome";
    }

    private void audit(String who) {
    }
}
`;

// The value travels through a field into another method.
const FIELD_CARRY = `import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class FieldCarryServlet extends HttpServlet {
    private String name;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        name = request.getParameter("name");
        show(response.getWriter());
    }

    private void show(PrintWriter writer) {
        writer.println(name);
    }
}
`;

describe('#387 Java: proximity-only pairings at unbacked sinks are dropped', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('BannerServlet: no xss finding at println(banner)', async () => {
    const { flows, findings } = await run(BANNER, 'BannerServlet.java');
    expect(flows.filter((f) => f.sink_type === 'xss')).toHaveLength(0);
    expect(findings.filter((f) => f.type === 'xss')).toHaveLength(0);
  });

  it('BannerServlet: legacy callers without flows keep the proximity pairing', async () => {
    const { ir, t } = await analyzeJava(BANNER, 'BannerServlet.java');
    const findings = generateFindings(
      t.sources ?? [], t.sinks ?? [], ir.dfg, 'BannerServlet.java', BANNER, 'java',
      t.sanitizers ?? [], ir.types ?? [],
    );
    const xss = findings.filter((f) => f.type === 'xss' && f.line === 11);
    expect(xss).toHaveLength(1);
    expect(xss[0].verification.path_kind).toBe('proximity');
    expect(xss[0].verification.flow_backed).toBeUndefined();
  });

  it('EchoServlet: the printed request value still reports', async () => {
    const { findings } = await run(ECHO, 'EchoServlet.java');
    const xss = findings.filter((f) => f.type === 'xss' && f.line === 11);
    expect(xss).toHaveLength(1);
    expect(xss[0].source.line).toBe(9);
  });

  it('FieldCarryServlet: a field-carried value still reports', async () => {
    const { findings } = await run(FIELD_CARRY, 'FieldCarryServlet.java');
    expect(findings.filter((f) => f.type === 'xss' && f.line === 17)).toHaveLength(1);
  });
});
