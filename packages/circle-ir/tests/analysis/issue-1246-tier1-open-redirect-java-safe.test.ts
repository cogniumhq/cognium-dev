/**
 * cognium-dev #1246 — Tier-1 Java open_redirect safe mirrors
 * (`java-vuln-demo` flow/tier1/open_redirect V01BaselineSafe host-guard shape).
 * Gates-nightly listed this cell as clean→FP on 4.20.0; guard on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const openRedirectFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect' && !f.sanitized);

const openRedirectFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.type === 'open_redirect');

const v01HostGuardSafe = `import java.io.IOException;
import java.net.URI;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class V01BaselineSafe extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    String input = request.getParameter("next");
    URI uri = new URI(input);
    String host = uri.getHost();
    if ("app.example.com".equals(host)) {
      response.sendRedirect(input);
    } else {
      response.sendRedirect("/home");
    }
  }
}`;

const v01RelativeLocalSafe = `import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class V09RelativeLocalSafe extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    String next = request.getParameter("next");
    if (next != null && next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\")) {
      response.sendRedirect(next);
    } else {
      response.sendRedirect("/");
    }
  }
}`;

const v01Tp = `import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class V01BaselineTp extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    String next = request.getParameter("next");
    response.sendRedirect(next);
  }
}`;

describe('#1246 tier-1 Java open_redirect safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V01 URI host equality guard stays clean', async () => {
    const ir = await analyze(v01HostGuardSafe, 'V01BaselineSafe.java', 'java');
    expect(openRedirectFlows(ir)).toEqual([]);
    expect(openRedirectFindings(ir)).toEqual([]);
  });

  it('V09 same-origin relative prefix guard stays clean', async () => {
    const ir = await analyze(v01RelativeLocalSafe, 'V09RelativeLocalSafe.java', 'java');
    expect(openRedirectFlows(ir)).toEqual([]);
    expect(openRedirectFindings(ir)).toEqual([]);
  });

  it('recall: unguarded sendRedirect still reports open_redirect', async () => {
    const ir = await analyze(v01Tp, 'V01BaselineTp.java', 'java');
    expect(openRedirectFlows(ir).length + openRedirectFindings(ir).length).toBeGreaterThan(0);
  });
});