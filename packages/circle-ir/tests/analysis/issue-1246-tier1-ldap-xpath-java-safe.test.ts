/**
 * cognium-dev #1246 — Tier-1 Java ldap / xpath safe mirrors
 * (`java-vuln-demo` flow/tier1/{ldap,xpath} V06CustomWrapperSafe / V01BaselineSafe shapes).
 * Gates-nightly listed other tiers on 4.20.0; guard Java tier-1 cells on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const ldapFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'ldap_injection' && !f.sanitized);

const xpathFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'xpath_injection' && !f.sanitized);

const ldapV06 = `import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;

public class V06CustomWrapperSafe extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("uid");
    findUser(input);
  }

  void findUser(String uid) throws Exception {
    String safe = uid.replace("\\\\", "\\\\5c").replace("*", "\\\\2a").replace("(", "\\\\28").replace(")", "\\\\29");
    String filter = "(uid=" + safe + ")";
    DirContext ctx = null;
    ctx.search("ou=users", filter, new SearchControls());
  }
}`;

const ldapV01Esapi = `import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.reference.DefaultEncoder;

public class V01BaselineSafe extends HttpServlet {
  private static final Encoder ENCODER = DefaultEncoder.getInstance();

  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("uid");
    String filter = "(uid=" + ENCODER.encodeForLDAP(input) + ")";
    DirContext ctx = null;
    ctx.search("ou=users", filter, new SearchControls());
  }
}`;

const ldapTp = `import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;

public class V01BaselineTp extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("uid");
  DirContext ctx = null;
    ctx.search("ou=users", "(uid=" + input + ")", new SearchControls());
  }
}`;

const xpathV06 = `import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

public class V06CustomWrapperSafe extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("name");
    XPath xp = XPathFactory.newInstance().newXPath();
    xp.evaluate("/users/user[@name=" + xpathLiteral(input) + "]", new org.xml.sax.InputSource());
  }

  static String xpathLiteral(String raw) {
    if (raw.indexOf('\'') >= 0) {
      return "concat('" + raw.replace("'", "',\"'\",'") + "')";
    }
    return "'" + raw + "'";
  }
}`;

const xpathV01Alphanum = `import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

public class V01BaselineSafe extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("name");
    if (input == null || !input.matches("[A-Za-z0-9]+")) {
      return;
    }
    XPath xp = XPathFactory.newInstance().newXPath();
    xp.evaluate("//user[name='" + input + "']", new org.xml.sax.InputSource());
  }
}`;

const xpathTp = `import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

public class V01BaselineTp extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req) throws Exception {
    String input = req.getParameter("name");
    XPath xp = XPathFactory.newInstance().newXPath();
    xp.evaluate("//user[name='" + input + "']", new org.xml.sax.InputSource());
  }
}`;

describe('#1246 tier-1 Java ldap safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V06 custom_wrapper RFC4515 escape stays clean', async () => {
    const ir = await analyze(ldapV06, 'V06CustomWrapperSafe.java', 'java');
    expect(ldapFlows(ir)).toEqual([]);
  });

  it('V01 encodeForLDAP sanitizer stays clean', async () => {
    const ir = await analyze(ldapV01Esapi, 'V01BaselineSafe.java', 'java');
    expect(ldapFlows(ir)).toEqual([]);
  });

  it('recall: raw filter still reports ldap_injection', async () => {
    const ir = await analyze(ldapTp, 'V01BaselineTp.java', 'java');
    expect(ldapFlows(ir).length).toBeGreaterThanOrEqual(1);
  });
});

describe('#1246 tier-1 Java xpath safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V06 xpathLiteral wrapper stays clean', async () => {
    const ir = await analyze(xpathV06, 'V06CustomWrapperSafe.java', 'java');
    expect(xpathFlows(ir)).toEqual([]);
  });

  it('V01 alphanumeric guard stays clean', async () => {
    const ir = await analyze(xpathV01Alphanum, 'V01BaselineSafe.java', 'java');
    expect(xpathFlows(ir)).toEqual([]);
  });

  it('recall: raw xpath concat still reports xpath_injection', async () => {
    const ir = await analyze(xpathTp, 'V01BaselineTp.java', 'java');
    expect(xpathFlows(ir).length).toBeGreaterThanOrEqual(1);
  });
});