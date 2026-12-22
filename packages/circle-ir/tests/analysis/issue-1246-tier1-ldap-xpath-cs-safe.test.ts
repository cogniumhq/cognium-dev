/**
 * cognium-dev #1246 — Tier-1 C# ldap / xpath safe mirrors from
 * `coggiyadmin/csharp-vuln-demo` (`flow/tier1/{ldap,xpath}/V06CustomWrapperSafe.cs`,
 * `V01BaselineSafe.cs`). Gates-nightly listed these cells as clean→FP on older builds;
 * guard on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const ldapFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'ldap_injection' && !f.sanitized);

const xpathFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'xpath_injection' && !f.sanitized);

const ldapFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.type === 'ldap_injection');

const xpathFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.type === 'xpath_injection');

const ldapV06 = `using System.DirectoryServices;
public class V06CustomWrapperSafe {
  public void Run(string input) {
    FindUser(input);
  }
  void FindUser(string uid) {
    var safe = uid.Replace("\\\\", "\\\\5c").Replace("*", "\\\\2a").Replace("(", "\\\\28").Replace(")", "\\\\29");
    var searcher = new DirectorySearcher(new DirectoryEntry("LDAP://corp"));
    searcher.Filter = "(uid=" + safe + ")";
    searcher.FindOne();
  }
}`;

const ldapV01 = `using System.DirectoryServices;
public class V01BaselineSafe {
  public void Run(string input) {
    var filter = "(uid=" + input.Replace("(", "").Replace(")", "") + ")";
    var s = new DirectorySearcher(filter);
  }
}`;

const xpathV06 = `using System.Xml.XPath;
using System.Xml;
public class V06CustomWrapperSafe {
  public void Run(string input) {
    var nav = new XPathDocument("data.xml").CreateNavigator();
    nav.Select("/users/user[@name=" + XpathLiteral(input) + "]");
  }
  static string XpathLiteral(string raw) {
    return raw.Contains("'") ? "concat('" + raw.Replace("'", "',\\"'\\",'"') + "')" : "'" + raw + "'";
  }
}`;

const xpathV01 = `using System.Xml;
public class V01BaselineSafe {
  public void Run(XmlDocument doc, string input) {
    if (input.All(char.IsLetterOrDigit)) doc.SelectSingleNode("//user[name='" + input + "']");
  }
}`;

const ldapTp = `using System.DirectoryServices;
public class V01BaselineTp {
  public void Run(string input) {
    var s = new DirectorySearcher("(uid=" + input + ")");
    s.FindOne();
  }
}`;

describe('#1246 tier-1 C# ldap safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V06 custom_wrapper RFC4515 escape stays clean', async () => {
    const ir = await analyze(ldapV06, 'V06CustomWrapperSafe.cs', 'csharp');
    expect(ldapFlows(ir)).toEqual([]);
    expect(ldapFindings(ir)).toEqual([]);
  });

  it('V01 partial paren strip stays clean', async () => {
    const ir = await analyze(ldapV01, 'V01BaselineSafe.cs', 'csharp');
    expect(ldapFlows(ir)).toEqual([]);
    expect(ldapFindings(ir)).toEqual([]);
  });

  it('recall: raw filter still reports ldap_injection', async () => {
    const ir = await analyze(ldapTp, 'V01BaselineTp.cs', 'csharp');
    expect(ldapFlows(ir).length + ldapFindings(ir).length).toBeGreaterThan(0);
  });
});

describe('#1246 tier-1 C# xpath safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V06 XpathLiteral wrapper stays clean', async () => {
    const ir = await analyze(xpathV06, 'V06CustomWrapperSafe.cs', 'csharp');
    expect(xpathFlows(ir)).toEqual([]);
    expect(xpathFindings(ir)).toEqual([]);
  });

  it('V01 letter/digit guard stays clean', async () => {
    const ir = await analyze(xpathV01, 'V01BaselineSafe.cs', 'csharp');
    expect(xpathFlows(ir)).toEqual([]);
    expect(xpathFindings(ir)).toEqual([]);
  });
});