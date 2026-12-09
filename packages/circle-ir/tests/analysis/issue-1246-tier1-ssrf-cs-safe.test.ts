/**
 * cognium-dev #1246 — Tier-1 C# ssrf safe mirrors (tier1/ssrf shapes in
 * `coggiyadmin/csharp-vuln-demo`). Gates-nightly listed this cell as clean→FP
 * on older builds; guard on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const ssrfFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'ssrf' && !f.sanitized);

const ssrfFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.type === 'ssrf');

const ssrfV06 = `using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
public class V06CustomWrapperSafe {
  static readonly HashSet<string> AllowedHosts = new HashSet<string> {
    "api.internal.example.com", "cdn.internal.example.com"
  };
  public async Task Run(string input) {
    await FetchSafe(input);
  }
  static async Task FetchSafe(string rawUrl) {
    var uri = new Uri(rawUrl, UriKind.RelativeOrAbsolute);
    if (!uri.IsAbsoluteUri) uri = new Uri(new Uri("https://api.internal.example.com/"), rawUrl);
    var host = uri.Host;
    if (!AllowedHosts.Contains(host)) throw new InvalidOperationException("host");
    using var client = new HttpClient();
    await client.GetAsync(uri);
  }
}`;

const ssrfV01 = `using System;
using System.Net.Http;
using System.Threading.Tasks;
public class V01BaselineSafe {
  public async Task Run(string url) {
    if (new Uri(url).Host == "api.internal.example.com")
      using (var client = new HttpClient()) { await client.GetAsync(url); }
  }
}`;

const ssrfTp = `using System.Net.Http;
using System.Threading.Tasks;
public class V01BaselineTp {
  public async Task Run(string url) {
    using var client = new HttpClient();
    await client.GetAsync(url);
  }
}`;

describe('#1246 tier-1 C# ssrf safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V06 custom_wrapper host allow-list stays clean', async () => {
    const ir = await analyze(ssrfV06, 'V06CustomWrapperSafe.cs', 'csharp');
    expect(ssrfFlows(ir)).toEqual([]);
    expect(ssrfFindings(ir)).toEqual([]);
  });

  it('V01 Uri.Host allow-list guard stays clean', async () => {
    const ir = await analyze(ssrfV01, 'V01BaselineSafe.cs', 'csharp');
    expect(ssrfFlows(ir)).toEqual([]);
    expect(ssrfFindings(ir)).toEqual([]);
  });

  it('recall: raw GetAsync still reports ssrf', async () => {
    const ir = await analyze(ssrfTp, 'V01BaselineTp.cs', 'csharp');
    expect(ssrfFlows(ir).length + ssrfFindings(ir).length).toBeGreaterThan(0);
  });
});