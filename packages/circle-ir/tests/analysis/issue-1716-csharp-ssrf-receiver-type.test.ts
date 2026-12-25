/**
 * cognium-dev#1716 — the C# HTTP-verb SSRF sinks (`GetAsync`, `DeleteAsync`,
 * `GetStringAsync`, `PatchAsync`, ...) are registered without a `class`, so
 * the same method names on a distributed cache, an Identity manager or a
 * repository were reported as SSRF.
 *
 * When the receiver's declared type is known and is not an HTTP client type,
 * the sink is dropped. An unresolved receiver keeps the sink, so `var`
 * locals, factory-created clients and the Flurl / RestSharp shapes from #275
 * are unchanged.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const controller = (field: string, body: string, usings = '') => `${usings}using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/items")]
public class ItemsController : ControllerBase {
  private readonly ${field};
  [HttpGet]
  public async Task<IActionResult> Get([FromQuery] string id) {
${body}
    return Ok();
  }
}`;

const ssrf = async (code: string) => {
  const r = await analyze(code, 'ItemsController.cs', 'csharp');
  return {
    sinks: (r.taint?.sinks ?? []).filter((s) => s.type === 'ssrf').length,
    flows: (r.taint?.flows ?? []).filter((f) => f.sink_type === 'ssrf').length,
  };
};

describe('cognium-dev#1716 — non-HTTP receivers of HTTP-verb names are not SSRF', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('IDistributedCache.GetStringAsync(id) is not SSRF', async () => {
    const r = await ssrf(controller(
      'IDistributedCache _distributedCache',
      '    var s = await _distributedCache.GetStringAsync(id);',
      'using Microsoft.Extensions.Caching.Distributed; ',
    ));
    expect(r.flows).toBe(0);
    expect(r.sinks).toBe(0);
  });

  it('UserManager<User>.DeleteAsync(u) is not SSRF', async () => {
    const r = await ssrf(controller(
      'UserManager<User> _userManager',
      '    var u = await _userManager.FindByIdAsync(id);\n    var res = await _userManager.DeleteAsync(u);',
      'using Microsoft.AspNetCore.Identity; ',
    ));
    expect(r.flows).toBe(0);
    expect(r.sinks).toBe(0);
  });

  it('ISongRepository.DeleteAsync(id) is not SSRF', async () => {
    const r = await ssrf(controller(
      'ISongRepository _songRepository',
      '    await _songRepository.DeleteAsync(id);',
    ));
    expect(r.flows).toBe(0);
    expect(r.sinks).toBe(0);
  });

  it('other verbs on a typed repository are not SSRF either', async () => {
    for (const call of ['GetAsync(id)', 'PatchAsync(id)', 'PostAsync(id)', 'SendAsync(id)']) {
      const r = await ssrf(controller(
        'IOrderRepository _orders',
        `    var x = await _orders.${call};`,
      ));
      expect(r.flows, call).toBe(0);
    }
  });
});

describe('cognium-dev#1716 — HTTP client receivers keep the SSRF sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('HttpClient field .GetStringAsync(id) is SSRF', async () => {
    const r = await ssrf(controller(
      'HttpClient _http',
      '    var t = await _http.GetStringAsync(id);',
      'using System.Net.Http; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });

  it('HttpClient field .DeleteAsync(id) is SSRF', async () => {
    const r = await ssrf(controller(
      'HttpClient _http',
      '    var t = await _http.DeleteAsync(id);',
      'using System.Net.Http; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });

  it('Flurl, RestSharp, WebClient and Http-named wrapper types keep the sink', async () => {
    for (const [field, call] of [
      ['IFlurlClient _flurl', '_flurl.GetAsync(id)'],
      ['IRestClient _rest', '_rest.GetAsync(id)'],
      ['WebClient _web', '_web.DownloadString(id)'],
      ['Url _url', '_url.GetAsync(id)'],
      ['IHttpClientWrapper _wrapped', '_wrapped.GetStringAsync(id)'],
    ] as const) {
      const r = await ssrf(controller(field, `    var x = await ${call};`));
      expect(r.flows, field).toBeGreaterThan(0);
    }
  });

  it('an unresolved receiver keeps the sink', async () => {
    const r = await ssrf(controller(
      'IHttpClientFactory _factory',
      '    var t = await _factory.CreateClient("x").GetStringAsync(id);',
      'using System.Net.Http; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });

  it('an untyped var local does not take a same-named type from another method', async () => {
    // `SmtpClient client` in Notify() must not type the factory-made `client`
    // in Get(); the local stays unresolved and keeps the sink.
    const code = `using System.Net.Http; using System.Net.Mail; using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ItemsController : ControllerBase {
  private readonly IHttpClientFactory _f;
  public void Notify() {
    SmtpClient client = new SmtpClient("smtp.example");
    client.Send("a@example", "b@example", "s", "b");
  }
  [HttpGet]
  public async Task<IActionResult> Get([FromQuery] string id) {
    var client = _f.CreateClient("x");
    var t = await client.GetStringAsync(id);
    return Ok();
  }
}`;
    const r = await analyze(code, 'ItemsController.cs', 'csharp');
    const call = r.calls.find((c) => c.method_name === 'GetStringAsync');
    expect(call?.receiver_type ?? null).toBeNull();
    expect((r.taint?.flows ?? []).some((f) => f.sink_type === 'ssrf')).toBe(true);
  });

  it('a var local is not typed from a `new` nested inside its initializer', async () => {
    const code = controller(
      'IHttpClientFactory _f',
      '    var client = _f.CreateClient(new ClientOptions());\n    var t = await client.GetStringAsync(id);',
      'using System.Net.Http; ',
    );
    const r = await analyze(code, 'ItemsController.cs', 'csharp');
    const call = r.calls.find((c) => c.method_name === 'GetStringAsync');
    expect(call?.receiver_type ?? null).toBeNull();
    expect((r.taint?.flows ?? []).some((f) => f.sink_type === 'ssrf')).toBe(true);
  });

  it('a local HttpClient created with var keeps the sink', async () => {
    const r = await ssrf(controller(
      'ILogger _log',
      '    var c = new HttpClient();\n    var t = await c.GetStringAsync(id);',
      'using System.Net.Http; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });

  it('Flurl fluent form on a string receiver keeps the sink (#275)', async () => {
    const r = await ssrf(controller(
      'ILogger _log',
      '    var t = await id.GetStringAsync();',
      'using Flurl.Http; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });

  it('RestSharp `new RestClient(id)` keeps the sink (#275)', async () => {
    const r = await ssrf(controller(
      'ILogger _log',
      '    var client = new RestClient(id);',
      'using RestSharp; ',
    ));
    expect(r.flows).toBeGreaterThan(0);
  });
});
