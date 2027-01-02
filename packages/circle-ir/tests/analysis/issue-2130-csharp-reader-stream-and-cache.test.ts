/**
 * cognium-dev#2130: two C# sinks that were taken for what they are not.
 *
 * `new StreamReader(stream)` opens no path, also when the stream is in a local,
 * a parameter or a field; and a reader is not the source of the path it was
 * opened with. `GetStringAsync(key)` of a cache makes no request, also when the
 * cache is a property, or one of a base class in another file.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const controller = (body: string, members = '', base = 'Controller'): string => `using System.IO;
using Microsoft.AspNetCore.Mvc;
public class C : ${base} {
    ${members}
    public async Task<string> Get([FromQuery] string key, HttpClient http) {
        ${body}
    }
}`;

async function flowsOf(type: string, code: string): Promise<string[]> {
  const r = await analyze(code, 'C.cs', 'csharp');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === type).map((f) => f.source_type);
}

describe('C#: a reader on an open stream is no path (#2130)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const streams: Array<[string, string, string?]> = [
    ['var of GetStreamAsync', `var s = await http.GetStreamAsync("https://example.com/a.json");\n return new StreamReader(s).ReadToEnd();`],
    [
      'var of GetStreamAsync with ConfigureAwait, over two lines',
      `var s = await http.GetStreamAsync(\n "https://example.com/" + key).ConfigureAwait(false);\n return new StreamReader(s).ReadToEnd();`,
    ],
    ['Stream local, with an encoding', `Stream s = Request.Body;\n return new StreamReader(s, Encoding.UTF8).ReadToEnd();`],
    ['using over a request body', `using (var sr = Request.Body) {\n using var r = new StreamReader(sr);\n return r.ReadToEnd();\n }`],
    ['using on one line', `using (var sr = Request.Body) { return new StreamReader(sr).ReadToEnd(); }`],
    ['request body itself', `return new StreamReader(Request.Body).ReadToEnd();`],
    ['var of GetResponseStream', `var s = resp.GetResponseStream();\n using (var r = new StreamReader(s)) { return r.ReadToEnd(); }`],
    ['var of a new MemoryStream', `var s = new MemoryStream(bytes);\n return new StreamReader(s).ReadToEnd();`],
    ['var of File.OpenRead on a fixed path', `var s = File.OpenRead("/a");\n return new StreamReader(s).ReadToEnd();`],
    ['field', `return new StreamReader(_body).ReadToEnd();`, 'private Stream _body;'],
    ['field through this', `return new StreamReader(this._body).ReadToEnd();`, 'private readonly NetworkStream _body;'],
  ];
  it.each(streams)('is quiet: %s', async (_name, body, members) => {
    expect(await flowsOf('path_traversal', controller(body, members))).toEqual([]);
  });

  it('reads the type of a field declared below its use', async () => {
    const code = `using System.IO;
public class C {
    public string Get([FromQuery] string key) {
        return new StreamReader(_body).ReadToEnd();
    }
    private Stream _body;
}`;
    expect(await flowsOf('path_traversal', code)).toEqual([]);
  });

  // One flow each: the value that reaches the path, and not the reader's own read.
  const paths: Array<[string, string]> = [
    ['concatenation', `return new StreamReader("/data/" + key).ReadToEnd();`],
    ['local', `var p = "/data/" + key;\n return new StreamReader(p).ReadToEnd();`],
    ['parameter', `return new StreamReader(key).ReadToEnd();`],
    ['string local whose name says stream', `string stream = "/data/" + key;\n return new StreamReader(stream).ReadToEnd();`],
    ['var that only mentions a stream', `var p = Path.Combine(dir.OpenRead().Name, key);\n return new StreamReader(p).ReadToEnd();`],
  ];
  it.each(paths)('is reported once: %s', async (_name, body) => {
    expect(await flowsOf('path_traversal', controller(body))).toEqual(['http_param']);
  });

  it('reports the path of the stream at the call that opens it', async () => {
    const r = await analyze(
      controller(`var s = File.OpenRead("/data/" + key);\n return new StreamReader(s).ReadToEnd();`),
      'C.cs',
      'csharp',
    );
    const sinks = r.taint.sinks.filter((s) => s.type === 'path_traversal').map((s) => s.method);
    expect(sinks).toEqual(['OpenRead']);
    expect((r.taint.flows ?? []).some((f) => f.sink_type === 'path_traversal')).toBe(true);
  });

  it('keeps a value read inside the argument', async () => {
    const code = `using System;
using System.IO;
public class C {
    public string Get() {
        return new StreamReader(Console.ReadLine()).ReadToEnd();
    }
}`;
    expect(await flowsOf('path_traversal', code)).toEqual(['io_input']);
  });
});

describe('C#: a cache makes no request (#2130)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const caches: Array<[string, string, string?, string?]> = [
    ['field', `return await _cache.GetStringAsync(key);`, 'private readonly IDistributedCache _cache;'],
    ['property', `return await DistributedCache.GetStringAsync(key);`, 'protected IDistributedCache DistributedCache { get; }'],
    ['property of a base class in another file', `return await DistributedCache.GetStringAsync(key);`, '', 'BaseRegisterController'],
    ['the same through this', `return await this.DistributedCache.GetStringAsync(key);`, '', 'BaseRegisterController'],
    ['field of a base class', `return await _cache.GetStringAsync(key);`, '', 'BaseRegisterController'],
  ];
  it.each(caches)('is quiet: %s', async (_name, body, members, base) => {
    expect(await flowsOf('ssrf', controller(body, members, base))).toEqual([]);
  });

  const clients: Array<[string, string, string?, string?]> = [
    ['HttpClient field', `return await _http.GetStringAsync(key);`, 'private readonly HttpClient _http;'],
    ['HttpClient property', `return await Http.GetStringAsync(key);`, 'protected HttpClient Http { get; }'],
    ['HttpClient field named as a cache', `return await _cache.GetStringAsync(key);`, 'private readonly HttpClient _cache;'],
    ['a client of a base class', `return await Client.GetStringAsync(key);`, '', 'BaseController'],
    ['a name with http and cache', `return await HttpCache.GetStringAsync(key);`, '', 'BaseController'],
  ];
  it.each(clients)('is reported: %s', async (_name, body, members, base) => {
    expect(await flowsOf('ssrf', controller(body, members, base))).toContain('http_param');
  });
});
