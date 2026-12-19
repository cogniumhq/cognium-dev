/**
 * Coverage growth for cleartext-credential-transport (CWE-523, category:
 * security).
 *
 * The committed suite locks the Python requests / httpx shapes and the
 * localhost allowlist. The JS/TS (`fetch`, `axios.*`, `http.request`),
 * urllib (`urlopen`), Go (`http.Post`, `http.NewRequest`) and the
 * non-URL / non-credential refusal branches had no pass-level tests, so
 * their exact boundaries (https is clean, localhost is exempt, a host that
 * merely starts with "localhost" is not, missing URL is not a finding)
 * were uncovered.
 */
import { describe, it, expect } from 'vitest';
import { CleartextCredentialTransportPass } from '../../../src/analysis/passes/cleartext-credential-transport-pass.js';
import { makeIR, makeCtx, call } from './_pass-fixtures.js';

const run = (calls: ReturnType<typeof call>[], language: string) => {
  const ir = makeIR({
    meta: { circle_ir: '3.0', file: 'app', language, loc: 40, hash: '' },
    calls: calls as never,
  });
  const ctx = makeCtx(ir, '', language);
  new CleartextCredentialTransportPass().run(ctx);
  return ctx;
};

describe('CleartextCredentialTransportPass — JavaScript transports', () => {
  it('flags fetch("http://…", { password })', () => {
    const ctx = run(
      [call('', 'fetch', [['"http://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].cwe).toBe('CWE-523');
    expect(ctx.findings[0].evidence?.api).toBe('fetch');
  });

  it('does not flag fetch over https', () => {
    const ctx = run(
      [call('', 'fetch', [['"https://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag fetch over http without a credential', () => {
    const ctx = run(
      [call('', 'fetch', [['"http://api.example.com/items"'], ['payload', 'payload']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('flags axios.post("http://…", password)', () => {
    const ctx = run(
      [call('axios', 'post', [['"http://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('axios.post');
  });

  it('flags axios.put over http in TypeScript', () => {
    const ctx = run(
      [call('axios', 'put', [['"http://api.example.com/u"'], ['api_key', 'api_key']])],
      'typescript',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('flags node http.request("http://…", password)', () => {
    const ctx = run(
      [call('http', 'request', [['"http://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('http.request');
  });

  it('does not flag node http.request when the URL is https', () => {
    const ctx = run(
      [call('http', 'request', [['"https://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag http.request to localhost', () => {
    const ctx = run(
      [call('http', 'request', [['"http://localhost:8080/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag a method that is not a request sink', () => {
    // `http.get(...)` is not one of the recognised transport shapes.
    const ctx = run(
      [call('http', 'get', [['"http://api.example.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });
});

describe('CleartextCredentialTransportPass — urllib and Go', () => {
  it('flags urllib.request.urlopen("http://…", data=password)', () => {
    const ctx = run(
      [call('urllib.request', 'urlopen', [['"http://api.example.com/"'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('urllib.request.urlopen');
  });

  it('does not flag urlopen over https', () => {
    const ctx = run(
      [call('urllib.request', 'urlopen', [['"https://api.example.com/"'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('flags requests.request("post", "http://…", password)', () => {
    // The generic `requests.request(method, url, …)` form reads the URL at
    // position 1 rather than position 0.
    const ctx = run(
      [call('requests', 'request', [['"post"'], ['"http://api.example.com/login"'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('flags http.Post("http://…", body=password) in Go', () => {
    const ctx = run(
      [call('http', 'Post', [['"http://api.example.com/login"'], ['"ct"'], ['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('http.Post');
  });

  it('flags http.NewRequest("POST", "http://…", password) in Go', () => {
    const ctx = run(
      [call('http', 'NewRequest', [['"POST"'], ['"http://api.example.com/login"'], ['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('http.NewRequest');
  });

  it('does not flag http.Post over https in Go', () => {
    const ctx = run(
      [call('http', 'Post', [['"https://api.example.com/login"'], ['"ct"'], ['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag http.Post without a credential body', () => {
    const ctx = run(
      [call('http', 'Post', [['"http://api.example.com/items"'], ['"ct"'], ['payload', 'payload']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(0);
  });
});

describe('CleartextCredentialTransportPass — URL-boundary refusals', () => {
  it('does not flag a bare credential post with no URL argument', () => {
    const ctx = run(
      [call('requests', 'post', [['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag an empty URL', () => {
    const ctx = run(
      [call('requests', 'post', [['""'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('still flags a host that merely starts with the word localhost', () => {
    // `localhost.evil.com` is a real remote host; the anchored allowlist
    // exempts only loopback itself.
    const ctx = run(
      [call('axios', 'post', [['"http://localhost.evil.com/login"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('reports one finding per offending call', () => {
    const ctx = run(
      [
        call('requests', 'post', [['"http://a.example.com/l"'], ['password', 'password']], 3),
        call('requests', 'post', [['"http://b.example.com/l"'], ['secret', 'secret']], 7),
      ],
      'python',
    );
    expect(ctx.findings).toHaveLength(2);
    expect(ctx.findings.map((f) => f.line)).toEqual([3, 7]);
  });
});
