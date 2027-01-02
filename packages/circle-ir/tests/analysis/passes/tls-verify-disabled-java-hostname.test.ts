import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

/**
 * #2163: the Java hostname-verifier shapes of tls-verify-disabled (CWE-297),
 * off by default behind `AnalyzerOptions.javaHostnameVerifierAll`. Before them,
 * `main`'s pass read only `setHostnameVerifier` with an untyped `(h, s) -> true`
 * or an allow-all constant.
 */

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'tls-verify-disabled';
const FILE = 'src/main/java/app/HttpClient.java';
const ON = { javaHostnameVerifierAll: true };
const java = (body: string, field = ''): string => [
  'package app;',
  'import javax.net.ssl.*;',
  'public class HttpClient {',
  field,
  '  void setup(HttpsURLConnection conn) {',
  body,
  '  }',
  '}',
  '',
].join('\n');

const found = async (code: string, file = FILE, extra: Record<string, unknown> = ON) =>
  ((await analyze(code, file, 'java', extra)).findings ?? []).filter((f) => f.rule_id === RULE);

describe('tls-verify-disabled, Java hostname verifiers (CWE-297, opt-in, #2163)', () => {
  it('is off by default: the default scan reports none of the new shapes', async () => {
    const code = java('    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);');
    expect(await found(code, FILE, {})).toHaveLength(0);
    expect(await found(code, FILE, { ...ON, disabledPasses: [RULE] })).toHaveLength(0);
  });

  it.each([
    '    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);',
    '    HttpsURLConnection.setDefaultHostnameVerifier((String h, SSLSession s) -> { return true; });',
    '    javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(NoopHostnameVerifier.INSTANCE);',
    '    conn.setHostnameVerifier((String host, SSLSession session) -> true);',
    '    conn.setHostnameVerifier((h, s) -> { return true; });',
    [
      '    HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {',
      '      @Override',
      '      public boolean verify(String hostname, SSLSession session) { return true; }',
      '    });',
    ].join('\n'),
  ])('reports %s', async (body) => {
    const f = await found(java(body));
    expect(f).toHaveLength(1);
    expect(f[0]!.cwe).toBe('CWE-297');
    expect(f[0]!.line).toBe(6);
  });

  it('reports a named verifier, local or field', async () => {
    const local = java([
      '    HostnameVerifier allHostsValid = new HostnameVerifier() {',
      '      public boolean verify(String hostname, SSLSession session) {',
      '        return true;',
      '      }',
      '    };',
      '    HttpsURLConnection.setDefaultHostnameVerifier(allHostsValid);',
    ].join('\n'));
    const f = await found(local);
    expect(f.map((x) => x.line)).toEqual([11]);
    expect(f[0]!.evidence).toMatchObject({ api: 'setDefaultHostnameVerifier' });
    const field = java('    conn.setHostnameVerifier(TRUST_ALL);', '  private static final HostnameVerifier TRUST_ALL = (h, s) -> true;');
    expect((await found(field)).map((x) => x.cwe)).toEqual(['CWE-297']);
  });

  it.each([
    '    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> h.equals("api.example.com"));',
    '    HttpsURLConnection.setDefaultHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());',
    [
      '    HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {',
      '      public boolean verify(String hostname, SSLSession session) { return hostname.endsWith(".example.com"); }',
      '    });',
    ].join('\n'),
    '    conn.setHostnameVerifier(strictVerifier);',
  ])('is quiet for a verifier that checks the host: %s', async (body) => {
    const code = java(body, '  private HostnameVerifier strictVerifier = new DefaultHostnameVerifier();');
    expect(await found(code)).toHaveLength(0);
  });

  it('is quiet in test files', async () => {
    const code = java('    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);');
    expect(await found(code, 'src/test/java/app/HttpClientTest.java')).toHaveLength(0);
  });

  it('leaves the default setHostnameVerifier finding as it is (CWE-295), once', async () => {
    const code = java('    conn.setHostnameVerifier((h, s) -> true);');
    const off = await found(code, FILE, {});
    const on = await found(code);
    expect(off.map((x) => x.cwe)).toEqual(['CWE-295']);
    expect(on).toEqual(off);
  });
});
