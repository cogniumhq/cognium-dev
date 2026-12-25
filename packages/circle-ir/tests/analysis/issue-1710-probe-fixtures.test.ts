/**
 * #1710 — Python insecure-cookie probe fixtures (CWE-614 vs CWE-1004 split).
 *   S2: explicit `secure=False` / `httponly=False` each emit only their own rule_id.
 *   S3: `set_cookie(...)` with both flags left out (Flask and Django default them to
 *       False) emits both rule_ids; the same calls with both flags True are clean.
 * No engine change expected.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/insecure-cookie-python');
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');

const secureFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'insecure-cookie');

const httponlyFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'insecure-cookie-httponly');

describe('#1710 S2 — Python insecure-cookie probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('vulnerable.py: secure=False emits insecure-cookie (CWE-614) only on FLAG secure-miss', async () => {
    const code = fixture('vulnerable.py');
    const flagLine =
      code.split('\n').findIndex((l) => l.includes('FLAG secure-miss')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const callLine = flagLine + 1;
    const r = await analyze(code, 'app/handlers/session.py', 'python');
    const secure = secureFindings(r).filter((f) => f.line === callLine);
    const httponly = httponlyFindings(r).filter((f) => f.line === callLine);
    expect(secure).toHaveLength(1);
    expect(secure[0].cwe).toBe('CWE-614');
    expect(httponly).toHaveLength(0);
  });

  it('vulnerable.py: httponly=False emits insecure-cookie-httponly (CWE-1004) only on FLAG httponly-miss', async () => {
    const code = fixture('vulnerable.py');
    const flagLine =
      code.split('\n').findIndex((l) => l.includes('FLAG httponly-miss')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const callLine = flagLine + 1;
    const r = await analyze(code, 'app/handlers/session.py', 'python');
    const secure = secureFindings(r).filter((f) => f.line === callLine);
    const httponly = httponlyFindings(r).filter((f) => f.line === callLine);
    expect(httponly).toHaveLength(1);
    expect(httponly[0].cwe).toBe('CWE-1004');
    expect(secure).toHaveLength(0);
  });

  it('fixed.py: no insecure-cookie findings', async () => {
    const r = await analyze(fixture('fixed.py'), 'app/handlers/session_fixed.py', 'python');
    expect(secureFindings(r)).toEqual([]);
    expect(httponlyFindings(r)).toEqual([]);
  });
});

describe('#1710 S3 — Python set_cookie with secure/httponly omitted', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  for (const tag of ['flask-defaults', 'django-defaults']) {
    it(`vulnerable_defaults.py: FLAG ${tag} emits both CWE-614 and CWE-1004`, async () => {
      const code = fixture('vulnerable_defaults.py');
      const flagLine = code.split('\n').findIndex((l) => l.includes(`FLAG ${tag}`)) + 1;
      expect(flagLine).toBeGreaterThan(0);
      const callLine = flagLine + 1;
      const r = await analyze(code, 'app/views/login.py', 'python');
      const secure = secureFindings(r).filter((f) => f.line === callLine);
      const httponly = httponlyFindings(r).filter((f) => f.line === callLine);
      expect(secure).toHaveLength(1);
      expect(secure[0].cwe).toBe('CWE-614');
      expect(httponly).toHaveLength(1);
      expect(httponly[0].cwe).toBe('CWE-1004');
    });
  }

  it('vulnerable_defaults.py: findings only on the two FLAG calls', async () => {
    const code = fixture('vulnerable_defaults.py');
    const lines = code.split('\n');
    const callLines = lines.flatMap((l, i) => (l.includes('# FLAG') ? [i + 2] : []));
    expect(callLines).toHaveLength(2);
    const r = await analyze(code, 'app/views/login.py', 'python');
    const all = [...secureFindings(r), ...httponlyFindings(r)];
    expect(all).toHaveLength(4);
    for (const f of all) expect(callLines).toContain(f.line);
  });

  it('fixed_defaults.py: both flags True, no insecure-cookie findings', async () => {
    const r = await analyze(fixture('fixed_defaults.py'), 'app/views/login_fixed.py', 'python');
    expect(secureFindings(r)).toEqual([]);
    expect(httponlyFindings(r)).toEqual([]);
  });
});
