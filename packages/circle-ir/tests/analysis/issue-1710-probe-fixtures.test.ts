/**
 * #1710 S2 — Python insecure-cookie probe fixtures (CWE-614 vs CWE-1004 split).
 * No engine change expected; records separate rule_ids on the vulnerable shapes.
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