/**
 * #1709 S1 — Java secret-shaped fixture pair for coverage probe (CODE-0432 / CODE-0205).
 * No engine change expected; records that hardcoded-credential fires on the vulnerable
 * shape and stays clean on the environment-backed fixed shape.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const FIXTURES_JAVA = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-java');
const FIXTURES_PYTHON = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-python');
const fixture = (dir: string, name: string) => readFileSync(resolve(dir, name), 'utf8');

const credFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'hardcoded-credential');

describe('#1709 S1 — Java hardcoded-credential probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('Vulnerable.java: FLAG line emits hardcoded-credential (CWE-798)', async () => {
    const code = fixture(FIXTURES_JAVA, 'Vulnerable.java');
    const flagLine = code.split('\n').findIndex((l) => l.includes('// FLAG')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const r = await analyze(code, 'src/main/java/com/cognium/probe/cred/Vulnerable.java', 'java');
    const findings = credFindings(r);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings.some((f) => f.line === flagLine + 1)).toBe(true);
    for (const f of findings) {
      expect(f.cwe).toBe('CWE-798');
    }
  });

  it('Fixed.java: no hardcoded-credential finding', async () => {
    const r = await analyze(fixture(FIXTURES_JAVA, 'Fixed.java'), 'src/main/java/com/cognium/probe/cred/Fixed.java', 'java');
    expect(credFindings(r)).toEqual([]);
  });
});

describe('#1709 S2 — Python hardcoded-credential probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('vulnerable.py: FLAG line emits hardcoded-credential (CWE-798)', async () => {
    const code = fixture(FIXTURES_PYTHON, 'vulnerable.py');
    const flagLine = code.split('\n').findIndex((l) => l.includes('# FLAG')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const r = await analyze(code, 'cognium/probe/cred/vulnerable.py', 'python');
    const findings = credFindings(r);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings.some((f) => f.line === flagLine + 1)).toBe(true);
    for (const f of findings) {
      expect(f.cwe).toBe('CWE-798');
    }
  });

  it('fixed.py: no hardcoded-credential finding', async () => {
    const r = await analyze(fixture(FIXTURES_PYTHON, 'fixed.py'), 'cognium/probe/cred/fixed.py', 'python');
    expect(credFindings(r)).toEqual([]);
  });
});