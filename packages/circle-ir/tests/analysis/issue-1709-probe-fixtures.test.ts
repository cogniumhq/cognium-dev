/**
 * #1709 — coverage probe fixtures. No engine change expected.
 *   S1-S3: secret-shaped pairs (Java, Python, Go, Rust): hardcoded-credential fires on
 *          the literal and stays clean on the environment-backed fixed shape.
 *   S4:    Express sibling-route pair: missing-auth-middleware fires on the one
 *          mutating route that lacks the auth middleware its siblings use.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const FIXTURES_JAVA = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-java');
const FIXTURES_PYTHON = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-python');
const FIXTURES_GO = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-go');
const FIXTURES_RUST = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/hardcoded-credential-rust');
const FIXTURES_EXPRESS = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/missing-auth-middleware-express');
const fixture = (dir: string, name: string) => readFileSync(resolve(dir, name), 'utf8');

const credFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'hardcoded-credential');

const authFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'missing-auth-middleware');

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

describe('#1709 S3 — Go hardcoded-credential probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('vulnerable.go: FLAG line emits hardcoded-credential (CWE-798)', async () => {
    const code = fixture(FIXTURES_GO, 'vulnerable.go');
    const flagLine = code.split('\n').findIndex((l) => l.includes('// FLAG')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const r = await analyze(code, 'internal/cred/vulnerable.go', 'go');
    const findings = credFindings(r);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings.some((f) => f.line === flagLine + 1)).toBe(true);
    for (const f of findings) {
      expect(f.cwe).toBe('CWE-798');
    }
  });

  it('fixed.go: no hardcoded-credential finding', async () => {
    const r = await analyze(fixture(FIXTURES_GO, 'fixed.go'), 'internal/cred/fixed.go', 'go');
    expect(credFindings(r)).toEqual([]);
  });
});

describe('#1709 S3 — Rust hardcoded-credential probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('vulnerable.rs: FLAG line emits hardcoded-credential (CWE-798)', async () => {
    const code = fixture(FIXTURES_RUST, 'vulnerable.rs');
    const flagLine = code.split('\n').findIndex((l) => l.includes('// FLAG')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const r = await analyze(code, 'src/cred/vulnerable.rs', 'rust');
    const findings = credFindings(r);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings.some((f) => f.line === flagLine + 1)).toBe(true);
    for (const f of findings) {
      expect(f.cwe).toBe('CWE-798');
    }
  });

  it('fixed.rs: no hardcoded-credential finding', async () => {
    const r = await analyze(fixture(FIXTURES_RUST, 'fixed.rs'), 'src/cred/fixed.rs', 'rust');
    expect(credFindings(r)).toEqual([]);
  });
});

describe('#1709 S4 — Express missing-auth-middleware probe fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('vulnerable.js: only the FLAG route emits missing-auth-middleware (CWE-862)', async () => {
    const code = fixture(FIXTURES_EXPRESS, 'vulnerable.js');
    const flagLine = code.split('\n').findIndex((l) => l.includes('// FLAG')) + 1;
    expect(flagLine).toBeGreaterThan(0);
    const r = await analyze(code, 'src/routes/notes.js', 'javascript');
    const findings = authFindings(r);
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(flagLine + 1);
    expect(findings[0].cwe).toBe('CWE-862');
  });

  it('fixed.js: no missing-auth-middleware finding', async () => {
    const r = await analyze(fixture(FIXTURES_EXPRESS, 'fixed.js'), 'src/routes/notes_fixed.js', 'javascript');
    expect(authFindings(r)).toEqual([]);
  });
});
