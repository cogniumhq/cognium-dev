/**
 * Repro cognium-dev#1557 — jwt-verify-disabled misses alg none in common JS shapes.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

describe('cognium-dev#1557 jwt-verify-disabled JS import shapes', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const jwtFindings = (r: Awaited<ReturnType<typeof analyze>>) =>
    (r.findings ?? []).filter((f) => f.rule_id === 'jwt-verify-disabled');

  it('flags jsonwebtoken default import verify with algorithms: [none]', async () => {
    const code = `
import jsonwebtoken from 'jsonwebtoken';
export const a = (t: string, k: string) =>
  jsonwebtoken.verify(t, k, { algorithms: ['none'] });
`;
    const r = await analyze(code, 't.ts', 'typescript');
    expect(jwtFindings(r).length).toBeGreaterThanOrEqual(1);
  });

  it('flags jwt.verify when none is not the first algorithms entry', async () => {
    const code = `
import jwt from 'jsonwebtoken';
export const b = (t: string, k: string) =>
  jwt.verify(t, k, { algorithms: ['HS256', 'none'] });
`;
    const r = await analyze(code, 't.ts', 'typescript');
    expect(jwtFindings(r).length).toBeGreaterThanOrEqual(1);
  });

  it('does not flag HS256-only algorithms (negative)', async () => {
    const code = `
import jwt from 'jsonwebtoken';
export const ok = (t: string, k: string) =>
  jwt.verify(t, k, { algorithms: ['HS256'] });
`;
    const r = await analyze(code, 't.ts', 'typescript');
    expect(jwtFindings(r).length).toBe(0);
  });
});