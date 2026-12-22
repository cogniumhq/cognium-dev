/**
 * cognium-dev #1246 — Tier-2 JavaScript insecure_cookie safe mirrors
 * (`javascript-vuln-demo` config/insecure_cookie v01–v04 safe shapes from
 * sast-validation config-pattern-regression). Gates-nightly listed these as
 * clean→FP on 4.20.0; guard on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const insecureCookieFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.rule_id === 'insecure-cookie');

const wrap = (body: string) => `function setSid(res, sid) {
  ${body}
}
module.exports = { setSid };
`;

const v01NoFlagsSafe = wrap(
  "res.cookie('SESSIONID', sid, { secure: true, httpOnly: true, sameSite: 'lax' })",
);
const v02MissingSecureSafe = wrap(
  "res.cookie('SESSIONID', sid, { secure: true, httpOnly: true, sameSite: 'lax' })",
);
const v03MissingHttpOnlySafe = wrap(
  "res.cookie('SESSIONID', sid, { secure: true, httpOnly: true, sameSite: 'lax' })",
);
const v04MissingSameSiteSafe = wrap(
  "res.cookie('SESSIONID', sid, { secure: true, httpOnly: true, sameSite: 'lax' })",
);
const v01NoFlagsTp = wrap("res.cookie('SESSIONID', sid, { maxAge: 86400000 })");

describe('#1246 tier-2 JavaScript insecure_cookie safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('v01 no_flags safe: full Secure + HttpOnly + SameSite stays clean', async () => {
    const ir = await analyze(v01NoFlagsSafe, 'v01_no_flags_safe.js', 'javascript');
    expect(insecureCookieFindings(ir)).toEqual([]);
  });

  it('v02 missing_secure safe stays clean', async () => {
    const ir = await analyze(v02MissingSecureSafe, 'v02_missing_secure_safe.js', 'javascript');
    expect(insecureCookieFindings(ir)).toEqual([]);
  });

  it('v03 missing_httponly safe stays clean', async () => {
    const ir = await analyze(v03MissingHttpOnlySafe, 'v03_missing_httponly_safe.js', 'javascript');
    expect(insecureCookieFindings(ir)).toEqual([]);
  });

  it('v04 missing_samesite safe stays clean', async () => {
    const ir = await analyze(v04MissingSameSiteSafe, 'v04_missing_samesite_safe.js', 'javascript');
    expect(insecureCookieFindings(ir)).toEqual([]);
  });

  it('recall: options without Secure/HttpOnly still reports insecure-cookie', async () => {
    const ir = await analyze(v01NoFlagsTp, 'v01_no_flags_tp.js', 'javascript');
    expect(insecureCookieFindings(ir).length).toBeGreaterThan(0);
  });
});