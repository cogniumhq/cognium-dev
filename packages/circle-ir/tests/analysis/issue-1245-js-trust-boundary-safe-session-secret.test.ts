/**
 * cognium-dev #1245 — flow-quartet `trust_boundary` / js safe mirror.
 *
 * A handler that checks a query value against an allowlist before writing it
 * into the session is clean for CWE-501: no taint flow is reported. When the
 * same file passes a string literal as the `express-session` secret, the only
 * security finding is CWE-798 `hardcoded-credential` on that line, which is a
 * real finding, not a trust-boundary false positive. Reading the secret from
 * the environment leaves the file with no taint flow and no credential finding.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

type IR = Awaited<ReturnType<typeof analyze>>;

const securityRules = (ir: IR): string[] =>
  [...new Set((ir.findings ?? []).filter((f) => f.category === 'security').map((f) => f.rule_id))]
    .filter((r) => !r.startsWith('missing-'))
    .sort();

const unsanitizedFlows = (ir: IR) => (ir.taint.flows ?? []).filter((f) => !f.sanitized);

const handler = (secretExpr: string) => `const express = require('express');
const session = require('express-session');

const THEMES = new Set(['light', 'dark']);
const app = express();
app.use(session({ secret: ${secretExpr}, resave: false, saveUninitialized: false }));

app.post('/prefs/theme', (req, res) => {
  const theme = req.query.theme;
  if (!THEMES.has(theme)) {
    res.status(400).end();
    return;
  }
  req.session.theme = theme;
  res.end('saved');
});

module.exports = app;
`;

describe('#1245 js trust_boundary safe mirror with an express-session secret', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('allowlisted session write reports no taint flow', async () => {
    const ir = await analyze(handler('process.env.SESSION_SECRET'), 'prefs.js', 'javascript');
    expect(unsanitizedFlows(ir)).toHaveLength(0);
    expect(securityRules(ir)).toEqual([]);
  });

  it('a literal session secret is reported only as hardcoded-credential on its own line', async () => {
    const ir = await analyze(handler("'local-only'"), 'prefs.js', 'javascript');
    expect(unsanitizedFlows(ir)).toHaveLength(0);
    expect(securityRules(ir)).toEqual(['hardcoded-credential']);
    const cred = (ir.findings ?? []).filter((f) => f.rule_id === 'hardcoded-credential');
    expect(cred.map((f) => f.line)).toEqual([6]);
  });
});
