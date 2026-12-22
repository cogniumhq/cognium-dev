/**
 * cognium-dev #1246 — Tier-3 Python trust_boundary safe mirror
 * (`python-vuln-demo/intake/b-tier/trust_boundary_safe.py`, PAT-TRUST-01).
 * Tier-3 writes a constant role after validating user input; gates-nightly
 * listed T3 trust_boundary py as clean→FP on 4.20.0.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const boundaryFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter(
    (f) =>
      (f.sink_type === 'trust_boundary' || f.sink_type === 'privilege_escalation') &&
      !f.sanitized,
  );

const boundaryFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter(
    (f) => f.rule_id === 'trust_boundary' || f.rule_id === 'privilege_escalation',
  );

/** PAT-TRUST-01 tier-3 safe: reject bad roles, store a fixed safe role. */
const tier3Safe = `"""Safe mirror — PAT-TRUST-01"""
from flask import Flask, session, request, abort

app = Flask(__name__)
app.secret_key = "dev"
ALLOWED = {"user", "viewer"}


@app.route("/role")
def role():
    role = request.args.get("role")
    if role not in ALLOWED:
        abort(400)
    session["role"] = "viewer"
    return "ok"
`;

const tier3Tp = `from flask import Flask, request
import flask

app = Flask(__name__)
app.secret_key = "changeme"


@app.route("/role")
def set_role():
    param = request.args.get("role", "")
    flask.session["role"] = param
    return "ok"
`;

describe('#1246 tier-3 Python trust_boundary safe mirror (b-tier)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('tier-3 constant session write after membership guard stays clean', async () => {
    const ir = await analyze(tier3Safe, 'trust_boundary_safe.py', 'python');
    expect(boundaryFlows(ir)).toEqual([]);
    expect(boundaryFindings(ir)).toEqual([]);
  });

  it('recall: tainted role still flows to session when written verbatim', async () => {
    const ir = await analyze(tier3Tp, 'trust_boundary_tp.py', 'python');
    expect(boundaryFlows(ir).length + boundaryFindings(ir).length).toBeGreaterThan(0);
  });
});