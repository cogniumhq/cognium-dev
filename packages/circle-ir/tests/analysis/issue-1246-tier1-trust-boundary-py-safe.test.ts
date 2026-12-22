/**
 * cognium-dev #1246 — Tier-1 Python trust_boundary safe mirrors (Flask session
 * writes gated by a membership allow-list; tier1/trust_boundary shapes in
 * `python-vuln-demo` / PAT-TRUST-01). Gates-nightly listed this cell as
 * clean→FP on older builds; guard on current main.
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

const tier1V01Safe = `from flask import Flask, session, request, abort

app = Flask(__name__)
app.secret_key = "changeme"
ALLOWED = {"user", "viewer", "admin"}


@app.route("/role")
def set_role():
    role = request.args.get("role")
    if role not in ALLOWED:
        abort(400)
    session["role"] = role
    return "ok"
`;

const tier1V06Safe = `from flask import Flask, session, request

app = Flask(__name__)
app.secret_key = "changeme"
ALLOWED = frozenset({"user", "viewer"})


def write_role(role: str) -> None:
    if role not in ALLOWED:
        raise ValueError("bad role")
    session["role"] = role


@app.route("/role")
def set_role():
    write_role(request.args.get("role", ""))
    return "ok"
`;

const tier1Tp = `from flask import Flask, request
import flask

app = Flask(__name__)
app.secret_key = "changeme"


@app.route("/role")
def set_role():
    param = request.args.get("role", "")
    flask.session["role"] = param
    return "ok"
`;

describe('#1246 tier-1 Python trust_boundary safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('V01 membership guard before session write stays clean', async () => {
    const ir = await analyze(tier1V01Safe, 'v01_baseline_safe.py', 'python');
    expect(boundaryFlows(ir)).toEqual([]);
    expect(boundaryFindings(ir)).toEqual([]);
  });

  it('V06 custom_wrapper allow-list stays clean', async () => {
    const ir = await analyze(tier1V06Safe, 'v06_custom_wrapper_safe.py', 'python');
    expect(boundaryFlows(ir)).toEqual([]);
    expect(boundaryFindings(ir)).toEqual([]);
  });

  it('recall: unguarded session write still reports trust_boundary', async () => {
    const ir = await analyze(tier1Tp, 'v01_baseline_tp.py', 'python');
    expect(boundaryFlows(ir).length + boundaryFindings(ir).length).toBeGreaterThan(0);
  });
});