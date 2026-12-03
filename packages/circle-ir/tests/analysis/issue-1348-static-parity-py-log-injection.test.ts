/**
 * cognium-dev #1348 — static-parity py `log_injection`: a module-level
 * `on_login(user)` that logs its parameter must keep the flow, as the JS
 * `onLogin(user)` export does (#1151). The #292 bare-parameter gate dropped it.
 *
 * Mirrors the sast-validation manifest path
 * `python-vuln-demo/fpcorpus/log_injection_tp.py` (not vendored here).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const logInj = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'log_injection' && !f.sanitized);

/** Byte-aligned with the static-parity py fixture (`log_injection_tp.py`). */
const staticParityPy = `"""TP (CWE-117) — log injection: untrusted input logged unneutralized."""
import logging
log = logging.getLogger("app")
def on_login(user):
    log.info("login user=%s", user) if False else log.info("login user=" + user)  # SINK (CWE-117)
`;

const withLogin = (def: string, body = '    log.info("login user=" + user)\n') =>
  `import logging\nlog = logging.getLogger("app")\n${def}\n${body}`;

describe('#1348 static-parity py log_injection (module-level channel handler)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports log_injection on the static-parity py fixture', async () => {
    const ir = await analyze(staticParityPy, 'log_injection_tp.py', 'python');
    expect(logInj(ir).length).toBeGreaterThan(0);
  });

  it('reports log_injection for a plain module-level on_login(user)', async () => {
    const ir = await analyze(withLogin('def on_login(user):'), 'app.py', 'python');
    expect(logInj(ir).length).toBeGreaterThan(0);
  });

  it('keeps the flow when __all__ lists the handler', async () => {
    const ir = await analyze(`__all__ = ["on_login"]\n${withLogin('def on_login(user):')}`, 'app.py', 'python');
    expect(logInj(ir).length).toBeGreaterThan(0);
  });

  it('stays gated when __all__ does not list the handler', async () => {
    const ir = await analyze(`__all__ = ["other"]\n${withLogin('def on_login(user):')}`, 'app.py', 'python');
    expect(logInj(ir)).toHaveLength(0);
  });

  it('stays gated for a private _on_login(user)', async () => {
    const ir = await analyze(withLogin('def _on_login(user):'), 'app.py', 'python');
    expect(logInj(ir)).toHaveLength(0);
  });

  it('stays gated for a function name outside the channel-handler set', async () => {
    const ir = await analyze(withLogin('def record(user):'), 'app.py', 'python');
    expect(logInj(ir)).toHaveLength(0);
  });

  it('stays gated for on_login without a request-shaped parameter', async () => {
    const ir = await analyze(withLogin('def on_login(name):', '    log.info("login user=" + name)\n'), 'app.py', 'python');
    expect(logInj(ir)).toHaveLength(0);
  });

  it('stays gated for an on_login method inside a class', async () => {
    const code = `import logging
log = logging.getLogger("app")
class Audit:
    def on_login(self, user):
        log.info("login user=" + user)
`;
    const ir = await analyze(code, 'app.py', 'python');
    expect(logInj(ir)).toHaveLength(0);
  });

  // The exemption is log_injection on on_* names only; the #292 gate still
  // drops other bare-parameter flows, including from common helper names.
  const paramFlows = (ir: Awaited<ReturnType<typeof analyze>>, sinkType: string) =>
    (ir.taint.flows ?? []).filter((f) => f.sink_type === sinkType && f.source_type === 'interprocedural_param');

  const getUserSql = `import sqlite3
conn = sqlite3.connect("app.db")
cursor = conn.cursor()
def get_user(id):
    cursor.execute("SELECT * FROM users WHERE id = " + id)
`;

  const handleCmd = `import os
def handle(request):
    os.system("echo " + request)
`;

  const onLoginSql = `import sqlite3
conn = sqlite3.connect("app.db")
cursor = conn.cursor()
def on_login(user):
    cursor.execute("SELECT * FROM users WHERE name = " + user)
`;

  it('keeps get_user(id) -> cursor.execute gated (no sql_injection from the parameter)', async () => {
    const control = await analyze(getUserSql, 'app.py', 'python', { speculativeParamSources: true });
    expect(paramFlows(control, 'sql_injection').length).toBeGreaterThan(0);
    const ir = await analyze(getUserSql, 'app.py', 'python');
    expect(paramFlows(ir, 'sql_injection')).toHaveLength(0);
  });

  it('keeps handle(request) -> os.system gated (no command_injection from the parameter)', async () => {
    const control = await analyze(handleCmd, 'app.py', 'python', { speculativeParamSources: true });
    expect(paramFlows(control, 'command_injection').length).toBeGreaterThan(0);
    const ir = await analyze(handleCmd, 'app.py', 'python');
    expect(paramFlows(ir, 'command_injection')).toHaveLength(0);
  });

  it('keeps get_user(id) / handle(request) log flows gated (not on_* names)', async () => {
    const getUser = await analyze(withLogin('def get_user(id):', '    log.info("user=" + id)\n'), 'app.py', 'python');
    expect(logInj(getUser)).toHaveLength(0);
    const handle = await analyze(withLogin('def handle(request):', '    log.info("req=" + request)\n'), 'app.py', 'python');
    expect(logInj(handle)).toHaveLength(0);
  });

  it('keeps on_login(user) -> cursor.execute gated (only log_injection is kept)', async () => {
    const control = await analyze(onLoginSql, 'app.py', 'python', { speculativeParamSources: true });
    expect(paramFlows(control, 'sql_injection').length).toBeGreaterThan(0);
    const ir = await analyze(onLoginSql, 'app.py', 'python');
    expect(paramFlows(ir, 'sql_injection')).toHaveLength(0);
  });
});
