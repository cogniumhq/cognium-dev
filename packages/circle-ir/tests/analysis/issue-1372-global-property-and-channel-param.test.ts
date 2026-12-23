/**
 * cognium-dev #1372 — taint-coverage rows that went FN:
 *
 *  - prp12 (global_var propagation): a request value stored on the Node.js
 *    global object (`global.x = v` / `globalThis.x = v`) and read back in the
 *    same function reaches the sink.
 *  - ch09 (SOAP channel): an exported channel handler whose message parameter
 *    is named for its transport (`soapArg`) keeps its parameter-sourced flow.
 */
import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const sinkTypes = async (code: string, file: string) => {
  const r = await analyze(code, file, 'javascript');
  return (r.taint.flows ?? []).map(f => f.sink_type);
};

describe('#1372 prp12: taint through a global object property', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('global.x written and read back on one line reaches execSync', async () => {
    const code = `function list(req, res) {
  const dir = req.query.dir;
  global.lastDir = dir; const target = global.lastDir;
  require('child_process').execSync('ls ' + target);
}
module.exports = { list };
`;
    expect(await sinkTypes(code, 'global_one_line.js')).toContain('command_injection');
  });

  it('globalThis.x written and read on separate lines reaches a SQL sink', async () => {
    const code = `function find(req, res, conn) {
  const name = req.body.name;
  globalThis.pending = name;
  const n = globalThis.pending;
  conn.query("SELECT id FROM people WHERE name = '" + n + "'");
}
module.exports = { find };
`;
    expect(await sinkTypes(code, 'global_this_lines.js')).toContain('sql_injection');
  });

  it('a global property read directly in the sink argument reaches the sink', async () => {
    const code = `function list(req, res) {
  global.lastDir = req.query.dir;
  require('child_process').execSync('ls ' + global.lastDir);
}
module.exports = { list };
`;
    expect(await sinkTypes(code, 'global_direct.js')).toContain('command_injection');
  });

  it('negative: a global property overwritten with a literal does not carry the value', async () => {
    const code = `function list(req, res) {
  const dir = req.query.dir;
  global.lastDir = dir;
  global.lastDir = '/tmp';
  const target = global.lastDir;
  require('child_process').execSync('ls ' + target);
}
module.exports = { list };
`;
    expect(await sinkTypes(code, 'global_overwritten.js')).not.toContain('command_injection');
  });

  it('negative: a different global property is not tainted', async () => {
    const code = `function list(req, res) {
  global.lastDir = req.query.dir;
  const target = global.homeDir;
  require('child_process').execSync('ls ' + target);
}
module.exports = { list };
`;
    expect(await sinkTypes(code, 'global_other_prop.js')).not.toContain('command_injection');
  });
});

describe('#1372 ch09: transport-named message parameter on an exported channel handler', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('exported getUser(conn, soapArg) concatenated into SQL keeps the flow', async () => {
    const code = `function getUser(conn, soapArg) {
  const key = soapArg;
  return conn.query("SELECT * FROM accounts WHERE key='" + key + "'");
}
module.exports = { getUser };
`;
    expect(await sinkTypes(code, 'soap_service.js')).toContain('sql_injection');
  });

  it('negative: the same handler with a parameterized query stays clean', async () => {
    const code = `function getUser(conn, soapArg) {
  return conn.query('SELECT * FROM accounts WHERE key=?', [soapArg]);
}
module.exports = { getUser };
`;
    expect(await sinkTypes(code, 'soap_service_safe.js')).not.toContain('sql_injection');
  });

  it('negative: a plain helper parameter name stays behind the parameter gate', async () => {
    const code = `function getUser(conn, value) {
  return conn.query("SELECT * FROM accounts WHERE key='" + value + "'");
}
module.exports = { getUser };
`;
    expect(await sinkTypes(code, 'helper_param.js')).not.toContain('sql_injection');
  });
});
