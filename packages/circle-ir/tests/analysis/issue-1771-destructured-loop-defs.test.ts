/**
 * cognium-dev#1771: names bound by an object or array pattern in a JS/TS
 * `for…of` / `for…in` header had no definition in the data-flow graph. When
 * an in-place update called a sanitizer, the walk back from it kept only the
 * names used outside the sanitizer call; a destructured name had no
 * definition, so the walk never reached the request value, and a raw value
 * beside an escaped one was missed.
 *
 * Each pattern name now has a definition on the loop line, linked to the
 * value the loop iterates.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

const route = (body: string, sink = 'res.send(h);'): string => `const express = require('express');
const escapeHtml = require('escape-html');
const app = express();
app.get('/x', (req, res) => {
  let h = '';
${body}
  ${sink}
});
`;

const xss = async (code: string, lang: 'javascript' | 'typescript' = 'javascript') =>
  ((await analyze(code, lang === 'javascript' ? 'r.js' : 'r.ts', lang)).taint.flows ?? []).filter((f) => f.sink_type === 'xss');

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1771: a raw destructured loop value beside an escaped one', () => {
  const REPORT: Array<[string, string, ('javascript' | 'typescript')?]> = [
    ['an array pattern (the issue)', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;'],
    ['an object pattern', '  for (const { name, bio } of req.body.items) h += escapeHtml(name) + bio;'],
    ['a renamed property', '  for (const { name: n, bio: b } of req.body.items) h += escapeHtml(n) + b;'],
    ['a nested pattern', '  for (const { user: { name, bio } } of req.body.items) h += escapeHtml(name) + bio;'],
    ['a default value', "  for (const { name, bio = '' } of req.body.items) h += escapeHtml(name) + bio;"],
    ['a renamed property with a default', "  for (const { bio: b = '' } of req.body.items) h += escapeHtml('k') + b;"],
    ['a nested pattern with a default', "  for (const { user: { bio: b = '' } = {} } of req.body.items) h += escapeHtml('k') + b;"],
    ['an array element pattern with a default', "  for (const [{ bio } = {}] of req.body.rows) h += escapeHtml('k') + bio;"],
    ['a rest element', '  for (const [k, ...rest] of req.body.rows) h += escapeHtml(k) + rest;'],
    ['a let pattern', '  for (let [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;'],
    ['a braced body', '  for (const [k, v] of Object.entries(req.query)) {\n    h += escapeHtml(k) + v;\n  }'],
    ['TypeScript', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + v;', 'typescript'],
  ];
  for (const [label, body, lang] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await xss(route(body), lang)).length).toBeGreaterThan(0);
    });
  }

  it('reports a push into a list', async () => {
    const body = "  const parts = [];\n  for (const [k, v] of Object.entries(req.query)) parts.push(escapeHtml(k) + v);";
    expect((await xss(route(body, "res.send(parts.join(''));"))).length).toBeGreaterThan(0);
  });

  const CLEAN: Array<[string, string]> = [
    ['both array-pattern values escaped', '  for (const [k, v] of Object.entries(req.query)) h += escapeHtml(k) + escapeHtml(v);'],
    ['both object-pattern values escaped', '  for (const { name, bio } of req.body.items) h += escapeHtml(name) + escapeHtml(bio);'],
    ['a renamed property with a default, escaped', "  for (const { bio: b = '' } of req.body.items) h += escapeHtml('k') + escapeHtml(b);"],
    ['a pattern over a literal list', "  for (const [k, v] of [['a', 'b']]) h += k + v;"],
  ];
  for (const [label, body] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await xss(route(body))).toEqual([]);
    });
  }
});

describe('#1771: the data-flow graph of a destructured loop variable', () => {
  it('defines each pattern name on the loop line, linked to the iterated value', async () => {
    const ir = await analyze(route('  for (const [k, { v }] of Object.entries(req.query)) h += v;'), 'r.js', 'javascript');
    const loopDefs = ir.dfg.defs.filter((d) => d.line === 6 && (d.variable === 'k' || d.variable === 'v'));
    expect(loopDefs.map((d) => d.variable).sort()).toEqual(['k', 'v']);
    const req = ir.dfg.uses.find((u) => u.line === 6 && u.variable === 'req');
    expect(req?.def_id).not.toBeNull();
    const chains = ir.dfg.chains ?? [];
    for (const d of loopDefs) expect(chains.some((c) => c.from_def === req!.def_id && c.to_def === d.id)).toBe(true);
    const v = ir.dfg.uses.find((u) => u.line === 6 && u.variable === 'v');
    expect(v?.def_id).toBe(loopDefs.find((d) => d.variable === 'v')!.id);
  });
});

describe('#1771: a destructured loop value passed to another file', () => {
  const lib = "const db = require('./db');\nexports.run = (sql) => db.query(sql);\nexports.other = (x) => 'n' + x;\n";
  const app = (body: string) => `const { run, other } = require('./lib');
const express = require('express');
const app = express();
app.get('/x', (req, res) => {
${body}
  res.end();
});
`;
  const paths = async (body: string) => {
    const r = await analyzeProject([
      { code: app(body), filePath: 'app.js', language: 'javascript' },
      { code: lib, filePath: 'lib.js', language: 'javascript' },
    ]);
    return (r.taint_paths ?? []).filter((p) => p.sink?.type === 'sql_injection' && p.sink?.file === 'lib.js');
  };
  // Each pattern name has a definition now; the cross-file walk follows all of
  // them from an inline source in the loop header, not only the first.
  it('still reports the second pattern name passed on the loop line', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) run('SELECT ' + v);")).toHaveLength(1);
  });
  it('still reports a local built from the second pattern name', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) { const s = 'SELECT ' + v; run(s); }")).toHaveLength(1);
  });
  it('still reports a local built from a local built from a pattern name', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) { const s = 'SELECT ' + v; const t = s.trim(); run(t); }")).toHaveLength(1);
  });
  // Only the names the header binds are followed, not every local on its line.
  it('does not report a local of the loop body that no pattern name reaches', async () => {
    expect(await paths("  for (const [k, v] of Object.entries(req.query)) { const n = ledger.next(); run('SELECT ' + n); }")).toEqual([]);
  });
  // A call into another file beside the name does not hide the name.
  for (const [label, value] of [
    ['before a cross-file call', "'SELECT ' + v + other('x')"],
    ['after a cross-file call', "other('x') + 'SELECT ' + v"],
    ['inside a cross-file call with text added', "other(v) + ''"],
    ['between two cross-file calls', "other('x') + v + other('y')"],
    ['passed through a cross-file call', "other(v)"],
    ['passed through an awaited cross-file call', "await other(v)"],
  ]) {
    it(`still reports a body local that holds the pattern name ${label}`, async () => {
      expect(await paths(`  for (const [k, v] of Object.entries(req.query)) { const n = ${value}; run(n); }`)).toHaveLength(1);
    });
  }
});


describe('#1771: a loop binding is gone after a const / let loop', () => {
  const handler = (body: string) => `const { run } = require('./lib');
const express = require('express');
const app = express();
app.post('/x', async (req, res) => {
${body}
});
`;
  const lib = "const db = require('./db');\nexports.run = (sql) => db.query(sql);\n";
  const paths = async (body: string) => {
    const r = await analyzeProject([
      { code: handler(body), filePath: 'app.js', language: 'javascript' },
      { code: lib, filePath: 'lib.js', language: 'javascript' },
    ]);
    return (r.taint_paths ?? []).filter((p) => p.sink?.type === 'sql_injection' && p.sink?.file === 'lib.js');
  };
  const file = async (body: string) => analyze(handler(body), 'app.js', 'javascript');
  const sqlFlows = async (body: string) =>
    ((await file(body)).taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection');
  const rows = async (body: string, rule: string) =>
    ((await file(body)).findings ?? []).filter((f) => f.rule_id === rule).map((f) => `${f.line}:${f.message.split("'")[1] ?? ''}`);

  // A request value read after a loop that shadows its name.
  const OUTER_AFTER: Array<[string, string]> = [
    ['an object pattern', "  const id = req.query.id;\n  for (const { id, amount } of ledger.rows()) { total(id, amount); }\n  run('SELECT ' + id);"],
    ['an array pattern', "  const v = req.query.v;\n  for (const [k, v] of Object.entries({ a: 1 })) { console.log(k, v); }\n  run('SELECT ' + v);"],
    ['a plain loop variable', "  const v = req.query.v;\n  for (const v of Object.values({ a: 1 })) { console.log(v); }\n  run('SELECT ' + v);"],
    ['a let loop on one line', "  const v = req.query.v; for (let v of [1]) { console.log(v); } run('SELECT ' + v);"],
    ['a braceless body', "  const v = req.query.v;\n  for (const v of [1]) console.log(v);\n  run('SELECT ' + v);"],
  ];
  for (const [label, body] of OUTER_AFTER) {
    it(`keeps the cross-file path of the outer value after ${label}`, async () => {
      expect(await paths(body)).toHaveLength(1);
    });
  }

  it('does not report the loop value after the loop for a clean outer value', async () => {
    const body = "  const name = 'report';\n  for (const { name } of req.body.items) { console.log(name); }\n  db.query('SELECT * FROM ' + name);";
    expect(await sqlFlows(body)).toEqual([]);
  });

  it('reads the outer value in the loop header', async () => {
    const ir = await file("  const v = req.query.v;\n  for (const [k, v] of Object.entries(JSON.parse(v))) { console.log(k, v); }");
    const outer = ir.dfg.defs.find((d) => d.line === 5 && d.variable === 'v');
    const headerRead = ir.dfg.uses.find((u) => u.line === 6 && u.variable === 'v' && (u.column ?? 0) > 40);
    expect(headerRead?.def_id).toBe(outer!.id);
  });

  it('does not call the outer value unused when it is read after the loop', async () => {
    expect(await rows("  const v = req.query.v;\n  for (const [k, v] of Object.entries({ a: 1 })) { console.log(k, v); }\n  res.json({ v });", 'unused-variable')).not.toContain('5:v');
    expect(await rows("  const v = req.query.v;\n  for (const v of Object.values({ a: 1 })) { console.log(v); }\n  res.json({ v });", 'unused-variable')).not.toContain('5:v');
  });
});

describe('#1771: a var or bare loop target stays visible after the loop', () => {
  const route = (body: string) => `const express = require('express');
const db = require('./db');
const app = express();
app.post('/x', async (req, res) => {
${body}
});
`;
  const sqlFlows = async (body: string) =>
    ((await analyze(route(body), 'r.js', 'javascript')).taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection');
  const findings = async (body: string, rule: string) =>
    ((await analyze(route(body), 'r.js', 'javascript')).findings ?? []).filter((f) => f.rule_id === rule).map((f) => f.line);

  const REPORT: Array<[string, string]> = [
    ['a bare object pattern', "  let name = 'x';\n  for ({ name } of req.body.items) { }\n  db.query('SELECT ' + name);"],
    ['a bare array pattern', "  let k, v;\n  for ([k, v] of Object.entries(req.query)) { }\n  db.query('SELECT ' + v);"],
    ['a var loop', "  for (var key in req.query) { }\n  db.query('SELECT ' + key);"],
    ['a bare identifier', "  let v = 'x';\n  for (v of Object.values(req.query)) { }\n  db.query('SELECT ' + v);"],
  ];
  for (const [label, body] of REPORT) {
    it(`reports the value of ${label} read after the loop`, async () => {
      expect((await sqlFlows(body)).length).toBeGreaterThan(0);
    });
  }

  const lib = "const db = require('./db');\nexports.run = (sql) => db.query(sql);\n";
  const paths = async (body: string) => {
    const r = await analyzeProject([
      { code: `const { run } = require('./lib');\n${route(body)}`, filePath: 'app.js', language: 'javascript' },
      { code: lib, filePath: 'lib.js', language: 'javascript' },
    ]);
    return (r.taint_paths ?? []).filter((p) => p.sink?.type === 'sql_injection' && p.sink?.file === 'lib.js');
  };
  const PROJECT: Array<[string, string]> = [
    ['a bare identifier declared without a value', "  let v;\n  for (v of Object.values(req.query)) { }\n  run('SELECT ' + v);"],
    ['a bare identifier with a clean value', "  let v = 'x';\n  for (v of Object.values(req.query)) { }\n  run('SELECT ' + v);"],
    ['a var loop over a var with a clean value', "  var v = 'x';\n  for (var v of Object.values(req.query)) { }\n  run('SELECT ' + v);"],
    ['a bare identifier, the value passed beside a sink', "  let v = 'x';\n  for (v of Object.values(req.query)) { }\n  db.query('SELECT ' + v); run('SELECT ' + v);"],
  ];
  for (const [label, body] of PROJECT) {
    it(`keeps the cross-file path of ${label} read after the loop`, async () => {
      expect(await paths(body)).toHaveLength(1);
    });
  }
  it('has no cross-file path when the value read after the loop is the clean one', async () => {
    expect(await paths("  let v = 'x';\n  for (const v of Object.values(req.query)) { }\n  run('SELECT ' + v);")).toEqual([]);
  });

  it('keeps the earlier value beside the loop value: the loop may not run', async () => {
    expect(await findings("  let name = 'x';\n  for ({ name } of req.body.items) { }\n  db.query('SELECT ' + name);", 'unused-variable')).not.toContain(5);
  });
});

describe('#1771: a loop binding does not capture a call in the loop body', () => {
  const route = (body: string) => `const express = require('express');
const db = require('./db');
const app = express();
app.post('/x', async (req, res) => {
${body}
});
`;
  const missingAwait = async (body: string) =>
    ((await analyze(route(body), 'r.js', 'javascript')).findings ?? []).filter((f) => f.rule_id === 'missing-await').map((f) => f.line);

  it('reports a missing await in a one-line destructured loop', async () => {
    expect(await missingAwait("  for (const [k, v] of Object.entries(req.query)) { db.query('SELECT ' + v); }")).toEqual([5]);
  });
  it('reports a missing await in a one-line plain loop', async () => {
    expect(await missingAwait("  for (const v of Object.values(req.query)) { db.query('SELECT ' + v); }")).toEqual([5]);
  });
  it('does not report a call whose result is stored on the loop line', async () => {
    expect(await missingAwait("  for (const v of [1]) { const r = db.query('SELECT ' + v); r.then(() => 1); }")).toEqual([]);
  });
  it('does not report a call the loop header iterates', async () => {
    expect(await missingAwait("  for (const row of db.query('SELECT 1')) { console.log(row); }")).toEqual([]);
  });
});
