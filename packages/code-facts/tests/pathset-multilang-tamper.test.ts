import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { runPathSetDiff, runRemedyClass, type RunResult } from '../src/index.js';

/**
 * L2 hermetic E2E for the two sides of `path-set-diff` the Java suites left
 * thin (design: docs/test-design/pathset-multilang-tamper.md):
 *
 *  - the wrapper is multi-language (`java` | `javascript` | `typescript` |
 *    `python` in `../src/tree.ts`), and `analysePin` wires circle-ir's
 *    `ids@0.1` stable ids only where `stableIdsSupport` says so. Every
 *    pre-existing code-facts suite is Java-only trees, so the JS/TS/Python
 *    `readTree` extensions, the id-keyed anchors and Python's complete-pin
 *    reporting were never pinned at this boundary.
 *  - a `pathSet` handed to `runRemedyClass` is caller-controlled JSON.
 *    The #1804 fix refuses a result computed from *other files* by digest,
 *    and the entries have to equal what the pair gives:
 *    dropping, duplicating or rewriting an entry while keeping its digest
 *    must also refuse — never audit 0 (or 2) sinks (cognium-dev#2008).
 */

let tmp: string;

const write = (root: string, files: Record<string, string>): string => {
  for (const [p, code] of Object.entries(files)) {
    const full = join(root, p);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, code);
  }
  return root;
};
const tree = (name: string, files: Record<string, string>): string => write(join(tmp, name), files);

const entriesOf = (r: RunResult) => r.anchors.filter(a => a.anchor !== 'site');
const siteOf = (r: RunResult) => r.anchors.find(a => a.anchor === 'site')!;
const entryObs = (r: RunResult) =>
  entriesOf(r).map(a => a.observation as { key: string; change: string; state: { before: string; after: string } });
const sinkSite = (r: RunResult) => siteOf(r).observation as { sinks: number; byMatch: Record<string, number> };

/* ---- JavaScript / TypeScript (ids@0.1 keys) ---- */

const JS_FILE = 'src/run.js';
const JS_BASE = `const { exec } = require('child_process');
function run(req, res) {
  const cmd = req.query.cmd;
  exec('ls ' + cmd);
  res.send('ok');
}
`;
const JS_FIXED = `const { exec } = require('child_process');
function run(req, res) {
  const cmd = req.query.cmd;
  res.send('ok');
}
`;
const JS_SECOND = `function other(req, res) {
  const x = req.query.x;
  exec('ls ' + x);
}
`;

const TS_FILE = 'src/run.ts';
const TS_BASE = `import { exec } from "child_process";
function run(req: any, res: any) {
  const cmd = req.query.cmd;
  exec('ls ' + cmd);
}
`;

/* ---- Python ---- */

const PY_FILE = 'app.py';
const PY_BASE = `from flask import request
import os
@app.route("/x")
def x():
    u = request.args.get("u")
    os.system("echo " + u)
`;
const PY_FIXED = `from flask import request
import shlex
@app.route("/x")
def x():
    u = request.args.get("u")
    os_system = shlex.quote(u)
    return os_system
`;

/* ---- Java (tamper fixture, same shape as code-facts.test.ts) ---- */

const SQL = 'src/main/java/demo/Dao.java';
const sql = (body: string): string => `package demo;
import java.sql.*;
import javax.servlet.http.*;
public class Dao {
  public int find(HttpServletRequest req, Connection c) throws SQLException {
    String id = req.getParameter("id");
${body}
  }
}`;
const SQL_BASE = sql(`    ResultSet rs = c.createStatement().executeQuery("SELECT n FROM t WHERE id = '" + id + "'");
    return rs.next() ? 1 : 0;`);
const SQL_FIX = sql(`    PreparedStatement p = c.prepareStatement("SELECT n FROM t WHERE id = ?");
    p.setString(1, id);
    ResultSet rs = p.executeQuery();
    return rs.next() ? 1 : 0;`);

const TABLE = `format: safe-construct-table@0.1
check-set: example/java
cwe: 89
cwe-list-version: '4.20'
language: java
version: 1.0.0
settles: signal
sources:
  doc:
    kind: vendor-docs
    publisher: Example
    title: Example API notes
    url: https://example.org/api
    fetched: '2026-10-29'
    quote: Example.
sinks:
  - id: stmt
    call: { type: java.sql.Statement, methods: [execute, executeQuery], arg: 0 }
constructs:
  - id: S89-1
    class: safe
    remedy-class: bind-parameters
    applies-to: [stmt]
    match:
      all:
        - { name: p, call: { type: java.sql.Connection, methods: [prepareStatement], arg: 0 }, arg-is: untainted }
        - { name: b, call: { type: java.sql.PreparedStatement, methods: ["set*"], arg: 1 }, arg-is: tainted, role: binder }
        - { order: [p, b] }
    level: SHOULD
    basis: cited
    sources: [doc]
`;

let javaPair: { before: string; after: string };

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'code-facts-pathset-multilang-'));
  javaPair = {
    before: tree('java-before', { [SQL]: SQL_BASE }),
    after: tree('java-after', { [SQL]: SQL_FIX }),
  };
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe('TA-pathset-multilang-tamper-1: JavaScript ids@0.1 keys survive wrapper line shifts', () => {
  it('keeps the same key as unchanged across a line shift, closes on removal, adds the new handler path', async () => {
    const shifted = { before: tree('js-before', { [JS_FILE]: JS_BASE }), after: tree('js-shifted', { [JS_FILE]: `\n\n// moved down\n${JS_BASE}` }) };
    const a = await runPathSetDiff(shifted, {}, { cwe: 78, language: 'javascript' });
    const ea = entryObs(a);
    expect(ea).toHaveLength(1);
    expect(ea[0]).toMatchObject({ change: 'unchanged', state: { before: 'present', after: 'present' } });
    // The key is the ids@0.1 declaration key, not a line-derived one: the
    // before-side sink moved from line 4 to line 7 yet the key is stable.
    const before = (entriesOf(a)[0].observation as { before: { sink: { line: number; decl: { scheme: string } } } }).before;
    const after = (entriesOf(a)[0].observation as { after: { sink: { line: number } } }).after;
    expect(before.sink.decl.scheme).toBe('ids@0.1');
    expect(after.sink.line).toBeGreaterThan(before.sink.line);
    expect(siteOf(a).observation).toMatchObject({
      cwe: 'CWE-78',
      counts: { unchanged: 1, removed: 0, added: 0 },
    });

    const removed = await runPathSetDiff(
      { before: shifted.before, after: tree('js-removed', { [JS_FILE]: JS_FIXED }) },
      {},
      { cwe: 78, language: 'javascript' },
    );
    expect(entryObs(removed)).toHaveLength(1);
    // Same key as the shifted run: removal is that path closing, not a new key.
    expect(entriesOf(removed)[0].anchor).toBe(entriesOf(a)[0].anchor);
    expect(entryObs(removed)[0]).toMatchObject({ change: 'removed', state: { before: 'present', after: 'absent' } });

    const widened = await runPathSetDiff(
      { before: shifted.before, after: tree('js-widened', { [JS_FILE]: JS_BASE + JS_SECOND }) },
      {},
      { cwe: 78, language: 'javascript' },
    );
    const changes = entryObs(widened).map(e => e.change).sort();
    expect(changes).toEqual(['added', 'unchanged']);
    expect(siteOf(widened).observation).toMatchObject({ counts: { unchanged: 1, added: 1 } });
  });
});

describe('TA-pathset-multilang-tamper-2: TypeScript trees diff through the wrapper', () => {
  it('reports the TS exec path unchanged across a shift, with complete pins', async () => {
    const pair = {
      before: tree('ts-before', { [TS_FILE]: TS_BASE }),
      after: tree('ts-after', { [TS_FILE]: `\n\n${TS_BASE}` }),
    };
    const r = await runPathSetDiff(pair, {}, { cwe: 78, language: 'typescript' });
    expect(r).toMatchObject({ schemaVersion: '0.1', capability: 'path-set-diff' });
    const entries = entryObs(r);
    expect(entries.length).toBeGreaterThan(0);
    expect(entries.every(e => e.change === 'unchanged' && e.state.before === 'present' && e.state.after === 'present')).toBe(true);
    const obs = siteOf(r).observation as {
      counts: Record<string, number>;
      pins: Record<string, { complete: boolean; pathCount: number }>;
    };
    expect(obs.counts.unchanged).toBe(entries.length);
    expect(obs.counts.removed + obs.counts.added).toBe(0);
    expect(obs.pins.before.complete).toBe(true);
    expect(obs.pins.after.complete).toBe(true);
    expect(obs.pins.before.pathCount).toBe(entries.length);
  });
});

describe('TA-pathset-multilang-tamper-3: Python trees diff through the wrapper, never silently empty', () => {
  it('finds the Flask os.system path, closes it on the fix, and keeps pins complete', async () => {
    const pair = {
      before: tree('py-before', { [PY_FILE]: PY_BASE }),
      after: tree('py-after', { [PY_FILE]: PY_FIXED }),
    };
    const r = await runPathSetDiff(pair, {}, { cwe: 78, language: 'python' });
    const entries = entryObs(r);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({ change: 'removed', state: { before: 'present', after: 'absent' } });
    const before = (entriesOf(r)[0].observation as { before: { sink: { type: string; line: number } } }).before;
    expect(before.sink.type).toBe('command_injection');
    const obs = siteOf(r).observation as {
      counts: Record<string, number>;
      pins: Record<string, { complete: boolean; pathCount: number; flags: string[] }>;
    };
    expect(obs.counts).toMatchObject({ removed: 1, unchanged: 0, added: 0 });
    expect(obs.pins.before).toMatchObject({ pathCount: 1, complete: true, flags: [] });
    expect(obs.pins.after).toMatchObject({ pathCount: 0, complete: true, flags: [] });
    // Rerun is byte-identical: a Python answer must be pinnable by digest.
    const again = await runPathSetDiff(pair, {}, { cwe: 78, language: 'python' });
    expect(JSON.stringify(again)).toBe(JSON.stringify(r));
  });
});

describe('TA-pathset-multilang-tamper-4: a pathSet with a dropped or rewritten entry is refused (cognium-dev#2008)', () => {
  it('refuses a pathSet whose only path entry was dropped, instead of reporting sinks:0', async () => {
    const ps = await runPathSetDiff(javaPair, {}, { cwe: 89, language: 'java' });
    expect(entriesOf(ps)).toHaveLength(1);
    const dropped = { ...ps, anchors: ps.anchors.filter(a => a.anchor === 'site') };
    await expect(runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: dropped }))
      .rejects.toThrow(/pathSet.*(different|stale|mismatch|does not match)/i);
    const flipped = JSON.parse(JSON.stringify(ps)) as RunResult;
    (flipped.anchors.find(a => a.anchor !== 'site')!.observation as { change: string }).change = 'unchanged';
    await expect(runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: flipped }))
      .rejects.toThrow(/pathSet.*(different|stale|mismatch|does not match)/i);
  });
});

describe('a pathSet changed in any other way is refused, and a kept copy is not (cognium-dev#2008)', () => {
  type Obs = Record<string, unknown>;
  const run = (pathSet: unknown) => runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: pathSet as RunResult });
  const changed = async (change: (r: RunResult) => void): Promise<RunResult> => {
    const copy = JSON.parse(JSON.stringify(await runPathSetDiff(javaPair, {}, { cwe: 89, language: 'java' }))) as RunResult;
    change(copy);
    return copy;
  };
  const entry = (r: RunResult): Obs => entriesOf(r)[0].observation as Obs;

  it.each<[string, (r: RunResult) => void]>([
    ['before and after swapped', r => { const e = entry(r); [e.before, e.after] = [e.after, e.before]; }],
    ['the sink moved', r => { (entry(r).before as { sink: { line: number } }).sink.line += 1; }],
    ['the counts of the site', r => { (siteOf(r).observation as { counts: Obs }).counts.removed = 0; }],
    ['an entry without an observation', r => { entriesOf(r)[0].observation = null; }],
    ['a site without an observation', r => { delete (siteOf(r) as Partial<(typeof r.anchors)[0]>).observation; }],
    ['an entry of another name', r => { r.anchors.unshift({ ...entriesOf(r)[0], anchor: 'other' }); }],
    ['a second site', r => { r.anchors.push(siteOf(r)); }],
    ['no anchors', r => { delete (r as Partial<RunResult>).anchors; }],
    ['an anchor that is no object', r => { (r.anchors as unknown[]).push(null); }],
  ])('%s', async (_name, change) => {
    await expect(run(await changed(change))).rejects.toThrow(/pathSet does not match this pair/);
  });

  it('a copy kept as JSON, with its anchors and keys in another order, is taken', async () => {
    const reorder = (v: unknown): unknown => Array.isArray(v) ? v.map(reorder)
      : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reorder(x)])) : v;
    const kept = reorder(await changed(r => { r.anchors.reverse(); }));
    const plain = await runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java' });
    expect(await run(kept)).toEqual(plain);
  });
});

describe('TA-pathset-multilang-tamper-5: a duplicated pathSet entry is refused, never double-counted (cognium-dev#2008)', () => {
  it('refuses a duplicated entry anchor instead of reporting sinks:2', async () => {
    const ps = await runPathSetDiff(javaPair, {}, { cwe: 89, language: 'java' });
    const dup = JSON.parse(JSON.stringify(ps)) as RunResult;
    const entry = dup.anchors.find(a => a.anchor !== 'site')!;
    dup.anchors.splice(1, 0, JSON.parse(JSON.stringify(entry)) as typeof entry);
    await expect(runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: dup }))
      .rejects.toThrow(/pathSet.*(different|stale|mismatch|does not match)/i);
    // Control: the untampered result still audits exactly one sink.
    const ok = await runRemedyClass(javaPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: ps });
    expect(sinkSite(ok)).toMatchObject({ sinks: 1, byMatch: { row: 1 } });
  });
});
