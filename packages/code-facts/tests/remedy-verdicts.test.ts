import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { loadSafeConstructTable } from 'circle-ir';
import {
  runPathSetDiff, runRemedyClass,
} from '../src/index.js';

/**
 * L2 hermetic E2E for the cross-repo verdict framing of `runRemedyClass`
 * (design: docs/test-design/remedy-verdicts.md).
 *
 * What this pins at the wrapper level (the bytes cognium-mcp and conformis
 * fx-observations read): `multiple` carries no class and is counted apart;
 * `abstained` names its unobservable rows; anchor digests bind the table and
 * the path; the default scope hides open sinks (conformis demands 'all');
 * stale `pathSet` inputs and foreign-CWE tables are refused, never joined.
 *
 * Guard-holds, template-changed, outputContext and the sink-removed paths are
 * covered by the circle-ir unit suites and the existing wrapper suite; this
 * file does not duplicate them.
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

const F = 'src/main/java/demo/Handler.java';

const sqlClass = (body: string): string => `package demo;
import java.sql.*;
import javax.servlet.http.*;
public class Handler {
  public int find(HttpServletRequest req, Connection c) throws SQLException {
    String id = req.getParameter("id");
${body}
  }
}`;

const SQL_BASE = sqlClass(`    ResultSet rs = c.createStatement().executeQuery("SELECT n FROM t WHERE id = '" + id + "'");
    return rs.next() ? 1 : 0;`);
const SQL_BIND = sqlClass(`    PreparedStatement p = c.prepareStatement("SELECT n FROM t WHERE id = ?");
    p.setString(1, id);
    ResultSet rs = p.executeQuery();
    return rs.next() ? 1 : 0;`);

const xssClass = (body: string): string => `package demo;
import java.io.*;
import javax.servlet.http.*;
public class Handler {
  public void show(HttpServletRequest req, HttpServletResponse resp) throws IOException {
${body}
  }
}`;
const XSS_BASE = xssClass(`    String q = req.getParameter("q");
    PrintWriter out = resp.getWriter();
    out.print("<p>" + q + "</p>");`);
const XSS_ENCODED = xssClass(`    String q = req.getParameter("q");
    PrintWriter out = resp.getWriter();
    out.print("<p>" + org.owasp.encoder.Encode.forHtml(q) + "</p>");`);

const HEAD = (cwe: number): string => `format: safe-construct-table@0.1
check-set: example/java
cwe: ${cwe}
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
`;

/* One row the bind fix holds (same shape as the existing wrapper suite). */
const SQL_TABLE = `${HEAD(89)}sinks:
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

/* Two rows that both hold on the same encoded writer: safe (tainted-only) and weak (any). */
const XSS_TWO_ROWS = `${HEAD(79)}sinks:
  - id: writer
    call: { type: java.io.PrintWriter, methods: [print, println, write], arg: 0 }
constructs:
  - id: S79-1
    class: safe
    remedy-class: contextual-encoding
    applies-to: [writer]
    context: html-content
    match: { call: { type: org.owasp.encoder.Encode, static: true, methods: [forHtml], arg: 0 }, arg-is: tainted, role: sanitizer }
    level: SHOULD
    basis: cited
    sources: [doc]
  - id: W79-1
    class: weak
    remedy-class: contextual-encoding
    applies-to: [writer]
    context: js-string
    match: { call: { type: org.owasp.encoder.Encode, static: true, methods: [forHtml], arg: 0 }, role: sanitizer }
    level: SHOULD
    basis: own
    sources: [doc]
`;

/* A table whose only row can never be observed: the matcher reports
 * `step-not-observed:receiver-from` instead of holding or ruling out. */
const RECEIVER_FROM_TABLE = `${HEAD(89)}sinks:
  - id: stmt
    call: { type: java.sql.Statement, methods: [execute, executeQuery], arg: 0 }
constructs:
  - id: S89-RF
    class: safe
    remedy-class: bind-parameters
    applies-to: [stmt]
    match:
      all:
        - { name: p, call: { type: java.sql.Connection, methods: [prepareStatement], arg: 0, receiver-from: com.example.Factory }, arg-is: untainted }
        - { name: b, call: { type: java.sql.PreparedStatement, methods: ["set*"], arg: 1 }, arg-is: tainted, role: binder }
        - { order: [p, b] }
    level: SHOULD
    basis: cited
    sources: [doc]
`;

const CMD_HEAD = HEAD(78);
const CMD_TABLE = `${CMD_HEAD}sinks:
  - id: exec
    call: { type: java.lang.Runtime, methods: [exec], arg: 0 }
constructs:
  - id: S78-1
    class: safe
    remedy-class: library-call
    applies-to: [exec]
    match: { sink-removed: true }
    level: SHOULD
    basis: cited
    sources: [doc]
`;

let sqlPair: { before: string; after: string };
let xssPair: { before: string; after: string };
let openPair: { before: string; after: string };

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'code-facts-verdicts-'));
  sqlPair = { before: tree('sql-before', { [F]: SQL_BASE }), after: tree('sql-after', { [F]: SQL_BIND }) };
  xssPair = { before: tree('xss-before', { [F]: XSS_BASE }), after: tree('xss-after', { [F]: XSS_ENCODED }) };
  openPair = { before: tree('open-before', { [F]: SQL_BASE }), after: tree('open-after', { [F]: SQL_BASE }) };
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const siteOf = (r: { anchors: Array<{ anchor: string; observation: unknown }> }) =>
  r.anchors.find(a => a.anchor === 'site')!.observation as Record<string, unknown>;
const sinksOf = (r: { anchors: Array<{ anchor: string; observation: unknown }> }) =>
  r.anchors.filter(a => a.anchor !== 'site').map(a => a.observation as Record<string, unknown>);

describe('remedy verdict framing (code-facts wrapper)', () => {
  it('TA-remedy-verdicts-1: two holding rows report multiple with no class, counted apart', async () => {
    const r = await runRemedyClass(xssPair, { table: XSS_TWO_ROWS }, { cwe: 79, language: 'java' });
    const sinks = sinksOf(r);
    expect(sinks).toHaveLength(1);
    expect(sinks[0]).toMatchObject({ match: 'multiple', rows: [{ id: 'S79-1' }, { id: 'W79-1' }] });
    expect(sinks[0].class).toBeUndefined();
    expect(sinks[0].abstainedRows).toEqual([]);
    expect(siteOf(r)).toMatchObject({ sinks: 1, byMatch: { multiple: 1 }, scope: 'closed' });
  });

  it('TA-remedy-verdicts-2: an unobservable row abstains with its reason, never a pass', async () => {
    const r = await runRemedyClass(sqlPair, { table: RECEIVER_FROM_TABLE }, { cwe: 89, language: 'java' });
    const sinks = sinksOf(r);
    expect(sinks).toHaveLength(1);
    expect(sinks[0]).toMatchObject({
      match: 'abstained',
      rows: [],
      abstainedRows: [{ id: 'S89-RF', reason: 'step-not-observed:receiver-from' }],
    });
    expect(sinks[0].class).toBeUndefined();
    expect(siteOf(r)).toMatchObject({ sinks: 1, byMatch: { abstained: 1 } });
  });

  it('TA-remedy-verdicts-3: anchor digests bind the table bytes and the path bytes', async () => {
    const a = await runRemedyClass(sqlPair, { table: SQL_TABLE }, { cwe: 89, language: 'java' });
    expect(sinksOf(a)[0]).toMatchObject({ match: 'S89-1', class: 'safe' });
    const relabelled = SQL_TABLE.replace('version: 1.0.0', 'version: 1.0.1');
    const b = await runRemedyClass(sqlPair, { table: relabelled }, { cwe: 89, language: 'java' });
    expect(sinksOf(b)[0]).toMatchObject({ match: 'S89-1', class: 'safe' });
    expect(loadSafeConstructTable(relabelled).digest).not.toBe(loadSafeConstructTable(SQL_TABLE).digest);
    expect((siteOf(b).table as Record<string, unknown>).digest).not.toBe((siteOf(a).table as Record<string, unknown>).digest);
    const da = new Map(a.anchors.map(x => [x.anchor, x.inputDigest] as const));
    for (const anchor of b.anchors) {
      expect(anchor.inputDigest).not.toBe(da.get(anchor.anchor));
      expect(anchor.inputDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    }
  });

  it('TA-remedy-verdicts-4: the default scope hides the open sink; scope all observes it as unrecognized', async () => {
    const closed = await runRemedyClass(openPair, { table: SQL_TABLE }, { cwe: 89, language: 'java' });
    expect(sinksOf(closed)).toHaveLength(0);
    expect(siteOf(closed)).toMatchObject({ sinks: 0, scope: 'closed' });
    const all = await runRemedyClass(openPair, { table: SQL_TABLE }, { cwe: 89, language: 'java', scope: 'all' });
    const sinks = sinksOf(all);
    expect(sinks).toHaveLength(1);
    expect(sinks[0]).toMatchObject({ change: 'unchanged', match: 'unrecognized', reason: 'no-row-holds' });
    expect(siteOf(all)).toMatchObject({ sinks: 1, scope: 'all', byMatch: { unrecognized: 1 } });
  });

  it('TA-remedy-verdicts-5: stale pathSet inputs and foreign-CWE tables are refused, never joined', async () => {
    const ps = await runPathSetDiff(sqlPair, {}, { cwe: 89, language: 'java' });
    await expect(runRemedyClass(sqlPair, { table: SQL_TABLE }, { cwe: 89, language: 'java', pathSet: { ...ps, capability: 'remedy-class' } }))
      .rejects.toThrow(/path-set-diff result/);
    await expect(runRemedyClass(sqlPair, { table: SQL_TABLE }, { cwe: 89, language: 'java', pathSet: { ...ps, schemaVersion: '0.0' } as never }))
      .rejects.toThrow(/path-set-diff result of schema/);
    await expect(runRemedyClass(sqlPair, { table: SQL_TABLE }, { cwe: 89, language: 'java', pathSet: { ...ps, anchors: [] } }))
      .rejects.toThrow(/no site anchor/);
    await expect(runRemedyClass(sqlPair, { table: CMD_TABLE }, { cwe: 89, language: 'java' }))
      .rejects.toThrow(/table is CWE-78/);
  });
});
