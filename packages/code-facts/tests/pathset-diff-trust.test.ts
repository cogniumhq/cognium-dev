import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { readTree, runPathSetDiff, runRemedyClass } from '../src/index.js';

/** A file system may list a directory in any order: TA-5 turns the order round. */
const listing = vi.hoisted(() => ({ reversed: false, calls: 0 }));
vi.mock('node:fs', async (original) => {
  const fs = await original<typeof import('node:fs')>();
  const readdirSync = (dir: string): string[] => {
    const names = fs.readdirSync(dir).sort();
    if (!listing.reversed) return names;
    listing.calls++;
    return names.reverse();
  };
  return { ...fs, readdirSync };
});

/**
 * L2 hermetic E2E for the trust boundary of `path-set-diff` (design:
 * docs/test-design/pathset-diff-trust.md).
 *
 * A caller can hand the result of `path-set-diff` to `remedy-class` as
 * `pathSet`. Its anchors are the wire a consumer pins by digest, so this
 * suite pins what the prior wrapper suite did not: symlinked trees are
 * never followed into, an empty pair is an explicit all-zero `site` (never
 * a missing anchor), anchor digests move only on the files the anchor
 * read, a `pathSet` from another pair or another CWE is refused, and the
 * order in which a directory is listed never changes the answer.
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

const siteOf = (r: { anchors: Array<{ anchor: string; observation: unknown; inputDigest: string }> }) =>
  r.anchors.find(a => a.anchor === 'site')!;
const entriesOf = (r: { anchors: Array<{ anchor: string; observation: unknown; inputDigest: string }> }) => r.anchors.filter(a => a.anchor !== 'site');

let fixedPair: { before: string; after: string };
let openPair: { before: string; after: string };

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'code-facts-pathset-trust-'));
  fixedPair = { before: tree('sql-before', { [SQL]: SQL_BASE }), after: tree('sql-after', { [SQL]: SQL_FIX }) };
  openPair = { before: tree('open-before', { [SQL]: SQL_BASE }), after: tree('open-after', { [SQL]: SQL_BASE }) };
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe('TA-pathset-diff-trust-1: symlinked trees are never followed into', () => {
  it('reads neither a linked directory nor a linked file outside the root', () => {
    const root = tree('walk-link', { 'a/A.java': 'class A {}', 'b/B.java': 'class B {}' });
    const outside = tree('outside', { 'Secret.java': 'class Secret {}' });
    symlinkSync(outside, join(root, 'linked'), 'dir');
    symlinkSync(join(outside, 'Secret.java'), join(root, 'a', 'Link.java'));
    const files = readTree(root, 'java');
    expect(files.map(f => f.path)).toEqual(['a/A.java', 'b/B.java']);
    expect(files.map(f => f.code)).not.toContain('class Secret {}');
  });
});

describe('TA-pathset-diff-trust-2: an empty pair is an explicit all-zero site', () => {
  it('emits one site anchor with zero counts and complete pins, never no anchors', async () => {
    // No Java files at either pin: both trees carry only a readme.
    const empty = {
      before: tree('empty-before', { 'readme.txt': 'before' }),
      after: tree('empty-after', { 'readme.txt': 'after' }),
    };
    const r = await runPathSetDiff(empty, {}, { cwe: 89, language: 'java' });
    expect(r).toMatchObject({ schemaVersion: '0.1', capability: 'path-set-diff' });
    expect(r.anchors).toHaveLength(1);
    const site = siteOf(r);
    expect(site.inputDigest).toBe(`sha256:${'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}`);
    expect(site.observation).toMatchObject({
      scheme: 'path@0.1',
      cwe: 'CWE-89',
      counts: { removed: 0, sanitized: 0, guarded: 0, unchanged: 0, added: 0, other: 0 },
      pins: {
        before: { pathCount: 0, complete: true, crossFileCallsUnresolved: 0 },
        after: { pathCount: 0, complete: true, crossFileCallsUnresolved: 0 },
      },
    });
  });
});

describe('TA-pathset-diff-trust-3: anchor digests move only on the files read', () => {
  it('keeps the path digest on an unrelated edit, moves the site digest, binds deletions', async () => {
    const a = await runPathSetDiff(fixedPair, {}, { cwe: 89, language: 'java' });
    expect(entriesOf(a)).toHaveLength(1);
    const b = await runPathSetDiff(fixedPair, {}, { cwe: 89, language: 'java' });
    expect(b.anchors.map(x => x.inputDigest)).toEqual(a.anchors.map(x => x.inputDigest));

    const withExtra = {
      before: fixedPair.before,
      after: tree('sql-after-extra', { [SQL]: SQL_FIX, 'src/main/java/demo/Other.java': 'package demo; class Other {}' }),
    };
    const c = await runPathSetDiff(withExtra, {}, { cwe: 89, language: 'java' });
    expect(entriesOf(c)[0].inputDigest).toBe(entriesOf(a)[0].inputDigest);
    expect(siteOf(c).inputDigest).not.toBe(siteOf(a).inputDigest);

    // Deleting the sink file entirely still closes the path, and the
    // entry digest must differ from the in-place fix (the `-` slot).
    const deleted = {
      before: fixedPair.before,
      after: tree('sql-after-deleted', { 'src/main/java/demo/Other.java': 'package demo; class Other {}' }),
    };
    const d = await runPathSetDiff(deleted, {}, { cwe: 89, language: 'java' });
    expect(entriesOf(d)).toHaveLength(1);
    expect(entriesOf(d)[0].observation).toMatchObject({ change: 'removed', state: { before: 'present', after: 'absent' } });
    expect(entriesOf(d)[0].inputDigest).not.toBe(entriesOf(a)[0].inputDigest);
  });
});

describe('TA-pathset-diff-trust-4: a pathSet from another pair or CWE is refused, never joined', () => {
  it('refuses a CWE-mismatched pathSet with the table/path-set names', async () => {
    const psFixed = await runPathSetDiff(fixedPair, {}, { cwe: 89, language: 'java' });
    const ps79 = await runPathSetDiff(fixedPair, {}, { cwe: 79, language: 'java' });
    expect(entriesOf(ps79)).toHaveLength(0);
    await expect(runRemedyClass(fixedPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: ps79 }))
      .rejects.toThrow(/table is CWE-89, path set is CWE-79/);
    // Reuse within the same run still yields the row.
    const ok = await runRemedyClass(fixedPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: psFixed });
    expect(entriesOf(ok)[0].observation).toMatchObject({ match: 'S89-1' });
  });

  // #1804: a same-CWE pathSet computed for a different pair used to join
  // silently and report sinks:0.
  it('refuses a stale pathSet from a different pair instead of reporting zero sinks', async () => {
    const stale = await runPathSetDiff(openPair, {}, { cwe: 89, language: 'java' });
    await expect(runRemedyClass(fixedPair, { table: TABLE }, { cwe: 89, language: 'java', pathSet: stale }))
      .rejects.toThrow(/pathSet.*(different|stale|mismatch|does not match)/i);
  });
});

describe('TA-pathset-diff-trust-5: the order a directory is listed in never changes the answer', () => {
  it('is byte-identical when every listing is turned round', async () => {
    const second = SQL.replace('Dao', 'Accounts');
    const accounts = (code: string): string => code.replace('class Dao', 'class Accounts');
    const other = 'src/main/java/demo/Other.java';
    const extra = 'package demo; class Other {}';
    const pair = {
      before: tree('order-before', { [SQL]: SQL_BASE, [second]: accounts(SQL_BASE), [other]: extra }),
      after: tree('order-after', { [SQL]: SQL_FIX, [second]: accounts(SQL_FIX), [other]: extra }),
    };
    const run = async () => ({
      files: readTree(pair.before, 'java').map(f => f.path),
      json: JSON.stringify(await runPathSetDiff(pair, {}, { cwe: 89, language: 'java' })),
    });
    const a = await run();
    listing.reversed = true;
    const b = await run().finally(() => { listing.reversed = false; });
    expect(listing.calls).toBeGreaterThan(0);
    expect(a.files).toEqual([second, SQL, other]);
    expect(b).toEqual(a);
    // Two paths, in the sorted wire order, site last.
    const keys = (JSON.parse(a.json) as { anchors: Array<{ anchor: string }> }).anchors.map(x => x.anchor);
    expect(keys).toHaveLength(3);
    expect(keys[2]).toBe('site');
    expect(keys.slice(0, 2)).toEqual(keys.slice(0, 2).sort());
  });
});
