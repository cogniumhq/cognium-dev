import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { UnknownArtifact } from 'circle-ir';
import { runDependencyCalls } from '../src/index.js';

/* Trust boundary around `dependency-calls`: a zero-call answer is vacuous
 * `covered: true`, so the merge signal is `counts.calls` + `unattributed` +
 * `partial` + refusal names + digest binding — never `covered` alone. */

let tmp: string;

const write = (root: string, files: Record<string, string | Uint8Array>): string => {
  for (const [p, body] of Object.entries(files)) {
    const full = join(root, p);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, body);
  }
  return root;
};

/** A zip of empty stored entries: central directory only, no inflation. */
function jar(names: string[]): Uint8Array {
  const enc = new TextEncoder();
  const b: number[] = [];
  const u16 = (n: number) => b.push(n & 0xff, (n >>> 8) & 0xff);
  const u32 = (n: number) => { u16(n & 0xffff); u16((n >>> 16) & 0xffff); };
  const at: number[] = [];
  for (const n of names) {
    at.push(b.length);
    const e = enc.encode(n);
    u32(0x04034b50); u16(20); u16(0); u16(0); u16(0); u16(0); u32(0); u32(0); u32(0); u16(e.length); u16(0); b.push(...e);
  }
  const cd = b.length;
  names.forEach((n, i) => {
    const e = enc.encode(n);
    u32(0x02014b50); u16(20); u16(20); u16(0); u16(0); u16(0); u16(0); u32(0); u32(0); u32(0);
    u16(e.length); u16(0); u16(0); u16(0); u16(0); u32(0); u32(at[i]); b.push(...e);
  });
  const size = b.length - cd;
  u32(0x06054b50); u16(0); u16(0); u16(names.length); u16(names.length); u32(size); u32(cd); u16(0);
  return Uint8Array.from(b);
}

const siteOf = (r: { anchors: Array<{ anchor: string; observation: unknown }> }) =>
  r.anchors.find(a => a.anchor === 'site')!.observation as {
    scheme: string; artifact: string; packages: string[]; packageSource: string; jarDigest?: string;
    counts: { calls: number; covered: number; uncovered: number; unattributed: number };
    covered: boolean;
    unattributed: Array<{ from: string; site: { file: string; line: number; col: number }; methodName: string; receiver?: string }>;
    partial: string[]; partialFiles: Array<Record<string, unknown>>;
  };

const EMPTY_TREE = {
  'src/main/java/app/Cafe.java': 'package app; public class Cafe { int f() { return 1; } }',
  'src/test/java/app/CafeTest.java':
    'package app; import org.junit.jupiter.api.Test; public class CafeTest { @Test void t() { new Cafe().f(); } }',
};

const LOADER_TREE = {
  'src/main/java/app/Codec.java': 'package app; public class Codec { public Object loose(String s) { return new Loader().load(s); } }',
  'src/test/java/app/CodecTest.java':
    'package app; import org.junit.jupiter.api.Test; public class CodecTest { @Test void t() { new Codec().loose("x"); } }',
};

const CODEC = 'package app; import com.fasterxml.jackson.databind.ObjectMapper; public class Codec { private final ObjectMapper m = new ObjectMapper(); public String w(Object o) throws Exception { return m.writeValueAsString(o); } }';
const CODEC_TEST = 'package app; import org.junit.jupiter.api.Test; public class CodecTest { @Test void t() throws Exception { new Codec().w("x"); } }';

beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'code-facts-depcalls-trust-'));
});

afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe('TA-dependency-calls-trust-1: zero-call table answer is vacuous-covered', () => {
  it('reports calls 0 with covered true and names the table, so a merge rule must also require calls > 0', async () => {
    const subject = write(join(tmp, 't1'), EMPTY_TREE);
    const r = await runDependencyCalls(subject, {}, {
      artifact: 'org.yaml:snakeyaml', language: 'java', mavenRepo: join(tmp, 't1-m2'),
    });
    expect(r.capability).toBe('dependency-calls');
    expect(r.schemaVersion).toBe('0.1');
    const s = siteOf(r);
    expect(s.scheme).toBe('dependency-calls@0.1');
    expect(s.artifact).toBe('org.yaml:snakeyaml');
    expect(s.counts).toEqual({ calls: 0, covered: 0, uncovered: 0, unattributed: 0 });
    // Vacuous truth: nothing to be uncovered and no partial file. A consumer
    // that merges on `covered` alone would bless an untested bump.
    expect(s.covered).toBe(true);
    expect(s.packageSource).toBe('table');
    expect(s.jarDigest).toBeUndefined();
    expect(s.partial).toEqual([]);
    expect(r.anchors).toHaveLength(1); // site only: no call anchors exist
  });
});

describe('TA-dependency-calls-trust-2: bare receivers are unattributed, never calls', () => {
  it('quarantines the unqualified Loader instead of dropping it or counting a call', async () => {
    const subject = write(join(tmp, 't2'), LOADER_TREE);
    const r = await runDependencyCalls(subject, {}, {
      artifact: 'org.yaml:snakeyaml', language: 'java', mavenRepo: join(tmp, 't2-m2'),
    });
    const s = siteOf(r);
    expect(s.counts.calls).toBe(0);
    expect(s.covered).toBe(true); // still vacuous: the signal is `unattributed`, not `covered`
    expect(s.packageSource).toBe('table');
    expect(s.counts.unattributed).toBe(2);
    expect(s.unattributed.map(u => u.methodName).sort()).toEqual(['Loader', 'load']);
    const load = s.unattributed.find(u => u.methodName === 'load')!;
    expect(load.site.file).toBe('src/main/java/app/Codec.java');
    expect(load.receiver).toBe('Loader');
    expect(r.anchors.filter(a => a.anchor !== 'site')).toHaveLength(0);
  });
});

describe('TA-dependency-calls-trust-3: unreadable jars are refused with names', () => {
  it('rejects unknown artifacts, empty jars, corrupt zips, bad paths, bad coordinates and non-java', async () => {
    const subject = write(join(tmp, 't3'), EMPTY_TREE);
    const repo = join(tmp, 't3-m2');
    // (a) nothing resolves: no jar, no fallback row — never "0 calls".
    await expect(runDependencyCalls(subject, {}, {
      artifact: 'org.example:nothing', language: 'java', mavenRepo: repo,
    })).rejects.toBeInstanceOf(UnknownArtifact);
    // (b) the jar holds no classes in a named package.
    await expect(runDependencyCalls(subject, { jar: jar(['META-INF/MANIFEST.MF']) }, {
      artifact: 'org.yaml:snakeyaml', language: 'java',
    })).rejects.toMatchObject({ name: 'UnknownArtifact', message: expect.stringContaining('holds no classes') });
    // (c) corrupt bytes are not a zip.
    await expect(runDependencyCalls(subject, { jar: new TextEncoder().encode('not a zip') }, {
      artifact: 'org.yaml:snakeyaml', language: 'java',
    })).rejects.toThrow(/not a zip/);
    // (d) a missing jarPath throws ENOENT rather than falling back.
    await expect(runDependencyCalls(subject, {}, {
      artifact: 'org.yaml:snakeyaml:2.2', language: 'java',
      jarPath: join(tmp, 't3', 'nope.jar'), mavenRepo: repo,
    })).rejects.toMatchObject({ code: 'ENOENT' });
    // (e) a directory as jarPath throws EISDIR.
    await expect(runDependencyCalls(subject, {}, {
      artifact: 'org.yaml:snakeyaml:2.2', language: 'java', jarPath: subject, mavenRepo: repo,
    })).rejects.toMatchObject({ code: 'EISDIR' });
    // (f) a malformed coordinate names the expected shape.
    await expect(runDependencyCalls(subject, {}, {
      artifact: 'nope', language: 'java', mavenRepo: repo,
    })).rejects.toMatchObject({ name: 'UnknownArtifact', message: expect.stringContaining('expected groupId:artifactId') });
    // (g) only java is supported — never an empty answer for another language.
    await expect(runDependencyCalls(subject, {}, {
      // @ts-expect-error the type says java only; the runtime must still refuse
      artifact: 'org.yaml:snakeyaml', language: 'python', mavenRepo: repo,
    })).rejects.toThrow(/java only/);
  });
});

describe('TA-dependency-calls-trust-4: a partial file forces covered false', () => {
  it('names the first blocking parse error even when the parsed remainder has no calls', async () => {
    const subject = write(join(tmp, 't4'), {
      ...EMPTY_TREE,
      'src/main/java/app/Broken.java': 'package app; public class Broken { this is not java {{{',
    });
    const r = await runDependencyCalls(subject, {}, {
      artifact: 'org.yaml:snakeyaml', language: 'java', mavenRepo: join(tmp, 't4-m2'),
    });
    const s = siteOf(r);
    expect(s.counts.calls).toBe(0);
    expect(s.covered).toBe(false); // the unparsed file may hide calls
    expect(s.partial).toEqual(['src/main/java/app/Broken.java']);
    expect(s.partialFiles).toHaveLength(1);
    expect(s.partialFiles[0]).toMatchObject({
      file: 'src/main/java/app/Broken.java', line: 1, column: 43,
      nodeKind: 'MISSING ;', parent: 'field_declaration',
    });
  });
});

describe('TA-dependency-calls-trust-5: digests bind the jar and exactly the files read', () => {
  it('moves every anchor digest on a jar swap and only the site digest on an unrelated-file edit', async () => {
    const treeA = {
      'src/main/java/app/Codec.java': CODEC,
      'src/test/java/app/CodecTest.java': CODEC_TEST,
    };
    const subject = write(join(tmp, 't5'), treeA);
    const jarA = jar(['com/fasterxml/jackson/databind/ObjectMapper.class']);
    const jarB = jar(['com/fasterxml/jackson/databind/ObjectMapper.class', 'com/fasterxml/jackson/databind/node/ObjectNode.class']);
    const params = { artifact: 'com.fasterxml.jackson.core:jackson-databind', language: 'java' as const };
    const a = await runDependencyCalls(subject, { jar: jarA }, params);
    const b = await runDependencyCalls(subject, { jar: jarB }, params);
    // Determinism first: the same tree and jar give byte-identical output.
    const a2 = await runDependencyCalls(subject, { jar: jarA }, params);
    expect(JSON.stringify(a2)).toBe(JSON.stringify(a));
    const digests = (r: typeof a) => new Map(r.anchors.map(x => [x.anchor, x.inputDigest]));
    const dA = digests(a);
    const dB = digests(b);
    const calls = [...dA.keys()].filter(k => k !== 'site').sort();
    expect(calls.length).toBeGreaterThan(0);
    expect(siteOf(b).jarDigest).not.toBe(siteOf(a).jarDigest);
    for (const k of calls) expect(dB.get(k)).not.toBe(dA.get(k));
    expect(dB.get('site')).not.toBe(dA.get('site'));
    // An unrelated file moves only the site digest: call anchors keep digest.
    const wider = write(join(tmp, 't5-wide'), { ...treeA, 'src/main/java/app/Other.java': 'package app; class Other {}' });
    const c = await runDependencyCalls(wider, { jar: jarA }, params);
    const dC = digests(c);
    expect([...dC.keys()].filter(k => k !== 'site').sort()).toEqual(calls);
    for (const k of calls) expect(dC.get(k)).toBe(dA.get(k));
    expect(dC.get('site')).not.toBe(dA.get('site'));
    expect(siteOf(c).counts.calls).toBe(siteOf(a).counts.calls);
  });
});
