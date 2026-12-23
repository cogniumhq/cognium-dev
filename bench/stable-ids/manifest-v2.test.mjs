// The stable-labels@2 seals of both sets: their digests hold, they pin the
// same pairs as @1, and they label the named declarations exactly as @1 does
// (node --test; no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { HERE, loadManifest, readLabels } from './pairs.mjs';
import { verifyManifest } from './run.mjs';

const SETS = [
  { name: 'typescript', v1: HERE, v2: join(HERE, 'v2') },
  { name: 'java', v1: join(HERE, 'java'), v2: join(HERE, 'java', 'v2') },
];

for (const s of SETS) {
  const m1 = loadManifest(s.v1);
  const m2 = loadManifest(s.v2);

  test(`${s.name}: the @2 manifest and label files verify`, () => {
    assert.equal(m2.label_rule, 'stable-labels@2');
    assert.equal(m1.label_rule, 'stable-labels@1');
    assert.deepEqual(verifyManifest(s.v2).problems, []);
  });

  test(`${s.name}: @2 pins the @1 pairs and keeps its named labels byte for byte`, () => {
    assert.equal(m2.set, m1.set);
    assert.notEqual(m2.digest, m1.digest);
    assert.deepEqual(m2.pairs.map(p => [p.id, p.digest]), m1.pairs.map(p => [p.id, p.digest]));
    for (let i = 0; i < m1.pairs.length; i++) {
      const p1 = m1.pairs[i];
      const p2 = m2.pairs[i];
      const named = readFileSync(join(s.v2, p2.labels), 'utf8').split('\n').filter(l => l && !l.includes('"nested":true'));
      assert.deepEqual(named, readFileSync(join(s.v1, p1.labels), 'utf8').split('\n').filter(Boolean), p1.id);
      const { nested, ...counts } = p2.counts;
      assert.deepEqual(counts, p1.counts, p1.id);
      assert.deepEqual(p2.kinds, p1.kinds, p1.id);
      assert.ok(nested && Number.isInteger(nested.declarations) && Number.isInteger(nested.added), p1.id);
    }
  });

  test(`${s.name}: nested labels say what they are keyed by and why one is set aside`, () => {
    let n = 0;
    for (const p of m2.pairs) {
      for (const r of readLabels(s.v2, p)) {
        if (!r.nested) continue;
        n++;
        assert.ok(['function', 'method', 'type'].includes(r.kind), r.kind);
        assert.match(r.path, /#\d+$/);
        assert.ok(Number.isInteger(r.col));
        if (r.judgement) assert.ok(['formatting', 'duplicate', 'parse-error'].includes(r.judgement), r.judgement);
        else if (r.label === 'stable' || r.change === 'body') assert.ok(r.after && Number.isInteger(r.after.col));
        else assert.ok(r.after === null && ['removed', 'parent-changed'].includes(r.reason), r.reason);
      }
    }
    assert.equal(n, m2.pairs.reduce((s2, p) => s2 + p.counts.nested.declarations, 0));
    assert.ok(n > 0);
  });
}
