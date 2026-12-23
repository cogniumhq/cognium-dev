// Tests for the move and rename measurement (node --test; no network).
// The scoring is tested on hand-built declarations; the run over the real
// engine is skipped when packages/circle-ir/dist is not built.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { aggregate, allCases, BARS, formatReport, indexSide, labelOf, loadCircleIr, runCases, scoreCase } from './moves.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = process.env.CIRCLE_IR ?? join(HERE, '..', '..', 'packages', 'circle-ir', 'dist', 'index.js');

let n = 0;
function decl(qualified_name, { parent = 'root', kind = 'function', flags = [] } = {}) {
  return { id: `id${n++}`, body_id: `b${n}`, qualified_name, name: qualified_name.split(/[:.]/).pop(), kind, parent, flags };
}
function file(path, module, members) {
  const root = decl(module, { parent: null, kind: 'module' });
  for (const m of members) m.parent = root.id;
  return { file: path, module, decls: [root, ...members] };
}

test('labelOf names a declaration by file and the qualified name after the module', () => {
  const f = file('src/a.ts', 'src/a', [decl('src/a:K.m', { kind: 'method' })]);
  assert.equal(labelOf('src/a.ts', f.decls[0]), 'src/a.ts#');
  assert.equal(labelOf('src/a.ts', f.decls[1]), 'src/a.ts#K.m');
});

test('indexSide leaves anonymous functions out and records shared labels', () => {
  const f = file('src/a.ts', 'src/a', [decl('src/a:f'), decl('src/a:f/<anonymous>@1', { flags: ['unstable:anonymous'] }), decl('src/a:g'), decl('src/a:g')]);
  const s = indexSide([f]);
  assert.deepEqual([...s.byLabel.keys()], ['src/a.ts#', 'src/a.ts#f', 'src/a.ts#g']);
  assert.deepEqual([...s.ambiguous], ['src/a.ts#g']);
});

test('scoreCase sorts settled pairs and candidates into correct, false and unlabelled', () => {
  const b = file('src/a.ts', 'src/a', [decl('src/a:old'), decl('src/a:gone'), decl('src/a:x')]);
  const a = file('src/a.ts', 'src/a', [decl('src/a:renamed'), decl('src/a:lookalike'), decl('src/a:y')]);
  const [, old, gone, x] = b.decls;
  const [, renamed, lookalike, y] = a.decls;
  const c = { id: 'c1', pairs: [['src/a.ts#old', 'src/a.ts#renamed']], removed: ['src/a.ts#gone'], added: ['src/a.ts#lookalike'] };
  const detection = {
    moves: [{ from: old, to: renamed, evidence: 'body-hash' }, { from: x, to: y, evidence: 'body-hash' }],
    candidates: [
      { from: gone, to: lookalike, evidence: 'similar-body', similarity: 0.82 },
      { from: gone, to: y, evidence: 'body-hash-small', similarity: 1 },
    ],
    diff: { removed: [gone], added: [lookalike] },
  };
  const r = scoreCase(c, [b], [a], detection, () => 0.5, [0.8, 0.9]);
  assert.deepEqual([r.settled.correct, r.settled.false, r.settled.unlabelled], [1, 0, 1]);
  assert.deepEqual([r.hashCands.correct, r.hashCands.false], [0, 1]);
  assert.equal(r.byBar[0.8].false, 1);
  assert.equal(r.byBar[0.9].false, 0);
  assert.deepEqual(r.pairs.map(p => [p.outcome, p.leftInDiff]), [['settled', null]]);
  assert.equal(r.noPartner, 2);
});

test('scoreCase: a true pair that is not settled must stay removed and added', () => {
  const b = file('src/a.ts', 'src/a', [decl('src/a:f')]);
  const a = file('src/b.ts', 'src/b', [decl('src/b:f')]);
  const c = { id: 'c2', pairs: [['src/a.ts#f', 'src/b.ts#f']] };
  const detection = { moves: [], candidates: [{ from: b.decls[1], to: a.decls[1], evidence: 'similar-body', similarity: 0.7 }], diff: { removed: [b.decls[1]], added: [a.decls[1]] } };
  const r = scoreCase(c, [b], [a], detection, () => 0, [0.6, 0.8]);
  assert.deepEqual(r.pairs.map(p => [p.outcome, p.similarity, p.leftInDiff]), [['similar-candidate', 0.7, true]]);
  const s = aggregate([r], [0.6, 0.8]);
  assert.deepEqual(s.byBar.map(x => [x.bar, x.recall.num, x.unpaired]), [[0.6, 1, 0], [0.8, 0, 1]]);
  assert.equal(s.chosenBar, 0.6);
  assert.equal(s.leftInDiff.num, 1);
});

test('scoreCase rejects a label that names no declaration', () => {
  const b = file('src/a.ts', 'src/a', [decl('src/a:f')]);
  assert.throws(() => scoreCase({ id: 'c3', pairs: [['src/a.ts#nope', 'src/a.ts#f']] }, [b], [b], { moves: [], candidates: [], diff: { removed: [], added: [] } }, () => 0),
    /names no declaration/);
});

test('the seeded set: at least 50 cases in both languages, every label inside the case', () => {
  const cases = allCases();
  assert.ok(cases.length >= 50, `${cases.length} cases`);
  assert.ok(cases.some(c => c.id.startsWith('ts-')) && cases.some(c => c.id.startsWith('java-')));
  assert.equal(new Set(cases.map(c => c.id)).size, cases.length);
  for (const c of cases) {
    const labels = [...(c.pairs ?? []).flat(), ...(c.removed ?? []), ...(c.added ?? [])];
    assert.ok(labels.length > 0, c.id);
    for (const [from, to] of c.pairs ?? []) {
      assert.ok(from.split('#')[0] in c.before, `${c.id}: ${from}`);
      assert.ok(to.split('#')[0] in c.after, `${c.id}: ${to}`);
    }
    for (const l of c.removed ?? []) assert.ok(l.split('#')[0] in c.before, `${c.id}: ${l}`);
    for (const l of c.added ?? []) assert.ok(l.split('#')[0] in c.after, `${c.id}: ${l}`);
  }
  assert.ok(cases.some(c => c.kind === 'distractor'));
});

test('the seeded set against circle-ir: no settled pair is a false match', { skip: !existsSync(DIST) && 'packages/circle-ir/dist not built' }, async () => {
  const results = await runCases(await loadCircleIr(), allCases());
  const s = aggregate(results);
  assert.equal(s.settled.false, 0);
  assert.equal(s.leftInDiff.num, s.leftInDiff.den);
  assert.ok(s.factsRecall.num > 0);
  const report = formatReport(results);
  assert.match(report, /settled false matches\s+0 /);
  assert.equal(s.byBar.length, BARS.length);
});
