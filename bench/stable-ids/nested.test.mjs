// Tests for the nested and anonymous function measurement (node --test; no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCircleIr } from './moves.mjs';
import { formatReport, locate, nestedAt, runPairs, scorePair, summarize } from './nested.mjs';
import { pairs } from './nested/cases.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = process.env.CIRCLE_IR ?? join(HERE, '..', '..', 'packages', 'circle-ir', 'dist', 'index.js');

const ANON = ['unstable:anonymous'];
const d = (id, qn, [sl, sc, el, ec], flags = [], parent = 'm', body = id) =>
  ({ id, body_id: `${id}.${body}`, qualified_name: qn, parent, flags, start_line: sl, start_column: sc, end_line: el, end_column: ec, kind: 'function', name: qn });

test('locate finds the single occurrence and refuses a repeated or missing anchor', () => {
  assert.deepEqual(locate('ab\ncd x\n', 'x', 't'), { line: 2, column: 3 });
  assert.throws(() => locate('x x', 'x', 't'), /more than once/);
  assert.throws(() => locate('abc', 'x', 't'), /not found/);
});

test('nestedAt picks the innermost anonymous declaration holding the position', () => {
  const decls = [
    d('m', 'src/a', [1, 0, 9, 0], [], null),
    d('f', 'src/a:f', [2, 0, 8, 1]),
    d('o', 'src/a:f/<anonymous>@1', [3, 2, 6, 3], ANON, 'f'),
    d('i', 'src/a:f/<anonymous>@1/<anonymous>@0', [4, 4, 4, 20], ANON, 'o'),
  ];
  assert.equal(nestedAt(decls, { line: 4, column: 10 }).id, 'i');
  assert.equal(nestedAt(decls, { line: 5, column: 0 }).id, 'o');
  assert.equal(nestedAt(decls, { line: 7, column: 0 }), null);
});

test('scorePair counts kept and re-keyed nested functions, and named declarations', () => {
  const before = 'function f() {\n  go(x => x + 1);\n}\n';
  const after = 'function f() {\n  start();\n  go(x => x + 1);\n}\n';
  const b = { file: 'src/a.ts', decls: [d('m', 'src/a', [1, 0, 4, 0], [], null), d('f', 'src/a:f', [1, 0, 3, 1], [], 'm', 'b1'), d('n1', 'src/a:f/<anonymous>@1', [2, 5, 2, 15], ANON, 'f')] };
  const a = { file: 'src/a.ts', decls: [d('m', 'src/a', [1, 0, 5, 0], [], null), d('f', 'src/a:f', [1, 0, 4, 1], [], 'm', 'b2'), d('n2', 'src/a:f/<anonymous>@2', [3, 5, 3, 15], ANON, 'f')] };
  const p = { id: 'p', edit: 'insert-before', file: 'src/a.ts', enclosing: 'src/a.ts#f', before, after, nested: [{ kind: 'arrow', anchor: 'x + 1' }] };
  const r = scorePair(p, b, a);
  assert.equal(r.nested[0].outcome, 'new-id');
  assert.deepEqual(r.named, { kept: 2, total: 2, lost: [] });
  assert.deepEqual(r.enclosing, { found: true, keptId: true, bodyChanged: true });
  const s = summarize([r]);
  assert.deepEqual([s.nested.keptId.num, s.nested.keptId.den, s.byEdit['insert-before'].keptId.num], [0, 1, 0]);
});

test('the labelled pairs: both languages, every edit kind, anchors unique on both sides', () => {
  assert.ok(pairs.some(p => p.file.endsWith('.ts')) && pairs.some(p => p.file.endsWith('.java')));
  const edits = new Set(pairs.map(p => p.edit));
  for (const e of ['insert-before', 'insert-after', 'edit-in-place', 'remove-before', 'wrap']) assert.ok(edits.has(e), e);
  for (const p of pairs) {
    assert.notEqual(p.before, p.after, p.id);
    for (const n of p.nested) {
      locate(p.before, n.anchor, p.id);
      locate(p.after, n.anchor, p.id);
    }
  }
});

test('the labelled pairs against circle-ir: every nested function found, named ids kept', { skip: !existsSync(DIST) && 'packages/circle-ir/dist not built' }, async () => {
  const results = await runPairs(await loadCircleIr(), pairs);
  const s = summarize(results);
  assert.equal(s.nested.noDecl, 0);
  assert.equal(s.named.num, s.named.den);
  assert.equal(s.enclosingBodyChanged.num, s.pairs);
  assert.match(formatReport(results), /nested functions keep their id\s+\d/);
});
