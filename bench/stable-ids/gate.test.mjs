// Unit tests for the CI gate of the conformance set (node --test).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FLOORS, checkFloors, compareReports } from './gate.mjs';
import { HERE } from './pairs.mjs';

const floors = {
  set: 's', digest: 'sha256:x', label_rule: 'stable-labels@1',
  precision: { min_percent: 99 }, recall: { num: 90, den: 100 },
};
const report = (p, r, extra = {}) => ({
  set: 's', digest: 'sha256:x', label_rule: 'stable-labels@1',
  provider: { provider: 'circle-ir', scheme: 'ids@0.1', entry: '/a/dist/index.js' },
  metrics: { precision: { num: p[0], den: p[1] }, recall: { num: r[0], den: r[1] } },
  provider_errors: [], ...extra,
});

test('floors: passes at and above the floors', () => {
  assert.deepEqual(checkFloors(report([99, 100], [90, 100]), floors), []);
  assert.deepEqual(checkFloors(report([100, 100], [100, 100]), floors), []);
});

test('floors: precision below the percentage fails, compared in integers', () => {
  assert.equal(checkFloors(report([98, 100], [90, 100]), floors).length, 1);
  // 3122/3126 is 99.87%: passes; 989/1000 is 98.9%: fails
  assert.deepEqual(checkFloors(report([3122, 3126], [90, 100]), floors), []);
  assert.match(checkFloors(report([989, 1000], [90, 100]), floors)[0], /precision/);
  assert.match(checkFloors(report([0, 0], [90, 100]), floors)[0], /precision/);
});

test('floors: recall below the recorded count fails; another denominator asks to re-record', () => {
  assert.match(checkFloors(report([99, 100], [89, 100]), floors)[0], /recall of stable 89\/100 is below the recorded 90\/100/);
  assert.match(checkFloors(report([99, 100], [95, 101]), floors)[0], /re-record/);
});

test('floors: another set, label rule, provider errors or missing pairs fail', () => {
  assert.match(checkFloors(report([99, 100], [90, 100], { digest: 'sha256:y' }), floors)[0], /re-record/);
  assert.match(checkFloors(report([99, 100], [90, 100], { label_rule: 'x' }), floors)[0], /label rule/);
  assert.match(checkFloors(report([99, 100], [90, 100], { provider_errors: [{}] }), floors)[0], /provider failed/);
  assert.match(checkFloors({ missing: ['a'] }, floors)[0], /missing/);
});

test('compare: provider.entry is ignored, anything else is a difference', () => {
  const a = report([99, 100], [90, 100]);
  const b = report([99, 100], [90, 100]);
  b.provider.entry = '/other/checkout/dist/index.js';
  assert.equal(compareReports(a, b), null);
  const c = report([99, 100], [91, 100]);
  assert.ok(compareReports(a, c));
  // the input is not modified
  assert.equal(a.provider.entry, '/a/dist/index.js');
});

test('the committed floors are for the committed set', () => {
  const recorded = JSON.parse(readFileSync(FLOORS, 'utf8'));
  const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
  assert.equal(recorded.set, manifest.set);
  assert.equal(recorded.digest, manifest.digest);
  assert.equal(recorded.label_rule, manifest.label_rule);
  assert.ok(recorded.precision.min_percent >= 99);
  assert.ok(Number.isInteger(recorded.recall.num) && Number.isInteger(recorded.recall.den));
  assert.ok(recorded.recall.num <= recorded.recall.den);
});
