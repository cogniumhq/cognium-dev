// scripts/branch-check.sh: the track list this repository ships, and BRANCH_CHECK_TRACKS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), 'branch-check.sh');
const run = (args, env = {}) => {
  const e = { ...process.env, ...env };
  delete e.BRANCH_CHECK_TRACKS; delete e.BRANCH_CHECK_ROLES; delete e.BRANCH_CHECK_STRICT; delete e.BRANCH_CHECK_BASE;
  return spawnSync('bash', [SCRIPT, ...args], { env: { ...e, ...env }, encoding: 'utf8' });
};

test('the repository track passes clean', () => {
  for (const b of ['engine/fix-x', 'engine.security/fix-x', 'rc/engine-4.23.0-rc.1']) {
    const r = run([b]);
    assert.equal(r.status, 0, r.stderr);
    assert.doesNotMatch(r.stderr, /WARN/, b);
  }
});

test('a name outside the list warns, and fails only when strict', () => {
  const r = run(['othertrack/fix-x']);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /WARN: 'othertrack\/fix-x'/);
  assert.equal(run(['othertrack/fix-x'], { BRANCH_CHECK_STRICT: '1' }).status, 1);
});

test('BRANCH_CHECK_TRACKS adds track names', () => {
  const r = run(['othertrack.security/fix-x'], { BRANCH_CHECK_TRACKS: 'othertrack', BRANCH_CHECK_STRICT: '1' });
  assert.equal(r.status, 0, r.stderr);
});

test('usage prints the whole environment block', () => {
  const r = run(['--help']);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /BRANCH_CHECK_TRACKS/);
  assert.match(r.stderr, /candidates come from it\./);
});
