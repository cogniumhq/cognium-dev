/**
 * Tests for the version bump in release.sh.
 *
 * Run with `npm run test:scripts`. Inside a workspace, `npm version` also
 * reifies the tree. Between the lib bump and the CLI pin update, circle-ir is
 * X+1 while packages/cli still pins circle-ir exactly to X, so npm installs
 * circle-ir@X from the registry into packages/cli/node_modules/circle-ir and
 * the CLI build guard (cognium-dev#383) refuses the release. Every
 * `npm version` call must skip that reify with --workspaces-update=false.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));
const RELEASE = join(REPO, 'release.sh');

function npmVersionCalls() {
  return readFileSync(RELEASE, 'utf8')
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('#'))
    .filter((line) => /\bnpm\s+version\b/.test(line));
}

test('release.sh bumps both the lib and the CLI with npm version', () => {
  const calls = npmVersionCalls();
  assert.equal(calls.length, 2, `expected 2 npm version calls, found:\n${calls.join('\n')}`);
  assert.ok(calls.some((line) => line.includes('"$LIB_DIR"')), 'lib bump missing');
  assert.ok(calls.some((line) => line.includes('"$CLI_DIR"')), 'CLI bump missing');
});

test('every npm version call in release.sh skips the workspace reify', () => {
  for (const line of npmVersionCalls()) {
    assert.match(line, /--workspaces-update=false\b/, `missing --workspaces-update=false:\n${line.trim()}`);
  }
});

// --- CHANGELOG pre-population (#402) ---

import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

/** Runs release.sh's prepend_changelog on `text` in a throwaway git repo. */
function prepend(text) {
  const src = readFileSync(RELEASE, 'utf8');
  const fn = /^prepend_changelog\(\) \{\n[\s\S]*?^\}\n/m.exec(src);
  assert.ok(fn, 'prepend_changelog not found in release.sh');
  const dir = mkdtempSync(join(tmpdir(), 'changelog-'));
  try {
    const git = (...args) => execFileSync('git', ['-C', dir, ...args], { stdio: 'pipe' });
    git('init', '-q');
    writeFileSync(join(dir, 'CHANGELOG.md'), text);
    git('add', '.');
    git('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'fix: a change');
    const script = `set -euo pipefail\ncd "${dir}"\nNEW_VERSION=9.9.9\nTODAY=2026-01-01\n${fn[0]}\nprepend_changelog . "" CHANGELOG.md\n`;
    execFileSync('bash', ['-c', script], { stdio: 'pipe' });
    return readFileSync(join(dir, 'CHANGELOG.md'), 'utf8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('prepend_changelog folds [Unreleased] into the new version', () => {
  const out = prepend('# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- curated note\n\n## [9.9.8] - 2025-12-31\n\n- old\n');
  assert.doesNotMatch(out, /\[Unreleased\]/);
  assert.match(out, /## \[9\.9\.9\] - 2026-01-01\n\n### Changes\n\n- fix: a change\n\n### Fixed\n\n- curated note\n\n## \[9\.9\.8\]/);
});

test('prepend_changelog without [Unreleased] inserts above the last release', () => {
  const out = prepend('# Changelog\n\n## [9.9.8] - 2025-12-31\n\n- old\n');
  assert.match(out, /# Changelog\n\n## \[9\.9\.9\] - 2026-01-01\n\n### Changes\n\n- fix: a change\n\n## \[9\.9\.8\] - 2025-12-31\n\n- old\n$/);
});

test('no CHANGELOG carries [Unreleased] below a released version', () => {
  for (const pkg of ['circle-ir', 'cli']) {
    const text = readFileSync(join(REPO, 'packages', pkg, 'CHANGELOG.md'), 'utf8');
    const headings = [...text.matchAll(/^## \[([^\]]+)\]/gm)].map((m) => m[1]);
    const stale = headings.slice(1).filter((h) => h === 'Unreleased');
    assert.deepEqual(stale, [], `${pkg}: [Unreleased] must be the first section or absent`);
  }
});
