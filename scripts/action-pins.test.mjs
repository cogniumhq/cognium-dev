/**
 * Every GitHub Action this repo runs, or tells users to run, is pinned to a
 * full commit SHA with its release tag in a comment:
 *
 *   uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
 *
 * A tag can be moved to other code after review; a SHA cannot. Dependabot's
 * github-actions updater bumps the SHA and the comment together.
 *
 * Run with `npm run test:scripts`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));

/** Workflow files, plus every action.yml shipped from a package. */
function actionFiles() {
  const files = [];
  const workflows = join(REPO, '.github', 'workflows');
  for (const name of readdirSync(workflows)) {
    if (/\.ya?ml$/.test(name)) files.push(join(workflows, name));
  }
  for (const dir of readdirSync(join(REPO, 'packages'))) {
    for (const name of ['action.yml', 'action.yaml']) {
      const file = join(REPO, 'packages', dir, name);
      if (existsSync(file)) files.push(file);
    }
  }
  return files;
}

/** `{ file, line, ref }` for each `uses:` that is not commented out. */
function usesRefs() {
  const refs = [];
  for (const file of actionFiles()) {
    readFileSync(file, 'utf8').split('\n').forEach((text, i) => {
      const m = /^\s*(?:-\s+)?uses:\s*(.+?)\s*$/.exec(text);
      if (m) refs.push({ file: relative(REPO, file), line: i + 1, ref: m[1] });
    });
  }
  return refs;
}

const PINNED = /^[\w.-]+\/[\w.-]+(\/[\w./-]+)?@[0-9a-f]{40} # v\d+(\.\d+)*$/;

test('finds the actions to check', () => {
  assert.ok(usesRefs().length > 0);
});

test('every remote action is pinned to a full commit SHA with its tag', () => {
  const unpinned = usesRefs()
    .filter(({ ref }) => !ref.startsWith('./') && !ref.startsWith('docker://'))
    .filter(({ ref }) => !PINNED.test(ref))
    .map(({ file, line, ref }) => `${file}:${line}: ${ref}`);
  assert.deepEqual(unpinned, [], `pin these to <sha> # <tag>:\n${unpinned.join('\n')}`);
});

test('one action is pinned to one SHA everywhere', () => {
  const byAction = new Map();
  for (const { ref } of usesRefs()) {
    const m = /^([^@]+)@([0-9a-f]{40})/.exec(ref);
    if (!m) continue;
    const action = m[1].split('/').slice(0, 2).join('/');
    byAction.set(action, (byAction.get(action) ?? new Set()).add(m[2]));
  }
  const split = [...byAction].filter(([, shas]) => shas.size > 1).map(([action]) => action);
  assert.deepEqual(split, [], `pinned to more than one SHA: ${split.join(', ')}`);
});
