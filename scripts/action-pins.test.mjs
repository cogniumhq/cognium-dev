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

/** Each non-commented checkout step: `{ file, line, body }`, body = the step's `with:` lines. */
function checkoutSteps() {
  const steps = [];
  for (const file of actionFiles()) {
    const lines = readFileSync(file, 'utf8').split('\n');
    lines.forEach((text, i) => {
      if (!/^\s*(?:-\s+)?uses:\s*actions\/checkout@/.test(text)) return;
      // The step runs until the next line at or above the step's own indent.
      const stepIndent = /^(\s*)/.exec(text)[1].length + (/^\s*-\s/.test(text) ? 0 : -2);
      const body = [];
      for (let j = i + 1; j < lines.length; j++) {
        const l = lines[j];
        if (l.trim() === '') continue;
        const indent = /^(\s*)/.exec(l)[1].length;
        if (indent <= stepIndent || /^\s*-\s/.test(l)) break;
        body.push(l);
      }
      // A `- name:` line before `uses:` belongs to the same step.
      const prev = lines[i - 1] ?? '';
      steps.push({ file: relative(REPO, file), line: i + 1, body: [prev, text, ...body].join('\n') });
    });
  }
  return steps;
}

test('every checkout drops the token from .git/config (#578)', () => {
  const steps = checkoutSteps();
  assert.ok(steps.length > 0);
  const keeps = steps
    .filter(({ body }) => !/persist-credentials:\s*false/.test(body))
    .filter(({ body }) => !/#.*needs the token/i.test(body))
    .map(({ file, line }) => `${file}:${line}`);
  assert.deepEqual(keeps, [], `set persist-credentials: false (or comment why the step needs the token):\n${keeps.join('\n')}`);
});

test('the Action installs a fixed cognium by default, without install scripts (#578)', () => {
  const action = readFileSync(join(REPO, 'packages', 'cli', 'action.yml'), 'utf8');
  const m = /^ {2}version:\n(?:^ {4}.*\n)*? {4}default: '([^']*)'$/m.exec(action);
  assert.ok(m, 'no default for the version input');
  assert.match(m[1], /^\d+\.\d+\.\d+$/, 'the default must be an exact version, not a range or "latest"');
  const lock = JSON.parse(readFileSync(join(REPO, 'package-lock.json'), 'utf8'));
  const locked = lock.packages['node_modules/cognium']?.version;
  assert.equal(m[1], locked, 'action.yml default version must match the cognium version CI runs (package-lock.json)');
  const installs = action.split('\n').filter((l) => /npm install/.test(l) && !l.trimStart().startsWith('#'));
  assert.ok(installs.length > 0);
  for (const l of installs) assert.match(l, /--ignore-scripts/, l.trim());
});
