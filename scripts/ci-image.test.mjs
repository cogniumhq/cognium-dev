/**
 * The container image CI jobs run in is pinned by digest (#592), and every
 * workflow uses the reference in .github/ci-image/Dockerfile, the file
 * Dependabot's docker updater bumps (it does not read `container:` blocks).
 * When Dependabot moves the digest there, copy it into the workflows.
 *
 * Run with `npm run test:scripts`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));
const DOCKERFILE = join(REPO, '.github', 'ci-image', 'Dockerfile');
const WORKFLOWS = join(REPO, '.github', 'workflows');

function pinnedImage() {
  const from = readFileSync(DOCKERFILE, 'utf8').split('\n').filter((l) => /^FROM\s/.test(l));
  assert.equal(from.length, 1, 'the Dockerfile has exactly one FROM');
  return from[0].replace(/^FROM\s+/, '').trim();
}

function workflowImages() {
  const found = [];
  for (const name of readdirSync(WORKFLOWS).filter((n) => /\.ya?ml$/.test(n))) {
    readFileSync(join(WORKFLOWS, name), 'utf8').split('\n').forEach((text, i) => {
      const m = /^\s+image:\s*(\S+)\s*$/.exec(text);
      if (m) found.push({ where: `${name}:${i + 1}`, image: m[1] });
    });
  }
  return found;
}

test('the CI image is pinned by digest', () => {
  assert.match(pinnedImage(), /^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$/);
});

test('every workflow container uses the pinned CI image', () => {
  const image = pinnedImage();
  const images = workflowImages();
  assert.ok(images.length > 0);
  const other = images.filter((x) => x.image !== image).map((x) => `${x.where}: ${x.image}`);
  assert.deepEqual(other, [], `use ${image}:\n${other.join('\n')}`);
});

test('Dependabot watches the Dockerfile', () => {
  const cfg = readFileSync(join(REPO, '.github', 'dependabot.yml'), 'utf8');
  assert.match(cfg, /package-ecosystem: docker\n\s+directory: \/\.github\/ci-image\n/);
});
