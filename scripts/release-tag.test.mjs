/**
 * Tests for scripts/release-tag.mjs and the release workflow it serves.
 *
 * Run with `npm run test:scripts`. The resolver is tested on throwaway trees;
 * the last tests read this repository, so a new publishable workspace or a
 * new tag prefix cannot be added in one place and forgotten in the other.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PACKAGES, resolveTag } from './release-tag.mjs';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));

const cleanup = [];
test.after(() => { for (const d of cleanup) rmSync(d, { recursive: true, force: true }); });

/** A tree with every workspace in PACKAGES; `overrides` replaces fields per directory. */
function tree(overrides = {}) {
  const root = mkdtempSync(join(tmpdir(), 'release-tag-'));
  cleanup.push(root);
  const base = {
    'packages/circle-ir': { name: 'circle-ir', version: '4.21.0' },
    'packages/cli': {
      name: 'cognium-dev',
      version: '4.21.0',
      dependencies: { 'circle-ir': '4.21.0', '@cognium/project-profile-detect': '1.1.2', yaml: '^2.9.1' },
    },
    'packages/code-facts': { name: '@cognium/code-facts', version: '0.2.0', peerDependencies: { 'circle-ir': '>=4.18.0' } },
    'packages/html-index': { name: '@cognium/html-index', version: '0.4.0' },
    'packages/project-profile-detect': { name: '@cognium/project-profile-detect', version: '1.1.2' },
  };
  for (const [dir, manifest] of Object.entries(base)) {
    mkdirSync(join(root, dir), { recursive: true });
    writeFileSync(join(root, dir, 'package.json'), JSON.stringify({ ...manifest, ...overrides[dir] }));
  }
  return root;
}

test('resolves each tag prefix to its workspace', () => {
  const root = tree();
  assert.equal(resolveTag('circle-ir-v4.21.0', root).dir, 'packages/circle-ir');
  assert.equal(resolveTag('cognium-dev-v4.21.0', root).dir, 'packages/cli');
  assert.equal(resolveTag('code-facts-v0.2.0', root).name, '@cognium/code-facts');
  assert.equal(resolveTag('html-index-v0.4.0', root).name, '@cognium/html-index');
  assert.equal(resolveTag('project-profile-detect-v1.1.2', root).name, '@cognium/project-profile-detect');
});

test('a stable version publishes to latest, a prerelease to next', () => {
  const root = tree({ 'packages/html-index': { version: '0.4.0-rc.1' } });
  assert.equal(resolveTag('circle-ir-v4.21.0', root).distTag, 'latest');
  assert.equal(resolveTag('html-index-v0.4.0-rc.1', root).distTag, 'next');
});

test('refuses a tag whose version is not the one in package.json', () => {
  assert.throws(() => resolveTag('circle-ir-v4.21.1', tree()), /says 4\.21\.1, but packages\/circle-ir\/package\.json says 4\.21\.0/);
});

test('refuses an unknown prefix, a bad version and the old @ format', () => {
  const root = tree();
  assert.throws(() => resolveTag('mcp-server-v0.9.0', root), /not a release tag/);
  assert.throws(() => resolveTag('circle-ir@4.21.0', root), /not a release tag/);
  assert.throws(() => resolveTag('circle-ir-v4.21', root), /semantic version/);
  assert.throws(() => resolveTag('circle-ir-v04.21.0', root), /semantic version/);
});

test('refuses a private workspace', () => {
  assert.throws(() => resolveTag('code-facts-v0.2.0', tree({ 'packages/code-facts': { private: true } })), /private/);
});

test('requires lists exact first-party pins only', () => {
  const root = tree();
  assert.deepEqual(resolveTag('cognium-dev-v4.21.0', root).requires, [
    'circle-ir@4.21.0',
    '@cognium/project-profile-detect@1.1.2',
  ]);
  // A peer range is satisfied by whatever is on npm already; nothing to wait for.
  assert.deepEqual(resolveTag('code-facts-v0.2.0', root).requires, []);
});

test('every publishable workspace in this repo has a tag prefix', () => {
  const publishable = readdirSync(join(REPO, 'packages'))
    .map((d) => `packages/${d}`)
    .filter((d) => existsSync(join(REPO, d, 'package.json')))
    .filter((d) => !JSON.parse(readFileSync(join(REPO, d, 'package.json'), 'utf8')).private);
  assert.deepEqual([...publishable].sort(), Object.values(PACKAGES).sort());
});

test('the release workflow triggers on exactly these tag prefixes', () => {
  const workflow = readFileSync(join(REPO, '.github', 'workflows', 'release.yml'), 'utf8');
  const tags = workflow.slice(workflow.indexOf('tags:'), workflow.indexOf('permissions:'));
  const patterns = [...tags.matchAll(/^\s*-\s*'([^']+)-v\*'/gm)].map((m) => m[1]);
  assert.deepEqual(patterns.sort(), Object.keys(PACKAGES).sort());
});
