/**
 * Tests for scripts/third-party-notices.mjs.
 *
 * Run with `npm run test:scripts`. These run on throwaway trees, so they need
 * no build; the check against the real build runs in CI (`notices:check`).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { GRAMMARS, TARGETS, bundledPackages, licenseTexts, render } from './third-party-notices.mjs';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));

const cleanup = [];
test.after(() => { for (const d of cleanup) rmSync(d, { recursive: true, force: true }); });

function tmp() {
  const dir = mkdtempSync(join(tmpdir(), 'notices-'));
  cleanup.push(dir);
  return dir;
}

function pkg(root, name, version, license, files) {
  const dir = join(root, 'node_modules', name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name, version, license, repository: `github:example/${name}` }));
  for (const [file, text] of Object.entries(files)) writeFileSync(join(dir, file), text);
}

// A bundling package, for the bundle tests: no package here bundles its
// dependencies into one file today, but the script still handles one.
const BUNDLED = {
  dir: 'packages/example',
  title: 'example',
  bundles: ['dist/index.js'],
  intro: 'dist/index.js is a single bundle.',
};
const LIB = TARGETS.find((t) => t.dir === 'packages/circle-ir');

test('bundledPackages reads bun and esbuild module comments, scoped names included', () => {
  const bundle = [
    '// ../../node_modules/apache-arrow/util/buffer.mjs',
    'var x = 1;',
    '// ../../node_modules/@scope/lib/dist/index.js',
    '// ../circle-ir/src/index.ts',
    '// ../../node_modules/apache-arrow/table.mjs',
    '  // ../../node_modules/indented/not-a-module-marker.js',
  ].join('\n');
  const found = bundledPackages(bundle, '/r/packages/example');
  assert.deepEqual([...found.entries()].sort(), [
    ['/r/node_modules/@scope/lib', '@scope/lib'],
    ['/r/node_modules/apache-arrow', 'apache-arrow'],
  ]);
});

test('licenseTexts puts NOTICE first and ignores other files', () => {
  const root = tmp();
  pkg(root, 'a', '1.0.0', 'Apache-2.0', { 'LICENSE.txt': 'licence', 'NOTICE.txt': 'notice', 'README.md': 'no' });
  assert.deepEqual(licenseTexts(join(root, 'node_modules', 'a')).map((t) => t.name), ['NOTICE.txt', 'LICENSE.txt']);
});

test('a bundle\'s notices name every bundled package and carry its NOTICE in full', () => {
  const root = tmp();
  pkg(root, 'apache-arrow', '21.1.0', 'Apache-2.0', { 'LICENSE.txt': 'Apache License text', 'NOTICE.txt': 'Apache Arrow JavaScript\nCopyright The ASF' });
  pkg(root, 'yaml', '2.9.1', 'ISC', { LICENSE: 'ISC text' });
  mkdirSync(join(root, 'packages', 'example', 'dist'), { recursive: true });
  writeFileSync(
    join(root, 'packages', 'example', 'dist', 'index.js'),
    '// ../../node_modules/yaml/dist/index.js\n// ../../node_modules/apache-arrow/Arrow.mjs\n// src/index.ts\n',
  );
  const text = render(BUNDLED, root);
  assert.match(text, /^apache-arrow\s+21\.1\.0\s+Apache-2\.0\s+dist\/index\.js$/m);
  assert.match(text, /^yaml\s+2\.9\.1\s+ISC\s+dist\/index\.js$/m);
  assert.match(text, /--- NOTICE\.txt -+\n\nApache Arrow JavaScript\nCopyright The ASF\n/);
  assert.ok(text.indexOf('NOTICE.txt') < text.indexOf('LICENSE.txt'), 'NOTICE comes before LICENSE');
  assert.match(text, /Source: https:\/\/github\.com\/example\/yaml/);
  // Stable: nothing in the file changes between two runs or between releases.
  assert.equal(render(BUNDLED, root), text);
  assert.doesNotMatch(text, /\d{4}-\d{2}-\d{2}T/);
});

test('a missing build is reported, not written as an empty notice', () => {
  assert.throws(() => render(BUNDLED, tmp()), /run `npm run build:all` first/);
  assert.throws(() => render(LIB, tmp()), /run `npm run build:all` first/);
});

test('a grammar whose bytes changed without its record fails', () => {
  const root = tmp();
  pkg(root, 'web-tree-sitter', '0.27.1', 'MIT', { LICENSE: 'MIT text' });
  pkg(root, 'tree-sitter-bash', '0.25.1', 'MIT', { LICENSE: 'MIT text' });
  const lib = join(root, 'packages', 'circle-ir', 'dist');
  for (const b of LIB.bundles) {
    mkdirSync(dirname(join(root, 'packages', 'circle-ir', b)), { recursive: true });
    writeFileSync(join(root, 'packages', 'circle-ir', b), '// ../../node_modules/web-tree-sitter/web-tree-sitter.js\n');
  }
  mkdirSync(join(lib, 'wasm'), { recursive: true });
  writeFileSync(join(lib, 'wasm', 'web-tree-sitter.wasm'), 'runtime');
  writeFileSync(join(lib, 'wasm', 'tree-sitter-bash.wasm'), 'not the recorded bytes');
  assert.throws(() => render(LIB, root), /tree-sitter-bash\.wasm changed/);

  rmSync(join(lib, 'wasm', 'tree-sitter-bash.wasm'));
  writeFileSync(join(lib, 'wasm', 'tree-sitter-unknown.wasm'), 'x');
  assert.throws(() => render(LIB, root), /no entry in GRAMMARS/);
});

test('every grammar committed to packages/circle-ir/wasm has a matching record', () => {
  const dir = join(REPO, 'packages', 'circle-ir', 'wasm');
  for (const [name, grammar] of Object.entries(GRAMMARS)) {
    const digest = createHash('sha256').update(readFileSync(join(dir, name))).digest('hex');
    assert.equal(digest, grammar.sha256, `${name}: update its GRAMMARS entry`);
    assert.ok(grammar.version || grammar.note, `${name}: record a version, or say why there is none`);
  }
});

test('every notices file ships in its package', () => {
  for (const target of TARGETS) {
    const manifest = JSON.parse(readFileSync(join(REPO, target.dir, 'package.json'), 'utf8'));
    assert.ok(manifest.files.includes('THIRD_PARTY_NOTICES'), `${target.dir}: add THIRD_PARTY_NOTICES to "files"`);
  }
});
