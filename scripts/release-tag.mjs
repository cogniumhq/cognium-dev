#!/usr/bin/env node
/**
 * Resolve a release tag to the workspace it publishes, and refuse a tag whose
 * version is not the version in that workspace's package.json.
 *
 * The release workflow (.github/workflows/release.yml) runs this first, so a
 * tag pushed on the wrong commit, or with a typo in the version, fails before
 * anything is built, and nothing reaches npm.
 *
 * Tag format is `<short-name>-v<version>`, the format release.sh pushes:
 *
 *   circle-ir-v4.21.0              packages/circle-ir
 *   cognium-dev-v4.21.0            packages/cli
 *   code-facts-v0.2.0              packages/code-facts
 *   html-index-v0.4.0              packages/html-index
 *   project-profile-detect-v1.1.3  packages/project-profile-detect
 *
 * On success it prints GitHub Actions outputs, one `key=value` per line:
 *
 *   dir       the workspace directory
 *   name      the npm package name
 *   version   the version, equal to the tag's
 *   dist-tag  `latest`, or `next` for a prerelease (1.2.3-rc.1)
 *   requires  first-party packages this one pins exactly, as `name@version`
 *             separated by spaces; each must be on npm before this one is
 *             published (none does today)
 *
 * Usage: node scripts/release-tag.mjs <tag> [repo-root]
 */

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** Tag prefix → workspace directory, for every package this repo publishes. */
export const PACKAGES = {
  'circle-ir': 'packages/circle-ir',
  'cognium-dev': 'packages/cli',
  'code-facts': 'packages/code-facts',
  'html-index': 'packages/html-index',
  'project-profile-detect': 'packages/project-profile-detect',
};

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;

const readManifest = (root, dir) => JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));

/** Returns `{ dir, name, version, distTag, requires }`, or throws with the reason. */
export function resolveTag(tag, root) {
  const prefix = Object.keys(PACKAGES).find((short) => tag.startsWith(`${short}-v`));
  if (!prefix) {
    const known = Object.keys(PACKAGES).map((short) => `${short}-v<version>`).join(', ');
    throw new Error(`"${tag}" is not a release tag; expected one of ${known}`);
  }
  const tagVersion = tag.slice(prefix.length + 2);
  if (!SEMVER.test(tagVersion)) {
    throw new Error(`"${tag}" does not end in a semantic version (got "${tagVersion}")`);
  }

  const dir = PACKAGES[prefix];
  const manifest = readManifest(root, dir);
  if (manifest.private) {
    throw new Error(`${dir}/package.json is private; it cannot be published`);
  }
  if (manifest.version !== tagVersion) {
    throw new Error(
      `tag ${tag} says ${tagVersion}, but ${dir}/package.json says ${manifest.version}; ` +
        'tag the commit that carries the version bump',
    );
  }

  const workspaceNames = new Set(Object.values(PACKAGES).map((d) => readManifest(root, d).name));
  const requires = Object.entries(manifest.dependencies ?? {})
    .filter(([dep, spec]) => workspaceNames.has(dep) && SEMVER.test(spec))
    .map(([dep, spec]) => `${dep}@${spec}`);

  return {
    dir,
    name: manifest.name,
    version: manifest.version,
    distTag: tagVersion.includes('-') ? 'next' : 'latest',
    requires,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [tag, rootArg] = process.argv.slice(2);
  if (!tag) {
    console.error('usage: release-tag.mjs <tag> [repo-root]');
    process.exit(2);
  }
  try {
    const r = resolveTag(tag, resolve(rootArg ?? '.'));
    console.log(`dir=${r.dir}`);
    console.log(`name=${r.name}`);
    console.log(`version=${r.version}`);
    console.log(`dist-tag=${r.distTag}`);
    console.log(`requires=${r.requires.join(' ')}`);
  } catch (error) {
    console.error(`release tag: ${error.message}`);
    process.exit(1);
  }
}
