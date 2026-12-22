/**
 * pnpm catalogs: `catalog:` / `catalog:<name>` specifiers resolve from the
 * lockfile (importer entry or its top-level `catalogs:` section) or, without
 * a lockfile, from `pnpm-workspace.yaml`.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import {
  parseNpmDependencies,
  parsePnpmLockDependencies,
  parsePnpmLockImporterDependencies,
  collectDependencies,
  type Dependency,
} from '../../src/analysis/sbom.js';

const DIR = fileURLToPath(new URL('../fixtures/js-lockfiles/', import.meta.url));
const read = (f: string): string => readFileSync(DIR + f, 'utf-8');
const row = (d: Dependency): string => `${d.name}@${d.version} ${d.scope}${d.direct === undefined ? '' : d.direct ? ' direct' : ''}`;

describe('pnpm catalogs in pnpm-lock.yaml', () => {
  it('takes the version from the importer entry, else from the lockfile catalogs section', () => {
    expect(parsePnpmLockDependencies(read('pnpm-v9-catalogs.yaml')).map(row)).toEqual([
      'lodash@4.17.21 required direct',
      'react@17.0.2 required direct',
      'react@18.2.0 required direct',
      'semver@7.6.0 dev direct',
    ]);
  });

  it('resolves catalog entries per importer; an unknown catalog stays unresolved', () => {
    const sets = parsePnpmLockImporterDependencies(read('pnpm-v9-catalogs.yaml'));
    expect(sets.map((s) => [s.importer, s.dependencies.map(row)])).toEqual([
      ['.', ['lodash@4.17.21 required direct', 'react@18.2.0 required direct', 'semver@7.6.0 dev direct']],
      ['packages/legacy', ['react@17.0.2 required direct']],
    ]);
  });
});

describe('pnpm catalogs in package.json with pnpm-workspace.yaml', () => {
  it('uses the workspace catalog spec; unknown catalogs and packages are marked (unresolved)', () => {
    const deps = parseNpmDependencies(read('catalogs-package.json'), read('pnpm-workspace-catalogs.yaml'));
    expect(deps.map(row)).toEqual([
      'react@^18.2.0 required',
      'react-dom@^17.0.2 required',
      'lodash@4.17.21 required',
      'zod@~3.23.0 required',
      'left-pad@catalog:missing (unresolved) required',
      'express@^4.19.0 required',
      'vitest@catalog: (unresolved) dev',
    ]);
    expect(deps.find((d) => d.name === 'lodash')?.purl).toBe('pkg:npm/lodash@4.17.21');
    expect(deps.find((d) => d.name === 'left-pad')?.purl).toBe('pkg:npm/left-pad');
    expect(deps.find((d) => d.name === 'vitest')?.purl).toBe('pkg:npm/vitest');
  });

  it('marks every catalog specifier (unresolved) without a workspace file or with a malformed one', () => {
    for (const ws of [undefined, '', 'catalog: [unclosed', 'catalogs: 3']) {
      const deps = parseNpmDependencies(read('catalogs-package.json'), ws);
      expect(deps.find((d) => d.name === 'react')?.version).toBe('catalog: (unresolved)');
      expect(deps.find((d) => d.name === 'react-dom')?.version).toBe('catalog:react17 (unresolved)');
      expect(deps.find((d) => d.name === 'express')?.version).toBe('^4.19.0');
    }
  });

  it('collectDependencies reads pnpmWorkspace when no lockfile is supplied, and the lockfile when it is', () => {
    const packageJson = read('catalogs-package.json');
    const pnpmWorkspace = read('pnpm-workspace-catalogs.yaml');
    const noLock = collectDependencies({ js: { packageJson, pnpmWorkspace } });
    expect(noLock.find((d) => d.name === 'react')?.version).toBe('^18.2.0');
    const withLock = collectDependencies({ js: { packageJson, pnpmWorkspace, pnpmLock: read('pnpm-v9-catalogs.yaml') } });
    expect(withLock.filter((d) => d.name === 'react').map((d) => d.version)).toEqual(['17.0.2', '18.2.0']);
  });
});
