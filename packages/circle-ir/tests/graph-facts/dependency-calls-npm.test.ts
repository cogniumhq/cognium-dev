/**
 * dependency-calls@0.1 for one npm package. The graph records the bare package
 * on an external site; a test covers the call only when its path reaches the
 * function that makes it. A global and a built-in method are not that package.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { loadLanguage } from '../../src/core/parser.js';
import { buildTsCallGraph } from '../../src/navigation/index.js';
import { dependencyCalls } from '../../src/graph-facts/index.js';

const wasmDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist', 'wasm');
beforeAll(async () => {
  await loadLanguage('tsx', join(wasmDir, 'tree-sitter-tsx.wasm'));
});

const files = (src: Record<string, string>) => Object.entries(src).map(([path, code]) => ({ path, code }));

describe('dependencyCalls for an npm package', () => {
  it('names semver.gt and the test that reaches it', async () => {
    const g = await buildTsCallGraph(files({
      'src/check.js': "import semver from 'semver';\nexport function check(v) {\n  return semver.gt(v, '1.0.0');\n}\n",
      'src/check.test.js': "import { check } from './check.js';\ntest('gt', () => { check('2.0.0'); });\n",
    }));
    const site = g.unresolved.find(u => u.methodName === 'gt');
    expect(site?.package).toBe('semver');
    const r = dependencyCalls(g, { ecosystem: 'npm', package: 'semver' });
    expect(r.scheme).toBe('dependency-calls@0.1');
    expect(r.artifact).toBe('semver');
    expect(r.calls.map(c => c.receiver + '.' + c.methodName)).toEqual(['semver.gt']);
    expect(r.calls[0].tests.length).toBeGreaterThan(0);
    expect(r.calls[0].tests.every(t => t.class === 'strong')).toBe(true);
    expect(r.uncovered).toBe(0);
    expect(r.covered).toBe(true);
    expect(r.unattributed).toBe(0);
  });

  it('leaves a call with no test path uncovered', async () => {
    const g = await buildTsCallGraph(files({
      'src/check.js': "import semver from 'semver';\nexport function check(v) { return semver.gt(v, '1.0.0'); }\n",
    }));
    const r = dependencyCalls(g, { ecosystem: 'npm', package: 'semver' });
    expect(r.calls).toHaveLength(1);
    expect(r.calls[0].tests).toEqual([]);
    expect(r.covered).toBe(false);
  });

  it('follows one hop from a call on the import', async () => {
    const g = await buildTsCallGraph(files({
      'src/a.js': "import axios from 'axios';\nexport function load() { const c = axios.create(); return c.get('/x'); }\n",
    }));
    const r = dependencyCalls(g, { ecosystem: 'npm', package: 'axios' });
    expect(r.calls.map(c => c.methodName).sort()).toEqual(['create', 'get']);
  });

  it('does not count a global, a built-in method, or another package', async () => {
    const g = await buildTsCallGraph(files({
      'src/a.js': "import semver from 'semver';\nimport leftPad from 'left-pad';\nexport function check(v) { console.log(v.trim()); leftPad(v); return semver.gt(v, '1'); }\n",
    }));
    const r = dependencyCalls(g, { ecosystem: 'npm', package: 'semver' });
    expect(r.calls.map(c => c.methodName)).toEqual(['gt']);
    expect(r.unattributed).toBe(0);
  });

  it('keeps an unbound call unattributed', async () => {
    const g = await buildTsCallGraph(files({
      'src/a.js': "import semver from 'semver';\nexport function check(v) { mystery(v); return semver.valid(v); }\n",
    }));
    const r = dependencyCalls(g, { ecosystem: 'npm', package: 'semver' });
    expect(r.calls.map(c => c.methodName)).toEqual(['valid']);
    expect(r.unattributedSites.map(u => u.methodName)).toEqual(['mystery']);
  });
});
