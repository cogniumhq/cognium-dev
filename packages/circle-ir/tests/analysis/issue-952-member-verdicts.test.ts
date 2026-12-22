/**
 * cognium-ai#952: module and field verdicts follow their members, and a
 * Jest manual mock is an entry.
 *
 * `(handlers as any)[k]()` names the functions of that module, not every
 * function in the tree. `(this as any)[n]()` and an escaping `this` name the
 * class's fields. `src/lib/orphan.ts` has neither an importer nor such a use.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initParser } from '../../src/core/parser.js';
import { buildTsCallGraph } from '../../src/navigation/index.js';
import { deadCode, deadCodeConsistencyViolations } from '../../src/graph-facts/index.js';

beforeAll(async () => {
  await initParser();
});

const root = 'expo-app';
const file = (path: string, code: string[]) => ({ path: `${root}/${path}`, code: code.join('\n'), ids: { packageName: 'app' } });

const issuePkg = JSON.stringify({
  main: 'expo-router/entry',
  dependencies: { expo: '*', 'expo-router': '*', react: '*' },
  devDependencies: { jest: '*' },
});

function verdicts(files: ReturnType<typeof file>[], packageJson: string) {
  return buildTsCallGraph(files, { packages: [{ root, packageJson, appJson: '{}' }] }).then(g => {
    const r = deadCode(g);
    const v = Object.fromEntries(r.facts.map(f => [f.qualified_name, f.verdict]));
    return { g, r, v };
  });
}

describe('cognium-ai#952 member verdicts and Jest mocks', () => {
  const tree = [
    file('app/_layout.tsx', ['export default function Layout() { return null; }']),
    file('app/settings/index.tsx', [
      "import * as handlers from '../../src/lib/handlers';",
      'export default function Settings(p: { k: string }) { return (handlers as any)[p.k](); }',
    ]),
    file('src/lib/handlers.ts', [
      'export const VERSION = 3;',
      "export function onA() { return 'a'; }",
      "export function onB() { return 'b'; }",
    ]),
    file('src/lib/plugins.ts', [
      'export class Registry {',
      '  count = 0;',
      '  run(n: string) { return (this as any)[n](); }',
      '  helper() { return 1; }',
      '}',
    ]),
    file('src/lib/orphan.ts', ['export function neverCalled() { return 42; }']),
    file('__mocks__/expo-haptics.ts', ['export const impactAsync = () => {};']),
  ];

  it('the issue tree: handlers follow their members, orphan stays dead, the mock is an entry', async () => {
    const { g, r, v } = await verdicts(tree, issuePkg);

    expect(v['app/expo-app/src/lib/handlers:onA']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/handlers:onB']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/handlers']).not.toBe('dead');
    expect(v['app/expo-app/src/lib/handlers:VERSION']).not.toBe('dead');

    expect(v['app/expo-app/src/lib/orphan:neverCalled']).toBe('dead');
    expect(v['app/expo-app/src/lib/orphan']).toBe('dead');

    // Unreached class: the field is dead because the class is dead.
    expect(v['app/expo-app/src/lib/plugins']).toBe('dead');
    expect(v['app/expo-app/src/lib/plugins:Registry.count']).toBe('dead');
    expect(v['app/expo-app/src/lib/plugins:Registry.helper']).toBe('dead');

    const mockEntries = g.entries.filter(e => e.file.endsWith('__mocks__/expo-haptics.ts'));
    expect(mockEntries.length).toBeGreaterThan(0);
    expect(mockEntries.every(e => e.kind === 'test' && e.framework === 'jest')).toBe(true);
    expect(r.facts.some(f => f.file.includes('__mocks__/expo-haptics') && f.verdict === 'dead')).toBe(false);

    expect(deadCodeConsistencyViolations(r.facts, g)).toEqual([]);
  });

  it('a field read through this[...] follows a reached class', async () => {
    const { g, r, v } = await verdicts([
      file('app/_layout.tsx', ['export default function Layout() { return null; }']),
      file('app/reg.tsx', [
        "import { boot } from '../src/lib/plugins';",
        'export default function Page(n: string) { return boot(n); }',
      ]),
      file('src/lib/plugins.ts', [
        'export class Registry {',
        '  count = 0;',
        '  run(n: string) { return (this as any)[n](); }',
        '  helper() { return 1; }',
        '}',
        'export function boot(r: Registry, n: string) { return r.run(n); }',
      ]),
      file('src/lib/orphan.ts', ['export function neverCalled() { return 42; }']),
    ], issuePkg);

    expect(v['app/expo-app/src/lib/plugins:Registry.run']).toBe('live');
    expect(v['app/expo-app/src/lib/plugins:Registry.helper']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/plugins:Registry.count']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/plugins:Registry']).not.toBe('dead');
    expect(v['app/expo-app/src/lib/orphan:neverCalled']).toBe('dead');
    expect(deadCodeConsistencyViolations(r.facts, g)).toEqual([]);
  });

  it('a field follows the class when this escapes', async () => {
    const { g, r, v } = await verdicts([
      file('app/_layout.tsx', ['export default function Layout() { return null; }']),
      file('app/box.tsx', [
        "import { open } from '../src/lib/box';",
        'export default function Page() { return open(); }',
      ]),
      file('src/lib/box.ts', [
        'export class Box {',
        '  count = 0;',
        '  leak() { return this; }',
        '  helper() { return 1; }',
        '}',
        'export function open(b: Box) { return b.leak(); }',
      ]),
      file('src/lib/orphan.ts', ['export function neverCalled() { return 42; }']),
    ], issuePkg);

    expect(v['app/expo-app/src/lib/box:Box.leak']).toBe('live');
    expect(v['app/expo-app/src/lib/box:Box.count']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/box:Box']).not.toBe('dead');
    expect(v['app/expo-app/src/lib/box:Box.helper']).toBe('dead');
    expect(v['app/expo-app/src/lib/orphan']).toBe('dead');
    expect(deadCodeConsistencyViolations(r.facts, g)).toEqual([]);
  });

  it('a this[k] read, not only a call, opens the class fields', async () => {
    const { v } = await verdicts([
      file('app/_layout.tsx', ['export default function Layout() { return null; }']),
      file('app/reg.tsx', [
        "import { boot } from '../src/lib/plugins';",
        'export default function Page(n: string) { return boot(n); }',
      ]),
      file('src/lib/plugins.ts', [
        'export class Registry {',
        '  count = 0;',
        '  read(n: string) { return (this as any)[n]; }',
        '}',
        'export function boot(r: Registry, n: string) { return r.read(n); }',
      ]),
    ], issuePkg);
    expect(v['app/expo-app/src/lib/plugins:Registry.count']).toBe('may-be-live');
    expect(v['app/expo-app/src/lib/plugins:Registry']).not.toBe('dead');
  });

  it('package.json jest roots and testMatch are entries, and a jest key configures __mocks__', async () => {
    const packageJson = JSON.stringify({
      jest: { roots: ['<rootDir>/checks'], testMatch: ['<rootDir>/checks/**/*.check.ts'] },
    });
    const files = [
      file('checks/flow.check.ts', ['export function checkFlow() { return 1; }']),
      file('checks/note.ts', ['export function note() { return 2; }']),
      file('__mocks__/expo-haptics.ts', ['export const impactAsync = () => {};']),
      file('src/lib/orphan.ts', ['export function neverCalled() { return 42; }']),
    ];
    const g = await buildTsCallGraph(files, { packages: [{ root, packageJson, appJson: '{}' }] });
    const mock = g.entries.filter(e => e.file.endsWith('__mocks__/expo-haptics.ts'));
    const check = g.entries.filter(e => e.file.endsWith('checks/flow.check.ts'));
    expect(mock.length).toBeGreaterThan(0);
    expect(mock.every(e => e.kind === 'test')).toBe(true);
    expect(check.length).toBeGreaterThan(0);
    expect(check.every(e => e.kind === 'test' && e.framework === 'jest')).toBe(true);
    const facts = deadCode(g).facts;
    const v = Object.fromEntries(facts.map(f => [f.qualified_name, f.verdict]));
    expect(facts.some(f => f.file.includes('flow.check'))).toBe(false);
    expect(facts.some(f => f.file.includes('__mocks__/expo-haptics'))).toBe(false);
    expect(facts.find(f => f.qualified_name.endsWith(':note'))?.verdict).toBe('dead');
    expect(v['app/expo-app/src/lib/orphan:neverCalled']).toBe('dead');
  });
});
