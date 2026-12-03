import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PASS_REGISTRY, shippedPasses, getPassInfo } from '../../src/index.js';
// @ts-expect-error — plain .mjs script, no types
import { parsePassesMarkdown, render } from '../../scripts/gen-pass-registry.mjs';

const root = join(__dirname, '..', '..');

describe('pass registry', () => {
  it('matches docs/PASSES.md (run `npm run passes:gen` when this fails)', () => {
    const md = readFileSync(join(root, 'docs', 'PASSES.md'), 'utf8');
    const expected = render(parsePassesMarkdown(md));
    const committed = readFileSync(join(root, 'src', 'analysis', 'pass-registry.generated.ts'), 'utf8');
    expect(committed).toBe(expected);
  });

  it('has unique rule_ids and valid categories', () => {
    const ids = PASS_REGISTRY.map((p) => p.rule_id);
    expect(new Set(ids).size).toBe(ids.length);
    const cats = new Set(['security', 'reliability', 'performance', 'maintainability', 'architecture']);
    for (const p of PASS_REGISTRY) {
      expect(cats.has(p.category)).toBe(true);
      for (const c of p.cwe) expect(c).toMatch(/^CWE-\d+$/);
      expect(p.description.length).toBeGreaterThan(0);
    }
  });

  it('covers every category and only passes circle-ir runs', () => {
    for (const c of ['security', 'reliability', 'performance', 'maintainability', 'architecture'] as const) {
      expect(shippedPasses(c).length).toBeGreaterThan(0);
    }
    expect(PASS_REGISTRY.every((p) => p.status === 'shipped' || p.status.startsWith('phase'))).toBe(true);
    expect(shippedPasses().length).toBeLessThanOrEqual(PASS_REGISTRY.length);
  });

  it('looks passes up by rule_id', () => {
    expect(getPassInfo('sql-injection')).toMatchObject({ category: 'security', cwe: ['CWE-89'] });
    expect(getPassInfo('null-deref')).toMatchObject({ category: 'reliability', level: 'error' });
    expect(getPassInfo('no-such-pass')).toBeUndefined();
  });

  it('names pass classes the pipeline registers', () => {
    // Spot-check: these rule_ids are the \`name\` of pass classes in src/analysis/passes/.
    const known = new Set(PASS_REGISTRY.map((p) => p.rule_id));
    for (const id of ['dead-code', 'resource-leak', 'blocking-main-thread', 'csrf-protection-disabled']) {
      expect(known.has(id)).toBe(true);
    }
  });
});
