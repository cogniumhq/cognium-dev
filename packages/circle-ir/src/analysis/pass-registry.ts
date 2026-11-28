/**
 * The pass registry: every analysis pass with its canonical number, rule_id,
 * category, CWE, SARIF level and status. One home for the registry, read by
 * the CLI's `passes` command and the MCP server's `cognium://passes` resource
 * (the one-CLI plan, OD5).
 *
 * The rows are generated from `docs/PASSES.md` by
 * `scripts/gen-pass-registry.mjs`; `npm run passes:check` and
 * `tests/analysis/pass-registry.test.ts` fail when the two drift.
 */
import type { PassCategory } from '../types/index.js';
import { GENERATED_PASS_REGISTRY } from './pass-registry.generated.js';

export interface PassRegistryEntry {
  /** Canonical number in docs/PASSES.md (e.g. "20", "90a"). */
  readonly number: string;
  /** The rule_id findings carry. */
  readonly rule_id: string;
  readonly category: PassCategory;
  /** CWE ids, empty when the pass maps to none. */
  readonly cwe: readonly string[];
  /** SARIF level. */
  readonly level: string;
  /** shipped, phase-N, removed, ... as docs/PASSES.md states it. */
  readonly status: string;
  /** First sentence of the docs/PASSES.md description. */
  readonly description: string;
}

/** Every pass in docs/PASSES.md, in document order. */
export const PASS_REGISTRY: readonly PassRegistryEntry[] = GENERATED_PASS_REGISTRY;

/** Passes whose status is `shipped`. */
export function shippedPasses(category?: PassCategory): PassRegistryEntry[] {
  return PASS_REGISTRY.filter((p) => p.status === 'shipped' && (category === undefined || p.category === category));
}

/** Look up one pass by rule_id. */
export function getPassInfo(ruleId: string): PassRegistryEntry | undefined {
  return PASS_REGISTRY.find((p) => p.rule_id === ruleId);
}
