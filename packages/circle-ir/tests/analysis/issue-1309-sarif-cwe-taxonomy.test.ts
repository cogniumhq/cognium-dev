/**
 * #1309 S2 — SARIF CWE taxonomies and result taxa wired to getEmittedCwes().
 */

import { describe, it, expect } from 'vitest';
import {
  applyCweTaxonomyToSarifRun,
  buildCweSarifTaxonomy,
  cweNumericId,
  cweResultTaxa,
  CWE_SARIF_TAXONOMY_VERSION,
  getEmittedCwes,
} from '../../src/index.js';

describe('#1309 S2 — SARIF CWE taxonomy', () => {
  const emitted = getEmittedCwes();

  it('maps CWE ids to numeric SARIF taxon ids', () => {
    expect(cweNumericId('CWE-79')).toBe('79');
    expect(cweNumericId('cwe-22')).toBe('22');
  });

  it('lists every emitted CWE in run.taxonomies[0].taxa', () => {
    const taxonomy = buildCweSarifTaxonomy(emitted);
    expect(taxonomy.version).toBe(CWE_SARIF_TAXONOMY_VERSION);
    expect(taxonomy.isComprehensive).toBe(false);
    const ids = new Set(taxonomy.taxa.map((t) => `CWE-${t.id}`));
    for (const cwe of emitted.fromShippedPasses) {
      expect(ids.has(cwe)).toBe(true);
    }
    expect(taxonomy.taxa).toHaveLength(emitted.fromShippedPasses.length);
  });

  it('builds per-result taxa referencing the standard CWE taxonomy', () => {
    const taxa = cweResultTaxa('CWE-89');
    expect(taxa).toEqual([{
      id: '89',
      toolComponent: { name: 'CWE', guid: 'A9282C88-F1FE-4A01-8137-E8D2A037AB82' },
    }]);
    expect(cweResultTaxa(undefined)).toBeUndefined();
  });

  it('applyCweTaxonomyToSarifRun sets taxonomies and supportedTaxonomies', () => {
    const run: { taxonomies?: unknown[]; tool?: { driver?: { supportedTaxonomies?: unknown[] } } } = {};
    applyCweTaxonomyToSarifRun(run);
    expect(run.taxonomies?.length).toBe(1);
    expect(run.tool?.driver?.supportedTaxonomies?.length).toBe(1);
  });
});