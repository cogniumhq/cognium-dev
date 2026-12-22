/**
 * #1309 S2 — SARIF CWE taxonomies and result taxa wired to getEmittedCwes().
 */

import { describe, it, expect } from 'vitest';
import {
  applyCweTaxaToSarifResult,
  applyCweTaxonomyToSarifLog,
  applyCweTaxonomyToSarifRun,
  applyCweTaxonomyToSarifRunResults,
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

  it('applyCweTaxonomyToSarifRunResults wires run taxonomies and per-result taxa (S3)', () => {
    const run = {
      tool: { driver: { name: 'circle-ir' } },
      results: [
        { ruleId: 'sql-injection', message: { text: 'sink' } },
        { ruleId: 'dead-code', message: { text: 'unreachable' } },
      ],
    };
    applyCweTaxonomyToSarifRunResults(run, ['CWE-89', undefined]);
    expect(run.taxonomies?.length).toBe(1);
    expect(run.tool.driver?.supportedTaxonomies?.length).toBe(1);
    expect(run.results[0]!.taxa).toEqual(cweResultTaxa('CWE-89'));
    expect(run.results[1]!.taxa).toBeUndefined();
  });

  it('applyCweTaxaToSarifResult clears taxa when CWE is absent', () => {
    const result = { taxa: cweResultTaxa('CWE-22') };
    applyCweTaxaToSarifResult(result, undefined);
    expect(result.taxa).toBeUndefined();
  });

  it('applyCweTaxonomyToSarifLog applies to each run', () => {
    const log = {
      runs: [
        { results: [{ ruleId: 'xss' }] },
        { results: [{ ruleId: 'path-traversal' }] },
      ],
    };
    applyCweTaxonomyToSarifLog(log, [['CWE-79'], ['CWE-22']]);
    expect(log.runs[0]!.taxonomies?.length).toBe(1);
    expect(log.runs[0]!.results[0]!.taxa?.[0]?.id).toBe('79');
    expect(log.runs[1]!.results[0]!.taxa?.[0]?.id).toBe('22');
  });
});