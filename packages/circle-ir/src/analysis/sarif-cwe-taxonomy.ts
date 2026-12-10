/**
 * SARIF 2.1 CWE taxonomy helpers (cognium-dev#1309, S2).
 *
 * Builds run-level `taxonomies` and per-result `taxa` for the CWE ids
 * `getEmittedCwes()` reports. Downstream SARIF formatters attach these to runs.
 */

import { PASS_REGISTRY } from './pass-registry.js';
import { getEmittedCwes, type EmittedCwes } from './emitted-cwes.js';

/** Standard CWE taxonomy guid (MITRE), stable across CWE versions. */
export const CWE_SARIF_TAXONOMY_GUID = 'A9282C88-F1FE-4A01-8137-E8D2A037AB82';

/** CWE catalogue version pinned for emitted-id reporting. */
export const CWE_SARIF_TAXONOMY_VERSION = '5.0';

const CWE_TAXONOMY_URI = 'https://cwe.mitre.org/';

export interface SarifTaxonomyTaxon {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
}

export interface SarifCweTaxonomyComponent {
  readonly name: 'CWE';
  readonly version: string;
  readonly guid: typeof CWE_SARIF_TAXONOMY_GUID;
  readonly informationUri: string;
  readonly organization: 'MITRE';
  readonly shortDescription: { readonly text: string };
  readonly isComprehensive: false;
  readonly taxa: SarifTaxonomyTaxon[];
}

export interface SarifSupportedTaxonomyRef {
  readonly name: 'CWE';
  readonly guid: typeof CWE_SARIF_TAXONOMY_GUID;
}

export interface SarifReportingDescriptorReference {
  readonly id: string;
  readonly toolComponent: SarifSupportedTaxonomyRef;
}

/** `CWE-79` → `79` for SARIF taxon ids. */
export function cweNumericId(cwe: string): string {
  const m = /^CWE-(\d+)$/i.exec(cwe.trim());
  if (!m) throw new Error(`not a CWE id: ${cwe}`);
  return m[1]!;
}

const cweDescriptionById = ((): ReadonlyMap<string, string> => {
  const map = new Map<string, string>();
  for (const pass of PASS_REGISTRY) {
    for (const cwe of pass.cwe) {
      if (!map.has(cwe)) map.set(cwe, pass.description);
    }
  }
  return map;
})();

function taxonForCwe(cwe: string): SarifTaxonomyTaxon {
  const id = cweNumericId(cwe);
  const blurb = cweDescriptionById.get(cwe) ?? `MITRE weakness ${cwe}`;
  return {
    id,
    name: cwe.toUpperCase(),
    shortDescription: { text: blurb },
  };
}

/** Run-level CWE taxonomy listing every emitted weakness id. */
export function buildCweSarifTaxonomy(emitted: EmittedCwes = getEmittedCwes()): SarifCweTaxonomyComponent {
  const taxa = emitted.fromShippedPasses.map(taxonForCwe);
  return {
    name: 'CWE',
    version: CWE_SARIF_TAXONOMY_VERSION,
    guid: CWE_SARIF_TAXONOMY_GUID,
    informationUri: CWE_TAXONOMY_URI,
    organization: 'MITRE',
    shortDescription: { text: 'MITRE Common Weakness Enumeration' },
    isComprehensive: false,
    taxa,
  };
}

/** Reference for `tool.driver.supportedTaxonomies`. */
export function cweSupportedTaxonomyRef(): SarifSupportedTaxonomyRef {
  return { name: 'CWE', guid: CWE_SARIF_TAXONOMY_GUID };
}

/** Per-result `taxa` entry when the finding carries a CWE id. */
export function cweResultTaxa(cwe: string | undefined): SarifReportingDescriptorReference[] | undefined {
  if (!cwe) return undefined;
  return [{
    id: cweNumericId(cwe),
    toolComponent: cweSupportedTaxonomyRef(),
  }];
}

/** Attach CWE taxonomy metadata to a SARIF run object (mutates in place). */
export function applyCweTaxonomyToSarifRun(run: {
  taxonomies?: SarifCweTaxonomyComponent[];
  tool?: { driver?: { supportedTaxonomies?: SarifSupportedTaxonomyRef[] } };
}): void {
  const taxonomy = buildCweSarifTaxonomy();
  run.taxonomies = [taxonomy];
  if (!run.tool) run.tool = {};
  if (!run.tool.driver) run.tool.driver = {} as { supportedTaxonomies?: SarifSupportedTaxonomyRef[] };
  run.tool.driver.supportedTaxonomies = [cweSupportedTaxonomyRef()];
}

export interface SarifResultCweTaxaCarrier {
  taxa?: SarifReportingDescriptorReference[];
}

/** Set per-result `taxa` from a CWE id (mutates in place). */
export function applyCweTaxaToSarifResult<T extends SarifResultCweTaxaCarrier>(
  result: T,
  cwe: string | undefined,
): T {
  const taxa = cweResultTaxa(cwe);
  if (taxa) result.taxa = taxa;
  else delete result.taxa;
  return result;
}

export interface SarifRunWithResults extends SarifResultCweTaxaCarrier {
  results?: Array<SarifResultCweTaxaCarrier & { ruleId?: string }>;
  taxonomies?: SarifCweTaxonomyComponent[];
  tool?: { driver?: { supportedTaxonomies?: SarifSupportedTaxonomyRef[] } };
}

/**
 * Wire run-level CWE taxonomies and per-result `taxa` for shipped findings.
 * Call after building SARIF results from `SastFinding.cwe`.
 */
export function applyCweTaxonomyToSarifRunResults(
  run: SarifRunWithResults,
  cweByResult: ReadonlyArray<string | undefined>,
): void {
  applyCweTaxonomyToSarifRun(run);
  const results = run.results ?? [];
  const n = Math.min(results.length, cweByResult.length);
  for (let i = 0; i < n; i++) {
    applyCweTaxaToSarifResult(results[i]!, cweByResult[i]);
  }
}

export interface SarifLogWithRuns {
  runs?: SarifRunWithResults[];
}

/** Apply CWE taxonomy wiring to every run in a SARIF log (mutates in place). */
export function applyCweTaxonomyToSarifLog(
  log: SarifLogWithRuns,
  cweByRunResult?: ReadonlyArray<ReadonlyArray<string | undefined>>,
): void {
  const runs = log.runs ?? [];
  for (let r = 0; r < runs.length; r++) {
    const cwes = cweByRunResult?.[r];
    if (cwes) applyCweTaxonomyToSarifRunResults(runs[r]!, cwes);
    else applyCweTaxonomyToSarifRun(runs[r]!);
  }
}