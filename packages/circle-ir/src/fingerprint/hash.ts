/**
 * Hashes over a labelled PDG: an exact, order-free hash and
 * Weisfeiler-Lehman feature bags for similarity.
 */

import { digest128 } from '../stable-ids/hash.js';
import type { Pdg } from './graph.js';

export const FINGERPRINT_SCHEME = 'fp@0' as const;
export type FingerprintScheme = typeof FINGERPRINT_SCHEME;

/** One WL depth: the multiset of node colours of iterations 0..depth. */
export interface WlFeatures {
  depth: number;
  /** Digest of the sorted feature bag; equal bags give equal digests. */
  digest: string;
  /** `[colour, count]`, sorted by colour. */
  features: [string, number][];
}

/**
 * A fast 64-bit string hash for intermediate colours (two independent 32-bit
 * FNV-1a style streams), printed as 16 hex characters. Only the final
 * fingerprints use the 128-bit BLAKE3 digest.
 */
function colourHash(parts: readonly string[]): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193 ^ 0x5bd1e995;
  for (const p of parts) {
    for (let i = 0; i < p.length; i++) {
      const c = p.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193);
      h2 = Math.imul(h2 ^ c, 0x5bd1e995);
      h2 ^= h2 >>> 15;
    }
    h1 = Math.imul(h1 ^ 0, 0x01000193);
    h2 = Math.imul(h2 ^ 0xff, 0x5bd1e995);
  }
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b); h1 ^= h1 >>> 13;
  h2 ^= h2 >>> 16; h2 = Math.imul(h2, 0xc2b2ae35); h2 ^= h2 >>> 13;
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}

function refine(pdg: Pdg, colours: string[]): string[] {
  const neigh: string[][] = colours.map(() => []);
  for (const e of pdg.edges) {
    neigh[e.from].push(`o${e.label}>${colours[e.to]}`);
    neigh[e.to].push(`i${e.label}<${colours[e.from]}`);
  }
  return colours.map((c, i) => colourHash(['w', c, ...neigh[i].sort()]));
}

function initial(pdg: Pdg): string[] {
  return pdg.nodes.map(n => colourHash(['n', n.label]));
}

function distinct(c: string[]): number {
  return new Set(c).size;
}

/**
 * Both fingerprints from one colour refinement. `fp_exact`: refine until the
 * partition stops splitting, then hash the sorted colours and sorted coloured
 * edges; source order never enters, so reordering independent statements
 * keeps it. (Colour refinement cannot tell apart every pair of
 * non-isomorphic graphs; such pairs collide.) `fp_wl`: the bag of colours of
 * iterations 0..d for d = 1..maxDepth.
 */
export function fingerprintGraph(pdg: Pdg, maxDepth = 3): { exact: string; wl: WlFeatures[] } {
  const wl: WlFeatures[] = [];
  const bag = new Map<string, number>();
  let colours = initial(pdg);
  for (const c of colours) bag.set(c, (bag.get(c) ?? 0) + 1);
  let classes = distinct(colours);
  let stable: string[] | null = null;
  const limit = Math.max(maxDepth, pdg.nodes.length);
  for (let d = 1; d <= limit && (stable === null || d <= maxDepth); d++) {
    const next = refine(pdg, colours);
    if (stable === null) {
      const k = distinct(next);
      if (k === classes) stable = next;
      classes = k;
    }
    colours = next;
    if (d <= maxDepth) {
      for (const c of colours) bag.set(c, (bag.get(c) ?? 0) + 1);
      const features = [...bag.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      wl.push({ depth: d, digest: digest128([FINGERPRINT_SCHEME, `wl${d}`, ...features.map(([c, k]) => `${c}*${k}`)]), features });
    }
  }
  const final = stable ?? colours;
  const edges = pdg.edges.map(e => `${final[e.from]}>${e.label}>${final[e.to]}`).sort();
  const exact = digest128([FINGERPRINT_SCHEME, 'exact', ...[...final].sort(), '|', ...edges]);
  return { exact, wl };
}

/** Weighted Jaccard similarity of two feature bags (1 = same bag, 0 = nothing shared). */
export function wlSimilarity(a: WlFeatures, b: WlFeatures): number {
  const ma = new Map(a.features);
  const mb = new Map(b.features);
  let min = 0;
  let max = 0;
  for (const k of new Set([...ma.keys(), ...mb.keys()])) {
    const x = ma.get(k) ?? 0;
    const y = mb.get(k) ?? 0;
    min += Math.min(x, y);
    max += Math.max(x, y);
  }
  return max === 0 ? 1 : min / max;
}
