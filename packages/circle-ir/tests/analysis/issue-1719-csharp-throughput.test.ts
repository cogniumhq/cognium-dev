/**
 * cognium-dev#1719 — C# analyze() throughput on member-heavy files.
 *
 * Generated API listings and model factories (one file, thousands of members,
 * each with a tiny body) made `analyze()` super-linear: god-class, the
 * complexity and cohesion metrics and the variable-shadowing scope graph each
 * scanned every CFG block / DFG def once per method. A 11k-line listing took
 * about 9-14 CPU seconds; after indexing those scans by line it takes 3-4.
 *
 * The files below have the same shape. The check is on how CPU time grows,
 * not on an absolute budget: coverage instrumentation and a loaded CI runner
 * multiply the absolute cost several times over (one 12.5k-line listing went
 * from ~3 CPU s locally to ~17 s under coverage on CI), but they scale both
 * sizes alike. A 5x larger listing takes about 5x the time when the scans are
 * indexed; the super-linear version took about 12x. CPU time of this test
 * process (`process.cpuUsage()`) is used, not wall time.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

// SMALL and LARGE differ 5x in size (about 2.5k and 12.5k lines). Linear
// work gives a ratio near 5; the super-linear version grew about 12x.
const SMALL = 100;
const LARGE = 500;
const METHODS = 20;
const MAX_RATIO = 8;
// Loose absolute ceiling, kept only to catch a pathological slowdown even when
// both sizes slow down alike. Generous so coverage on a busy runner fits.
const CPU_CEILING_MS = 90_000;

function listing(classes: number, methodsPerClass: number): string {
  const out = ['using System;', '', 'namespace Generated.Listing', '{'];
  for (let c = 0; c < classes; c++) {
    out.push(`    public partial class Model${c}`, '    {', `        private int _limit${c};`, `        public Model${c}() { }`);
    for (let m = 0; m < methodsPerClass; m++) {
      out.push(
        `        public virtual string Get${m}(int value) { if (value > _limit${c}) { return "a"; } return null; }`,
      );
    }
    out.push('    }');
  }
  out.push('}', '');
  return out.join('\n');
}

describe('#1719: C# member-heavy files analyze in near-linear time', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  async function timed(classes: number) {
    const code = listing(classes, METHODS);
    const start = process.cpuUsage();
    const ir = await analyze(code, 'Listing.cs', 'csharp');
    const used = process.cpuUsage(start);
    return { ir, cpuMs: (used.user + used.system) / 1000 };
  }

  it('a generated listing with thousands of methods scales near-linearly', async () => {
    // Warm up the parser and JIT so the first measured run is not penalized.
    await timed(20);
    const small = await timed(SMALL);
    const { ir, cpuMs } = await timed(LARGE);

    // The IR is complete: every class and method is present, and the
    // per-method metrics were computed (one cyclomatic value per method).
    expect(ir.types.filter(t => t.kind === 'class')).toHaveLength(LARGE);
    const methods = ir.types.reduce((n, t) => n + t.methods.length, 0);
    expect(methods).toBeGreaterThanOrEqual(LARGE * METHODS);
    const cc = ir.metrics?.metrics.filter(m => m.name === 'cyclomatic_complexity') ?? [];
    expect(cc.length).toBe(methods);
    // Each `Get` body has one `if`, so its CFG-derived complexity is 2.
    const getters = cc.filter(m => m.description?.startsWith('method: Get'));
    expect(getters).toHaveLength(LARGE * METHODS);
    expect(getters.every(m => m.value === 2)).toBe(true);

    expect(cpuMs / small.cpuMs).toBeLessThan(MAX_RATIO);
    expect(cpuMs).toBeLessThan(CPU_CEILING_MS);
  }, 240_000);
});
