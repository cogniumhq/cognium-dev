/**
 * cognium-dev#1719 — C# analyze() throughput on member-heavy files.
 *
 * Generated API listings and model factories (one file, thousands of members,
 * each with a tiny body) made `analyze()` super-linear: god-class, the
 * complexity and cohesion metrics and the variable-shadowing scope graph each
 * scanned every CFG block / DFG def once per method. A 11k-line listing took
 * about 9-14 CPU seconds; after indexing those scans by line it takes 3-4.
 *
 * The file below has the same shape. The budget is CPU time of this test
 * process (`process.cpuUsage()`), not wall time: on a loaded host the wall
 * clock ran to 26-29 s while the analysis used about 4 CPU seconds. The
 * super-linear version needed several times the budget.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

// 500 classes × 20 methods ≈ 12.5k lines. On the shared 2-CPU machine where
// this was measured, the old code took about 41 CPU seconds on this file and
// the fixed code under 5.
const CLASSES = 500;
const METHODS = 20;
const CPU_BUDGET_MS = 15_000;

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

  it('a generated listing with thousands of methods stays inside its budget', async () => {
    const code = listing(CLASSES, METHODS);
    const start = process.cpuUsage();
    const ir = await analyze(code, 'Listing.cs', 'csharp');
    const used = process.cpuUsage(start);
    const cpuMs = (used.user + used.system) / 1000;

    // The IR is complete: every class and method is present, and the
    // per-method metrics were computed (one cyclomatic value per method).
    expect(ir.types.filter(t => t.kind === 'class')).toHaveLength(CLASSES);
    const methods = ir.types.reduce((n, t) => n + t.methods.length, 0);
    expect(methods).toBeGreaterThanOrEqual(CLASSES * METHODS);
    const cc = ir.metrics?.metrics.filter(m => m.name === 'cyclomatic_complexity') ?? [];
    expect(cc.length).toBe(methods);
    // Each `Get` body has one `if`, so its CFG-derived complexity is 2.
    const getters = cc.filter(m => m.description?.startsWith('method: Get'));
    expect(getters).toHaveLength(CLASSES * METHODS);
    expect(getters.every(m => m.value === 2)).toBe(true);

    expect(cpuMs).toBeLessThan(CPU_BUDGET_MS);
  }, 120_000);
});
