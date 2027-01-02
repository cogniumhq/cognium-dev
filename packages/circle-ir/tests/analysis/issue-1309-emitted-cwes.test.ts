/**
 * #1309 — pin emitted CWE ids from shipped passes + CWE 5.0 policy (exempt quality ids, no CWE-377).
 */

import { describe, it, expect } from 'vitest';
import {
  assertEmittedCwesCwe5Policy,
  CWE_5_QUALITY_EXEMPT,
  getEmittedCwes,
} from '../../src/analysis/emitted-cwes.js';

/** Pinned 2026-12-10 from docs/PASSES.md shipped rows (regenerate when PASSES.md CWE columns change). */
const PINNED_SHIPPED_PASS_CWES = [
  'CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-90', 'CWE-94', 'CWE-113', 'CWE-117', 'CWE-134',
  'CWE-190', 'CWE-200', 'CWE-209', 'CWE-252', 'CWE-256', 'CWE-261', 'CWE-295', 'CWE-306', 'CWE-321', 'CWE-326', 'CWE-327', 'CWE-328', 'CWE-329', 'CWE-330', 'CWE-346', 'CWE-347', 'CWE-352', 'CWE-390', 'CWE-396', 'CWE-400', 'CWE-434',
  'CWE-476', 'CWE-494', 'CWE-501', 'CWE-502', 'CWE-523', 'CWE-524', 'CWE-532', 'CWE-561', 'CWE-601',
  'CWE-611',
  'CWE-613', 'CWE-614', 'CWE-639', 'CWE-643', 'CWE-668', 'CWE-672', 'CWE-675', 'CWE-770', 'CWE-772',
  'CWE-776', 'CWE-798', 'CWE-829', 'CWE-835', 'CWE-862', 'CWE-915', 'CWE-916', 'CWE-918', 'CWE-942',
  'CWE-943', 'CWE-1021', 'CWE-1046', 'CWE-1047', 'CWE-1049', 'CWE-1050', 'CWE-1060', 'CWE-1086',
  'CWE-1109', 'CWE-1321', 'CWE-1333', 'CWE-1336', 'CWE-1427',
] as const;

describe('#1309 — emitted CWE ids from shipped passes', () => {
  const emitted = getEmittedCwes();

  it('matches the pinned shipped-pass CWE table', () => {
    expect(emitted.fromShippedPasses).toEqual([...PINNED_SHIPPED_PASS_CWES]);
  });

  it('lists the four quality exemptions explicitly', () => {
    expect(emitted.exempt).toEqual(CWE_5_QUALITY_EXEMPT);
    for (const c of CWE_5_QUALITY_EXEMPT) {
      expect(emitted.fromShippedPasses).toContain(c);
    }
  });

  it('satisfies CWE 5.0 emit policy (no deprecated CWE-377)', () => {
    expect(() => assertEmittedCwesCwe5Policy(emitted)).not.toThrow();
    expect(emitted.fromShippedPasses).not.toContain('CWE-377');
  });
});