/**
 * Unit tests for PythonReceiverTaintFormatPass (CWE-134) — direct
 * PassContext fixtures, complementing the end-to-end tests in
 * python-receiver-taint-format.test.ts (which drive the pass through
 * analyze()).
 *
 * The existing e2e tests cover the happy paths (tainted .format /
 * .format_map fires, literal/complex receivers do not). They do not
 * reach, in the full pipeline, several refusal/edge branches of the
 * pass itself:
 *   - non-Python language short-circuit,
 *   - taint sources whose `variable` is missing/empty/non-string,
 *   - a .format call with no receiver at all,
 *   - the (line, receiver) de-duplication guard,
 *   - case-sensitivity of the method name (`Format` must not fire),
 *   - underscore/digit bare identifiers (`_ok9` is valid, `9bad` is not).
 * Those branches are the pass's false-positive guards: if they regress,
 * every Python file with a stray `.format(` gains a spurious CWE-134
 * finding. Driving run() with a synthetic PassContext (the style used
 * by missing-guard-dom.test.ts et al.) reaches them deterministically.
 */

import { describe, it, expect } from 'vitest';
import { PythonReceiverTaintFormatPass } from '../../../src/analysis/passes/python-receiver-taint-format-pass.js';
import { CodeGraph } from '../../../src/graph/index.js';
import type { PassContext, SastFinding } from '../../../src/graph/analysis-pass.js';
import type { CircleIR } from '../../../src/types/index.js';

// ---------------------------------------------------------------------------
// Fixture helpers (mirrors missing-guard-dom.test.ts)
// ---------------------------------------------------------------------------

type CallFixture = { method_name: string; receiver: string | null; location: { line: number; column: number } };

function makeCall(method_name: string, receiver: string | null, line = 10): CallFixture {
  return { method_name, receiver, location: { line, column: 0 } };
}

function makeIR(overrides: {
  calls?: CallFixture[];
  sources?: Array<Record<string, unknown>>;
  file?: string;
} = {}): CircleIR {
  return {
    meta: { circle_ir: '3.0', file: overrides.file ?? 'handler.py', language: 'python', loc: 30, hash: '' },
    types: [],
    calls: (overrides.calls ?? []) as unknown as CircleIR['calls'],
    cfg: { blocks: [], edges: [] },
    dfg: { defs: [], uses: [], chains: [] },
    taint: {
      sources: (overrides.sources ?? []) as unknown as CircleIR['taint']['sources'],
      sinks: [],
      sanitizers: [],
    },
    imports: [],
    exports: [],
    unresolved: [],
    enriched: {},
  } as CircleIR;
}

function makeCtx(ir: CircleIR, language = 'python'): PassContext & { findings: SastFinding[] } {
  const graph = new CodeGraph(ir);
  const findings: SastFinding[] = [];
  const results = new Map<string, unknown>();
  return {
    graph,
    code: '',
    language,
    config: { sources: [], sinks: [] } as unknown as PassContext['config'],
    getResult: <T>(name: string) => results.get(name) as T,
    hasResult: (name: string) => results.has(name),
    addFinding: (f: SastFinding) => { findings.push(f); },
    findings,
  };
}

const pass = new PythonReceiverTaintFormatPass();

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('PythonReceiverTaintFormatPass (unit)', () => {
  it('is a security pass named python-receiver-taint-format', () => {
    expect(pass.name).toBe('python-receiver-taint-format');
    expect(pass.category).toBe('security');
  });

  it('refuses non-Python files even when the receiver is tainted', () => {
    const ir = makeIR({
      calls: [makeCall('format', 'fmt')],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir, 'java');
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('emits nothing when there are no taint sources at all', () => {
    const ir = makeIR({ calls: [makeCall('format', 'fmt')], sources: [] });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('ignores sources with missing, empty or non-string variable names', () => {
    const ir = makeIR({
      calls: [makeCall('format', 'fmt')],
      sources: [
        { variable: '' },
        { variable: undefined },
        { variable: 123 },
        { variable: null },
        {},
        { variable: 'other' },
      ],
    });
    const ctx = makeCtx(ir);
    // 'other' is a valid tainted name, but the receiver is 'fmt', so
    // nothing fires — proving the empty/non-string entries did not
    // accidentally register 'fmt' (or crash).
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('fires for a tainted bare-identifier receiver with the full CWE-134 finding shape', () => {
    const ir = makeIR({
      calls: [makeCall('format', 'fmt', 7)],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 1 });
    expect(ctx.findings).toHaveLength(1);
    const f = ctx.findings[0];
    expect(f.id).toBe('format_string-handler.py-7-fmt-format');
    expect(f.pass).toBe('python-receiver-taint-format');
    expect(f.category).toBe('security');
    expect(f.rule_id).toBe('format_string');
    expect(f.cwe).toBe('CWE-134');
    expect(f.severity).toBe('medium');
    expect(f.level).toBe('warning');
    expect(f.file).toBe('handler.py');
    expect(f.line).toBe(7);
    expect(f.message).toContain('`fmt`');
    expect(f.message).toContain('`format(...)`');
  });

  it('fires for format_map with its own method name in the finding id/message', () => {
    const ir = makeIR({
      calls: [makeCall('format_map', 'fmt', 9)],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 1 });
    expect(ctx.findings[0].id).toBe('format_string-handler.py-9-fmt-format_map');
    expect(ctx.findings[0].message).toContain('`format_map(...)`');
  });

  it('de-duplicates a second identical (line, receiver) call', () => {
    const ir = makeIR({
      calls: [
        makeCall('format', 'fmt', 5),
        makeCall('format', 'fmt', 5),
        makeCall('format', 'fmt', 6),
      ],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 2 });
    expect(ctx.findings.map(f => f.line)).toEqual([5, 6]);
  });

  it('does not fire for unrelated methods or case variants', () => {
    const ir = makeIR({
      calls: [
        makeCall('upper', 'fmt', 1),
        makeCall('Format', 'fmt', 2),
        makeCall('FORMAT_MAP', 'fmt', 3),
        makeCall('format_map_extra', 'fmt', 4),
      ],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('skips a format call with no receiver', () => {
    const ir = makeIR({
      calls: [makeCall('format', null, 3)],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
  });

  it('skips complex receivers even when a component name is tainted', () => {
    const ir = makeIR({
      calls: [
        makeCall('format', 'obj.fmt', 1),
        makeCall('format', '"literal"', 2),
        makeCall('format', 'get_fmt()', 3),
        makeCall('format', 'fmt ', 4),
        makeCall('format', '9fmt', 5),
      ],
      sources: [{ variable: 'fmt' }, { variable: 'obj.fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('accepts underscore-prefixed and digit-containing bare identifiers', () => {
    const ir = makeIR({
      calls: [
        makeCall('format', '_ok9', 1),
        makeCall('format', 'fmt2', 2),
        makeCall('format', '_', 3),
      ],
      sources: [{ variable: '_ok9' }, { variable: 'fmt2' }, { variable: '_' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 3 });
    expect(ctx.findings.map(f => f.id)).toEqual([
      'format_string-handler.py-1-_ok9-format',
      'format_string-handler.py-2-fmt2-format',
      'format_string-handler.py-3-_-format',
    ]);
  });

  it('does not fire when the receiver is a valid identifier but not tainted', () => {
    const ir = makeIR({
      calls: [makeCall('format', 'clean', 4)],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    expect(pass.run(ctx)).toEqual({ findingsEmitted: 0 });
    expect(ctx.findings).toEqual([]);
  });

  it('uses the IR file name in every finding id', () => {
    const ir = makeIR({
      file: 'views.py',
      calls: [makeCall('format', 'fmt', 42)],
      sources: [{ variable: 'fmt' }],
    });
    const ctx = makeCtx(ir);
    pass.run(ctx);
    expect(ctx.findings[0].id).toContain('format_string-views.py-42-fmt-format');
    expect(ctx.findings[0].file).toBe('views.py');
  });
});
