/**
 * ValueShapeFlowGatePass
 *
 * Drops Python `log_injection` (CWE-117) flows whose tainted variable reaches
 * the logging call only through an expression that does not carry the value's
 * text: `len(x)`, `json.dumps(x)`, and, for a `**kwargs` dict, its keys
 * (`kwargs.keys()`, `list(kwargs)`, `sorted(kwargs)`, `for key in kwargs`).
 * See `py-log-value-shape.ts` for the rules and why they hold.
 *
 * Narrow by construction: Python only, `log_injection` only, and only when
 * the variable on the sink step appears on the sink line and every
 * occurrence of it there is inside a recognised shape. Anything else, such
 * as `kwargs['q']`, `kwargs.get('q')`, `list(kwargs.values())`, `kwargs`
 * itself or `json.dumps(kwargs) + kwargs['q']`, leaves the flow in place.
 * Only flows are gated; sources are untouched.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { InterproceduralPassResult } from './interprocedural-pass.js';
import type { MethodInfo, TaintFlowInfo } from '../../types/index.js';
import { pythonCatchAllParams } from '../python-web-params.js';
import { isKeyLoopVariable, logLineUsesOnlyValueShape } from '../py-log-value-shape.js';

export interface ValueShapeFlowGateResult {
  applied: boolean;
  dropped: number;
}

function enclosingMethod(methods: MethodInfo[], line: number): MethodInfo | undefined {
  let best: MethodInfo | undefined;
  for (const m of methods) {
    if (m.start_line <= line && line <= m.end_line) {
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
  }
  return best;
}

export class ValueShapeFlowGatePass implements AnalysisPass<ValueShapeFlowGateResult> {
  readonly name = 'value-shape-flow-gate';
  readonly category = 'security' as const;

  run(ctx: PassContext): ValueShapeFlowGateResult {
    const result: ValueShapeFlowGateResult = { applied: false, dropped: 0 };
    if (ctx.language !== 'python' || !ctx.hasResult('interprocedural')) return result;
    const flows: TaintFlowInfo[] = ctx.getResult<InterproceduralPassResult>('interprocedural').additionalFlows;
    result.applied = true;
    if (!flows.some(f => f.sink_type === 'log_injection')) return result;

    const methods = ctx.graph.ir.types.flatMap(t => t.methods);
    const lines = ctx.code.split('\n');

    let w = 0;
    for (const f of flows) {
      let keep = true;
      if (f.sink_type === 'log_injection' && f.path.length > 0) {
        const variable = f.path[f.path.length - 1]!.variable;
        const sinkText = lines[f.sink_line - 1] ?? '';
        const m = enclosingMethod(methods, f.sink_line);
        const dicts = new Set(m ? pythonCatchAllParams(lines, m.start_line) : []);
        if (variable && logLineUsesOnlyValueShape(sinkText, variable, dicts)) keep = false;
        else if (variable && m && dicts.size > 0 &&
          isKeyLoopVariable(lines.slice(m.start_line, f.sink_line - 1), variable, dicts)) keep = false;
      }
      if (keep) flows[w++] = f;
      else result.dropped++;
    }
    flows.length = w;
    return result;
  }
}
