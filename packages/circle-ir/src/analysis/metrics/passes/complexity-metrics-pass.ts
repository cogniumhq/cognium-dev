import type { MetricValue } from '../../../types/index.js';
import type { MetricPass, MetricContext } from '../metric-pass.js';
import { countExtraDecisions } from '../extra-decisions.js';
import { CfgRangeIndex } from '../../../graph/line-range-index.js';

/**
 * Complexity Metrics Pass
 *
 * Emits:
 *   - cyclomatic_complexity — one MetricValue per method (McCabe v(G))
 *   - WMC                  — Weighted Methods per Class (sum of all v(G))
 *   - loop_complexity      — count of back-edges in the CFG
 *   - condition_complexity — count of true/false branch edges in the CFG
 */
export class ComplexityMetricsPass implements MetricPass {
  readonly name = 'complexity-metrics';

  run(ctx: MetricContext): MetricValue[] {
    const { ir } = ctx;
    const results: MetricValue[] = [];

    // One sort per file instead of a scan over every block and edge per
    // method, which was O(methods × CFG size) (cognium-dev#1719).
    const cfg = new CfgRangeIndex(ir.cfg.blocks, ir.cfg.edges);

    let wmcTotal = 0;

    for (const type of ir.types) {
      for (const method of type.methods) {
        const { start_line, end_line } = method;

        // Blocks inside this method's line range, and the edges whose two
        // endpoints are both among them.
        const { nodes: nodeCount, edges: edgeCount } = cfg.countInRange(start_line, end_line);
        // v(G) = E - N + 2, min 1. Short-circuit operators and ternary /
        // conditional expressions are extra decision points the CFG does
        // not emit as blocks.
        const cfgVg = nodeCount === 0 ? 1 : Math.max(1, edgeCount - nodeCount + 2);
        const extra = countExtraDecisions(ctx.code, ctx.language, start_line, end_line);
        const vg = cfgVg + extra;
        wmcTotal += vg;

        results.push({
          name: 'cyclomatic_complexity',
          category: 'complexity',
          value: vg,
          unit: 'count',
          iso_25010: 'Maintainability.Testability',
          description: `method: ${method.name}`,
        });
      }
    }

    results.push({
      name: 'WMC',
      category: 'complexity',
      value: wmcTotal,
      unit: 'count',
      iso_25010: 'Maintainability.Testability',
      description: 'Weighted Methods per Class (sum of cyclomatic complexity)',
    });

    const loopComplexity = ir.cfg.edges.filter(e => e.type === 'back').length;
    results.push({
      name: 'loop_complexity',
      category: 'complexity',
      value: loopComplexity,
      unit: 'count',
      iso_25010: 'Maintainability.Analysability',
    });

    const conditionComplexity = ir.cfg.edges.filter(e => e.type === 'true' || e.type === 'false').length;
    results.push({
      name: 'condition_complexity',
      category: 'complexity',
      value: conditionComplexity,
      unit: 'count',
      iso_25010: 'Maintainability.Analysability',
    });

    return results;
  }
}
