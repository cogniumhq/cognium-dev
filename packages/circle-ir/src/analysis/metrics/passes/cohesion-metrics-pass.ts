import type { MetricValue } from '../../../types/index.js';
import type { MetricPass, MetricContext } from '../metric-pass.js';
import { LineRangeIndex } from '../../../graph/line-range-index.js';

/**
 * Cohesion Metrics Pass (CK Suite)
 *
 * Emits per-type LCOM values, plus LCOM_avg aggregate.
 *
 * LCOM (Lack of Cohesion in Methods) — Henderson-Sellers variant:
 *   For each pair of methods (Mi, Mj) in the class:
 *     P++  if they share NO instance fields (less cohesion)
 *     Q++  if they share AT LEAST ONE instance field (more cohesion)
 *   LCOM = max(P - Q, 0)
 *
 * Field access is inferred from DFG defs and uses within each method's
 * line range that refer to a name matching an instance field of the class.
 * Types with fewer than 2 methods get LCOM = 0.
 */
export class CohesionMetricsPass implements MetricPass {
  readonly name = 'cohesion-metrics';

  run(ctx: MetricContext): MetricValue[] {
    const { ir } = ctx;
    const results: MetricValue[] = [];

    if (ir.types.length === 0) return results;

    let lcomSum = 0;

    // Indexed once per file: a scan of every def and use per method was
    // O(methods × DFG size) (cognium-dev#1719).
    let defs: LineRangeIndex<{ variable: string; line: number }> | null = null;
    let uses: LineRangeIndex<{ variable: string; line: number }> | null = null;

    for (const type of ir.types) {
      // Instance (non-static) field names
      const instanceFields = new Set(
        type.fields
          .filter(f => !f.modifiers.includes('static'))
          .map(f => f.name)
      );

      const numMethods = type.methods.length;
      if (numMethods < 2 || instanceFields.size === 0) {
        lcomSum += 0;
        results.push({
          name: 'LCOM',
          category: 'cohesion',
          value: 0,
          unit: 'count',
          iso_25010: 'Maintainability.Modularity',
          description: `type: ${type.name}`,
        });
        continue;
      }

      defs ??= new LineRangeIndex(ir.dfg.defs, d => d.line);
      uses ??= new LineRangeIndex(ir.dfg.uses, u => u.line);
      const defIndex = defs;
      const useIndex = uses;

      // Build field-access set per method
      const methodFields: Array<Set<string>> = type.methods.map(method => {
        const { start_line, end_line } = method;
        const accessed = new Set<string>();
        const collect = (ref: { variable: string }): void => {
          if (instanceFields.has(ref.variable)) accessed.add(ref.variable);
        };
        defIndex.forEachInRange(start_line, end_line, collect);
        useIndex.forEachInRange(start_line, end_line, collect);
        return accessed;
      });

      // Count pairs
      let P = 0; // no shared fields
      let Q = 0; // at least one shared field
      const numMethodFields = methodFields.length;

      for (let i = 0; i < numMethodFields; i++) {
        for (let j = i + 1; j < numMethodFields; j++) {
          const mi = methodFields[i];
          const mj = methodFields[j];
          let shared = false;
          for (const f of mi) {
            if (mj.has(f)) { shared = true; break; }
          }
          if (shared) Q++; else P++;
        }
      }

      const lcom = Math.max(P - Q, 0);
      lcomSum += lcom;

      results.push({
        name: 'LCOM',
        category: 'cohesion',
        value: lcom,
        unit: 'count',
        iso_25010: 'Maintainability.Modularity',
        description: `type: ${type.name}`,
      });
    }

    const count = ir.types.length;
    results.push({
      name: 'LCOM_avg',
      category: 'cohesion',
      value: parseFloat((lcomSum / count).toFixed(2)),
      unit: 'count',
      iso_25010: 'Maintainability.Modularity',
      description: 'Average LCOM across all types',
    });

    return results;
  }
}
