/**
 * cognium-dev#684 — mirror resolved cross-file taint paths onto the sink
 * file's per-file `taint.flows` so project scans expose the same types in the
 * per-file vulnerability list that `cross_file_taint_paths` already carries.
 */
import type { TaintFlowInfo, TaintFlowStep, TaintPath } from '../types/index.js';
import { pathSteps } from './carrier-steps.js';

type FileTaint = {
  file: string;
  analysis: { meta?: { language?: string }; taint: { flows?: TaintFlowInfo[] } };
};

export function promoteCrossFilePathsToSinkFlows(
  fileAnalyses: FileTaint[],
  taintPaths: TaintPath[],
): void {
  for (const tp of taintPaths) {
    if (!tp.path_exists) continue;

    const fa = fileAnalyses.find(f => f.file === tp.sink.file);
    if (!fa) continue;
    // A path that never leaves its file is the per-file analysis' to report.
    // A JS/TS one that returns to its file through another (a value a module
    // function hands to the caller's callback) is not.
    if (tp.source.file === tp.sink.file) {
      const lang = fa.analysis.meta?.language;
      if (lang !== 'javascript' && lang !== 'typescript') continue;
      if (tp.hops.every(h => h.file === tp.sink.file)) continue;
    }

    const flows = fa.analysis.taint.flows ?? [];
    const exists = flows.some(
      f =>
        f.sink_line === tp.sink.line
        && f.sink_type === tp.sink.type
        && f.source_line === tp.source.line
        && f.source_type === tp.source.type,
    );
    if (exists) continue;

    // cognium-dev#1652 — a hop in another file names that file: its line is
    // not a line of the sink file (read there, it lands on whatever happens
    // to sit at that number, often a blank line).
    const path: TaintFlowStep[] = tp.hops.map((h, i) => ({
      variable: h.variable,
      line: h.line,
      ...(h.file !== tp.sink.file ? { file: h.file } : {}),
      type: i === 0 ? 'source' : i === tp.hops.length - 1 ? 'sink' : 'use',
    }));

    const steps = pathSteps(tp);
    flows.push({
      source_line: tp.source.line,
      source_file: tp.source.file,
      sink_line: tp.sink.line,
      source_type: tp.source.type,
      sink_type: tp.sink.type,
      path,
      confidence: tp.confidence,
      sanitized: false,
      ...(steps.length > 0 ? { steps } : {}),
    });
    fa.analysis.taint.flows = flows;
  }
}
