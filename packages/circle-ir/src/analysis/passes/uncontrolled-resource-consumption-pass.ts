/**
 * Pass 136: uncontrolled-resource-consumption (CWE-400, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.uncontrolledResourceConsumption`
 * (and is skipped by `disabledPasses: ['uncontrolled-resource-consumption']`), so a
 * default scan does not change. JS/TS, Python, Java, Go and C#. Issue #2056.
 *
 * Read from the syntax tree. Two things are reported:
 *
 * 1. Upload and body size limits that are missing or switched off (medium,
 *    `../request-limits.ts`): `multer()` with no `limits.fileSize`,
 *    `express.json({ limit: Infinity })`, Django `DATA_UPLOAD_MAX_MEMORY_SIZE = None`,
 *    Flask `MAX_CONTENT_LENGTH = None`, Java `setMaxFileSize(-1)` and
 *    `@MultipartConfig(maxFileSize = -1)`, C# `[DisableRequestSizeLimit]`,
 *    `MaxRequestBodySize = null`; in Go `io.ReadAll(r.Body)` with no `http.MaxBytesReader`.
 *
 * 2. Allocations as large as a request asks for (high, `../int-range/sizes.ts`):
 *
 *      const n = Number(req.query.n);
 *      Buffer.alloc(n);                // reported
 *      if (n < 16) return;             // a minimum is no cap: still reported
 *      if (n > 4096) return;           // quiet from here
 *
 * Quiet (abstain rather than guess): options it cannot read (a variable, a
 * spread), a bound it cannot read, a value handed to a check, sizes that are
 * small by their type, lengths of received data, and test files.
 */

import type { Tree } from 'web-tree-sitter';
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { sizeWalker } from '../int-range/sizes.js';
import { isTestPath } from '../path-classification.js';
import { openLimits } from '../request-limits.js';

/** One missing limit or request-sized allocation. */
export interface UncontrolledResourceConsumptionFinding {
  line: number;
  kind: 'unbounded-limit' | 'tainted-allocation';
  api: string;
  language: string;
}

/** Everything the pass reported in one file. */
export interface UncontrolledResourceConsumptionResult {
  findings: UncontrolledResourceConsumptionFinding[];
}

/** Go wraps the whole server with this, often in the same file as the handlers. */
const GO_SERVER_LIMIT_RE = /\bhttp\.MaxBytesHandler\s*\(/;

/** Reports missing size limits and allocations sized by a request. */
export class UncontrolledResourceConsumptionPass implements AnalysisPass<UncontrolledResourceConsumptionResult> {
  readonly name = 'uncontrolled-resource-consumption';
  readonly category = 'security' as const;

  constructor(private readonly tree: Tree) {}

  /** Reads one file. */
  run(ctx: PassContext): UncontrolledResourceConsumptionResult {
    const file = ctx.graph.ir.meta.file;
    const walker = isTestPath(file) ? undefined : sizeWalker(ctx.language);
    if (!walker) return { findings: [] };
    walker.readFile(this.tree.rootNode);

    const byLine = new Map<number, UncontrolledResourceConsumptionFinding>();
    for (const { line, api } of openLimits(this.tree.rootNode, ctx.language)) {
      byLine.set(line, { line, kind: 'unbounded-limit', api, language: ctx.language });
    }
    const serverLimit = ctx.language === 'go' && GO_SERVER_LIMIT_RE.test(ctx.code);
    for (const { line, kind, api } of walker.hits.values()) {
      const isLimit = kind === 'unbounded-limit';
      if (!(isLimit && serverLimit)) byLine.set(line, { line, kind: isLimit ? kind : 'tainted-allocation', api, language: ctx.language });
    }
    const findings = [...byLine.values()].sort((a, b) => a.line - b.line);
    for (const finding of findings) this.emit(ctx, file, finding);
    return { findings };
  }

  private emit(ctx: PassContext, file: string, { line, kind, api, language }: UncontrolledResourceConsumptionFinding): void {
    const isAlloc = kind === 'tainted-allocation';
    ctx.addFinding({
      id: `${this.name}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: this.name,
      cwe: 'CWE-400',
      severity: isAlloc ? 'high' : 'medium',
      level: isAlloc ? 'error' : 'warning',
      message: isAlloc
        ? `The size of this allocation (${api}) comes from the request with no upper bound: one request can ask for enough memory to stop the service (CWE-400).`
        : `The size limit of uploads or request bodies is missing or switched off (${api}): one request can fill the memory or the disk (CWE-400).`,
      file,
      line,
      fix: isAlloc
        ? 'Compare the size with an upper bound before the allocation, or cap it with min().'
        : 'Set an upper bound on bodies and uploads (multer limits.fileSize, http.MaxBytesReader, MAX_CONTENT_LENGTH, [RequestSizeLimit]).',
      evidence: { kind, api, language },
    });
  }
}
