/**
 * Pass 135: integer-overflow (CWE-190, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.integerOverflow` (and is
 * skipped by `disabledPasses: ['integer-overflow']`), so a default scan does
 * not change. Go and Rust. Issue #2058.
 *
 * Read from the syntax tree (`../int-range/`). An integer parsed from a request
 * is followed through its function with the largest value it can hold, its sign
 * and its type. Two things are reported:
 *
 *   n, _ := strconv.Atoi(r.FormValue("n"))
 *   buf := make([]byte, n*8)        // high: the product can go past the type
 *   small := int32(n)               // medium: the conversion can change the number
 *
 * The bit size of `ParseInt(s, 10, 32)`, the type of a Rust extractor, a mask,
 * a remainder and a comparison with an upper bound all make the value smaller;
 * a comparison with a minimum does not. Checked and saturating arithmetic,
 * `min`, `clamp` and `try_from` are safe.
 *
 * Quiet (abstain rather than guess):
 *   - Bounds it cannot read (`n > limit`, `if err := validate(n); err != nil`).
 *   - A product that is itself compared with an upper bound.
 *   - Numbers from a decoded body in Go, from another function, or from the
 *     command line; `uint8(n >> 8)`, `byte(n)` and `rune(n)`.
 */

import type { Node, Tree } from 'web-tree-sitter';
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { GoRangeWalker } from '../int-range/go.js';
import { RustRangeWalker } from '../int-range/rust.js';
import type { RangeHit } from '../int-range/walker.js';
import { isTestPath } from '../path-classification.js';

/** One place where a request integer can overflow or be cut down. */
export interface IntegerOverflowFinding extends RangeHit {
  language: string;
}

/** Everything the pass reported in one file. */
export interface IntegerOverflowResult {
  findings: IntegerOverflowFinding[];
}

const FUNCTION_TYPES: ReadonlySet<string> = new Set(['function_declaration', 'method_declaration', 'function_item']);
const CONSTANT_TYPES: ReadonlySet<string> = new Set(['const_declaration', 'const_item']);

/** The nodes of these types outside functions, and every function. */
function declarations(root: Node): { constants: Node[]; structs: Node[]; functions: Node[] } {
  const out = { constants: [] as Node[], structs: [] as Node[], functions: [] as Node[] };
  const open: Array<{ node: Node; inside: boolean }> = [{ node: root, inside: false }];
  while (open.length > 0) {
    const { node, inside } = open.pop()!;
    const isFunction = FUNCTION_TYPES.has(node.type);
    if (isFunction) out.functions.push(node);
    else if (node.type === 'struct_item') out.structs.push(node);
    else if (!inside && CONSTANT_TYPES.has(node.type)) out.constants.push(node);
    for (const child of node.namedChildren) if (child) open.push({ node: child, inside: inside || isFunction });
  }
  return out;
}

function readFile(root: Node, language: string): RangeHit[] {
  const { constants, structs, functions } = declarations(root);
  const walker = language === 'go' ? new GoRangeWalker() : new RustRangeWalker();
  if (walker instanceof RustRangeWalker) for (const s of structs) walker.struct(s);
  for (const c of constants) walker.visit(c);
  for (const f of functions) walker.readFunction(f);
  return [...walker.hits.values()].sort((a, b) => a.line - b.line);
}

const ALLOCATION_FIX: Readonly<Record<string, string>> = {
  go: 'Compare the integer with an upper bound before the arithmetic, or parse it with the bit size it needs (strconv.ParseInt(s, 10, 32)).',
  rust: 'Use checked_mul / checked_add for the size, or compare the integer with an upper bound first.',
};
const CONVERSION_FIX: Readonly<Record<string, string>> = {
  go: 'Parse with the bit size of the target type (strconv.ParseInt(s, 10, 32)), or check both ends of the range before the conversion.',
  rust: 'Use TryFrom / try_into() in place of `as`, or check both ends of the range before the cast.',
};

/** Reports request integers that overflow before an allocation or are cut down by a conversion. */
export class IntegerOverflowPass implements AnalysisPass<IntegerOverflowResult> {
  readonly name = 'integer-overflow';
  readonly category = 'security' as const;

  constructor(private readonly tree: Tree) {}

  /** Reads one Go or Rust file. */
  run(ctx: PassContext): IntegerOverflowResult {
    const { language, graph } = ctx;
    const file = graph.ir.meta.file;
    if ((language !== 'go' && language !== 'rust') || isTestPath(file)) return { findings: [] };
    const findings = readFile(this.tree.rootNode, language).map((hit) => ({ ...hit, language }));
    for (const finding of findings) this.emit(ctx, file, finding);
    return { findings };
  }

  private emit(ctx: PassContext, file: string, { line, kind, api, language }: IntegerOverflowFinding): void {
    const isAlloc = kind === 'alloc-arithmetic';
    ctx.addFinding({
      id: `${this.name}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: this.name,
      cwe: 'CWE-190',
      severity: isAlloc ? 'high' : 'medium',
      level: isAlloc ? 'error' : 'warning',
      message: isAlloc
        ? `The size of this allocation (${api}) is computed from a request integer with no upper bound: the arithmetic can go past the integer type and wrap to a small or negative size (CWE-190).`
        : `This conversion (${api}) of a request integer can change its value: nothing before it keeps the number inside the range of the target type (CWE-190).`,
      file,
      line,
      fix: (isAlloc ? ALLOCATION_FIX : CONVERSION_FIX)[language]!,
      evidence: { kind, api, language },
    });
  }
}
