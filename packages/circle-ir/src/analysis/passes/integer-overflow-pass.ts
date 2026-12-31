/**
 * Pass: integer-overflow (CWE-190, category: security)
 *
 * Opt-in pass (OFF by default; enable via `AnalyzerOptions.integerOverflow`).
 *
 * Detects two classes of integer overflow and wraparound in Go and Rust:
 *
 *   1. Unchecked request-controlled integer arithmetic (`*`, `+`, `<<`)
 *      flowing into an allocation size without an upper-bound guard or checked
 *      arithmetic:
 *      - Go: `make([]T, <expr>)` / `make([]T, 0, <expr>)`
 *      - Rust: `Vec::with_capacity(<expr>)`, `String::with_capacity(<expr>)`,
 *        `HashMap::with_capacity(<expr>)`, `vec![...; <expr>]`
 *
 *   2. Unchecked narrowing integer conversions of untrusted input:
 *      - Go: `int8(v)`, `int16(v)`, `int32(v)`, `uint8(v)`, `uint16(v)`,
 *        `uint32(v)`, `uint(v)` without a range/bounds check.
 *      - Rust: `v as u8|u16|u32|i8|i16|i32|usize|isize` without a range
 *        check, `.clamp()`, or `try_from`/`try_into`.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { MethodInfo } from '../../types/index.js';

export interface IntegerOverflowFinding {
  line: number;
  kind: 'alloc-arithmetic' | 'narrowing-conversion';
  api: string;
  language: string;
}

export interface IntegerOverflowResult {
  findings: IntegerOverflowFinding[];
}

const SUPPORTED_LANGUAGES = new Set(['go', 'rust']);

function isCommentLine(trimmed: string): boolean {
  return (
    trimmed.length === 0 ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('* ') ||
    trimmed === '*' ||
    trimmed.startsWith('*/')
  );
}

// --- Untrusted input patterns (linear-time) ---
const GO_UNTRUSTED_RE =
  /\b(?:r|req)\.(?:URL\.Query\s*\(\)|FormValue\s*\(|PostFormValue\s*\(|Header\.Get\s*\()|\bc\.(?:Query|Param|DefaultQuery)\s*\(/;
const RUST_UNTRUSTED_RE =
  /\b(?:req|request)\.(?:query|param|header|headers)\b|\b(?:params|query|headers)\.get\s*\(|\b(?:Query|Path|Form|Json)\s*\(|\benv::args\s*\(/;

// --- Assignment extraction (linear-time) ---
const GO_ASSIGN_RE =
  /^([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?\s*:?=\s*([^=\s].*)$/;
const RUST_ASSIGN_RE =
  /^(?:let\s+(?:mut\s+)?)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:[^=]+|\s*)=\s*([^=\s].*)$/;

const SKIP_LHS = new Set(['if', 'for', 'while', 'return', 'match', 'switch', 'case']);

function extractAssignment(trimmed: string, language: string): { lhs: string; rhs: string } | null {
  const m = language === 'go' ? GO_ASSIGN_RE.exec(trimmed) : RUST_ASSIGN_RE.exec(trimmed);
  if (!m) return null;
  const lhs = m[1]!;
  if (SKIP_LHS.has(lhs)) return null;
  return { lhs, rhs: m[2]! };
}

function tokenizeIdents(text: string): Set<string> {
  const out = new Set<string>();
  const re = /[A-Za-z_][A-Za-z0-9_]*/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    out.add(m[0]!);
  }
  return out;
}

// --- Arithmetic & safe-math patterns ---
const UNCHECKED_ARITH_RE = /[+*]|<</;
const RUST_SAFE_ARITH_RE = /\.(?:checked|saturating|overflowing)_(?:mul|add|shl|sub)\s*\(/;
const CLAMP_RE = /\b(?:min|clamp)\s*\(|\.(?:min|clamp)\s*\(/;
const RUST_TRY_CONVERT_RE = /\b(?:try_from|try_into)\s*\(/;
const PURE_NUMBER_RE = /^(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)(?:[uUiI](?:8|16|32|64|128|size))?$/;

// --- Allocation sink patterns (linear-time) ---
const GO_MAKE_ALLOC_RE =
  /\bmake\s*\(\s*\[\][A-Za-z0-9_.*]+\s*,([^,)]+)(?:,([^,)]+))?\)/;
const RUST_WITH_CAP_RE =
  /\b(?:Vec|String|HashMap|BTreeMap|VecDeque)::with_capacity\s*\(([^)]+)\)/;
const RUST_VEC_MACRO_RE = /\bvec!\s*\[[^;\]]+;([^\]]+)\]/;

// --- Narrowing conversion patterns (linear-time) ---
const GO_NARROW_RE =
  /\b(int8|int16|int32|uint8|uint16|uint32|uint)\s*\(([^)]+)\)/;
const RUST_AS_NARROW_RE =
  /\b([A-Za-z_][A-Za-z0-9_]*)\s+as\s+(u8|u16|u32|i8|i16|i32|usize|isize)\b/;

// --- Rust web extractor parameter seeding ---
const RUST_HANDLER_PARAM_RE =
  /\b(?:Query|Path|Form|Json)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/g;

interface FunctionScope {
  startLine: number;
  endLine: number;
  onlyOutsideMethods?: boolean;
}

function collectScopes(methods: readonly MethodInfo[], totalLines: number): {
  scopes: FunctionScope[];
  methodLines: Set<number>;
} {
  const scopes: FunctionScope[] = [];
  const methodLines = new Set<number>();
  for (const m of methods) {
    scopes.push({ startLine: m.start_line, endLine: m.end_line });
    for (let ln = m.start_line; ln <= m.end_line; ln++) methodLines.add(ln);
  }
  if (methodLines.size < totalLines && totalLines > 0) {
    scopes.push({ startLine: 1, endLine: totalLines, onlyOutsideMethods: true });
  }
  return { scopes, methodLines };
}

function hasBoundsGuard(
  lines: string[],
  scope: FunctionScope,
  methodLines: Set<number>,
  targetLine: number,
  varName: string,
): boolean {
  const startIdx = Math.max(0, scope.startLine - 1);
  const endIdx = Math.min(lines.length, targetLine);

  for (let i = startIdx; i < endIdx; i++) {
    if (scope.onlyOutsideMethods && methodLines.has(i + 1)) continue;
    const t = lines[i]!.trim();
    const idents = tokenizeIdents(t);
    if (!idents.has(varName)) continue;

    if (CLAMP_RE.test(t) || RUST_SAFE_ARITH_RE.test(t) || RUST_TRY_CONVERT_RE.test(t)) {
      return true;
    }

    if (!/\bif\b|\bassert!?\b/.test(t) && i !== targetLine - 1) continue;

    // Require comparison against a non-zero upper bound (e.g. > MAX, <= math.MaxInt32, > 1000)
    const cmpRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*(>=?|<=?)\s*([A-Za-z0-9_.:]+)/g;
    let cm: RegExpExecArray | null;
    while ((cm = cmpRe.exec(t)) !== null) {
      const left = cm[1]!;
      const right = cm[3]!;
      if (left === varName && right !== '0' && right !== '1') return true;
      if (right === varName && left !== '0' && left !== '1') return true;
    }
  }
  return false;
}

export class IntegerOverflowPass implements AnalysisPass<IntegerOverflowResult> {
  readonly name = 'integer-overflow';
  readonly category = 'security' as const;

  run(ctx: PassContext): IntegerOverflowResult {
    const { graph, code, language } = ctx;
    if (!SUPPORTED_LANGUAGES.has(language)) {
      return { findings: [] };
    }

    const file = graph.ir.meta.file;
    const lines = code.split('\n');
    const findings: IntegerOverflowFinding[] = [];
    const reportedLines = new Set<number>();

    const methods: MethodInfo[] = [];
    for (const t of graph.ir.types) {
      for (const m of t.methods) methods.push(m);
    }
    const { scopes, methodLines } = collectScopes(methods, lines.length);
    const untrustedRe = language === 'go' ? GO_UNTRUSTED_RE : RUST_UNTRUSTED_RE;

    for (const scope of scopes) {
      const taintedVars = new Set<string>();
      const arithVars = new Map<string, string>(); // derived var -> tainted source var

      const startIdx = Math.max(0, scope.startLine - 1);
      const endIdx = Math.min(lines.length, scope.endLine);
      const skipLine = (lineNo: number): boolean =>
        Boolean(scope.onlyOutsideMethods && methodLines.has(lineNo));

      // Seed Rust web-handler extractor parameters (e.g. Query(n), Path(count))
      if (language === 'rust') {
        const sigText = lines
          .slice(startIdx, Math.min(endIdx, startIdx + 4))
          .join(' ');
        RUST_HANDLER_PARAM_RE.lastIndex = 0;
        let pm: RegExpExecArray | null;
        while ((pm = RUST_HANDLER_PARAM_RE.exec(sigText)) !== null) {
          taintedVars.add(pm[1]!);
        }
      }

      // 2-pass local taint + unchecked-arithmetic propagation
      for (let pass = 0; pass < 2; pass++) {
        for (let i = startIdx; i < endIdx; i++) {
          if (skipLine(i + 1)) continue;
          const trimmed = lines[i]!.trim();
          if (isCommentLine(trimmed)) continue;
          const assign = extractAssignment(trimmed, language);
          if (!assign) continue;

          if (untrustedRe.test(assign.rhs)) {
            taintedVars.add(assign.lhs);
            continue;
          }

          const rhsIdents = tokenizeIdents(assign.rhs);
          let sourceTainted: string | null = null;
          for (const tv of taintedVars) {
            if (rhsIdents.has(tv)) {
              sourceTainted = tv;
              break;
            }
          }
          if (!sourceTainted) continue;

          if (language === 'rust' && RUST_SAFE_ARITH_RE.test(assign.rhs)) {
            // Checked/saturating arithmetic prevents overflow
            continue;
          }

          taintedVars.add(assign.lhs);
          if (UNCHECKED_ARITH_RE.test(assign.rhs)) {
            arithVars.set(assign.lhs, sourceTainted);
          }
        }
      }

      if (taintedVars.size === 0) continue;

      // Scan lines in this scope for CWE-190 sinks
      for (let i = startIdx; i < endIdx; i++) {
        const lineNo = i + 1;
        if (skipLine(lineNo)) continue;
        if (reportedLines.has(lineNo)) continue;
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed)) continue;

        // 1. Unchecked tainted arithmetic in allocation size
        const allocArgs: Array<{ expr: string; api: string }> = [];
        if (language === 'go') {
          const gm = GO_MAKE_ALLOC_RE.exec(trimmed);
          if (gm) {
            if (gm[1]) allocArgs.push({ expr: gm[1].trim(), api: 'make([]T, size)' });
            if (gm[2]) allocArgs.push({ expr: gm[2].trim(), api: 'make([]T, len, cap)' });
          }
        } else {
          const wm = RUST_WITH_CAP_RE.exec(trimmed);
          if (wm && wm[1]) allocArgs.push({ expr: wm[1].trim(), api: 'with_capacity' });
          const vm = RUST_VEC_MACRO_RE.exec(trimmed);
          if (vm && vm[1]) allocArgs.push({ expr: vm[1].trim(), api: 'vec![v; size]' });
        }

        let emittedAlloc = false;
        for (const { expr, api } of allocArgs) {
          if (!expr || PURE_NUMBER_RE.test(expr)) continue;
          if (CLAMP_RE.test(expr)) continue;
          if (language === 'rust' && RUST_SAFE_ARITH_RE.test(expr)) continue;

          const idents = tokenizeIdents(expr);
          // Case 1a: inline arithmetic on a tainted variable inside the allocation arg
          if (UNCHECKED_ARITH_RE.test(expr)) {
            let tvMatch: string | null = null;
            for (const tv of taintedVars) {
              if (idents.has(tv)) {
                tvMatch = tv;
                break;
              }
            }
            if (tvMatch && !hasBoundsGuard(lines, scope, methodLines, lineNo, tvMatch)) {
              this.emit(ctx, findings, reportedLines, file, lineNo, language, 'alloc-arithmetic', api);
              emittedAlloc = true;
              break;
            }
          }
          // Case 1b: variable derived from unchecked arithmetic on a tainted variable
          for (const [av, srcVar] of arithVars) {
            if (idents.has(av)) {
              const guarded =
                hasBoundsGuard(lines, scope, methodLines, lineNo, av) ||
                hasBoundsGuard(lines, scope, methodLines, lineNo, srcVar);
              if (!guarded) {
                this.emit(ctx, findings, reportedLines, file, lineNo, language, 'alloc-arithmetic', api);
                emittedAlloc = true;
                break;
              }
            }
          }
          if (emittedAlloc) break;
        }
        if (emittedAlloc) continue;

        // 2. Unchecked narrowing integer conversion
        if (language === 'go') {
          const nm = GO_NARROW_RE.exec(trimmed);
          if (nm) {
            const targetType = nm[1]!;
            const inner = nm[2]!.trim();
            if (!PURE_NUMBER_RE.test(inner)) {
              const idents = tokenizeIdents(inner);
              let tvMatch: string | null = null;
              for (const tv of taintedVars) {
                if (idents.has(tv)) {
                  tvMatch = tv;
                  break;
                }
              }
              if (tvMatch && !hasBoundsGuard(lines, scope, methodLines, lineNo, tvMatch)) {
                this.emit(
                  ctx,
                  findings,
                  reportedLines,
                  file,
                  lineNo,
                  language,
                  'narrowing-conversion',
                  `${targetType}(...)`,
                );
              }
            }
          }
        } else {
          const rm = RUST_AS_NARROW_RE.exec(trimmed);
          if (rm && !RUST_TRY_CONVERT_RE.test(trimmed)) {
            const varName = rm[1]!;
            const targetType = rm[2]!;
            if (
              taintedVars.has(varName) &&
              !hasBoundsGuard(lines, scope, methodLines, lineNo, varName)
            ) {
              this.emit(
                ctx,
                findings,
                reportedLines,
                file,
                lineNo,
                language,
                'narrowing-conversion',
                `as ${targetType}`,
              );
            }
          }
        }
      }
    }

    return { findings };
  }

  private emit(
    ctx: PassContext,
    findings: IntegerOverflowFinding[],
    reportedLines: Set<number>,
    file: string,
    line: number,
    language: string,
    kind: 'alloc-arithmetic' | 'narrowing-conversion',
    api: string,
  ): void {
    if (reportedLines.has(line)) return;
    reportedLines.add(line);
    findings.push({ line, kind, api, language });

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
        ? `Unchecked integer arithmetic on untrusted input before allocation (${api}) — arithmetic overflow can wrap to a small or negative size (CWE-190).`
        : `Narrowing integer conversion (${api}) on untrusted input without bounds validation — large or negative values can wrap or truncate (CWE-190).`,
      file,
      line,
      fix:
        language === 'rust'
          ? 'Use checked_mul / checked_add (or saturating_*) for size arithmetic and TryFrom / try_into() instead of unchecked `as` casts.'
          : 'Validate that untrusted integers fall within explicit non-negative upper bounds (e.g. math.MaxInt32 or a domain maximum) before arithmetic or narrowing conversions.',
      evidence: { kind, api, language },
    });
  }
}
