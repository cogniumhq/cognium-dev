/**
 * TaintPropagationPass
 *
 * Propagates taint through the DFG to find verified source-to-sink flows,
 * then supplements with three additional flow-detection strategies that the
 * DFG-based analysis may miss:
 *   - Array element flows (tainted array[idx] → sink)
 *   - Collection/iterator flows (list.get(), queue.poll(), etc.)
 *   - Direct parameter-to-sink flows (interprocedural parameter used at sink)
 *
 * Depends on: sink-filter, constant-propagation
 */

import { groupByLine } from '../group-by-line.js';
import { GoHandedReads } from '../go-handed-reads.js';
import { bashDropOwnOutputFlows } from '../bash-command-words.js';
import { bashOperatorValues } from '../bash-operator-value.js';
import type { TaintMatcherResult } from './taint-matcher-pass.js';
import type { CFGBlock, DFGDef, MethodInfo, TaintFlowInfo, TaintSanitizer, TaintSink } from '../../types/index.js';
import type { CircleIR } from '../../types/index.js';
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { ConstantPropagatorResult } from './constant-propagation-pass.js';
import type { SinkFilterResult } from './sink-filter-pass.js';
import { uploadedFileFlows } from '../python-uploaded-files.js';
import { queryObjectFieldFlows } from '../js-query-object-fields.js';
import { javaHandlerFlows } from '../java-spring-handlers.js';
import { findJavaSpringReturnXSSSinks, JS_TAINTED_PATTERNS } from './language-sources-pass.js';
import { findJsNestReturnSinks } from '../js-nest-return-sinks.js';
import { jsInlineReadOutsideSanitizerCalls, jsRequestObjects, jsSinkCallParts, jsSourceNames, expressionFullyWrappedBySanitizer, identifierOutsideSanitizerCalls, identifierOutsideSanitizerCallsInText, isJsLoopSource, isJsNumericConversion, isValuePreservingSanitizer, jsOperandDroppedFinder, jsRawReachFinder, propagateTaint, rawValueReachesThroughCompound, updateSanitizers, withValueSpanSanitizers } from '../taint-propagation.js';
import { isFalsePositive, isCorrelatedPredicateFP, constPropScopedVar } from '../constant-propagation.js';
import { buildJavaTaintedVars, buildJavaScriptTaintedVars, buildPythonTaintedVars, pythonReadsRequest, buildRustTaintedVars, findPythonTrustBoundaryViolations, findPythonReturnXSSSinks, findJavaWikiPluginReturnXSSSinks } from './language-sources-pass.js';
import { parseJavaArrayAccessExpression } from '../java-array-element-keys.js';
import { canSourceReachSink, sourceSemanticsAllowed } from '../findings.js';
import { defValueSpan, inPlaceUpdateSpan, isCompoundAssignmentTo, walkBackwardDefs } from '../dfg-walk.js';
import { ARGV_NO_SHELL_TAG, JS_SPAWN_METHODS, classifyJsSpawnTaint, stripInMethodSuffix } from '../js-spawn-argv.js';
import { sanitizerCoversSink } from '../sanitizer-index.js';
import { reportUncheckedValues } from '../guarded-values.js';
import { jsDropGuardedFlows } from '../js-guard-lines.js';
import { dropOwnResponseFlows } from '../js-request-target.js';
import { HTML_CONTEXT_ENCODER_METHODS } from '../constant-propagation/patterns.js';
import { javaCanonicalStartsWithAllBare } from '../java-canonical-prefix.js';
import { shouldGateInterproceduralParam } from '../entry-point-detection.js';
import { jsJoinedNames } from '../js-joined-names.js';
import { isPythonWebParamSource } from '../python-web-params.js';
import { isPythonNumberInRoute, PythonParameterValues } from '../python-parameter-values.js';
import { pythonToldAbout, toldAboutAtSink, toldAboutInline } from '../python-told-about.js';
import { defaultValueBranchKeepsTaint, enclosingBrace, matchingClose, stripPythonTrailingComment } from '../branch-arms.js';
import { findDjangoRegexLookups } from '../python-django-regex.js';
import { rustChannelEntryNameAt } from '../rust-channel-entry.js';
import { jsMapCallbackHtmlEscapesCollection } from '../js-html-escape-helper.js';
import { jsPointFreeSanitizers } from '../taint-matcher.js';
import { pythonServerReads } from '../python-server-requests.js';
import { boundQueryCalls, callsDecidingSink } from '../bound-query.js';
import { jsCallbackMayStore, jsRequestAddressText, maskJsLiterals } from '../js-operand-text.js';
import { jsDomHrefFlows, jsDomInputHrefFlows } from '../js-dom-href-writes.js';
import { jsHrefAssignmentPinsJavascriptScheme } from '../js-navigation-target.js';
import type { JsOperandDropped } from '../taint-propagation.js';
import type { RustFlows } from '../rust-held-values.js';
import type { JsOtherVariable } from '../js-other-variable.js';
import { maskCSharpStringLiteralsForTokenScan } from './csharp-string-mask.js';
import { maskStringLiteralsForTokenScan } from './string-mask.js';
import { innermostRangeByLine } from '../../graph/line-range-index.js';

export { maskStringLiteralsForTokenScan };

export interface TaintPropagationPassResult {
  flows: TaintFlowInfo[];
  /**
   * Flows are listed once per source line, sink line and sink type, and all
   * parameters of a function share its first line. By `parameterFlowKey`: the
   * parameters that reach the sink as well, next to the one the flow names.
   */
  otherParameters?: ReadonlyMap<string, readonly string[]>;
}

export function parameterFlowKey(f: { source_line: number; sink_line: number; sink_type: string }): string {
  return `${f.source_line}|${f.sink_line}|${f.sink_type}`;
}

/**
 * cognium-dev#328 — the const-prop per-step veto, with two scoped exemptions.
 *
 * `isFalsePositive`'s `variable_not_tainted` reason discards a flow when
 * const-prop tracked the step variable (value `unknown`) but never marked it
 * tainted. On Java that verdict is usually informed — const-prop does its own
 * key-aware collection / safe-overwrite reasoning, and lifting the veto
 * globally measured +1 on-category TP vs +311 FP files on OWASP. But const-prop
 * only seeds taint from its own narrow pattern list, so a variable fed by a
 * parameter or by a registered source it has no pattern for is "untainted"
 * purely for lack of information.
 *
 * Walking the step variable's reaching-def chain back (through self-derived
 * reassignments only), the veto is skipped when:
 *   (A) the chain crosses at least one `x = f(x)` / `x op= y` and ends inside
 *       the source..sink span — the #287 shape (`v = v.Trim()`); or
 *   (E) the chain ends at the source's own assignment line, and that source is
 *       not a container read (`plugin_param` / `config_param`), where const-prop
 *       is key-aware and its verdict is informed.
 * Reaching defs are per method, so a same-named variable in a sibling method
 * (Juliet `*_41` / `*_45` G2B sinks) never qualifies. Reasons 1 and 2 (dead
 * code, resolved constant) are unaffected.
 */
const CONTAINER_READ_SOURCES: ReadonlySet<string> = new Set(['plugin_param', 'config_param']);

/** Method name enclosing `line`, from IR type ranges; null when unknown. */
function methodAtLine(graph: PassContext['graph'], line: number): string | null {
  for (const t of graph.ir.types ?? []) {
    for (const m of t.methods) {
      if (line >= m.start_line && line <= m.end_line) return m.name;
    }
  }
  return null;
}


/** #589: method-call sanitizer that is a context-specific HTML / markup encoder. */
function isHtmlContextEncoderSanitizer(san: { type?: string; method?: string }): boolean {
  if (san.type === 'derived_html_encoder') return true; // same-file wrapper of an HTML encoder (#589)
  if (san.type !== 'method_call' || !san.method) return false;
  const tail = san.method.replace(/\(\)$/, '').split('.').pop() ?? '';
  return HTML_CONTEXT_ENCODER_METHODS.has(tail);
}

/**
 * #589: true when some def-use chain from `startDefId` back to the flow's
 * source reaches it without passing through a def that a covering sanitizer
 * cleans. A def is covered when a sanitizer for `sinkType` sits on its line
 * (at or after the source line) and none of its predecessor variables
 * appears on that line outside the sanitizer call. Every def on the walk is
 * tested, so a join one or more assignments before the sink is still seen.
 * Unknown defs, chains that reach the source line raw, chains that end in a
 * def with no predecessor, and an exhausted budget all count as uncovered.
 */
function hasUncoveredChain(
  startDefId: number,
  sinkType: string,
  sourceLine: number,
  graph: PassContext['graph'],
  sanitizersByLine: Map<number, NonNullable<SinkFilterResult['sanitizers']>>,
  codeLines: string[] | undefined,
): boolean {
  const visited = new Set<number>();
  let budget = 256;
  /**
   * The predecessor defs whose value enters `defId` outside the covering
   * sanitizer on its line; undefined when there is no such sanitizer.
   */
  const rawPreds = (defId: number, line: number): number[] | undefined => {
    const preds = graph.chainsByToDef.get(defId) ?? [];
    if (line < sourceLine) return undefined;
    const def = graph.defById.get(defId);
    // `arr.push(…)`, `s += …`: what the update adds is its own value, and only
    // the sanitizers it calls clean it.
    const span = inPlaceUpdateSpan(def, l => codeLines?.[l - 1]);
    const sans = (span ? updateSanitizers(sanitizersByLine, line, span) : sanitizersByLine.get(line) ?? [])
      .filter(s => sanitizerCoversSink(s, sinkType));
    if (sans.length === 0) return undefined;
    const text = codeLines?.[line - 1];
    let rhs = span?.text ?? text;
    if (text && def && span === undefined) {
      const v = def.variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const m = new RegExp(`(?:^|[^\\w$.])${v}\\s*=(?!=)`).exec(text);
      if (m) rhs = text.slice(m.index + m[0].length);
    }
    const raw: number[] = [];
    for (const chain of preds) {
      const predVar = graph.defById.get(chain.from_def)?.variable ?? chain.via;
      const outside = rhs ? identifierOutsideSanitizerCallsInText(predVar, rhs, sans, sinkType) : null;
      // No sanitizer call found in the text: fall back to the single-chain
      // credit (one predecessor that the sanitizer line consumes).
      if (outside === null) {
        if (preds.length > 1) return preds.map(p => p.from_def);
        continue;
      }
      if (outside) raw.push(chain.from_def);
    }
    return raw;
  };
  let sawSource = false;
  let sawCovered = false;
  let offFlow = false;
  const stack: number[] = [startDefId];
  while (stack.length > 0) {
    if (--budget < 0) return true;
    const id = stack.pop() as number;
    if (visited.has(id)) continue;
    visited.add(id);
    const def = graph.defById.get(id);
    if (!def) return true;
    const raw = rawPreds(id, def.line);
    if (def.line === sourceLine) sawSource = true;
    if (raw?.length === 0) {
      sawCovered = true;
      continue;
    }
    // `h += escape(req.query.b)`: the source on this line is escaped, and what
    // `h` held before it did not come from this source.
    if (raw && def.line === sourceLine && isCompoundAssignmentTo(def.variable, codeLines?.[def.line - 1])
      && raw.every(p => graph.defById.get(p)?.variable === def.variable)) {
      sawCovered = true;
      continue;
    }
    if (def.line === sourceLine) return true;
    const preds = raw ?? (graph.chainsByToDef.get(id) ?? []).map(chain => chain.from_def);
    // A constant, or a value from before the source, does not carry it.
    if (def.line < sourceLine || preds.length === 0) {
      offFlow = true;
      continue;
    }
    stack.push(...preds);
  }
  // A value that is not from this flow counts only when the walk found
  // neither the source nor its sanitizer.
  return offFlow && !sawSource && !sawCovered;
}

/**
 * #515 — find the real source a Python derived variable actually references.
 * Reads the derivation's right-hand side at its origin line (f-string braces
 * kept, plain quotes and trailing `#…` comments dropped), picks the real
 * source variables named there (earliest line wins when several), and follows
 * names that are themselves derived — including a later assignment of a name
 * that was also a real source. Returns undefined when nothing can be
 * resolved, so the caller keeps its earliest-source fallback.
 */
function resolvePythonDerivedAnchor<S extends { line: number }>(
  varName: string,
  derived: ReadonlyMap<string, number>,
  realSourceByVar: ReadonlyMap<string, S>,
  codeLines: readonly string[],
  visiting: Set<string>,
): S | undefined {
  if (visiting.has(varName)) return undefined;
  visiting.add(varName);
  const originLine = derived.get(varName);
  if (originLine === undefined) return undefined;
  const text = codeLines[originLine - 1];
  if (!text) return undefined;
  const eq = text.search(/(?<![=!<>\-*/%&|^:])=(?!=)/);
  if (eq < 0) return undefined;
  // Drop a real trailing `#…` comment first (outside strings only), then lift
  // f-string `{…}` names. Format specs / conversion flags are cut inside
  // braceExprs so a `#` in `{width:#04x}` cannot eat later names, and `!s`
  // cannot become a scanned identifier; nested `{…}` fields in the format
  // spec (e.g. `{label:{fmt}}`) are kept.
  const rhs = maskStringLiteralsForTokenScan(stripPythonTrailingComment(text.slice(eq + 1)));
  let best: S | undefined;
  for (const m of rhs.matchAll(/[A-Za-z_][A-Za-z0-9_]*/g)) {
    const id = m[0];
    if (id === varName) continue;
    const real = realSourceByVar.get(id);
    const derivedLine = derived.get(id);
    // A later assignment of the same name (recorded in `derived` after the
    // real source line) is the value that flows — resolve it first. Fall
    // back to the real source when that derivation does not resolve (e.g.
    // `fmt = request.form.get("fmt")`, whose RHS names no source variable).
    let cand: S | undefined;
    if (derivedLine !== undefined && (!real || derivedLine > real.line)) {
      cand = resolvePythonDerivedAnchor(id, derived, realSourceByVar, codeLines, visiting);
    }
    if (!cand) cand = real;
    if (cand && (!best || cand.line < best.line)) best = cand;
  }
  return best;
}

/**
 * Sink types each Python alias is sanitised for, read forward line by line:
 * `cmd = "ping " + quote(host)` is covered, and stays so through
 * `cmd += " " + quote(port)` but not through `cmd += port`. A name read outside
 * a sanitiser call brings the coverage it has at that point, so a copy
 * (`leaf = leaf_r`, #120) and a join of covered names are covered too.
 *
 * `aliases` maps a name to the line it became tainted. An alias is settled at
 * the next `def` after that line. Lines `startLine` to `endLine` are read.
 */
function pythonAliasCoverage(
  aliases: ReadonlyMap<string, number>,
  sanitizers: readonly TaintSanitizer[],
  codeLines: readonly string[],
  startLine: number,
  endLine: number,
): Map<string, Set<string>> {
  const covered = new Map<string, Set<string>>();
  if (sanitizers.length === 0 || aliases.size === 0) return covered;
  const sanitizersByLine = new Map<number, TaintSanitizer[]>();
  for (const s of sanitizers) {
    const sameLine = sanitizersByLine.get(s.line);
    if (sameLine) sameLine.push(s);
    else sanitizersByLine.set(s.line, [s]);
  }

  /** Tainted names so far with what they are sanitised for; `null` is not tainted. */
  const state = new Map<string, Set<string> | null>();
  const indentOf = new Map<string, number>();
  const NONE: ReadonlySet<string> = new Set();
  const settled = new Set<string>();
  const serverReads = pythonServerReads(codeLines.join('\n'));

  for (let line = startLine; line <= Math.min(endLine, codeLines.length); line++) {
    const text = codeLines[line - 1]!;
    if (/^\s*(?:async\s+)?def\s/.test(text)) {
      for (const [name, origin] of aliases) if (origin < line) settled.add(name);
      continue;
    }
    const m = /^\s*([\p{L}\p{N}_]+)\s*(\+?)=(?!=)\s*(.+)$/u.exec(text);
    if (!m || !aliases.has(m[1]!) || settled.has(m[1]!)) continue;
    const name = m[1]!;
    const adds = m[2] === '+';
    const indent = text.length - text.trimStart().length;
    // The condition of `quote(x) if x else ""` is not part of the value.
    const rhs = stripPythonTrailingComment(m[3]!).replace(/\bif\b.*?\belse\b/g, ' else ');
    const lineSans = sanitizersByLine.get(line) ?? [];

    /** Coverage of what `expr` reads; `null` when it reads nothing tainted. */
    const read = (expr: string): ReadonlySet<string> | null => {
      if (pythonReadsRequest(expr) || serverReads(line - 1).some(r => r.pattern.test(expr))) return NONE;
      let all: Set<string> | null = null;
      for (const n of new Set(maskStringLiteralsForTokenScan(expr).match(/[\p{L}\p{N}_]+/gu) ?? [])) {
        if (n === name && !state.has(n)) continue;
        const has = state.has(n) ? state.get(n)! : (aliases.get(n) ?? Infinity) <= line ? NONE : null;
        if (has === null) continue;
        if (all === null) all = new Set(has);
        else all = new Set([...all].filter((t: string) => has.has(t)));
      }
      return all;
    };

    const whole = read(rhs);
    let value: Set<string> | null = whole === null ? null : new Set(whole);
    for (const t of new Set<string>(lineSans.flatMap(s => s.sanitizes))) {
      let rest = rhs;
      for (const san of lineSans) {
        // `shlex.quote()`, `Path(raw).resolve()`: the last name before `()`.
        const method = /(\w+)\(\)$/.exec(san.method)?.[1];
        if (method && sanitizerCoversSink(san, t)) rest = withoutPythonCalls(rest, method);
      }
      if (rest === rhs) continue;
      const outside = read(rest);
      if (outside === null || outside.has(t)) (value ??= new Set()).add(t);
    }

    if (adds) {
      const old = state.get(name);
      if (value === null) continue;
      if (old) value = new Set([...value].filter(t => old.has(t)));
    } else if (value === null && line > aliases.get(name)!) {
      // `if not v: v = "x"`: the alias is still counted as tainted.
      continue;
    } else if (value !== null) {
      // `if c: v = quote(w)` leaves the earlier `v` on the other path;
      // `if c: v = quote(v)` is read as cleaning it.
      const old = state.get(name);
      const self = new RegExp(`(?<![\\p{L}\\p{N}_])${name}(?![\\p{L}\\p{N}_])`, 'u');
      if (old && indent > (indentOf.get(name) ?? 0) && !self.test(maskStringLiteralsForTokenScan(rhs))) {
        value = new Set([...value].filter(t => old.has(t)));
      } else {
        indentOf.set(name, indent);
      }
    }
    state.set(name, value);
  }
  for (const [name, value] of state) if (value && value.size > 0) covered.set(name, value);
  return covered;
}

/**
 * `expr` without its calls of `method`: the arguments and what the call is
 * made on (`Path(raw).resolve()`) go with it.
 */
function withoutPythonCalls(expr: string, method: string): string {
  let out = expr;
  const call = new RegExp(`(?<![\\w])${method}\\s*\\(`);
  for (let guard = 0; guard < 16; guard++) {
    const m = call.exec(out);
    if (!m) return out;
    let end = m.index + m[0].length;
    for (let depth = 1; end < out.length && depth > 0; end++) {
      if (out[end] === '(') depth++;
      else if (out[end] === ')') depth--;
    }
    let from = m.index;
    while (out[from - 1] === '.') {
      from--;
      if (out[from - 1] === ')') {
        let depth = 0;
        do {
          from--;
          if (out[from] === ')') depth++;
          else if (out[from] === '(') depth--;
        } while (from > 0 && depth > 0);
      }
      while (from > 0 && /[\w]/.test(out[from - 1]!)) from--;
    }
    out = `${out.slice(0, from)} 0 ${out.slice(end)}`;
  }
  return out;
}

/** Drop a trailing `//…` comment, leaving `//` inside string literals alone. */
function stripJavaTrailingComment(text: string): string {
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      i++;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === '\\') { i += 2; continue; }
        i++;
      }
      if (i < text.length) i++;
      continue;
    }
    if (ch === '/' && text[i + 1] === '/') return text.slice(0, i);
    i++;
  }
  return text;
}

/**
 * #515 (Java/C#) — like `resolvePythonDerivedAnchor`, pick the real source
 * named on the derivation's right-hand side (following derived chains).
 */
function resolveJavaDerivedAnchor<S extends { line: number }>(
  varName: string,
  derived: ReadonlyMap<string, number>,
  realSourceByVar: ReadonlyMap<string, S>,
  codeLines: readonly string[],
  visiting: Set<string>,
): S | undefined {
  if (visiting.has(varName)) return undefined;
  visiting.add(varName);
  const originLine = derived.get(varName);
  if (originLine === undefined) return undefined;
  const text = codeLines[originLine - 1];
  if (!text) return undefined;
  const eq = text.search(/(?<![=!<>+\-*/%&|^:])=(?!=)/);
  if (eq < 0) return undefined;
  const rhs = maskStringLiteralsForTokenScan(stripJavaTrailingComment(text.slice(eq + 1)));
  let best: S | undefined;
  for (const m of rhs.matchAll(/[A-Za-z_][A-Za-z0-9_]*/g)) {
    const id = m[0];
    if (id === varName) continue;
    const real = realSourceByVar.get(id);
    const derivedLine = derived.get(id);
    let cand: S | undefined;
    if (derivedLine !== undefined && (!real || derivedLine > real.line)) {
      cand = resolveJavaDerivedAnchor(id, derived, realSourceByVar, codeLines, visiting);
    }
    if (!cand) cand = real;
    if (cand && (!best || cand.line < best.line)) best = cand;
  }
  return best;
}

/**
 * cognium-dev#624 — expression-scan flows through `lhs = seed.receiverCall()`
 * (e.g. `label = page.getName()`) are vetoed as `variable_not_tainted` because
 * const-prop never seeds those derived names. Argument-style derivations
 * (`shown = encodeForPage(nick)`) must keep the veto so sanitizer credit holds.
 */
function javaReceiverChainDerivedVar(rhsByLocal: Map<string, string[]>, localVar: string, seedVar: string): boolean {
  if (!seedVar || localVar === seedVar) return false;
  const rhsList = rhsByLocal.get(localVar);
  if (!rhsList) return false;
  const esc = seedVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const receiverOnRhs = new RegExp(`(?:^|[^\\w.$])${esc}\\s*\\.`, 'u');
  return rhsList.some(rhs => receiverOnRhs.test(rhs));
}

/**
 * cognium-dev#806 — the assignment RHS texts of each Java local, indexed once
 * per file. `javaReceiverChainDerivedVar` used to re-run its declaration regex
 * over every line for every (source, derived local) pair, which made large
 * files take seconds. Same per-line matching, done once.
 */
/** Line whose block scope owns `varName` as read on `useLine` (#476 / #597). */
function defLineForUse(
  graph: PassContext['graph'],
  varName: string,
  useLine: number,
): number {
  const own = (graph.defsByLine.get(useLine) ?? []).find(d => d.variable === varName);
  if (own) return own.line;
  const use = (graph.usesByLine.get(useLine) ?? []).find(u => u.variable === varName && u.def_id != null);
  const d = use ? graph.defById.get(use.def_id!) : undefined;
  return d?.line ?? useLine;
}

/** Const-prop key for a flow step: block locals vs method-body locals (#476 / #597). */
function constPropFlowLookup(
  language: string | undefined,
  method: string | null | undefined,
  varName: string,
  blockLine: number,
  constProp: ConstantPropagatorResult,
  preferMethodScoped = false,
): string {
  if (language === 'go') {
    return constPropScopedVar(method, varName, blockLine, constProp);
  }
  if (!method || varName.includes(':')) return varName;
  const blockScoped = constPropScopedVar(method, varName, blockLine, constProp);
  const hasTaintBinding = (name: string) =>
    constProp.tainted.has(name) || constProp.sanitizedVars.has(name);
  if (blockScoped.includes(':b') && hasTaintBinding(blockScoped)) {
    return blockScoped;
  }
  const methodScoped = `${method}:${varName}`;
  if (hasTaintBinding(methodScoped)) {
    return methodScoped;
  }
  if (preferMethodScoped && method) {
    return methodScoped;
  }
  return constProp.lineBlockScopes?.has(blockLine) ? blockScoped : varName;
}

function indexJavaLocalAssignments(code: string): Map<string, string[]> {
  const declRe =
    /^\s*(?:public|private|protected|static|final|volatile|transient|\s)*\s*(?:[A-Za-z_][\w.]*(?:\s*<[^>]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_]\w*)\s*=\s*(.+?);\s*$/;
  const assignRe = /^\s*([A-Za-z_]\w*)\s*=\s*(.+?);\s*$/;
  const index = new Map<string, string[]>();
  for (const line of code.split('\n')) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    // Cheap pre-check: neither regex can match a line without `=` and `;`.
    if (!line.includes('=') || !line.includes(';')) continue;
    const m = declRe.exec(line) ?? assignRe.exec(line);
    if (!m) continue;
    const list = index.get(m[1]);
    const rhs = stripJavaTrailingComment(m[2]);
    if (list) list.push(rhs); else index.set(m[1], [rhs]);
  }
  return index;
}

function goCalleeBaseName(callee: string): string {
  const dot = callee.lastIndexOf('.');
  return dot === -1 ? callee : callee.slice(dot + 1);
}

/** cognium-dev#783: callee from a Go `:=` or `var x =` assignment line (unqualified or dotted). */
function goConstantHelperCalleeOnLine(line: string): string | null {
  const m =
    line.match(/:=\s*([\w.]+)\s*\(/) ?? line.match(/\bvar\s+\w+\s*=\s*([\w.]+)\s*\(/);
  if (!m) return null;
  return goCalleeBaseName(m[1]);
}

/** Same as {@link goConstantHelperCalleeOnLine} when the call spans the next lines after `:=` / `var`. */
function goConstantHelperCalleeFromLines(lines: string[], lineNumber: number): string | null {
  const direct = goConstantHelperCalleeOnLine(lines[lineNumber - 1] ?? '');
  if (direct) return direct;
  const cur = lines[lineNumber - 1] ?? '';
  const partial =
    cur.match(/:=\s*([\w.]+)\s*$/) ?? cur.match(/\bvar\s+\w+\s*=\s*([\w.]+)\s*$/);
  if (partial) {
    const next = (lines[lineNumber] ?? '').trimStart();
    if (next.startsWith('(')) return goCalleeBaseName(partial[1]);
  }
  if (!cur.includes(':=') && !/\bvar\s+\w+\s*=/.test(cur)) return null;
  if (cur.includes('(')) return null;
  for (let i = lineNumber + 1; i <= Math.min(lines.length, lineNumber + 4); i++) {
    const m = (lines[i - 1] ?? '').match(/^\s*([\w.]+)\s*\(/);
    if (m) return goCalleeBaseName(m[1]);
  }
  return null;
}

/**
 * Whether `step` is a variable produced by an HTML-context encoder
 * that does not clean `sinkType` (#589 `sanitizedVarUncovered`, scoped
 * `method:var`; a bare name looks up only its own method).
 */
function encoderLeavesSinkUncovered(
  constProp: ConstantPropagatorResult,
  graph: PassContext['graph'],
  step: { variable: string; line: number },
  sinkType: string,
): boolean {
  const unc = constProp.sanitizedVarUncovered;
  if (!unc || unc.size === 0) return false;
  if (step.variable.includes(':')) return !!unc.get(step.variable)?.has(sinkType);
  const method = methodAtLine(graph, step.line);
  return !!unc.get(method ? `${method}:${step.variable}` : step.variable)?.has(sinkType);
}

function makeConstPropVeto(
  constProp: ConstantPropagatorResult,
  graph: PassContext['graph'],
  sources: SinkFilterResult['sources'],
  code: string | undefined,
  language?: string,
  sanitizers?: SinkFilterResult['sanitizers'],
): (
  step: { variable: string; line: number },
  sourceLine: number,
  sinkLine: number,
  sinkType?: string,
  encodedUpstream?: boolean,
) => boolean {
  const lines = typeof code === 'string' ? code.split('\n') : [];
  const selfReassign = new Map<string, number[]>();
  const escape = (v: string) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (const [line, defs] of graph.defsByLine) {
    const text = lines[line - 1];
    if (!text) continue;
    for (const d of defs) {
      if (d.kind !== 'local' && d.kind !== 'param') continue;
      const v = escape(d.variable);
      // `v op= …` or `v = …v…` (RHS reads the variable being assigned).
      const m = new RegExp(`(?:^|[^\\w.$])${v}\\s*(?:([-+*/%&|^]|<<|>>)=|=(?!=))(.*)$`).exec(text);
      if (!m) continue;
      if (m[1] || new RegExp(`(?:^|[^\\w.$])${v}\\b`).test(m[2])) {
        const arr = selfReassign.get(d.variable) ?? [];
        arr.push(line);
        selfReassign.set(d.variable, arr);
      }
    }
  }
  const reassignedAt = (v: string, line: number) => (selfReassign.get(v) ?? []).includes(line);
  /** Reaching def of `v` as read on `line` (a def on that line wins: it is the value after the line). */
  const defAt = (v: string, line: number) => {
    const own = (graph.defsByLine.get(line) ?? []).find(d => d.variable === v);
    if (own) return own;
    const use = (graph.usesByLine.get(line) ?? []).find(u => u.variable === v && u.def_id != null);
    return use ? graph.defById.get(use.def_id!) : undefined;
  };
  const sanitizersByLine = new Map<number, NonNullable<SinkFilterResult['sanitizers']>>();
  for (const san of sanitizers ?? []) {
    const at = sanitizersByLine.get(san.line);
    if (at) at.push(san);
    else sanitizersByLine.set(san.line, [san]);
  }
  /**
   * Whether the value `def` is given reads `name` itself. The graph links by
   * line, so `if (name === 'desc') v = 'desc';` links `name` to `v`; and
   * `v = TABLE[name]` reads the table's value, not `name`.
   */
  const valuesRead = new Map<number, { text: string; reads: Map<string, boolean> }>();
  const valueReads = (def: DFGDef, name: string): boolean => {
    let value = valuesRead.get(def.id);
    if (!value) {
      const text = (defValueSpan(def, l => lines[l - 1])?.text ?? '')
        .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""')
        .replace(/(?<=[\w$\])])\[\s*[\w$.]+\s*\]/g, '');
      value = { text, reads: new Map() };
      valuesRead.set(def.id, value);
    }
    let reads = value.reads.get(name);
    if (reads === undefined) {
      reads = value.text.includes(name) && new RegExp(`(?<![\\w$.])${escape(name)}(?![\\w$])`).test(value.text);
      value.reads.set(name, reads);
    }
    return reads;
  };
  /** The defs whose value `def` is computed from, each once. */
  const readBy = new Map<number, number[]>();
  const defsReadBy = (def: DFGDef): number[] => {
    let from = readBy.get(def.id);
    if (!from) {
      const ids = new Set((graph.chainsByToDef.get(def.id) ?? []).map(c => c.from_def));
      from = [...ids].filter(id => {
        const d = graph.defById.get(id);
        return d !== undefined && valueReads(def, d.variable);
      });
      readBy.set(def.id, from);
    }
    return from;
  };
  /**
   * JS/TS: true when a definition of `variable` that reaches `line` is
   * computed, through the def-use graph, from the local the source on
   * `sourceLine` is assigned to, when const-prop has no record of that local,
   * and no sanitizer for `sinkType` covers the way.
   */
  const derived = new Map<string, boolean>();
  const derivesFromUnseenSource = (variable: string, line: number, sourceLine: number, sinkType?: string): boolean => {
    const key = `${line}|${sourceLine}|${sinkType ?? ''}|${variable}`;
    let answer = derived.get(key);
    if (answer === undefined) derived.set(key, answer = findUnseenSource(variable, line, sourceLine, sinkType));
    return answer;
  };
  const findUnseenSource = (variable: string, line: number, sourceLine: number, sinkType?: string): boolean => {
    if (!sources.some(s => s.line === sourceLine && !CONTAINER_READ_SOURCES.has(s.type))) return false;
    const own = (graph.defsByLine.get(line) ?? []).filter(d => d.variable === variable).map(d => d.id);
    const starts = own.length > 0 ? own : (graph.usesByLine.get(line) ?? [])
      .filter(u => u.variable === variable && u.def_id != null).map(u => u.def_id!);
    return starts.some(start => {
      const seen = new Set<number>();
      const stack = [start];
      while (stack.length > 0) {
        const id = stack.pop()!;
        if (seen.has(id) || graph.taintBarrierDefIds.has(id)) continue;
        seen.add(id);
        const def = graph.defById.get(id);
        if (!def || def.line < sourceLine) continue;
        if (id !== start && def.line === sourceLine && def.kind === 'local' &&
            !constProp.symbols.has(def.variable) && !constProp.tainted.has(def.variable)) {
          return sinkType === undefined || hasUncoveredChain(start, sinkType, sourceLine, graph, sanitizersByLine, lines);
        }
        for (const from of defsReadBy(def)) if (!seen.has(from)) stack.push(from);
      }
      return false;
    });
  };
  return (step, sourceLine, sinkLine, sinkType, encodedUpstream) => {
    // cognium-dev#1198 — heap-field stamped sources are not in constProp.tainted.
    if (
      step.variable.includes('.') &&
      sources.some(
        (s) =>
          s.variable === step.variable &&
          s.line >= sourceLine &&
          s.line <= sinkLine &&
          typeof s.location === 'string' &&
          s.location.includes('heap field read'),
      )
    ) {
      return false;
    }
    const method = methodAtLine(graph, step.line);
    const blockLine = defLineForUse(graph, step.variable, step.line);
    const fpLookup = constPropFlowLookup(
      language,
      method,
      step.variable,
      blockLine,
      constProp,
    );
    const r = isFalsePositive(constProp, step.line, fpLookup);
    if (!r.isFalsePositive) return false;
    if (r.reason !== 'variable_not_tainted') return true;
    // An earlier step is the output of an HTML-context encoder
    // that does not clean this sink type (`sql = "…" + encodeForHTML(p)`).
    // const-prop's "not tainted" for a value derived from it is that encoder's
    // credit, which does not apply here.
    if (encodedUpstream) return false;
    if (
      r.reason === 'variable_not_tainted' &&
      language === 'java' &&
      method &&
      fpLookup === step.variable &&
      !step.variable.includes('.')
    ) {
      const v = step.variable;
      if (constProp.tainted.has(`${method}:${v}`)) return false;
      for (const t of constProp.tainted) {
        if (t.startsWith(`${method}:b`) && t.endsWith(`:${v}`)) return false;
      }
    }
    // #589: the step variable came from a context-specific encoder
    // (`escapeHtml`, `encodeForHTML`, …), which does not clean `trust_boundary`
    // (a `session.setAttribute` sink). It is "not tainted" only for the other
    // sink types, so this flow is not vetoed.
    // Uncovered entries are scoped (`method:var`). A bare `step.variable` looks
    // up only that step's own method — never any sibling `*:name`.
    if (sinkType !== undefined && constProp.sanitizedVarUncovered) {
      const unc = constProp.sanitizedVarUncovered;
      if (step.variable.includes(':')) {
        if (unc.get(step.variable)?.has(sinkType)) return false;
      } else {
        const method = methodAtLine(graph, step.line);
        if (method) {
          if (unc.get(fpLookup)?.has(sinkType)) {
            return false;
          }
        } else if (unc.get(step.variable)?.has(sinkType)) {
          return false;
        }
      }
    }
    // cognium-dev#579: const-prop has no C# source model, so its tainted set is
    // empty for C# and "not tainted" there means "never looked", not "clean".
    // It still records a plain reassignment (`s = q;`) as a tracked symbol,
    // which vetoed every C# flow through one while `var s = q;` passed. Dead
    // code and resolved constants (the reasons above) still apply.
    if (language === 'csharp') return false;
    // The same in JS/TS for a variable declared first and assigned later
    // (`let v; v = name;`): const-prop skips the locals an arrow function
    // declares, so it records the assignment without knowing what `name` holds.
    if ((language === 'javascript' || language === 'typescript') &&
        derivesFromUnseenSource(step.variable, step.line, sourceLine, sinkType)) return false;
    // cognium-dev#1372: const-prop does not model `global.x` / `globalThis.x`
    // properties, so "not tainted" for one means "never looked".
    if ((language === 'javascript' || language === 'typescript') &&
        /^(?:global|globalThis)\.[\w$]+$/.test(step.variable)) return false;
    // cognium-dev#582: in JS/TS a use after an `if` / `else` / `switch` has the
    // outer def and the block's def both reaching it (the DFG lists one use per
    // reaching def). const-prop has no model of the block's assignment, so its
    // "untainted" is only the outer def's value; when any reaching def is the
    // source's own assignment the verdict is "never looked", not "clean".
    // Keep the veto when that source assignment itself passes through a
    // sanitizer (`n = escapeHtml(req.query.n)` in a branch): skipping would
    // report xss while main and the straight-line form stay clean.
    if ((language === 'javascript' || language === 'typescript')) {
      const reaching = (graph.usesByLine.get(step.line) ?? [])
        .filter(u => u.variable === step.variable && u.def_id != null)
        .map(u => graph.defById.get(u.def_id!))
        .filter((d): d is NonNullable<typeof d> => !!d);
      const sourceReaches = reaching.filter(d => d.line === sourceLine &&
        sources.some(s => s.line === sourceLine && !CONTAINER_READ_SOURCES.has(s.type)));
      if (reaching.length > 1 && sourceReaches.length > 0) {
        const sansAtSource = (sanitizers ?? []).filter(s => s.line === sourceLine);
        const srcText = lines[sourceLine - 1] ?? '';
        const sourceSanitized = sourceReaches.some(d => {
          const relevant = sinkType
            ? sansAtSource.filter(s => sanitizerCoversSink(s, sinkType))
            : sansAtSource;
          if (relevant.length === 0) return false;
          const v = escape(d.variable);
          const dm = new RegExp(`(?:^|[^\\w$.])${v}\\s*=(?!=)(.*)$`).exec(srcText);
          if (!dm) return false;
          const wrapType = sinkType ?? relevant[0]?.sanitizes?.[0];
          if (!wrapType) return false;
          return expressionFullyWrappedBySanitizer(dm[1], relevant, wrapType);
        });
        if (!sourceSanitized) return false;
      }
    }
    const lo = Math.min(sourceLine, sinkLine);
    // Walk the reaching-def chain back from this step, stepping through
    // self-derived reassignments only. Reaching defs are per method, so a
    // same-named variable in a sibling method can never be picked up.
    let d = defAt(step.variable, step.line);
    let selfHops = 0;
    for (let guard = 0; d && d.line > lo && reassignedAt(d.variable, d.line) && guard < 32; guard++) {
      const here: number = d.id;
      const prior = (graph.usesByLine.get(d.line) ?? [])
        .find(u => u.variable === d!.variable && u.def_id != null && u.def_id !== here);
      if (!prior) break;
      selfHops++;
      d = graph.defById.get(prior.def_id!);
    }
    if (!d) return true;
    // (E) the chain ends at the source's own assignment, so const-prop's
    // "untainted" can only mean it has no pattern for this source. Container
    // reads are excluded: const-prop tracks collection keys, and there its
    // verdict is informed (`bar = map.get("safeKey")` — 10 OWASP FP files).
    if (d.line === sourceLine && sources.some(s => s.line === sourceLine && !CONTAINER_READ_SOURCES.has(s.type))) {
      // cognium-dev#751: sink use after `uid := constantHelper(tainted)` must veto
      // when the helper is in `constantReturningMethods`, even if the flow's
      // source_line is the assignment line (rule E would otherwise keep it).
      if (
        step.line === sinkLine &&
        !constProp.tainted.has(fpLookup)
      ) {
        for (let ln = sourceLine; ln <= sinkLine; ln++) {
          const callee = goConstantHelperCalleeFromLines(lines, ln);
          if (callee && constProp.constantReturningMethods?.has(callee)) {
            return true;
          }
        }
      }
      return false;
    }
    // (A) the chain crossed at least one `x = f(x)` and ends inside the span.
    if (selfHops > 0 && d.line >= lo) return false;
    return true;
  };
}

export class TaintPropagationPass implements AnalysisPass<TaintPropagationPassResult> {
  readonly name = 'taint-propagation';
  readonly category = 'security' as const;

  /**
   * @param jsOtherVariable JS/TS: tells two variables of one name apart
   * @param rustFlows Rust: puts the list of flows right from the syntax tree
   */
  constructor(private readonly jsOtherVariable?: JsOtherVariable, private readonly rustFlows?: RustFlows) {}

  run(ctx: PassContext): TaintPropagationPassResult {
    const { graph } = ctx;
    const { calls, types } = graph.ir;

    const constProp   = ctx.getResult<ConstantPropagatorResult>('constant-propagation');
    const sinkFilter  = ctx.getResult<SinkFilterResult>('sink-filter');
    const { sinks, sanitizers } = sinkFilter;
    // #2118: a read in the call of a function of this file, followed from the
    // parameter that takes it; the flows are written back at the end.
    const handedReads = ctx.language === 'go' && typeof ctx.code === 'string' && sinks.length > 0
      ? new GoHandedReads(graph.ir, ctx.code, sinkFilter.sources) : undefined;
    const sources = handedReads?.parameters.length ? [...sinkFilter.sources, ...handedReads.parameters] : sinkFilter.sources;

    // cognium-dev#624: seed receiver-chain derived locals (`label = page.getName()`)
    // into const-prop's tainted set so DFG + expression-scan vetoes keep them.
    // Per-source seeding + receiver filter avoids argument-style derivations
    // (`shown = encodeForPage(nick)`) that must stay vetoed for sanitizer credit.
    // cognium-dev#806: index the assignments once, visit each seed name once,
    // and skip the file-wide derivation when no local not already tainted has
    // a `seed.` receiver on its RHS (only such locals can be added).
    if (ctx.language === 'java' && typeof ctx.code === 'string') {
      const rhsByLocal = indexJavaLocalAssignments(ctx.code);
      const seen = new Set<string>();
      for (const s of sources) {
        if (!s.variable || seen.has(s.variable)) continue;
        seen.add(s.variable);
        const seedVar = s.variable;
        const candidates = [...rhsByLocal.keys()].filter(v =>
          !constProp.tainted.has(v) && javaReceiverChainDerivedVar(rhsByLocal, v, seedVar));
        if (candidates.length === 0) continue;
        const derived = buildJavaTaintedVars(ctx.code, new Set([seedVar]));
        for (const v of candidates) {
          if (derived.has(v)) constProp.tainted.add(v);
        }
      }
    }

    if (sinks.length === 0) {
      return { flows: [] };
    }
    // No real sources, but Python may still synthesize sources from derived
    // tainted vars (e.g. for-loop iterables — cognium-dev #76/#83). Defer the
    // empty-source early-return for Python so detectExpressionScanFlows runs.
    const canSynthesize = ctx.language === 'python' && typeof ctx.code === 'string';
    if (sources.length === 0 && !canSynthesize) {
      return { flows: [] };
    }

    // DFG-based taint propagation
    // #1773: a sanitizer passed by name (`ids.map(escapeHtml)`) counts as a call to it.
    const jsCodeLines = (ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string'
      ? ctx.code.split('\n') : undefined;
    const pointFreeSanitizers = jsCodeLines
      ? (callee: string, line: number) => jsPointFreeSanitizers(
        callee, line, Math.max(0, (jsCodeLines[line - 1] ?? '').indexOf(callee)),
        graph.ir.types, ctx.config.sanitizers, jsCodeLines, ctx.language as 'javascript' | 'typescript')
      : undefined;
    const jsLineValues = jsCodeLines && ctx.getResult<TaintMatcherResult>('taint-matcher')?.jsLineValues;
    const jsHtmlEncoderUncovered = jsCodeLines ? ctx.getResult<TaintMatcherResult>('taint-matcher')?.jsHtmlEncoderUncovered : undefined;
    const jsLine = jsCodeLines && {
      sinks, values: jsLineValues, sources: jsSourceNames(sources), uncovered: jsHtmlEncoderUncovered, requestObjects: jsRequestObjects(sources),
    };
    const propagationResult = propagateTaint(graph, sources, sinks, sanitizers, undefined, ctx.code, { pointFreeSanitizers, jsLineValues, jsHtmlEncoderUncovered });
    const jsOperandDropped = jsCodeLines ? jsOperandDroppedFinder(graph, ctx.code, pointFreeSanitizers) : undefined;
    // cognium-dev#328 — scoped exemption from const-prop's `variable_not_tainted`
    // veto for self-derived reassignment (`x = f(x)`, `x += y`), the #287 shape.
    const isVetoed = makeConstPropVeto(constProp, graph, sources, ctx.code, ctx.language, sanitizers);

    // Filter flows: eliminate dead-code paths and constant-propagation FPs
    const verifiedFlows = propagationResult.flows.filter(flow => {
      if (constProp.unreachableLines.has(flow.sink.line)) return false;

      // Once the path passes a variable whose HTML-context encoder
      // leaves this sink type uncovered, later steps are not vetoed as
      // "not tainted" (see `encodedUpstream` in makeConstPropVeto).
      let encodedUpstream = false;
      for (const step of flow.path) {
        if (isVetoed(step, flow.source.line, flow.sink.line, flow.sink.type, encodedUpstream)) return false;
        if (!encodedUpstream) encodedUpstream = encoderLeavesSinkUncovered(constProp, graph, step, flow.sink.type);
      }

      if (isCorrelatedPredicateFP(constProp, flow)) return false;

      // Go: the DFG joins the arms of an `if`, so the def that reached it
      // still reaches the sink when one arm assigns a literal. Apply the
      // same literal-overwrite test as the expression scan to each step:
      // `if !allowed[v] { v = "/home" }` still overwrites, a default-value
      // arm (`if v == "" { v = "/home" }`) does not. A run of steps on one
      // variable is tested as one span, up to the step that leaves it.
      if (ctx.language === 'go' && typeof ctx.code === 'string') {
        for (let i = 0; i + 1 < flow.path.length;) {
          const variable = flow.path[i].variable;
          let j = i + 1;
          while (j + 1 < flow.path.length && flow.path[j].variable === variable) j++;
          if (isReassignedToLiteralBetween(
            ctx.code, variable, flow.path[i].line, flow.path[j].line, constProp.unreachableLines, 'go',
          )) return false;
          i = j;
        }
      }

      // Note: Sprint 9 #58.1 sanitizer-guard suppression (regex-allowlist
      // and similar positive sanitizer evidence) is applied as a uniform
      // final-pass filter below — see `sanitizedNames` block before return.

      return true;
    });

    // Convert to TaintFlowInfo format
    const flows: TaintFlowInfo[] = verifiedFlows.map(flow => ({
      source_line: flow.source.line,
      sink_line: flow.sink.line,
      source_type: flow.source.type,
      sink_type: flow.sink.type,
      path: flow.path.map(step => ({
        variable: step.variable,
        line: step.line,
        type: step.type,
      })),
      confidence: flow.confidence,
      sanitized: flow.sanitized,
    }));

    // H7 (#254 3.171.0): Set-keyed dedup index shared across all four
    // supplement generators below. Was previously 4× `flows.some(x => …)`
    // — O(F×A) per supplement (F=flows so far, A=candidates). On the
    // 500-file langchain4j benchmark that shape is measurable
    // (~8–12% of taint-propagation pass time). Set-keyed check + push is
    // O(F+A). Semantics preserved: same key tuple as before
    // (source_line, sink_line, sink_type).
    const flowKey = (x: { source_line: number; sink_line: number; sink_type: string }) =>
      `${x.source_line}|${x.sink_line}|${x.sink_type}`;
    const flowKeys = new Set<string>();
    for (const x of flows) flowKeys.add(flowKey(x));
    const pushIfNew = (f: TaintFlowInfo): boolean => {
      const k = flowKey(f);
      if (flowKeys.has(k)) return false;
      flowKeys.add(k);
      flows.push(f);
      return true;
    };

    // Supplement: Spring MVC return-as-body XSS flows — cognium-dev#566. The
    // sink `LanguageSourcesPass` synthesises at the `return` has no method or
    // argument, so no argument matcher reaches it; the detector already knows
    // both ends, so the flow is emitted here (as for Python #368 below).
    if (ctx.language === 'java' && typeof ctx.code === 'string') {
      const xssSanitizerLines = sanitizers
        .filter(sa => sa.sanitizes.includes('xss'))
        .map(sa => sa.line);
      for (const rx of findJavaSpringReturnXSSSinks(ctx.code, types, sources, xssSanitizerLines)) {
        if (constProp.unreachableLines.has(rx.sinkLine)) continue;
        const sink = sinks.find(sk => sk.line === rx.sinkLine && sk.type === 'xss');
        if (!sink) continue;
        const atLine = sources.filter(sc => sc.line === rx.sourceLine);
        const src = atLine.find(sc => sc.type !== 'interprocedural_param') ?? atLine[0];
        if (!src) continue;
        pushIfNew({
          source_line: src.line,
          sink_line: rx.sinkLine,
          source_type: src.type,
          sink_type: 'xss',
          path: [
            { variable: src.variable ?? 'response', line: src.line, type: 'source' as const },
            { variable: src.variable ?? 'response', line: rx.sinkLine, type: 'sink' as const },
          ],
          confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
          sanitized: false,
        });
      }
    }

    // Supplement: a redirect named in the returned view, and an address opened
    // through `URL.openStream()`: neither is an argument of a call.
    if (ctx.language === 'java' && typeof ctx.code === 'string') {
      for (const rx of javaHandlerFlows(ctx.code, types, graph.ir.calls, sources)) {
        if (constProp.unreachableLines.has(rx.sinkLine)) continue;
        const sink = sinks.find(sk => sk.line === rx.sinkLine && sk.type === rx.type);
        const src = sources.filter(sc => sc.line === rx.sourceLine && sc.type !== 'interprocedural_param')
          .sort((a, b) => Number(b.variable === rx.variable) - Number(a.variable === rx.variable))[0];
        if (!sink || !src) continue;
        pushIfNew({
          source_line: src.line,
          sink_line: rx.sinkLine,
          source_type: src.type,
          sink_type: rx.type,
          path: [
            { variable: rx.variable, line: src.line, type: 'source' as const },
            { variable: rx.variable, line: rx.sinkLine, type: 'sink' as const },
          ],
          confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
          sanitized: false,
        });
      }
    }

    // Supplement: an uploaded file that is saved, opened again and parsed.
    if (ctx.language === 'python' && typeof ctx.code === 'string') {
      for (const f of uploadedFileFlows(ctx.code, types, sources, sinks)) {
        if (!constProp.unreachableLines.has(f.sink_line)) pushIfNew(f);
      }
    }

    // Supplement: a request value set as a field of the object that a document
    // database is asked with.
    if ((ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string') {
      for (const f of queryObjectFieldFlows(ctx.code, sources, sinks)) {
        if (!constProp.unreachableLines.has(f.sink_line)) pushIfNew(f);
      }
    }

    // Supplement: NestJS handler return-as-body XSS and `@Redirect()` url
    // flows. As for Spring above, the sink LanguageSourcesPass synthesises at
    // the `return` has no call to match arguments against.
    if ((ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string') {
      for (const rx of findJsNestReturnSinks(ctx.code, ctx.language, types, sources)) {
        if (constProp.unreachableLines.has(rx.sinkLine)) continue;
        const sink = sinks.find(sk => sk.line === rx.sinkLine && sk.type === rx.type);
        if (!sink) continue;
        const src = sources.find(sc => sc.line === rx.sourceLine && sc.type !== 'interprocedural_param');
        if (!src) continue;
        const variable = rx.carriers[0] ?? src.variable ?? 'request';
        pushIfNew({
          source_line: src.line,
          sink_line: rx.sinkLine,
          source_type: src.type,
          sink_type: rx.type,
          path: [
            { variable, line: src.line, type: 'source' as const },
            { variable, line: rx.sinkLine, type: 'sink' as const },
          ],
          confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
          sanitized: false,
        });
      }
    }

    // Supplement: Python trust-boundary (CWE-501) flows — cognium-dev#363.
    //
    // `LanguageSourcesPass` detects `session[<tainted>] = …` and synthesises a
    // `trust_boundary` sink for it, but that sink has no `method` and no
    // arguments because a subscript assignment is not a call. Every flow
    // builder here matches a source against a sink's ARGUMENTS, so nothing
    // could ever connect to it: the sink was reported while `taint.flows`
    // stayed empty, which is why OWASP BenchmarkPython scores the whole
    // `trustbound` category 0% — its runner (correctly, post-#265) requires an
    // unsanitised flow of the expected type rather than source+sink
    // co-occurrence.
    //
    // The detector already computes both ends of the flow, so emit it here
    // rather than teaching the argument matchers about subscript assignment.
    // Reuses the exported detector so the sink and the flow can never disagree
    // about what qualifies.
    if (ctx.language === 'python' && typeof ctx.code === 'string') {
      const pyTainted = buildPythonTaintedVars(ctx.code);
      if (pyTainted.size > 0) {
        for (const v of findPythonTrustBoundaryViolations(ctx.code, pyTainted)) {
          const sink = sinks.find(sk => sk.line === v.sinkLine && sk.type === 'trust_boundary');
          if (!sink) continue;
          // Prefer a real registered source on the detector's line; fall back
          // to any source at or before it, so a derived tainted var (whose
          // origin line is the read, not the assignment) still resolves.
          const src =
            sources.find(sc => sc.line === v.sourceLine) ??
            sources
              .filter(sc => sc.line <= v.sinkLine)
              .sort((a, b) => b.line - a.line)[0];
          if (!src) continue;
          if (constProp.unreachableLines.has(v.sinkLine)) continue;
          pushIfNew({
            source_line: src.line,
            sink_line: v.sinkLine,
            source_type: src.type,
            sink_type: 'trust_boundary',
            path: [
              { variable: src.variable ?? 'session_key', line: src.line, type: 'source' as const },
              { variable: src.variable ?? 'session_key', line: v.sinkLine, type: 'sink' as const },
            ],
            confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
            sanitized: false,
          });
        }
      }
    }

    // Supplement: Django regex lookups (`filter(title__regex=q)`,
    // `Q(**{f'{field}__{op}': value})`) with a pattern from the request. The
    // sink LanguageSourcesPass synthesises for them has no arguments to match,
    // so the detector that found it names the request read as well.
    if (ctx.language === 'python' && typeof ctx.code === 'string') {
      for (const r of findDjangoRegexLookups(ctx.code)) {
        const sink = sinks.find(sk => sk.line === r.sinkLine && sk.type === 'redos');
        const src = sources.find(sc => sc.line === r.sourceLine && sc.type !== 'interprocedural_param');
        if (!sink || !src || constProp.unreachableLines.has(r.sinkLine)) continue;
        pushIfNew({
          source_line: src.line,
          sink_line: r.sinkLine,
          source_type: src.type,
          sink_type: 'redos',
          path: [
            { variable: src.variable ?? 'pattern', line: src.line, type: 'source' as const },
            { variable: src.variable ?? 'pattern', line: r.sinkLine, type: 'sink' as const },
          ],
          confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
          sanitized: false,
        });
      }
    }

    // Supplement: Python return-XSS (CWE-79) flows — cognium-dev#368.
    //
    // Same wiring gap as #363, on a different detector. `LanguageSourcesPass`
    // synthesises an `xss` sink for `return f"<div>{taint}</div>"` and
    // `return "<div>" + taint`, but that sink has no `method` and no
    // arguments, so no argument matcher can connect a source to it — the sink
    // was reported while `taint.flows` stayed empty. Returning interpolated
    // request data from a Flask view is real reflected XSS (a `str` return
    // gets `text/html`), so the flow belongs here.
    //
    // Sanitizer-aware by construction: the registered Python escapers
    // (`html.escape`, `markupsafe.escape`, `flask.escape`, …) are detected ON
    // the return line, so `return f"<div>{html.escape(p)}</div>"` carries an
    // xss-covering sanitizer at the sink line and is skipped. Without that
    // check this would trade a false-negative class for a worse
    // false-positive one.
    if (ctx.language === 'python' && typeof ctx.code === 'string') {
      const pyTainted = buildPythonTaintedVars(ctx.code);
      if (pyTainted.size > 0) {
        const xssSanitizerLines = sanitizers
          .filter(sa => sa.sanitizes.includes('xss'))
          .map(sa => sa.line);
        for (const rx of findPythonReturnXSSSinks(ctx.code, pyTainted)) {
          if (constProp.unreachableLines.has(rx.sinkLine)) continue;
          const sink = sinks.find(sk => sk.line === rx.sinkLine && sk.type === 'xss');
          if (!sink) continue;
          const src = sources
            .filter(sc => sc.line <= rx.sinkLine)
            .sort((a, b) => b.line - a.line)[0];
          if (!src) continue;
          // An xss-covering sanitizer anywhere on the source -> sink range
          // suppresses the flow. Checking only the SINK line is not enough:
          // `n = int(request.args.get('n','0'))` sanitises on the source line
          // and renders on the next (#100.2), and that case passed before only
          // because no flow existed at all. Deliberately coarse — for an
          // additive emitter the safe direction is to emit fewer flows, so an
          // unrelated in-range sanitizer costs a missed finding rather than a
          // false positive.
          if (xssSanitizerLines.some(l => l >= src.line && l <= rx.sinkLine)) continue;
          pushIfNew({
            source_line: src.line,
            sink_line: rx.sinkLine,
            source_type: src.type,
            sink_type: 'xss',
            path: [
              { variable: src.variable ?? 'response', line: src.line, type: 'source' as const },
              { variable: src.variable ?? 'response', line: rx.sinkLine, type: 'sink' as const },
            ],
            confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
            sanitized: false,
          });
        }
      }
    }

    // Supplement: Java JSPWiki plugin return-XSS flows — cognium-dev#624. The
    // sink synthesised by `LanguageSourcesPass` has no method or argument, so
    // no argument matcher can reach it; link it to its source here, as for the
    // Python return-XSS shape above. The helper already applies its own
    // statement-level sanitizer check, so these flows skip the line-keyed
    // def-chain credit below (a sanitizer elsewhere on a def line of the
    // returned name does not cover it).
    const wikiPluginFlowKeys = new Set<string>();
    if (ctx.language === 'java' && typeof ctx.code === 'string') {
      const xssSanitizers = sanitizers
        .filter(sa => sa.sanitizes.includes('xss'))
        .map(sa => ({ line: sa.line, method: sa.method }));
      for (const rx of findJavaWikiPluginReturnXSSSinks(ctx.code, types, graph.ir.imports, sources, xssSanitizers)) {
        if (constProp.unreachableLines.has(rx.sinkLine)) continue;
        const sink = sinks.find(sk => sk.line === rx.sinkLine && sk.type === 'xss');
        if (!sink) continue;
        const src = sources.find(sc => sc.line === rx.sourceLine);
        if (!src) continue;
        wikiPluginFlowKeys.add(`${src.line}:${rx.sinkLine}`);
        pushIfNew({
          source_line: src.line,
          sink_line: rx.sinkLine,
          source_type: src.type,
          sink_type: 'xss',
          path: [
            { variable: src.variable ?? 'response', line: src.line, type: 'source' as const },
            { variable: src.variable ?? 'response', line: rx.sinkLine, type: 'sink' as const },
          ],
          confidence: (src.confidence ?? 1) * (sink.confidence ?? 1),
          sanitized: false,
        });
      }
    }

    // Supplement: array element flows
    // Sprint 82 (#189) — dedup keys on (source_line, sink_line, sink_type) so
    // distinct sink-types at the same call site (e.g. `res.redirect` registered
    // as both `open_redirect` and `crlf`) both survive instead of the second
    // being silently dropped.
    const arrayFlows = detectArrayElementFlows(calls, sources, sinks, constProp.taintedArrayElements, constProp.unreachableLines, types, ctx.language) ?? [];
    for (const f of arrayFlows) {
      pushIfNew(f);
    }

    // Supplement: collection/iterator flows — with FP filtering
    const collectionFlows =
      detectCollectionFlows(
        calls,
        sources,
        sinks,
        constProp,
        ctx.code,
        types,
        graph,
        ctx.language,
      ) ?? [];
    for (const f of collectionFlows) {
      if (flowKeys.has(flowKey(f))) continue;

      const flowForCheck = {
        source: { line: f.source_line },
        sink:   { line: f.sink_line   },
        path:   f.path.map(p => ({ variable: p.variable, line: p.line })),
      };
      if (isCorrelatedPredicateFP(constProp, flowForCheck)) continue;

      let isFP = false;
      for (const step of f.path) {
        if (isVetoed(step, f.source_line, f.sink_line)) { isFP = true; break; }
      }
      if (isFP) continue;

      pushIfNew(f);
    }

    // Supplement: direct parameter-to-sink flows
    // Sprint 82 (#189) — sink-type-aware dedup (see arrayFlows comment).
    const paramFlows = detectParameterSinkFlows(
      types,
      calls,
      sources,
      sinks,
      constProp.unreachableLines,
      constProp.tainted,
      ctx.code,
      ctx.language,
      graph.ir.meta.file,
      sanitizers,
    ) ?? [];
    const ofOtherParameters = addParameterFlows(flows, paramFlows, pushIfNew, ctx.language);

    // Supplement: expression-scan flows for assignment-style sources (#18).
    //
    // The DFG-based propagator above misses two important cases:
    //   1. Languages without a per-language DFG builder (Python falls through
    //      to buildJavaDFG which finds no `method_declaration` nodes and emits
    //      an empty DFG — defs=[], uses=[], chains=[]).
    //   2. Sink calls whose argument is a compound expression (e.g.
    //      `cur.execute("SELECT ... " + uid)`) where `arg.variable` is null
    //      because the arg node isn't a bare `identifier`.
    //
    // Both cases break the `arg.variable === use.variable` matching in
    // propagateTaint(). For sources that already carry an explicit `variable`
    // field (assignment-style sources from LanguageSourcesPass, e.g.
    // `findPythonAssignmentSources`), we can sidestep the DFG entirely:
    // scan each sink's call-argument expressions for that variable name as
    // an identifier-boundary match. This is language-agnostic but in practice
    // benefits Python the most because Java sources rarely set `variable`.
    const exprScanFlows = detectExpressionScanFlows(calls, sources, sinks, sanitizers, constProp.unreachableLines, constProp.tainted, ctx.code, ctx.language, types, jsOperandDropped, this.jsOtherVariable) ?? [];
    for (const f of exprScanFlows) {
      if (flowKeys.has(flowKey(f))) continue;

      const flowForCheck = {
        source: { line: f.source_line },
        sink:   { line: f.sink_line   },
        path:   f.path.map(p => ({ variable: p.variable, line: p.line })),
      };
      if (isCorrelatedPredicateFP(constProp, flowForCheck)) continue;

      let isFP = false;
      for (const step of f.path) {
        if (isVetoed(step, f.source_line, f.sink_line)) { isFP = true; break; }
      }
      if (isFP) continue;

      pushIfNew(f);
    }

    // Supplement: `el.href = x` where `x` starts with input of the page (#1915).
    if ((ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string') {
      for (const f of jsDomHrefFlows(ctx.code, sinks)) {
        const known = flows.some(g => g.sink_type === 'xss' && g.sink_line === f.sink_line && !g.sanitized);
        if (!known && !constProp.unreachableLines.has(f.sink_line)) pushIfNew(f);
      }
      for (const f of jsDomInputHrefFlows(ctx.code, sources, sinks, sanitizers)) {
        if (!constProp.unreachableLines.has(f.sink_line)) pushIfNew(f);
      }
    }

    // Supplement: Go package-scope var flows (cognium-dev #243).
    //
    // Cross-function taint through package-level state that the per-function
    // DFG cannot see. Text-scans the file for:
    //   - Package-scope var declarations at the top level
    //   - Assignments to those vars where the RHS is tainted (source or
    //     already-tainted derivative)
    //   - Sink calls anywhere that reference the same var name
    // Emits one flow per (write-line, sink-line) pair. Language-gated to Go.
    if (ctx.language === 'go' && typeof ctx.code === 'string') {
      const goGlobalFlows = detectGoPackageGlobalFlows(
        ctx.code,
        calls,
        sources,
        sinks,
        constProp.unreachableLines,
      ) ?? [];
      for (const f of goGlobalFlows) {
        pushIfNew(f);
      }
    }

    // cognium-dev#686 — JS/TS module-scope `let`/`var` store-then-read across
    // route handlers (variant xss stored). Mirrors #243 Go package globals.
    if (
      (ctx.language === 'javascript' || ctx.language === 'typescript') &&
      typeof ctx.code === 'string'
    ) {
      const jsModuleFlows = detectJsModuleScopeFlows(
        ctx.code,
        sources,
        sinks,
        constProp.unreachableLines,
      ) ?? [];
      for (const f of jsModuleFlows) {
        pushIfNew(f);
      }
    }

    // Sprint 9 #58.1 — final pass: drop any flow whose source variable was
    // explicitly marked sanitized by a guard (e.g. regex-allowlist).
    // Applied to ALL flow generators (DFG-built and the four supplements)
    // so the suppression is uniform regardless of which path emitted the flow.
    //
    // #589: a variable produced by a context-specific encoder (`escapeHtml`,
    // `encodeForHTML`, …) is not clean for `trust_boundary`
    // (`session.setAttribute`), so that flow from the variable stays.
    const sanitizedNames = constProp.sanitizedVars;
    const sanitizedUncovered = constProp.sanitizedVarUncovered;
    const hrefJsSchemeLines =
      (ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string'
        ? ctx.code.split('\n')
        : undefined;
    // #2165: names bound by a pattern, and texts built with `push_str`.
    const allFlows = this.rustFlows?.(flows, sources, sinks, sanitizers ?? []) ?? flows;
    let finalFlows = sanitizedNames.size === 0 ? allFlows : allFlows.filter(f => {
      // #2036 / #2044: `encodeURIComponent` on a `javascript:` href does not
      // neutralize script execution; const-prop still marks the form field var
      // sanitized for xss when the encoder wraps only part of the RHS.
      if (
        f.sink_type === 'xss' &&
        hrefJsSchemeLines &&
        jsHrefAssignmentPinsJavascriptScheme(hrefJsSchemeLines[f.sink_line - 1] ?? '')
      ) {
        return true;
      }
      if (f.path.length === 0) return true;
      const sourceVar = f.path[0].variable;
      if (!sourceVar) return true;
      const coversFlow = (name: string): boolean => {
        return !(sanitizedUncovered?.get(name)?.has(f.sink_type));
      };
      // #589 review: when any `method:var` sanitizer exists, only that flow's
      // own method can drop it — never a sibling's scoped name (one encoder in
      // doPost must not clear xss in other()), and never the bare alias alone.
      const suffix = `:${sourceVar}`;
      let hasScopedSanitizer = false;
      for (const s of sanitizedNames) {
        if (s !== sourceVar && s.endsWith(suffix)) { hasScopedSanitizer = true; break; }
      }
      if (hasScopedSanitizer) {
        if (sourceVar.includes(':') && sanitizedNames.has(sourceVar) && coversFlow(sourceVar)) return false;
        const method = methodAtLine(graph, f.sink_line) ?? methodAtLine(graph, f.source_line);
        if (method) {
          const scoped = `${method}:${sourceVar}`;
          if (sanitizedNames.has(scoped) && coversFlow(scoped)) return false;
        }
        // Scoped sanitizers exist for this name, but none proved to be this
        // flow's method — keep the flow.
        return true;
      }
      if (sanitizedNames.has(sourceVar) && coversFlow(sourceVar)) return false;
      return true;
    });

    if (ctx.language === 'csharp') {
      finalFlows = finalFlows.filter(
        (f) =>
          !shouldGateCSharpPatPermsLibraryParamFlow(
            f,
            sources,
            sinks,
            types,
            {
              language: ctx.language,
              types,
              filePath: graph.ir.meta.file,
              calls,
            },
          ),
      );
    }

    // Sprint 24 (cognium-dev #102) — uniform line-keyed sanitizer
    // suppression. Drop any flow whose sink_line carries a registered
    // sanitizer that covers the flow's sink_type. Several supplementary
    // flow generators (detectCollectionFlows, detectArrayElementFlows,
    // detectParameterSinkFlows, detectExpressionScanFlows DFG-fallback
    // emission) push flows with `sanitized: false` without consulting
    // `sanitizersByLine`. This pass applies the suppression uniformly so
    // language-specific sanitizer detectors (e.g. Go map-allowlist guard,
    // html/template auto-escape) work regardless of which generator
    // emitted the flow.
    if (sanitizers && sanitizers.length > 0) {
      const sanitizersByLine = new Map<number, typeof sanitizers>();
      for (const san of sanitizers) {
        const arr = sanitizersByLine.get(san.line) ?? [];
        arr.push(san);
        sanitizersByLine.set(san.line, arr);
      }
      const codeLines = typeof ctx.code === 'string' ? ctx.code.split('\n') : undefined;
      // #1792: one answer to "does the raw value reach this use" per file.
      const jsRawReach = jsCodeLines
        ? jsRawReachFinder(graph, line => jsCodeLines[line - 1], sanitizersByLine, jsOperandDropped)
        : undefined;
      // #1795: the sanitizers of a value over several lines count on its first line.
      let walkSans: typeof sanitizersByLine | undefined;
      const walkSanitizers = (): typeof sanitizersByLine =>
        (walkSans ??= jsCodeLines ? withValueSpanSanitizers(graph, line => jsCodeLines[line - 1], sanitizersByLine) : sanitizersByLine);
      // The defs of one backward walk by line; the walk of a def is shared by all its flows.
      const visitedByLine = new WeakMap<ReadonlySet<number>, Map<number, DFGDef[]>>();
      const visitedDefsAt = (visited: ReadonlySet<number>, line: number): readonly DFGDef[] => {
        let byLine = visitedByLine.get(visited);
        if (!byLine) {
          visitedByLine.set(visited, byLine = new Map());
          for (const id of visited) {
            const def = graph.defById.get(id);
            if (!def) continue;
            const row = byLine.get(def.line);
            if (row) row.push(def);
            else byLine.set(def.line, [def]);
          }
        }
        return byLine.get(line) ?? [];
      };
      // True unless every def at `line` among `visited` is provably off this
      // flow: not a variable on its path, and a complete backward walk from it
      // never reaches `sourceLine`.
      const sanitizedDefOnFlow = (visited: ReadonlySet<number>, line: number, f: TaintFlowInfo): boolean => {
        let sawDef = false;
        for (const def of visitedDefsAt(visited, line)) {
          const id = def.id;
          sawDef = true;
          if (f.path.some(step => step.variable === def.variable)) return true;
          const back = walkBackwardDefs(id, graph.chainsByToDef, graph.defById, { maxHops: 32 });
          if (back.hopCapReached || back.lines.has(f.source_line)) return true;
        }
        return !sawDef;
      };
      finalFlows = finalFlows.filter(f => {
        // Two-tier filter:
        //   - `external_taint_escape` (synthetic CWE-668 fallback): no
        //     precise variable tracking; sanitizer anywhere on the
        //     source→sink line range counts. (cognium-dev #102 FP-27.)
        //   - configured sinks: only a sanitizer AT the sink_line counts
        //     (the sanitizer call IS the sink call site, e.g. the
        //     map-allowlist guard sanitizer for the http.Get line). This
        //     preserves positive recall cases like cognium-dev #65 pt2
        //     where a bare `shlex.quote(host)` on a non-sink line does NOT
        //     sanitize a subsequent raw `host` reaching a command sink.
        if (f.sink_type === 'external_taint_escape') {
          const lo = Math.min(f.source_line, f.sink_line);
          const hi = Math.max(f.source_line, f.sink_line);
          for (let line = lo; line <= hi; line++) {
            const sansAtLine = sanitizersByLine.get(line);
            if (!sansAtLine) continue;
            for (const san of sansAtLine) {
              if (sanitizerCoversSink(san, f.sink_type)) {
                return false;
              }
            }
          }
          return true;
        }
        if (
          (ctx.language === 'javascript' || ctx.language === 'typescript') &&
          f.sink_type === 'xss' &&
          codeLines &&
          typeof ctx.code === 'string' &&
          f.path.length > 0
        ) {
          const collectionVar = f.path[f.path.length - 1].variable;
          if (
            collectionVar &&
            jsMapCallbackHtmlEscapesCollection(
              ctx.code,
              codeLines[f.sink_line - 1] ?? '',
              collectionVar,
            )
          ) {
            return false;
          }
        }
        // #582: Python has no branch-aware def chain, so a literal in a sibling
        // arm can hide the one def whose sanitizer the walk below would find.
        // The flow's own source def is the whole answer when its right-hand side
        // is wrapped, end to end, in a covering sanitizer.
        if (ctx.language === 'python' && codeLines && f.path.length > 0) {
          const first = f.path[0];
          const defText = first.line === f.source_line ? codeLines[f.source_line - 1] : undefined;
          const sansAtSource = sanitizersByLine.get(f.source_line);
          if (defText && first.variable && sansAtSource && /^[A-Za-z_]\w*$/.test(first.variable)) {
            const dm = new RegExp(`^\\s*${first.variable}\\s*=(?!=)(.*)$`).exec(defText);
            if (dm && expressionFullyWrappedBySanitizer(dm[1], sansAtSource, f.sink_type)) return false;
          }
        }
        const sansAtSink = sanitizersByLine.get(f.sink_line);
        // #1870: a handler on one line (`const id = Number(req.params.id); res.send(… id …)`)
        // has the def and the sink on one line, where the def walk below does not look.
        if (jsCodeLines && sansAtSink && f.path.length > 0
          && jsOneLineDefCleaned(jsCodeLines[f.sink_line - 1] ?? '', f.path[f.path.length - 1].variable, sansAtSink, f.sink_type, constProp.tainted)) {
          return false;
        }
        if (sansAtSink && sansAtSink.length > 0) {
          const hrefPinsJs =
            f.sink_type === 'xss' &&
            codeLines !== undefined &&
            jsHrefAssignmentPinsJavascriptScheme(codeLines[f.sink_line - 1] ?? '');
          for (const san of sansAtSink) {
            if (!sanitizerCoversSink(san, f.sink_type)) continue;
            if (hrefPinsJs && isValuePreservingSanitizer(san)) continue;
            // A sanitizer on the sink line covers its own operand. A raw
            // source operand beside it still flows (#641).
            const sinkVar = f.path.length > 0 ? f.path[f.path.length - 1].variable : undefined;
            const callsAtSink = graph.callsByLine.get(f.sink_line) ?? [];
            if (
              sinkVar &&
              identifierOutsideSanitizerCalls(sinkVar, callsAtSink, sansAtSink, f.sink_type, jsLine)
            ) {
              continue;
            }
            if (jsLine && sinkVar === '<inline>' &&
              jsInlineReadOutsideSanitizerCalls(f, sources, callsAtSink, sansAtSink, jsLine)) continue;
            return false;
          }
        }
        // cognium-dev #239 C4 residual — DFG-walk sanitizer credit for
        // configured sinks. Supplementary flow generators
        // (detectExpressionScanFlows, detectCollectionFlows,
        // detectParameterSinkFlows) emit sanitizer-blind flows. The
        // sink-line fast path above misses the common `n = parseInt(x);
        // sink(n);` shape where the sanitizer lives on the assignment
        // line, not the sink line. Walk the reaching-def chain of the
        // sink's tainted use and credit sanitizers on any def line in
        // the chain. Variable-precise — mirrors site #2 walkback logic
        // in taint-propagation.ts checkSanitized. Doesn't over-suppress
        // bare `shlex.quote(host)` on unrelated non-sink lines because
        // those calls don't create a def in the sink var's chain.
        if (f.sink_type === 'xss' && wikiPluginFlowKeys.has(`${f.source_line}:${f.sink_line}`)) return true;
        const usesAtSink = graph.usesByLine.get(f.sink_line);
        if (!usesAtSink || usesAtSink.length === 0) return true;
        const sinkVar = f.path.length > 0
          ? f.path[f.path.length - 1].variable
          : undefined;
        if (!sinkVar) return true;
        // #589: an HTML encoder is credited only when every chain from the
        // sink back to this flow's source passes through a covering
        // sanitizer. Computed once per flow, over every reaching def of the
        // sink variable, and only when an HTML encoder is the candidate.
        let everyChainCovered: boolean | undefined;
        const htmlEncoderCoversEveryChain = (): boolean => {
          if (everyChainCovered === undefined) {
            const starts: number[] = [];
            for (const u of usesAtSink) {
              if (u.variable === sinkVar && u.def_id !== null && u.def_id !== undefined) starts.push(u.def_id);
            }
            // #1768: in JS/TS a read after a synchronous callback may also see
            // the value from before it (`let h = ''`), which cannot carry a
            // source read later; it is judged only when nothing else reaches.
            const onFlow = jsCodeLines ? starts.filter(id => (graph.defById.get(id)?.line ?? 0) >= f.source_line) : [];
            const judged = onFlow.length > 0 ? onFlow : starts;
            everyChainCovered = judged.length > 0 && judged.every(id =>
              !hasUncoveredChain(id, f.sink_type, f.source_line, graph, walkSanitizers(), codeLines));
          }
          return everyChainCovered;
        };
        // #1792: a JS/TS numeric conversion is credited unless a chain from a
        // def that reaches the sink is found to carry the raw value past it.
        let rawPastConversion: boolean | undefined;
        const rawReachesPastConversion = (): boolean => {
          if (rawPastConversion === undefined) {
            const starts: number[] = [];
            for (const u of usesAtSink) {
              if (u.variable === sinkVar && u.def_id !== null && u.def_id !== undefined) starts.push(u.def_id);
            }
            rawPastConversion = jsRawReach !== undefined && jsRawReach(starts, f.sink_line, f.source_line, f.sink_type);
          }
          return rawPastConversion;
        };
        for (const use of usesAtSink) {
          if (use.variable !== sinkVar) continue;
          if (use.def_id === null || use.def_id === undefined) continue;
          const sinkDefId = use.def_id;
          const walk = walkBackwardDefs(
            sinkDefId,
            graph.chainsByToDef,
            graph.defById,
            { maxHops: 32 }
          );
          // `h += escape(c)` cleans what is added; raw text `h` held stays.
          if (rawValueReachesThroughCompound(
            sinkDefId, f.source_line, f.sink_type, graph.chainsByToDef, graph.defById,
            line => codeLines?.[line - 1], sanitizersByLine,
          )) continue;
          for (const line of walk.lines) {
            if (line === f.sink_line) continue; // already checked above
            // cognium-dev #249 3.162.0 — bound sanitizer credit to lines
            // >= source_line. When a re-taint source (e.g.
            // `URLDecoder.decode` on a previously-encoded value) sits
            // between an upstream sanitizer and the sink, the backward
            // reaching-def walk crosses through the re-taint source.
            // Sanitizers on lines strictly before the current flow's
            // source line cannot cover the freshly re-introduced taint
            // (SecuriBench Micro `sanitizers/Sanitizers5.java` shape).
            // Mirrors the identical bound applied in
            // `taint-propagation.ts::checkSanitized` site #2 (#249).
            if (line < f.source_line) continue;
            const sansAtLine = walkSanitizers().get(line);
            if (!sansAtLine || sansAtLine.length === 0) continue;
            // cognium-dev#348: the walk visits every contributor of the sink
            // value. In `clean = a.replaceAll(..); msg = clean + b; log(msg)`
            // the strip on `a` must not credit the flow from `b`. Skip a
            // sanitized def that does not derive from this flow's source.
            if (line > f.source_line && !sanitizedDefOnFlow(walk.visited, line, f)) continue;
            for (const san of sansAtLine) {
              if (!sanitizerCoversSink(san, f.sink_type)) continue;
              // #589: a join anywhere between the sink and the encoder
              // (`mixed = shown + b`, then `copy = mixed`) must not let an
              // encoder on one operand drop unrestricted taint from another.
              if (isHtmlContextEncoderSanitizer(san) && !htmlEncoderCoversEveryChain()) continue;
              // #1778: so is a value-preserving sanitizer (`x.replace(/[^a-z]/g, '')`)
              // when another operand of the value carries the raw taint past it.
              if ((isJsNumericConversion(san) || isValuePreservingSanitizer(san)) && rawReachesPastConversion()) continue;
              // #2036 / #2044: encoder on an earlier line must not clear a
              // `javascript:` href assignment at the sink.
              if (
                (isJsNumericConversion(san) || isValuePreservingSanitizer(san)) &&
                f.sink_type === 'xss' &&
                codeLines &&
                jsHrefAssignmentPinsJavascriptScheme(codeLines[f.sink_line - 1] ?? '')
              ) {
                continue;
              }
              return false;
            }
          }
        }
        return true;
      });
    }

    // cognium-dev #101 (Sprint 14 Phase C/D) — method-level Java post-sink
    // sanitizer idioms:
    //   - path_traversal: canonical-path-startsWith-throw guard
    //     (`new File(base, x)` followed by `x.getCanonicalPath().startsWith(
    //      base.getCanonicalPath() + File.separator)` + `throw`)
    //   - xxe: DocumentBuilderFactory hardening
    //     (`setFeature(...disallow-doctype-decl..., true)` or
    //      `setFeature(...external-general-entities..., false)`)
    // These idioms protect the entire method, so suppress all path_traversal /
    // xxe flows whose sink lies inside a method that contains the pattern.
    if (ctx.language === 'java' && typeof ctx.code === 'string') {
      finalFlows = finalFlows.filter(f => {
        if (f.sink_type !== 'path_traversal' && f.sink_type !== 'xxe') return true;
        if (!isInJavaSanitizedMethod(ctx.code as string, types, f.sink_line, f.sink_type)) return true;
        return false;
      });
    }

    // cognium-dev #105 (Sprint 21 B.2) — MongoDB value-bound filter sanitizer.
    // The `find/findOne/updateOne/deleteOne/aggregate` sinks fire on any
    // tainted dict-literal at arg[0], but pure value-equality dicts
    // (`{ user: name }`) are NOT operator-injection vectors: MongoDB only
    // interprets keys with a `$` prefix (e.g. `$where`, `$ne`, `$gt`) as
    // operators. When the sink's arg[0] is a literal object whose keys are
    // all non-`$`-prefixed identifiers/strings, drop the flow. The
    // operator-injection shape (`findOne(filter)` where `filter` is opaque
    // and may carry `$where`) remains a sink because the arg is not a
    // literal object.
    if (typeof ctx.code === 'string') {
      const sinkByLine = new Map<number, typeof sinks[number]>();
      for (const s of sinks) {
        if (s.type === 'nosql_injection') sinkByLine.set(s.line, s);
      }
      if (sinkByLine.size > 0) {
        finalFlows = finalFlows.filter(f => {
          if (f.sink_type !== 'nosql_injection') return true;
          const sink = sinkByLine.get(f.sink_line);
          if (!sink || !sink.code || !sink.method) return true;
          // cognium-dev #194 / #195 Sprint 54: value-bound suppression must
          // NOT fire when an HTTP-derived source variable lands in a value
          // position. Express body-parser and equivalent framework parsers
          // can normalize bracket-style query strings (`?u[$ne]=null`) into
          // objects, so even a `name: q` pair with tainted `q` from
          // req.query / req.body reaching the find filter is exploitable.
          // Non-HTTP sources (interprocedural_param, etc.) preserve the
          // Sprint 21 #105 FP-32 suppression — see repro-sprint21.test.ts.
          //
          // A source without a name of its own (`users.get(req.query.t)`) counts
          // by the name that reaches the query (#1931).
          const unnamed = sources.some(s => s.line === f.source_line && s.type === f.source_type && !s.variable);
          const sourceVar = f.path && f.path.length > 0 ? f.path[unnamed ? f.path.length - 1 : 0].variable : null;
          const isHttpSource = typeof f.source_type === 'string' && f.source_type.startsWith('http_');
          const sourceVarForFilter = isHttpSource ? sourceVar : null;
          return !isMongoValueBoundFilter(sink.code, sink.method, sourceVarForFilter);
        });
      }
    }

    // cognium-dev #152 (reopen) — JS setInterval/setTimeout/setImmediate code_injection
    // sink fires only when arg[0] is a string. An `interprocedural_param`
    // source is an untyped JS function parameter whose runtime kind cannot
    // be proven at the call site; callers commonly pass function refs
    // (`function schedule(cb) { setTimeout(cb, 1000); }`), which is the
    // benign-callback shape, not eval-style code injection. Drop the flow
    // when the parameter is the only contributing source. Real string
    // sources (http_query/http_body/file_input/...) still flow because
    // they carry a different `source_type`. The earlier 3.96.0 gate in
    // `taint-matcher.ts` covers inline function literals at the sink site;
    // this gate covers the identifier-reference case that the matcher
    // cannot prove function-typed without type info (the unfixed scenario
    // in the #152 reopen comment).
    const setIntervalLines = new Set<number>();
    for (const s of sinks) {
      if (s.type === 'code_injection' &&
          (s.method === 'setInterval' || s.method === 'setTimeout' || s.method === 'setImmediate')) {
        setIntervalLines.add(s.line);
      }
    }
    if (setIntervalLines.size > 0) {
      finalFlows = finalFlows.filter(f => {
        if (f.sink_type !== 'code_injection') return true;
        if (f.source_type !== 'interprocedural_param') return true;
        if (!setIntervalLines.has(f.sink_line)) return true;
        return false;
      });
    }

    // cognium-dev #1152 / #1247 — Java `new Cookie(…, value)` trust_boundary only
    // when `value` is HTTP-sourced in the same method. Method parameters such as
    // `InsecureCookieTp.set(..., String sid)` are not CWE-501 session-trust writes.
    const javaCookieTrustSinkLines = new Set<number>();
    for (const s of sinks) {
      if (
        s.type === 'trust_boundary' &&
        (s.method === 'Cookie' || s.method === 'setValue')
      ) {
        javaCookieTrustSinkLines.add(s.line);
      }
    }
    if (javaCookieTrustSinkLines.size > 0) {
      finalFlows = finalFlows.filter(f => {
        if (f.sink_type !== 'trust_boundary') return true;
        if (!javaCookieTrustSinkLines.has(f.sink_line)) return true;
        return typeof f.source_type === 'string' && f.source_type.startsWith('http_');
      });
    }

    // cognium-dev #1507 — ProcessBuilder.command(argList): when the HTTP payload
    // is tainted but pickScopedSource credits unrelated `os.name` env_input
    // (closest preceding source), prefer the request decode/header source.
    if (ctx.language === 'java' && typeof ctx.code === 'string' && finalFlows.length > 0) {
      const codeLines = ctx.code.split('\n');
      finalFlows = finalFlows.map((f) => {
        if (f.sink_type !== 'command_injection' || f.source_type !== 'env_input') return f;
        const srcText = codeLines[f.source_line - 1] ?? '';
        if (!/System\s*\.\s*getProperty\s*\(\s*["']os\.name["']\s*\)/.test(srcText)) return f;
        const sinkText = codeLines[f.sink_line - 1] ?? '';
        if (!/\.\s*command\s*\(/.test(sinkText)) return f;
        const httpSources = sources.filter(
          (s) =>
            (s.type === 'http_header' || s.type === 'http_path') &&
            s.line < f.sink_line,
        );
        if (httpSources.length === 0) return f;
        const best = httpSources.reduce((a, b) => (b.line > a.line ? b : a));
        const path0 = f.path?.[0];
        return {
          ...f,
          source_line: best.line,
          source_type: best.type,
          path: path0
            ? [{ ...path0, line: best.line }, ...(f.path?.slice(1) ?? [])]
            : f.path,
        };
      });
    }

    // cognium-dev #49 — final dedup on (source_line, sink_line, sink_type).
    // The DFG propagator and the four supplementary detectors each emit
    // independently; merge-time dedup at the supplement seams is partial
    // (some only key on source_line+sink_line, not sink_type) and the
    // DFG result itself can contain near-duplicates when multiple
    // tainted-variable chains reach the same sink call (e.g. `xxe ×2` /
    // `xxe ×3` from #49). Keep the highest-confidence flow per key; on a
    // confidence tie keep the first occurrence.
    if (finalFlows.length > 1) {
      const bestByKey = new Map<string, TaintFlowInfo>();
      for (const f of finalFlows) {
        if (ofOtherParameters.has(f)) continue;
        const key = `${f.source_line}|${f.sink_line}|${f.sink_type}`;
        const cur = bestByKey.get(key);
        if (!cur || f.confidence > cur.confidence) {
          bestByKey.set(key, f);
        } else if (
          cur.confidence === f.confidence &&
          cur.source_type === 'interprocedural_param' &&
          typeof f.source_type === 'string' &&
          f.source_type.startsWith('http_')
        ) {
          // Same line carries both the speculative param seed and the
          // confirmed HTTP source; keep the HTTP type (cognium-dev#1661).
          bestByKey.set(key, f);
        }
      }
      finalFlows = finalFlows.filter(f => {
        const key = `${f.source_line}|${f.sink_line}|${f.sink_type}`;
        return bestByKey.get(key) === f || isForOtherParameter(f, bestByKey.get(key), ctx.language, ofOtherParameters);
      });
    }

    // cognium-dev #302 (from cognium-ai#330): ADO.NET object-carried SQL
    // reported one flow per waypoint — the `cmd.CommandText = … + taint`
    // write AND the later `cmd.Execute*()` — so one vulnerability surfaced as
    // two findings on two lines, and the CommandText line cannot be patched.
    // Drop the CommandText flow ONLY when a flow already reports a later
    // execution of the same command object: a shape whose execution is not
    // reported (out-of-file, or unreached by propagation) keeps its only
    // signal. Juliet-C# `CommandText_15` is exactly that shape.
    if (ctx.language === 'csharp' && finalFlows.length > 1) {
      const CSHARP_ADO_EXECUTE = /^Execute(?:Reader|NonQuery|Scalar)(?:Async)?$/;
      const commandTextReceiverByLine = new Map<number, string>();
      const execLinesByReceiver = new Map<string, number[]>();
      for (const call of calls) {
        const receiver = (call.receiver ?? '').trim();
        if (!receiver) continue;
        if (call.method_name === 'CommandText') {
          commandTextReceiverByLine.set(call.location.line, receiver);
        } else if (CSHARP_ADO_EXECUTE.test(call.method_name)) {
          const lines = execLinesByReceiver.get(receiver) ?? [];
          lines.push(call.location.line);
          execLinesByReceiver.set(receiver, lines);
        }
      }
      if (commandTextReceiverByLine.size > 0) {
        const reportedSqlSinkLines = new Set(
          finalFlows.filter(f => f.sink_type === 'sql_injection').map(f => f.sink_line),
        );
        finalFlows = finalFlows.filter(f => {
          if (f.sink_type !== 'sql_injection') return true;
          const receiver = commandTextReceiverByLine.get(f.sink_line);
          if (receiver === undefined) return true;
          const execLines = execLinesByReceiver.get(receiver) ?? [];
          return !execLines.some(
            line => line > f.sink_line && reportedSqlSinkLines.has(line),
          );
        });
      }
    }

    // cognium-dev#475: DFG may keep a flow when a local (`v`) was rewritten to
    // a literal before the sink even though the sink reads a copy (`cmd`) built
    // earlier. Walk backward from the sink through assignments into the sink
    // argument; for each upstream local, literal-kill only on lines strictly
    // before the assignment that copied it into that chain (so `v = "safe"`
    // after `new SqlCommand(... + v)` does not drop the finding). Unrelated
    // locals and conditional / re-taint shapes stay sound.
    if (ctx.language === 'csharp' && typeof ctx.code === 'string') {
      const code = ctx.code;
      finalFlows = finalFlows.filter(f => {
        const deriveLine = csharpSinkDependencyKillVars(code, f);
        const carriers = csharpFlowTaintCarriers(code, f);
        for (const [v, beforeLine] of deriveLine) {
          if (!carriers.has(v)) continue;
          if (
            csharpLastUnconditionalAssignIsLiteral(
              code,
              v,
              f.source_line,
              beforeLine,
              constProp.unreachableLines,
            )
          ) {
            return false;
          }
        }
        return true;
      });
    }

    // cognium-dev #1156: `parser.parse(fs.readFileSync(abs))`. When every sink
    // of the flow's type on the line is a call nested inside the arguments of a
    // source call of the flow's source type, the sink runs first and the
    // source's result never reaches it. Applied to the flows of every emitter;
    // JavaScript and TypeScript only for now.
    if (ctx.language === 'javascript' || ctx.language === 'typescript') {
      const sinksAt = groupByLine(sinks);
      const sourcesAt = groupByLine(sources);
      finalFlows = finalFlows.filter(f => {
        if (f.source_line !== f.sink_line) return true;
        const lineSinks = (sinksAt.get(f.sink_line) ?? []).filter(k => k.type === f.sink_type);
        const lineSources = (sourcesAt.get(f.source_line) ?? []).filter(x => x.type === f.source_type);
        if (lineSinks.length === 0 || lineSources.length === 0) return true;
        return !lineSinks.every(k => lineSources.some(x => sinkNestedInSourceCall(x, k)));
      });
    }

    // cognium-devE2/E6 — spawn / spawnSync / execFile / execFileSync.
    // Taint that reaches only the options object (`env: { ...process.env, X: v }`,
    // `cwd`) is not command injection: drop the flow. With an argument array and
    // no shell, tainted argv (or a program taken from the process environment)
    // is argument injection at most: tag the flow so it reports at medium.
    if ((ctx.language === 'javascript' || ctx.language === 'typescript') && typeof ctx.code === 'string') {
      const code = ctx.code;
      finalFlows = dropOwnResponseFlows(finalFlows, sources, sinks, calls, code);
      const spawnSinks = sinks.filter(k => k.type === 'command_injection' && JS_SPAWN_METHODS.has(k.method ?? ''));
      if (spawnSinks.length > 0) {
        finalFlows = finalFlows.filter(f => {
          if (f.sink_type !== 'command_injection') return true;
          const sink = spawnSinks.find(k => k.line === f.sink_line);
          if (!sink) return true;
          const carriers = new Set<string>();
          for (const step of f.path) {
            if (step.variable && !step.variable.startsWith('<')) carriers.add(step.variable);
          }
          for (const src of sources) {
            if (src.line !== f.source_line || src.type !== f.source_type) continue;
            if (src.variable) carriers.add(src.variable);
            else if (src.location) carriers.add(stripInMethodSuffix(src.location));
          }
          const shape = classifyJsSpawnTaint(code, sink.line, sink.method!, [...carriers], f.source_type === 'env_input');
          if (shape === 'options-only') return false;
          if (shape === 'argv-no-shell' && !f.tags?.includes(ARGV_NO_SHELL_TAG)) {
            f.tags = [...(f.tags ?? []), ARGV_NO_SHELL_TAG];
          }
          return true;
        });
      }
    }

    // cognium-dev#1661 — a controller action parameter is seeded twice:
    // once as speculative `interprocedural_param` and once as the confirmed
    // HTTP source (`http_param` / `http_path` / `http_body`). Flow builders
    // often keep the param seed, so a true positive ships the wrong source
    // type even though the HTTP source sits on the same line. Re-credit the
    // flow to that HTTP source when it can reach the sink.
    if (ctx.language === 'csharp') {
      finalFlows = reattributeCSharpHttpParamFlows(finalFlows, sources);
    }

    // #1660 — drop JS/TS flows whose only link is a reused local name in two
    // unrelated functions. Same-function, nested, module-level, and field
    // carriers stay. Interprocedural call-edge flows are added later.
    if (ctx.language === 'javascript' || ctx.language === 'typescript') {
      finalFlows = dropJsCrossFunctionLocalFlows(
        finalFlows,
        types,
        typeof ctx.code === 'string' ? ctx.code : undefined,
      );
    }

    // #1867: `"/data/" + n + "/" + m` below a guard on `n` reports `m`, not `n`.
    if (sinkFilter.guardedSinks) {
      finalFlows = reportUncheckedValues(finalFlows, sinkFilter.guardedSinks,
        (variable, sink, sourceLine) => isVetoed({ variable, line: sink.line }, sourceLine, sink.line, sink.type));
    }

    // #1856 — a JS/TS reject guard cleans the value it tests: where it leaves
    // a sink in place for an unchecked value beside it, the flow that carries
    // only guarded names is dropped.
    const guardedNames = sinkFilter.jsGuardedNames;
    if (guardedNames && guardedNames.length > 0) {
      const defsAt = (line: number): string[] => (graph.defsByLine.get(line) ?? []).map(d => d.variable);
      finalFlows = jsDropGuardedFlows(finalFlows, guardedNames, defsAt);
    }

    if (ctx.language === 'bash') finalFlows = bashDropOwnOutputFlows(finalFlows, sources, sinks, calls, ctx.code, () => bashOperatorValues(graph.ir, ctx.code));

    if (handedReads?.parameters.length) finalFlows = handedReads.startAtReads(finalFlows);

    return listsEachParameter(ctx.language) ? oncePerLine(finalFlows, ofOtherParameters) : { flows: finalFlows };
  }
}

/**
 * When a C# flow is credited to `interprocedural_param` and the same line
 * also carries an HTTP source for that parameter, report the HTTP source.
 */
function reattributeCSharpHttpParamFlows(
  flows: TaintFlowInfo[],
  sources: CircleIR['taint']['sources'],
): TaintFlowInfo[] {
  const httpByLine = new Map<number, CircleIR['taint']['sources']>();
  for (const s of sources) {
    if (typeof s.type !== 'string' || !s.type.startsWith('http_')) continue;
    const arr = httpByLine.get(s.line) ?? [];
    arr.push(s);
    httpByLine.set(s.line, arr);
  }
  if (httpByLine.size === 0) return flows;

  return flows.map((f) => {
    if (f.source_type !== 'interprocedural_param') return f;
    const cands = httpByLine.get(f.source_line);
    if (!cands || cands.length === 0) return f;
    const pathVar = f.path?.[0]?.variable;
    const named = pathVar
      ? cands.filter((s) => !s.variable || s.variable === pathVar)
      : cands;
    const pick = (named.length > 0 ? named : cands).find((s) =>
      canSourceReachSink(s.type, f.sink_type),
    );
    if (!pick) return f;
    return { ...f, source_type: pick.type };
  });
}

/**
 * cognium-dev #105 (Sprint 21 B.2). Recognise MongoDB value-bound filter
 * dicts at the first argument of `find/findOne/updateOne/deleteOne/aggregate`
 * sink calls.
 *
 * MongoDB only interprets keys with a `$` prefix as query operators
 * (`$where`, `$ne`, `$gt`, `$regex`, …). A literal object whose top-level
 * keys are all plain identifiers/strings reduces to pure value-equality,
 * which is structurally incapable of operator-injection regardless of the
 * value expressions (the values are bound, not the keys).
 *
 * Recognised:
 *   - `findOne({ user: name })`
 *   - `findOne({ "user_id": id, status: 'active' })`
 *   - `find({ name })`  // shorthand
 *
 * NOT recognised (still fires):
 *   - `findOne(filter)`                 // opaque variable — may carry $where
 *   - `findOne({ $where: 'this.x' })`   // explicit operator
 *   - `findOne({ ...filter, name })`    // spread — opaque subset
 *
 * Scope: same-line literal at arg[0]. Multi-line dicts are conservatively
 * left alone — we prefer FP over FN on the operator-injection class.
 */
function isMongoValueBoundFilter(sinkCode: string, sinkMethod: string, sourceVar: string | null): boolean {
  if (!sinkCode || !sinkMethod) return false;
  // Locate the call site for the specific sink method to avoid matching
  // an inner call that happens to share a name.
  const callIdx = sinkCode.indexOf(`${sinkMethod}(`);
  if (callIdx < 0) return false;
  const openIdx = callIdx + sinkMethod.length;
  // Walk to matching close-paren, tracking nested `()` `{}` `[]` and skipping
  // string literals. Cap at 4 KiB to bound the scan on pathological inputs.
  let depth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let inString: string | null = null;
  let firstArgEnd = -1;
  let firstArgComma = -1;
  const limit = Math.min(sinkCode.length, openIdx + 4096);
  for (let i = openIdx; i < limit; i++) {
    const ch = sinkCode[i];
    if (inString) {
      if (ch === '\\' && i + 1 < limit) { i++; continue; }
      if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { inString = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) { firstArgEnd = i; break; }
    } else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth--;
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth--;
    else if (ch === ',' && depth === 1 && braceDepth === 0 && bracketDepth === 0) {
      if (firstArgComma < 0) firstArgComma = i;
    }
  }
  if (firstArgEnd < 0) return false;
  const argEnd = firstArgComma >= 0 ? firstArgComma : firstArgEnd;
  const firstArg = sinkCode.slice(openIdx + 1, argEnd).trim();
  if (!firstArg) return false;
  // Must be a literal object (`{...}`), not a bare identifier or spread.
  if (firstArg[0] !== '{' || firstArg[firstArg.length - 1] !== '}') return false;
  const body = firstArg.slice(1, -1).trim();
  if (!body) return false;
  // Strip string literals so `$` inside string values doesn't false-trip.
  const stripped = body.replace(/(['"`])(?:\\.|(?!\1)[^\\\n\r\u2028\u2029])*\1/g, '""');
  // Spread / rest disqualifies (opaque subset).
  if (/\.\.\./.test(stripped)) return false;
  // Any `$<word>:` key is an operator → not value-bound.
  if (/(^|[,{\s])\$[A-Za-z_]\w*\s*:/.test(stripped)) return false;
  // Quoted-string key starting with `$`.
  if (/(['"])\$[A-Za-z_]\w*\1\s*:/.test(body)) return false;
  // cognium-dev #194 / #195 Sprint 54: when the tainted source variable
  // appears in a value position of the literal, the filter is NOT inert —
  // framework body-parsers (Express bracket-notation, Flask request.args
  // returning array-form) can deliver an object/array payload that injects
  // operators via the value position. Conservatively check if the source
  // variable name appears as a token in any value position (after a `:`).
  if (sourceVar && /^[A-Za-z_]\w*$/.test(sourceVar)) {
    const escaped = sourceVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Word-boundary match anywhere in the (string-stripped) body.
    const tokenRe = new RegExp(`(?<![\\p{L}\\p{N}_])${escaped}(?![\\p{L}\\p{N}_])`, 'u');
    if (tokenRe.test(stripped)) return false;
  }
  return true;
}

/**
 * cognium-dev #101 (Sprint 14 Phase C/D). Detect Java method-level sanitizer
 * idioms that protect the entire method body from a given sink type.
 *
 * `path_traversal` — canonical-path-startsWith-throw guard. Used in OWASP
 *   path-traversal cheatsheet examples and is the standard Java idiom for
 *   confining a derived `new File(base, userInput)` to a known root.
 * `xxe` — DocumentBuilderFactory hardening via `setFeature`. The OWASP XXE
 *   cheatsheet lists `disallow-doctype-decl=true` and the two
 *   external-entity features as the canonical fix; presence of any of them
 *   on the factory in the method suffices.
 *
 * The check is method-scoped (using `types[].methods[]` start/end lines) and
 * conservative — it does NOT verify that the guarded factory is the one used
 * by the sink call. False-negatives are preferred over false-positives in
 * the FP corpus regression context the issue is about.
 */
export function isInJavaSanitizedMethod(
  code: string,
  types: CircleIR['types'] | undefined,
  sinkLine: number,
  sinkType: string,
): boolean {
  if (!types || types.length === 0) return false;
  let methodStart = -1;
  let methodEnd = -1;
  for (const t of types) {
    for (const m of t.methods) {
      if (sinkLine >= m.start_line && sinkLine <= m.end_line) {
        methodStart = m.start_line;
        methodEnd = m.end_line;
        break;
      }
    }
    if (methodStart > 0) break;
  }
  if (methodStart < 0) return false;
  const lines = code.split('\n');
  // Lines are 1-indexed; slice is 0-indexed [start, end).
  const body = lines.slice(methodStart - 1, methodEnd).join('\n');
  if (sinkType === 'path_traversal') {
    // Canonical-path-startsWith-throw idiom.
    if (!/\.getCanonicalPath\s*\(/.test(body)) return false;
    if (!/\.startsWith\s*\([^)]*getCanonicalPath/.test(body)) return false;
    // cognium-dev#618: `startsWith(parent.getCanonicalPath())` with no
    // trailing separator is the prefix-confusion bypass, not a guard.
    if (javaCanonicalStartsWithAllBare(body)) return false;
    if (!/\bthrow\s+new\b/.test(body)) return false;
    return true;
  }
  if (sinkType === 'xxe') {
    return isHardenedXmlFactory(body);
  }
  return false;
}

/**
 * cognium-dev#1291 / #1293 follow-up — does this Java method body harden an XML
 * factory against XXE? One table shared by every factory kind (DocumentBuilder,
 * SAXParser, XMLInputFactory, TransformerFactory, SchemaFactory, XMLReader).
 *
 * Hardened when ANY of these appears in the body:
 *   1. setFeature("…disallow-doctype-decl | external-general-entities |
 *      external-parameter-entities | load-external-dtd", …) — a string literal.
 *   2. setProperty(…SUPPORT_DTD…, false) — XMLInputFactory.
 *   3. set{Attribute,Property}(…ACCESS_EXTERNAL_{DTD,STYLESHEET,SCHEMA}…, "")
 *      or the literal "http://javax.xml.XMLConstants/property/accessExternal…"
 *      URI, with the value argument checked to be the EMPTY STRING. Covers both
 *      the direct `tf.setAttribute(NAME, "")` form and a wrapper call such as
 *      angus-mail's `setAttribute(tf, NAME, "")`.
 *
 * FEATURE_SECURE_PROCESSING is deliberately NOT accepted: on its own it does not
 * stop external entity or DTD resolution (JAXP). A non-empty access value such
 * as "all" or "file" is NOT hardening and must not match (#1293 regression: it
 * cleared `ACCESS_EXTERNAL_DTD="all"` because it never checked the value).
 *
 * Limits (unchanged from the prior recognizer): matching is textual and
 * method-scoped — it does not verify the hardened factory is the one used at the
 * sink, and an occurrence inside a comment or a log string is not excluded (the
 * accessExternal* URI itself contains "//", so cheap comment-stripping would
 * corrupt it).
 */
function isHardenedXmlFactory(body: string): boolean {
  // (1) Feature flags that disable DTD / external-entity processing.
  const setFeatureRe =
    /\.setFeature\s*\(\s*"(?:[^"]*disallow-doctype-decl|[^"]*external-general-entities|[^"]*external-parameter-entities|[^"]*load-external-dtd)"/;
  if (setFeatureRe.test(body)) return true;
  // (2) XMLInputFactory SUPPORT_DTD = false.
  if (/\.setProperty\s*\([^,]*SUPPORT_DTD[^,]*,\s*false\s*\)/.test(body)) return true;
  // (3) External-access lockdown set to the empty string. The name (XMLConstants
  // constant or literal property URI) is matched only when the value argument is
  // the empty string, so a non-empty value like "all"/"file" is not credited.
  // A permissive value on ANY external-access attribute (e.g. ACCESS_EXTERNAL_DTD
  // = "all" alongside ACCESS_EXTERNAL_STYLESHEET = "") vetoes the credit — the
  // open vector is still exploitable, so the method is not treated as hardened.
  const accessName =
    '(?:ACCESS_EXTERNAL_(?:DTD|STYLESHEET|SCHEMA)\\b|"https?:\\/\\/javax\\.xml\\.XMLConstants\\/property\\/accessExternal(?:DTD|Stylesheet|Schema)")';
  const emptyExternalAccessRe = new RegExp(`${accessName}\\s*,\\s*""`);
  const permissiveExternalAccessRe = new RegExp(`${accessName}\\s*,\\s*"[^"]+"`);
  if (emptyExternalAccessRe.test(body) && !permissiveExternalAccessRe.test(body)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Helpers (moved verbatim from analyzer.ts)
// ---------------------------------------------------------------------------

/**
 * cognium-dev #243 — Go package-scope var flows.
 *
 * Detects the store-then-read shape where taint enters a package-level var
 * in one function and is consumed by a sink in another function. The
 * per-function DFG cannot link these because each function scope is
 * independent; this text-scan supplement covers the common case.
 *
 * Heuristic (Go-specific):
 *   - Package-scope defs: top-level `var X ...` / `X = ...` at column 0.
 *   - Write: any `X = ...` (or `X = expr` inside a function) whose RHS
 *     contains an identifier that is either a taint source's variable or
 *     matches a direct source pattern (r.URL.Query()..., r.Header.Get..., …).
 *   - Read: any sink whose arg expression references `X` at word boundary.
 *
 * Bounded conservatism: does not fire when the local scope shadows the
 * package var (short-var-decl `X := ...`) — that path stays local.
 */
function detectGoPackageGlobalFlows(
  code: string,
  _calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  unreachableLines: Set<number>,
): CircleIR['taint']['flows'] {
  const flows: CircleIR['taint']['flows'] = [];
  if (!code || sinks.length === 0) return flows;

  const lines = code.split('\n');
  const packageVars = new Set<string>();

  // Step 1: collect package-scope var names. Recognize:
  //   var X type
  //   var X = ...
  //   var ( X ...  Y ... )
  let inVarBlock = false;
  for (const line of lines) {
    const stripped = line.replace(/\s+$/, '');
    if (!stripped) continue;
    // Only consider column-0 lines (package scope). Function bodies indent.
    if (/^[ \t]/.test(line)) {
      // Multi-line var block runs continue even indented, but the `var (`
      // opener is at column 0 and we already flagged inVarBlock.
      if (inVarBlock) {
        const m = stripped.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s+/);
        if (m) packageVars.add(m[1]);
        if (/^\s*\)/.test(stripped)) inVarBlock = false;
      }
      continue;
    }
    if (/^var\s*\(/.test(stripped)) { inVarBlock = true; continue; }
    if (inVarBlock && /^\)/.test(stripped)) { inVarBlock = false; continue; }
    const varOne = stripped.match(/^var\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
    if (varOne) packageVars.add(varOne[1]);
  }
  if (packageVars.size === 0) return flows;

  // Step 2: for each package var, find writes with tainted RHS.
  // A write is `X = ...` (assignment) — NOT `X := ...` (short-var-decl,
  // which shadows the package var with a local).
  const sourceVarNames = new Set<string>();
  for (const s of sources) {
    if (typeof s.variable === 'string' && s.variable.length > 0) {
      sourceVarNames.add(s.variable);
    }
  }
  // Recognize a small set of direct Go source patterns on the RHS.
  const GO_SOURCE_RE = /\b(r\.(?:URL\.Query|Form|PostForm|Header|Cookie|Body)|mux\.Vars|c\.(?:Query|Param|PostForm|GetHeader|Cookie)|ctx\.(?:Query|Param|PostForm|GetHeader|Cookie))\b/;

  interface PackageWrite {
    varName: string;
    line: number;
    sourceLine: number;
    sourceType: string;
  }
  const writes: PackageWrite[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (unreachableLines.has(i + 1)) continue;
    // Skip short-var-decl to preserve local shadowing.
    if (/:=/.test(line)) continue;
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
    if (!m) continue;
    const [, lhs, rhs] = m;
    if (!packageVars.has(lhs)) continue;

    // RHS tainted if it references a source var or matches a direct pattern.
    let taintedBy: { line: number; type: string } | null = null;
    if (GO_SOURCE_RE.test(rhs)) {
      const src = sources.find(s => s.line === i + 1);
      taintedBy = src
        ? { line: src.line, type: src.type }
        : { line: i + 1, type: 'http_param' };
    } else {
      for (const v of sourceVarNames) {
        const re = new RegExp(`(?<![A-Za-z0-9_$])${v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_$])`);
        if (re.test(rhs)) {
          const src = sources.find(s => s.variable === v);
          if (src) {
            taintedBy = { line: src.line, type: src.type };
            break;
          }
        }
      }
    }
    if (!taintedBy) continue;
    writes.push({ varName: lhs, line: i + 1, sourceLine: taintedBy.line, sourceType: taintedBy.type });
  }
  if (writes.length === 0) return flows;

  // Step 3: for each sink, if any arg expression references a written var,
  // emit a flow from the source through the write to the sink.
  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    // Look at the sink line's text for identifier-boundary matches.
    const sinkLineText = lines[sink.line - 1] ?? '';
    if (!sinkLineText) continue;
    for (const w of writes) {
      if (w.line >= sink.line) continue; // write must precede sink lexically
      const re = new RegExp(`(?<![A-Za-z0-9_$])${w.varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_$])`);
      if (!re.test(sinkLineText)) continue;
      flows.push({
        source_line: w.sourceLine,
        sink_line: sink.line,
        source_type: w.sourceType as CircleIR['taint']['sources'][number]['type'],
        sink_type: sink.type,
        path: [
          { variable: w.varName, line: w.sourceLine, type: 'source' },
          { variable: w.varName, line: w.line, type: 'assignment' },
          { variable: w.varName, line: sink.line, type: 'sink' },
        ],
        confidence: 0.9,
        sanitized: false,
      });
    }
  }

  return flows;
}

/**
 * For a row, the `names` that stand right before one of its `=`, in the order of
 * `names`. Only these can be written on the row, so a file with thousands of
 * rows and top-level names is read once instead of once per name. A name may
 * start inside a longer run of name characters, where a `\b` can match (`$`
 * next to a letter).
 */
function namesBeforeEquals(names: ReadonlySet<string>): (row: string) => string[] {
  const order = new Map([...names].map((name, i) => [name, i]));
  let longest = 0;
  for (const name of names) longest = Math.max(longest, name.length);
  const isWord = (ch: string | undefined): boolean => ch !== undefined && /\w/.test(ch);
  return row => {
    const found = new Set<string>();
    for (let eq = row.indexOf('='); eq >= 0; eq = row.indexOf('=', eq + 1)) {
      let end = eq;
      while (end > 0 && /\s/.test(row[end - 1]!)) end--;
      for (let at = end - 1; at >= 0 && end - at <= longest && /[\w$]/.test(row[at]!); at--) {
        if (isWord(row[at]) === isWord(row[at - 1])) continue;
        const name = row.slice(at, end);
        if (order.has(name)) found.add(name);
      }
    }
    return [...found].sort((a, b) => order.get(a)! - order.get(b)!);
  };
}

/**
 * cognium-dev#686 — module-level `let`/`var` written in one handler and read
 * in another. Per-function DFG cannot link these; text-scan supplement.
 */
function detectJsModuleScopeFlows(
  code: string,
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  unreachableLines: Set<number>,
): CircleIR['taint']['flows'] {
  const flows: CircleIR['taint']['flows'] = [];
  if (!code || sinks.length === 0) return flows;

  const lines = code.split('\n');
  const moduleVars = new Set<string>();
  const moduleDeclRe =
    /(?:^|;)\s*(?:export\s+)?(?:let|var|const)\s+([A-Za-z_$][\w$]*)\b/g;
  for (const line of lines) {
    const stripped = line.replace(/\s+$/, '');
    if (!stripped || /^[ \t]/.test(line)) continue;
    let m: RegExpExecArray | null;
    moduleDeclRe.lastIndex = 0;
    while ((m = moduleDeclRe.exec(stripped)) !== null) {
      moduleVars.add(m[1]);
    }
  }
  if (moduleVars.size === 0) return flows;

  const sourceVarNames = new Set<string>();
  for (const s of sources) {
    if (typeof s.variable === 'string' && s.variable.length > 0) {
      sourceVarNames.add(s.variable);
    }
  }
  const JS_HTTP_SOURCE_RE =
    /\b(?:req|request)\.(?:body|query|params|headers|cookies|get)\b|\breq\.(?:param|query|body)\(/;

  interface ModuleWrite {
    varName: string;
    line: number;
    sourceLine: number;
    sourceType: string;
  }
  const writes: ModuleWrite[] = [];

  // Every pattern is built once per name, not once per name and row.
  const esc = (name: string): string => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const once = (build: (name: string) => RegExp): ((name: string) => RegExp) => {
    const built = new Map<string, RegExp>();
    return name => {
      let re = built.get(name);
      if (!re) built.set(name, re = build(name));
      return re;
    };
  };
  const declOf = once(v => new RegExp(`\\b(?:export\\s+)?(?:let|const|var)\\s+${esc(v)}\\b`));
  const writeOf = once(v => new RegExp(`\\b${esc(v)}\\s*=\\s*([^;]+)`));
  const useOf = once(v => new RegExp(`(?<![A-Za-z0-9_$])${esc(v)}(?![A-Za-z0-9_$])`));
  const writtenOn = namesBeforeEquals(moduleVars);
  const sourceOnLine = new Map<number, (typeof sources)[number]>();
  const sourceOfName = new Map<string, (typeof sources)[number]>();
  for (const s of sources) {
    if (!sourceOnLine.has(s.line)) sourceOnLine.set(s.line, s);
    if (typeof s.variable === 'string' && !sourceOfName.has(s.variable)) sourceOfName.set(s.variable, s);
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (unreachableLines.has(i + 1)) continue;
    for (const lhs of writtenOn(line)) {
      if (declOf(lhs).test(line)) continue;
      const m = line.match(writeOf(lhs));
      if (!m) continue;
      const rhs = m[1];

      let taintedBy: { line: number; type: string } | null = null;
      const onLine = sourceOnLine.get(i + 1);
      if (onLine) {
        taintedBy = { line: onLine.line, type: onLine.type };
      } else if (JS_HTTP_SOURCE_RE.test(rhs)) {
        taintedBy = { line: i + 1, type: 'http_body' };
      } else {
        for (const v of sourceVarNames) {
          if (useOf(v).test(rhs)) {
            const src = sourceOfName.get(v);
            if (src) {
              taintedBy = { line: src.line, type: src.type };
              break;
            }
          }
        }
      }
      if (!taintedBy) continue;
      writes.push({ varName: lhs, line: i + 1, sourceLine: taintedBy.line, sourceType: taintedBy.type });
    }
  }
  if (writes.length === 0) return flows;

  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    const sinkLineText = lines[sink.line - 1] ?? '';
    if (!sinkLineText) continue;
    for (const w of writes) {
      if (w.line >= sink.line) continue;
      if (!useOf(w.varName).test(sinkLineText)) continue;
      flows.push({
        source_line: w.sourceLine,
        sink_line: sink.line,
        source_type: w.sourceType as CircleIR['taint']['sources'][number]['type'],
        sink_type: sink.type,
        path: [
          { variable: w.varName, line: w.sourceLine, type: 'source' },
          { variable: w.varName, line: w.line, type: 'assignment' },
          { variable: w.varName, line: sink.line, type: 'sink' },
        ],
        confidence: 0.9,
        sanitized: false,
      });
    }
  }

  return flows;
}

/**
 * #614 — is `varName` tainted in the sink's own method?
 *
 * The const-prop result carries scoped names (`method:var`) and, for backward
 * compatibility, an unscoped alias of each. The unscoped alias says only that
 * SOME method tainted a local of that name. When any scoped entry for the name
 * exists, membership is decided by the sink's own scoped name, so a same-named
 * local in a safe sibling method (the Juliet `bad()` / `good*()` layout) is not
 * treated as tainted. A name with no scoped entry (a field, a parameter) keeps
 * the unscoped match. A field use (`this.name` / bare field read) is shared by
 * every method of its class (SecuriBench Inter4); a local that merely shares a
 * field's name is not.
 */

/**
 * True when `methodName` declares a local (or param) named `varName`. With
 * overloads, the declaration that encloses `atLine` is the one checked (the
 * first declaration of that name is only a fallback when no line is known or
 * none encloses it).
 */
function methodHasLocalDecl(
  code: string | undefined,
  methodName: string | null | undefined,
  varName: string,
  atLine?: number,
): boolean {
  if (!code || !methodName) return false;
  // Find `methodName(...) [throws ...] {` then scan the body for a local decl.
  const esc = methodName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const v = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const methodRe = new RegExp(
    '(?:^|[\\s;{}])' + esc + '\\s*\\([^;{]*\\)\\s*(?:throws\\s+[^{]+)?\\{',
    'gm',
  );
  const lineAt = (offset: number): number => {
    let n = 1;
    for (let k = 0; k < offset; k++) if (code.charCodeAt(k) === 10) n++;
    return n;
  };
  type MethodSpan = { header: string; bodyStart: number; bodyEnd: number };
  let chosen: MethodSpan | null = null;
  let first: MethodSpan | null = null;
  for (let m = methodRe.exec(code); m; m = methodRe.exec(code)) {
    const bodyStart = m.index + m[0].length;
    let i = bodyStart;
    let depth = 1;
    while (i < code.length && depth > 0) {
      const c = code[i++];
      if (c === '{') depth++;
      else if (c === '}') depth--;
    }
    const cand: MethodSpan = { header: m[0], bodyStart, bodyEnd: i - 1 };
    if (!first) first = cand;
    if (atLine === undefined) break;
    if (atLine >= lineAt(m.index) && atLine <= lineAt(cand.bodyEnd)) { chosen = cand; break; }
  }
  const hit = chosen ?? first;
  if (!hit) return false;
  const body = code.slice(hit.bodyStart, hit.bodyEnd);
  // Parameter named varName counts as shadowing the field.
  if (new RegExp('[(,]\\s*(?:final\\s+)?[\\w.<>,\\[\\]\\s]+\\s+' + v + '\\s*[,)]').test(hit.header)) return true;
  const declRe = new RegExp(
    '(?:^|[;{}])\\s*(?:(?:final|volatile)\\s+)?(?:[A-Za-z_][\\w.<>,\\[\\]\\s]*?)\\s+' + v + '\\s*(?:=|;|,)',
    'm',
  );
  return declRe.test(body);
}

/**
 * True when `expression` reads this class's own field `varName`: `this.name`,
 * `self.name`, or `Enclosing.name` (static access through an enclosing type).
 * Another object's member (`item.name`, `file.name`) is not this class's field.
 */
function isFieldUseExpression(
  expression: string | undefined,
  varName: string,
  enclosingTypeNames: ReadonlySet<string>,
): boolean {
  if (!expression) return false;
  const e = expression.trim();
  if (e === `this.${varName}` || e === `self.${varName}`) return true;
  const m = new RegExp('^([A-Za-z_]\\w*)\\.' + varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$').exec(e);
  return !!m && enclosingTypeNames.has(m[1]);
}

/** Names of the types whose range encloses `line` (outer and nested). */
function enclosingTypeNamesAt(types: CircleIR['types'] | undefined, line: number): Set<string> {
  const names = new Set<string>();
  for (const t of types ?? []) {
    if (line >= t.start_line && line <= t.end_line) names.add(t.name);
  }
  return names;
}


function isTaintedInMethod(
  taintedVars: ReadonlySet<string>,
  varName: string,
  scopedName: string,
  fieldNames: ReadonlySet<string>,
  isFieldUse: boolean,
): boolean {
  if (taintedVars.has(scopedName)) return true;
  if (!taintedVars.has(varName)) return false;
  if (scopedName === varName) return true;
  // Field exception only when THIS use is a field, not when any field has the name.
  if (isFieldUse && fieldNames.has(varName)) return true;
  const suffix = `:${varName}`;
  for (const t of taintedVars) {
    if (t.endsWith(suffix)) return false;
  }
  return true;
}

function mapGetLiteralKeyFromExpr(expr: string): { map: string; key: string } | null {
  const m = expr.match(/\b([A-Za-z_]\w*)\s*\.\s*get\s*\(\s*"([^"]*)"\s*\)/);
  return m ? { map: m[1]!, key: m[2]! } : null;
}

function isMapLiteralKeyTainted(
  constProp: ConstantPropagatorResult,
  mapName: string,
  key: string,
  inMethod: string | null | undefined,
): boolean {
  const scoped = inMethod ? `${inMethod}:${mapName}` : mapName;
  const keys =
    constProp.taintedCollections.get(mapName) ??
    constProp.taintedCollections.get(scoped);
  if (!keys || keys.size === 0) return false;
  return keys.has(key) || keys.has('*');
}

function detectCollectionFlows(
  calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  constProp: ConstantPropagatorResult,
  code?: string,
  types?: CircleIR['types'],
  graph?: PassContext['graph'],
  language?: string,
): CircleIR['taint']['flows'] {
  const taintedVars = constProp.tainted;
  const unreachableLines = constProp.unreachableLines;
  const flows: CircleIR['taint']['flows'] = [];
  const fieldNames = new Set<string>();
  for (const t of types ?? []) for (const f of t.fields ?? []) fieldNames.add(f.name);
  const callsByLine = new Map<number, typeof calls>();
  for (const call of calls) {
    const existing = callsByLine.get(call.location.line) ?? [];
    existing.push(call);
    callsByLine.set(call.location.line, existing);
  }

  const javaDerivedVars =
    language === 'java' && typeof code === 'string'
      ? buildJavaTaintedVars(
          code,
          new Set(sources.map(s => s.variable).filter((v): v is string => Boolean(v))),
        )
      : undefined;
  // Stamp qualified sources (#1198 heap-field reads) — seeds are not
  // present in the derived-only map returned by `buildJavaTaintedVars`.
  if (javaDerivedVars) {
    for (const s of sources) {
      if (
        s.variable?.includes('.') &&
        typeof s.location === 'string' &&
        s.location.includes('heap field read')
      ) {
        javaDerivedVars.set(s.variable, s.line);
      }
    }
  }

  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    const callsAtSink = callsDecidingSink(sink, callsByLine.get(sink.line) ?? [], language);

    for (const call of callsAtSink) {
      for (const arg of call.arguments) {
        // Skip arguments that are not in the sink's dangerous positions
        if (sink.argPositions && sink.argPositions.length > 0 &&
            !sink.argPositions.includes(arg.position)) {
          continue;
        }
        if (arg.variable) {
          const expr = arg.expression ?? '';
          let varName = arg.variable;
          // cognium-dev#1198 — Tree-sitter sink args carry the innermost
          // identifier (`value` in `next.value`); `buildJavaTaintedVars` keys
          // the qualified field path instead.
          if (
            language === 'java' &&
            expr.includes('.') &&
            !expr.startsWith('this.') &&
            (javaDerivedVars?.has(expr) ||
              sources.some(
                (s) =>
                  s.variable === expr &&
                  typeof s.location === 'string' &&
                  s.location.includes('heap field read'),
              ))
          ) {
            varName = expr;
          }
          let scopedName = varName;
          if (call.in_method && !varName.includes('.')) {
            const blockLine = graph
              ? defLineForUse(graph, varName, call.location.line)
              : call.location.line;
            scopedName = constPropFlowLookup(
              'java',
              call.in_method,
              varName,
              blockLine,
              constProp,
              true,
            );
          }
          // Bare `name` that is a field read (no local of that name in this
          // method) still counts as a field use — Inter4-style. A shadowing
          // local declaration in the method does not.
          const explicitField = isFieldUseExpression(
            expr, varName, enclosingTypeNamesAt(types, call.location.line),
          );
          const bareFieldRead = fieldNames.has(varName)
            && expr === varName
            && !methodHasLocalDecl(code, call.in_method, varName, call.location.line);
          const isFieldUse = explicitField || bareFieldRead;
          const mapKeyRead = mapGetLiteralKeyFromExpr(expr);
          let argTainted = isTaintedInMethod(
            taintedVars, varName, scopedName, fieldNames, isFieldUse,
          );
          if (
            language === 'java' &&
            !argTainted &&
            javaDerivedVars?.has(varName) &&
            sources.some(
              (s) =>
                s.variable === varName &&
                typeof s.location === 'string' &&
                s.location.includes('heap field read'),
            )
          ) {
            argTainted = true;
          }
          if (mapKeyRead && mapKeyRead.map === varName) {
            argTainted = isMapLiteralKeyTainted(
              constProp, varName, mapKeyRead.key, call.in_method,
            );
          }
          if (argTainted) {
            // Sprint 13 #70 — pick a source in the same method scope as the
            // sink, not blanket sources[0]. The varName-based match is
            // primary; method-scope is the tiebreaker; sources[0] is the
            // last-resort fallback to preserve existing behaviour when no
            // better source is available.
            const source = pickScopedSource(
              sources, sink.line, call.in_method ?? null, types, varName, code, 'java', true, javaDerivedVars,
            );
            if (source) {
              // cognium-dev #101 (Sprint 14 Phase E): when the picked source
              // has a binding variable that differs from the sink arg's
              // variable, AND the picked source's enclosing method differs
              // from the sink's enclosing method, treat the
              // taintedVars-set match as a cross-method bleed (e.g.
              // `cmd` from method-X's tainted set firing in method-Y
              // against an unrelated picker-fallback source). Same-method
              // cross-variable matches (e.g. `id` loop-var derived from
              // `input` source in the same method body) are preserved.
              if (
                source.variable &&
                source.variable !== varName &&
                source.in_method &&
                call.in_method &&
                source.in_method !== call.in_method
              ) {
                continue;
              }
              // Sprint 9 #56 / #58.3 — same reassign-to-literal guard as
              // detectExpressionScanFlows. Suppress when the variable is
              // demonstrably rewritten to a literal between source and sink.
              if (
                typeof code === 'string' &&
                isReassignedToLiteralBetween(code, varName, source.line, sink.line, unreachableLines, language)
              ) {
                continue;
              }
              flows.push({
                source_line: source.line, sink_line: sink.line,
                source_type: source.type, sink_type: sink.type,
                path: [
                  { variable: varName, line: source.line, type: 'source' as const },
                  { variable: varName, line: sink.line,   type: 'sink'   as const },
                ],
                confidence: 0.8, sanitized: false,
              });
            }
          }
        }

        if (arg.expression) {
          const expr = arg.expression;
          // Pre-compiled patterns for collection taint propagation
          const collectionPatterns = [
            { method: 'getLast',  re: /(\w+)\.getLast\(/ },
            { method: 'getFirst', re: /(\w+)\.getFirst\(/ },
            { method: 'get',      re: /(\w+)\.get\(/ },
            { method: 'next',     re: /(\w+)\.next\(/ },
            { method: 'poll',     re: /(\w+)\.poll\(/ },
            { method: 'peek',     re: /(\w+)\.peek\(/ },
            { method: 'toArray',  re: /(\w+)\.toArray\(/ },
          ];
          for (const { method, re } of collectionPatterns) {
            const match = expr.match(re);
            if (match) {
              const collectionVar = match[1];
              const scopedCollection = call.in_method ? `${call.in_method}:${collectionVar}` : collectionVar;
              const mapKey =
                method === 'get' ? mapGetLiteralKeyFromExpr(expr) : null;
              let collectionTainted =
                taintedVars.has(collectionVar) || taintedVars.has(scopedCollection);
              if (mapKey && mapKey.map === collectionVar) {
                collectionTainted = isMapLiteralKeyTainted(
                  constProp,
                  collectionVar,
                  mapKey.key,
                  call.in_method,
                );
              }
              if (!collectionTainted) continue;
              {
                // Sprint 13 #70 — same method-scoped picker as above.
                const source = pickScopedSource(
                  sources, sink.line, call.in_method ?? null, types, collectionVar, code, 'java', false, javaDerivedVars,
                );
                if (source) {
                  // cognium-dev #101 (Sprint 14 Phase E): cross-method
                  // bleed guard. See the analogous guard in the
                  // arg.variable branch above — only suppress when the
                  // picked source's binding variable differs AND lives
                  // in a different method scope from the sink.
                  if (
                    source.variable &&
                    source.variable !== collectionVar &&
                    source.in_method &&
                    call.in_method &&
                    source.in_method !== call.in_method
                  ) {
                    continue;
                  }
                  if (
                    typeof code === 'string' &&
                    isReassignedToLiteralBetween(code, collectionVar, source.line, sink.line, unreachableLines, language)
                  ) {
                    continue;
                  }
                  flows.push({
                    source_line: source.line, sink_line: sink.line,
                    source_type: source.type, sink_type: sink.type,
                    path: [
                      { variable: collectionVar, line: source.line, type: 'source' as const },
                      { variable: collectionVar, line: sink.line,   type: 'sink'   as const },
                    ],
                    confidence: 0.75, sanitized: false,
                  });
                }
              }
            }
          }
        }
      }
    }
  }

  return flows;
}

/** cognium-dev#476 — `array[n-n]` in SecuriBench stores index as `0` but sink arg is `n-n`. */
function normalizeJavaArrayIndexKey(indexKey: string): string {
  const trimmed = indexKey.trim();
  if (/^\d+$/.test(trimmed)) return trimmed;
  const sameVarDiff = trimmed.match(/^([A-Za-z_]\w*)\s*-\s*\1$/);
  if (sameVarDiff) return '0';
  return trimmed;
}

function detectArrayElementFlows(
  calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  taintedArrayElements: Map<string, Set<string>>,
  unreachableLines: Set<number>,
  types?: CircleIR['types'],
  language?: string,
): CircleIR['taint']['flows'] {
  const flows: CircleIR['taint']['flows'] = [];
  const callsByLine = new Map<number, typeof calls>();
  for (const call of calls) {
    const existing = callsByLine.get(call.location.line) ?? [];
    existing.push(call);
    callsByLine.set(call.location.line, existing);
  }

  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    const callsAtSink = callsDecidingSink(sink, callsByLine.get(sink.line) ?? [], language);

    for (const call of callsAtSink) {
      for (const arg of call.arguments) {
        // Skip arguments that are not in the sink's dangerous positions
        if (sink.argPositions && sink.argPositions.length > 0 &&
            !sink.argPositions.includes(arg.position)) {
          continue;
        }
        const arrayAccess = parseJavaArrayAccessExpression(arg.expression);
        if (arrayAccess) {
          const { base, arrayName, indexKey, displayVar } = arrayAccess;
          const resolvedIndex = normalizeJavaArrayIndexKey(indexKey);
          const taintedIndices = taintedArrayElements.get(arrayName);
          if (taintedIndices) {
            const isTainted =
              taintedIndices.has(resolvedIndex) ||
              taintedIndices.has(indexKey) ||
              taintedIndices.has('*');
            if (isTainted) {
              // Sprint 13 #70 — method-scoped source picker (see detectCollectionFlows).
              const source = pickScopedSource(
                sources, sink.line, call.in_method ?? null, types, base,
              );
              if (source) {
                flows.push({
                  source_line: source.line, sink_line: sink.line,
                  source_type: source.type, sink_type: sink.type,
                  path: [
                    { variable: base, line: source.line, type: 'source' as const },
                    { variable: displayVar, line: sink.line, type: 'sink' as const },
                  ],
                  confidence: 0.85, sanitized: false,
                });
              }
            }
          }
        }
      }
    }
  }

  return flows;
}

/**
 * cognium-dev #816 — PAT-PERMS-01: suppress only direct library-parameter →
 * FileStream path_traversal on non-entry methods. Derived paths (Path.Combine,
 * GetFullPath chains) and other sinks stay gated only by sanitizer / DFG logic.
 */
function csharpPatPermsDirectParamSink(
  sink: CircleIR['taint']['sinks'][0],
  paramVar: string,
): boolean {
  const method = (sink.method ?? '').replace(/^.*\./, '');
  if (method !== 'FileStream') return false;
  const code = (sink as { code?: string }).code ?? '';
  if (!code) return true;
  const escaped = paramVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`\\bFileStream\\s*\\(\\s*${escaped}\\b`).test(code);
}

function shouldGateCSharpPatPermsLibraryParamFlow(
  flow: TaintFlowInfo,
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  types: CircleIR['types'],
  ctx: {
    language?: string;
    types?: CircleIR['types'];
    filePath?: string;
    calls?: CircleIR['calls'];
  },
): boolean {
  if (flow.source_type !== 'interprocedural_param' || flow.sink_type !== 'path_traversal') {
    return false;
  }
  const srcVar = flow.path?.[0]?.variable;
  const sinkVar = flow.path?.[flow.path.length - 1]?.variable;
  if (!srcVar || srcVar !== sinkVar) return false;
  const sink = sinks.find(
    (s) => s.line === flow.sink_line && s.type === 'path_traversal',
  );
  if (!sink || !csharpPatPermsDirectParamSink(sink, srcVar)) return false;
  const src = sources.find(
    (s) => s.line === flow.source_line && s.type === 'interprocedural_param',
  );
  const methodName = src?.in_method;
  if (!methodName) return false;
  const enclosingType = types.find((t) => t.methods.some((m) => m.name === methodName));
  const enclosingMethod = enclosingType?.methods.find((m) => m.name === methodName);
  return shouldGateInterproceduralParam(
    flow.source_type,
    enclosingMethod,
    enclosingType,
    ctx,
  );
}

type ParameterNames = (
  named: readonly string[],
  arg: CircleIR['calls'][0]['arguments'][0],
  sink: CircleIR['taint']['sinks'][0],
  method: MethodInfo | undefined,
  parameters: ReadonlyMap<string, unknown>,
) => readonly string[];

/**
 * The names to look up for an argument, next to those it is listed with.
 *
 * Python (#2152): also the parameters whose text it holds through locals and
 * f-strings, and not those that are checked, cleaned or a number.
 * JS/TS (#2155): all parameters that it joins, not only one.
 */
function parameterNames(language: string | undefined, code: string, sanitizers: readonly TaintSanitizer[]): ParameterNames | undefined {
  if (language === 'javascript' || language === 'typescript') {
    return (named, arg, _sink, _method, parameters) =>
      [...named, ...jsJoinedNames(arg.expression ?? '').filter(name => parameters.has(name) && !named.includes(name))];
  }
  if (language !== 'python') return undefined;
  const values = new PythonParameterValues(code, sanitizers);
  return (named, arg, sink, method, parameters) => {
    if (!method) return named;
    const others = [...parameters.keys()].filter(name => !named.includes(name));
    const held = values.heldIn(arg.expression ?? arg.variable ?? '', sink.line, sink.type, method, others);
    return [...named, ...held].filter(name => !isPythonNumberInRoute(method, name) && !values.isCleaned(name, sink.line, sink.type, method));
  };
}

/** Languages whose parameter flows are kept apart until the filters are through: the gate behind asks which parameter gets input. */
function listsEachParameter(language: string): boolean {
  return language === 'python' || language === 'javascript' || language === 'typescript';
}

/**
 * Adds the flows that start at parameters to `flows`. Where one is listed for
 * the line already, one for each other parameter goes through the filters, too;
 * those are returned, and `oncePerLine` takes them out again.
 */
function addParameterFlows(
  flows: TaintFlowInfo[], added: readonly TaintFlowInfo[], pushIfNew: (f: TaintFlowInfo) => boolean, language: string,
): Set<TaintFlowInfo> {
  const ofOthers = new Set<TaintFlowInfo>();
  const startOf = (f: TaintFlowInfo): string => `${parameterFlowKey(f)}|${f.path[0]?.variable}`;
  const starts = new Set(flows.map(startOf));
  for (const f of added) {
    if (pushIfNew(f) || !listsEachParameter(language) || starts.has(startOf(f))) continue;
    flows.push(f);
    ofOthers.add(f);
  }
  return ofOthers;
}

/** Does `f` start at another parameter than the flow that is kept for its line? Then it is noted in `ofOthers`. */
function isForOtherParameter(
  f: TaintFlowInfo, kept: TaintFlowInfo | undefined, language: string, ofOthers: Set<TaintFlowInfo>,
): boolean {
  if (ofOthers.has(f)) return true;
  if (!listsEachParameter(language) || f.source_type !== 'interprocedural_param' || kept?.source_type !== 'interprocedural_param'
    || f.path[0]?.variable === kept.path[0]?.variable) return false;
  ofOthers.add(f);
  return true;
}

/** Lists parameter flows once per source line, sink line and sink type again, with the names of the other parameters. */
function oncePerLine(flows: readonly TaintFlowInfo[], ofOthers: ReadonlySet<TaintFlowInfo>): TaintPropagationPassResult {
  const listed = new Map<string, TaintFlowInfo>();
  for (const flow of [...flows.filter(f => !ofOthers.has(f)), ...flows]) {
    const key = parameterFlowKey(flow);
    if (!listed.has(key)) listed.set(key, flow);
  }
  const otherParameters = new Map<string, string[]>();
  const once = flows.filter(flow => {
    const key = parameterFlowKey(flow);
    const name = flow.path[0]?.variable;
    if (!ofOthers.has(flow) || listed.get(key) === flow) return true;
    if (name !== undefined) otherParameters.set(key, [...(otherParameters.get(key) ?? []), name]);
    return false;
  });
  return { flows: once, otherParameters };
}

/** Is the operand dropped for this type of sink (`jsOperandDroppedFinder`)? */
function isDroppedFor(dropped: ReturnType<JsOperandDropped>, type: TaintSink['type']): boolean {
  return dropped === 'all' || (dropped?.has(type) ?? false);
}

/** Parameter names referenced as identifiers inside a compound sink argument (#685). */
function compoundArgParamNames(expression: string, paramNames: Iterable<string>): string[] {
  const stripped = expression.replace(/(['"`])(?:\\.|(?!\1)[^\\\n\r\u2028\u2029])*\1/g, (m) => ' '.repeat(m.length));
  const matched: string[] = [];
  for (const raw of paramNames) {
    const name = raw.startsWith('*') ? raw.slice(1) : raw;
    if (!/^[\w$]+$/.test(name)) continue;
    const re = new RegExp(
      `(?<![\\w$.])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w$])`,
    );
    if (re.test(stripped)) matched.push(name);
  }
  return matched;
}

function detectParameterSinkFlows(
  types: CircleIR['types'],
  calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  unreachableLines: Set<number>,
  tainted: Set<string>,
  code?: string,
  language?: string,
  filePath?: string,
  sanitizers: readonly TaintSanitizer[] = [],
): CircleIR['taint']['flows'] {
  const flows: CircleIR['taint']['flows'] = [];
  const parametersIn = typeof code === 'string' ? parameterNames(language, code, sanitizers) : undefined;
  const toldAbout = pythonToldAbout(language, code);

  const paramSourcesByMethod = new Map<string, Map<string, CircleIR['taint']['sources'][0]>>();
  // Python: methods of two classes often share a name (`get`, `post`), and the
  // map above keeps the last one's parameters. Keyed here by the method's
  // own range instead, so a sink is matched to its enclosing method's
  // parameters.
  const pyMethods = language === 'python' ? types.flatMap(t => t.methods) : [];
  const methodAt = (line: number, name: string): MethodInfo | undefined => {
    let best: MethodInfo | undefined;
    for (const m of pyMethods) {
      if (m.name !== name || line < m.start_line || line > m.end_line) continue;
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
    return best;
  };
  const pyParamSources = new Map<MethodInfo, Map<string, CircleIR['taint']['sources'][0]>>();
  for (const source of sources) {
    if (source.type === 'interprocedural_param') {
      const match = source.location.match(/(\S+)\s+(\S+)\s+in\s+(\S+)/);
      if (match) {
        const paramName  = match[2];
        const methodName = match[3];
        let methodParams = paramSourcesByMethod.get(methodName);
        if (!methodParams) { methodParams = new Map(); paramSourcesByMethod.set(methodName, methodParams); }
        methodParams.set(paramName, source);
        const own = methodAt(source.line, methodName);
        if (own) {
          let ownParams = pyParamSources.get(own);
          if (!ownParams) { ownParams = new Map(); pyParamSources.set(own, ownParams); }
          ownParams.set(paramName, source);
        }
      }
    }
  }

  if (paramSourcesByMethod.size === 0) return flows;

  // A Python framework source that names the same parameter (FastAPI,
  // webargs, flask-apispec) is the real request input: cite it.
  const webParamSources = new Map<string, CircleIR['taint']['sources'][0]>();
  if (language === 'python') {
    for (const source of sources) {
      if (isPythonWebParamSource(source) && source.in_method) {
        webParamSources.set(`${source.in_method}:${source.variable}`, source);
      }
    }
  }

  const callsByLine = new Map<number, typeof calls>();
  for (const call of calls) {
    const existing = callsByLine.get(call.location.line) ?? [];
    existing.push(call);
    callsByLine.set(call.location.line, existing);
  }

  const isJs = language === 'javascript' || language === 'typescript';
  const codeLines = isJs && typeof code === 'string' ? code.split('\n') : undefined;
  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    let callsAtSink: readonly CircleIR['calls'][0][] = callsDecidingSink(sink, callsByLine.get(sink.line) ?? [], language);
    // JS/TS (cognium-dev#1823): only the sink call, and the calls inside it,
    // pass a parameter to the sink.
    if (isJs) callsAtSink = jsSinkCallParts(callsAtSink, sink, codeLines?.[sink.line - 1]);

    for (const call of callsAtSink) {
      // Rust call extraction leaves `in_method` unset. Only the #818 channel
      // entries (`pub fn grpc` / `pub fn serverless`) need a name here; every
      // other rust call stays on the previous path.
      const methodName = call.in_method
        ?? (language === 'rust' ? rustChannelEntryNameAt(types, sink.line) : null);
      if (!methodName) continue;
      const enclosing = language === 'python' ? methodAt(sink.line, methodName) : undefined;
      const methodParamSources = enclosing ? pyParamSources.get(enclosing) : paramSourcesByMethod.get(methodName);
      if (!methodParamSources) continue;

      for (const arg of call.arguments) {
        if (sink.argPositions && sink.argPositions.length > 0 &&
            !sink.argPositions.includes(arg.position)) {
          continue;
        }
        const varNames: string[] = arg.variable
          ? [arg.variable]
          : (arg.expression
            ? compoundArgParamNames(arg.expression, methodParamSources.keys())
            : []);
        for (const varName of parametersIn?.(varNames, arg, sink, enclosing, methodParamSources) ?? varNames) {
          if (toldAboutAtSink(toldAbout, varName, arg, call, callsAtSink, sink)) continue;
          const paramSource = webParamSources.get(`${methodName}:${varName}`) ?? methodParamSources.get(varName);
          if (paramSource) {
            if (
              language === 'csharp' &&
              paramSource.type === 'interprocedural_param' &&
              sink.type === 'path_traversal' &&
              csharpPatPermsDirectParamSink(sink, varName)
            ) {
              const enclosingType = types.find((t) =>
                t.methods.some((m) => m.name === methodName),
              );
              const enclosingMethod = enclosingType?.methods.find((m) => m.name === methodName);
              if (
                shouldGateInterproceduralParam(
                  paramSource.type,
                  enclosingMethod,
                  enclosingType,
                  { language, types, filePath, calls },
                )
              ) {
                continue;
              }
            }
            // Sprint 82 (#189) — sink-type-aware dedup so a sink registered
            // under multiple types at the same call site (e.g. `redirect` as
            // both `open_redirect` and `crlf`) emits a flow for each type.
            const exists = flows.some(f => f.source_line === paramSource.line && f.sink_line === sink.line && f.sink_type === sink.type
              && (!listsEachParameter(language ?? '') || f.path[0]?.variable === varName));
            if (!exists) {
              if (
                typeof code === 'string' &&
                isReassignedToLiteralBetween(code, varName, paramSource.line, sink.line, unreachableLines, language)
              ) {
                continue;
              }
              // Note: DFG-flow filter handles sanitizer-guard suppression
              // via `sanitizedVars` (positive-evidence check).
              flows.push({
                source_line: paramSource.line, sink_line: sink.line,
                source_type: paramSource.type, sink_type: sink.type,
                path: [
                  { variable: varName, line: paramSource.line, type: 'source' as const },
                  { variable: varName, line: sink.line,        type: 'sink'   as const },
                ],
                confidence: 0.75, sanitized: false,
              });
            }
          }
        }
      }
    }
  }

  return flows;
}

/**
 * Detect taint flows by scanning sink call argument expressions for any
 * source-variable name (#18).
 *
 * Algorithm — for each source with an explicit `variable` field (set by
 * assignment-style source detectors such as `findPythonAssignmentSources`,
 * which records the LHS variable name when an HTTP/file/env call appears on
 * the RHS):
 *
 *   1. For every sink at a later line, look at its call-site arguments.
 *   2. Respect `sink.argPositions` — skip positions that aren't dangerous
 *      (e.g. `execSync(cmd, opts)` only flags arg 0).
 *   3. If the source `variable` appears as a `\b<var>\b` identifier-boundary
 *      match inside any dangerous argument's expression text, emit a flow.
 *
 * The word-boundary regex prevents accidental substring matches
 * (e.g. tainted `uid` does NOT match `uid_table`). Confidence is moderated
 * by both source and sink confidence and a 0.7 multiplier to keep these
 * expression-scan flows distinguishable from full DFG-tracked flows.
 *
 * This detector unblocks all non-XSS Python categories (sqli, pathtraver,
 * cmdi, xpathi, xxe, deserialization, codeinj, ldapi, redirect, trustbound)
 * which previously emitted `flows: []` because:
 *   - Python has no language-specific DFG builder (falls through to Java DFG
 *     which finds zero `method_declaration` nodes in Python ASTs), AND
 *   - Python call-arg extraction sets `arg.variable = null` for compound
 *     expressions like `"SELECT ... " + uid`.
 *
 * Java is unaffected because Java sources rarely set the `variable` field
 * (they come from getter pattern detection, `@RequestParam` annotations,
 * or YAML sink/source matches that operate at the receiver-type level).
 */

/**
 * Sprint 9 #56 / #58.3 — detect "reassign-to-literal" between a tainted
 * source line and a downstream sink line. When a tainted variable is
 * reassigned to a pure string literal on any intermediate line, the
 * original taint can no longer reach the sink and the flow is suppressed.
 *
 * Recognized patterns (one per line, considering only `srcLine+1 .. sinkLine-1`):
 *
 *   1. Naked literal reassignment (any language):
 *        var = "literal"
 *        var = 'literal'
 *        var := "literal"     (Go short var decl)
 *      Trailing `;` allowed.
 *
 *   2. Allowlist guard with literal fallback (Java/JS/TS):
 *        if (!ALLOWLIST.contains(var))      var = "literal";
 *        if (!ALLOWLIST.includes(var))      var = "literal";
 *        if (ALLOWLIST.indexOf(var) === -1) var = "literal";
 *
 *   3. Allowlist guard with literal fallback (Python):
 *        if var not in ALLOWLIST: var = "literal"
 *
 * Both the single-line and split-across-two-lines forms of (2)/(3) are
 * caught because (1) matches the literal-assignment line regardless of
 * what precedes it on the previous line.
 *
 * Conservatively requires the LHS to be exactly `var` (no attribute access,
 * no array indexing) so we never drop a flow whose downstream use is a
 * different member of the same object.
 */
// One-entry cache for `code.split('\n')`. `isReassignedToLiteralBetween` is
// called once per (source, sink) candidate pair and previously re-split the
// whole file on every call — O(lines) per call, O(n²) across a large file
// (cognium-ai#305). Within a single analysis all calls pass the same `code`
// reference, so a 1-slot cache collapses the repeated splits to one.
/**
 * C# alias expansion that respects method boundaries (cognium-dev#548).
 *
 * `buildJavaTaintedVars` is file-wide and keyed by name, so a local `data`
 * tainted in one method tainted every `data` in the file. Here a derivation
 * `lhs = …tainted…` only counts inside the method where the tainted name lives.
 * Taint crosses methods in exactly two ways, both real data flow:
 *   - a class field: `dataBad = data;` in one method, `x = dataBad;` in another;
 *   - a return value: `return data;` in `Source()`, `x = Source();` in a caller.
 *
 * Returns one entry per derived name. `carried` entries entered their method
 * through a field read or a call, so their `line` (the derivation) is where
 * the taint starts in that method; the others derive from a source in the
 * same method.
 */
function csharpMethodScopedAliases(
  code: string,
  seeds: ReadonlyArray<{ variable: string; line: number }>,
  methods: ReadonlyArray<{ name: string; start_line: number; end_line: number }>,
  fieldNames: ReadonlySet<string>,
): Array<{ variable: string; line: number; carried: boolean }> {
  const lines = code.split('\n');
  const scanMethodOf = (line: number): number => {
    let best = -1;
    let span = Infinity;
    methods.forEach((m, i) => {
      if (line >= m.start_line && line <= m.end_line && m.end_line - m.start_line < span) {
        best = i;
        span = m.end_line - m.start_line;
      }
    });
    return best;
  };
  // The loop below asks for the method of every line on every round; a scan
  // of all methods each time was O(rounds × lines × methods) (cognium-dev#1719).
  const methodByLine = innermostRangeByLine(methods, lines.length);
  const methodOf = (line: number): number =>
    methodByLine && Number.isInteger(line) && line >= 1 && line <= lines.length
      ? methodByLine[line]
      : scanMethodOf(line);
  const declRe =
    /^\s*(?:public|private|protected|internal|static|readonly|const|\s)*\s*(?:[A-Za-z_][\w.]*(?:\s*<[^>]*>)?(?:\s*\[\s*\])*\??)\s+([A-Za-z_]\w*)\s*=\s*(.+?);\s*$/;
  const assignRe = /^\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*=\s*(.+?);\s*$/;
  const returnRe = /^\s*return\s+(.+?);\s*$/;
  const KEYWORDS = new Set(['return', 'throw', 'new', 'await', 'yield', 'else', 'case', 'using', 'var']);
  const codeOf = (rhs: string): string =>
    rhs
      .replace(/\$@?"(?:[^"\\]|\\.)*"/g, lit => ' ' + [...lit.matchAll(/\{([^}]*)\}/g)].map(x => x[1]).join(' ') + ' ')
      .replace(/@?"(?:[^"\\]|\\.)*"/g, ' ')
      .replace(/'(?:[^'\\]|\\.)'/g, ' ');

  const local = new Map<number, Set<string>>();   // method index -> tainted locals
  const taintedFields = new Set<string>();
  const returnsTainted = new Set<string>();       // method names
  const localsOf = (m: number): Set<string> => {
    let set = local.get(m);
    if (!set) { set = new Set(); local.set(m, set); }
    return set;
  };
  for (const seed of seeds) {
    const base = seed.variable.replace(/^this\./, '');
    if (fieldNames.has(base)) taintedFields.add(base);
    else localsOf(methodOf(seed.line)).add(seed.variable);
  }

  // What each line says depends only on its text, so it is parsed on the
  // first round and reused on the later ones (cognium-dev#1719).
  type ParsedLine = {
    m: number;
    /** Identifiers of a `return …;` value, or null when the line is no return. */
    returnIdents: string[] | null;
    /** The derivation `lhs = rhs;` on the line, or null. */
    decl: { lhs: string; isField: boolean; idents: string[]; calls: string[] } | null;
  };
  const parsed: Array<ParsedLine | null | undefined> = new Array(lines.length);
  const parseLine = (i: number): ParsedLine | null => {
    let text = lines[i];
    const trimmed = text.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) return null;
    // A statement wrapped over several lines (`string q = "…" + user +` /
    // `"…" + pass;`) is one assignment: join it up to its `;` so the names
    // on the continuation lines count (cognium-dev#513).
    if (/^\s*(?:[\w.<>\[\]?]+\s+)?[A-Za-z_]\w*\s*=(?!=)/.test(text) && !/;\s*(?:\/\/.*)?$/.test(text)) {
      for (let j = i + 1; j < lines.length && j <= i + 12; j++) {
        // trimEnd: a CRLF file leaves `\r` on each line, which `.` will not cross.
        text = text.trimEnd() + ' ' + lines[j].trim();
        if (/;\s*(?:\/\/.*)?$/.test(lines[j])) break;
      }
    }
    const m = methodOf(i + 1);

    const ret = returnRe.exec(text);
    const returnIdents = ret ? (codeOf(ret[1]).match(/[\p{L}\p{N}_]+/gu) ?? []) : null;

    let d = declRe.exec(text) ?? assignRe.exec(text);
    if (!d && text.includes('{')) {
      const inner = text.slice(text.indexOf('{') + 1, text.lastIndexOf('}'));
      for (const stmt of inner.split(';')) {
        const trimmedStmt = stmt.trim();
        if (!trimmedStmt) continue;
        d = declRe.exec(`${trimmedStmt};`) ?? assignRe.exec(`${trimmedStmt};`);
        if (d) break;
      }
    }
    let decl: ParsedLine['decl'] = null;
    if (d && !KEYWORDS.has(d[1])) {
      const [, lhs, rhs] = d;
      const rhsCode = codeOf(rhs);
      decl = {
        lhs,
        isField: fieldNames.has(lhs) && !declRe.test(text),
        idents: rhsCode.match(/[\p{L}\p{N}_]+/gu) ?? [],
        calls: [...rhsCode.matchAll(/([\p{L}_][\p{L}\p{N}_]*)\s*\(/gu)].map(c => c[1]),
      };
    }
    return { m, returnIdents, decl };
  };

  const out: Array<{ variable: string; line: number; carried: boolean }> = [];
  let changed = true;
  for (let guard = 0; changed && guard < lines.length + 2; guard++) {
    changed = false;
    for (let i = 0; i < lines.length; i++) {
      let p = parsed[i];
      if (p === undefined) {
        p = parseLine(i);
        parsed[i] = p;
      }
      if (p === null) continue;
      const { m } = p;
      const here = localsOf(m);

      if (p.returnIdents && m !== -1 && !returnsTainted.has(methods[m].name)) {
        if (p.returnIdents.some(t => here.has(t) || taintedFields.has(t))) {
          returnsTainted.add(methods[m].name);
          changed = true;
        }
        continue;
      }

      if (!p.decl) continue;
      const { lhs, isField, idents, calls } = p.decl;
      if (isField ? taintedFields.has(lhs) : here.has(lhs)) continue;
      const viaLocal = idents.some(t => here.has(t));
      const viaField = idents.some(t => taintedFields.has(t) && !here.has(t));
      const viaCall = calls.some(c => returnsTainted.has(c));
      if (!viaLocal && !viaField && !viaCall) continue;

      if (isField) taintedFields.add(lhs);
      else here.add(lhs);
      out.push({ variable: lhs, line: i + 1, carried: !viaLocal });
      changed = true;
    }
  }
  return out;
}

/**
 * cognium-dev#1320 — Java locals copied from a tainted field of their own class
 * (`String data = dataBad;`, `data = this.dataBad;`), one per method.
 *
 * `buildJavaTaintedVars` keys aliases by name across the file, so the copy in
 * a sink method either lost to a same-named local in the writing method or
 * took that method's source line. Each copy here starts at its own line in
 * its own method. `tainted` is const-prop's set: a bare field name is in it
 * when some method of the file writes taint to that field.
 */
function javaFieldCarriedLocals(
  code: string,
  types: CircleIR['types'],
  tainted: ReadonlySet<string>,
): Array<{ variable: string; field: string; line: number; method: string }> {
  const out: Array<{ variable: string; field: string; line: number; method: string }> = [];
  const lines = splitLinesCached(code);
  const copyRe = /^\s*(?:final\s+)?(?:[A-Za-z_][\w.]*(?:\s*<[^>]*>)?(?:\s*\[\s*\])*\s+)?([A-Za-z_]\w*)\s*=\s*(this\s*\.\s*)?([A-Za-z_]\w*)\s*;/;
  for (const t of types) {
    const fields = new Set((t.fields ?? []).map(f => f.name).filter(n => tainted.has(n)));
    if (fields.size === 0) continue;
    for (const m of t.methods) {
      for (const i of javaOwnMethodLines(types, m, lines.length)) {
        const c = copyRe.exec(lines[i - 1] ?? '');
        if (!c || c[1] === c[3] || !fields.has(c[3]) || fields.has(c[1])) continue;
        // A bare `x` that is a parameter or local of this method is not the field.
        if (!c[2] && javaMethodShadowsField(code, m, c[3], i)) continue;
        out.push({ variable: c[1], field: c[3], line: i, method: m.name });
      }
    }
  }
  return out;
}

/**
 * Lines of `m` that are not inside another method declared within it (a
 * method of a nested, local or anonymous class listed in `types`).
 */
function javaOwnMethodLines(
  types: CircleIR['types'],
  m: CircleIR['types'][number]['methods'][number],
  lineCount: number,
): number[] {
  const nested: Array<[number, number]> = [];
  for (const t of types) {
    for (const o of t.methods) {
      if (o === m) continue;
      if (o.start_line >= m.start_line && o.end_line <= m.end_line
        && (o.start_line > m.start_line || o.end_line < m.end_line)) {
        nested.push([o.start_line, o.end_line]);
      }
    }
  }
  const out: number[] = [];
  for (let i = m.start_line; i <= m.end_line && i <= lineCount; i++) {
    if (!nested.some(([s, e]) => i >= s && i <= e)) out.push(i);
  }
  return out;
}

/** True when `name` is a parameter or a local declared in method `m`. */
function javaMethodShadowsField(
  code: string,
  m: CircleIR['types'][number]['methods'][number],
  name: string,
  atLine: number,
): boolean {
  if (m.parameters.some(p => p.name === name)) return true;
  return methodHasLocalDecl(code, m.name, name, atLine);
}

/**
 * cognium-dev#1320 — the source whose value a method of the file writes to
 * class field `field` (`field = …;` or `this.field = …;`): a source on the
 * write line, or a source in the writing method whose variable the
 * right-hand side reads. `undefined` when no such write is found.
 */
function javaFieldWriterSource<S extends { line: number; variable?: string }>(
  code: string,
  types: CircleIR['types'],
  field: string,
  sources: readonly S[],
  tainted: ReadonlySet<string>,
): S | undefined {
  const lines = splitLinesCached(code);
  const esc = field.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const writeRe = new RegExp('^\\s*(this\\s*\\.\\s*)?' + esc + '\\s*=(?!=)\\s*(.+?);?\\s*$');
  let best: S | undefined;
  for (const t of types) {
    if (!(t.fields ?? []).some(f => f.name === field)) continue;
    for (const m of t.methods) {
      for (const i of javaOwnMethodLines(types, m, lines.length)) {
        const w = writeRe.exec(lines[i - 1] ?? '');
        if (!w) continue;
        if (!w[1] && javaMethodShadowsField(code, m, field, i)) continue;
        const rhs = w[2];
        const reads = (v: string): boolean =>
          new RegExp('\\b' + v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b').test(rhs);
        const before = sources.filter(s => s.line >= m.start_line && s.line < i);
        const latest = (xs: S[]): S | undefined =>
          xs.reduce<S | undefined>((a, s) => (!a || s.line > a.line ? s : a), undefined);
        // A source on the write line; else one whose variable the right-hand
        // side reads; else, when it reads a local const-prop holds tainted in
        // this method (`t = name.trim(); field = t;`), this method's source.
        const hit = sources.find(s => s.line === i)
          ?? latest(before.filter(s => s.variable !== undefined && reads(s.variable)))
          ?? ((rhs.match(/[A-Za-z_]\w*/g) ?? []).some(v => tainted.has(`${m.name}:${v}`)) ? latest(before) : undefined);
        if (hit && (!best || hit.line < best.line)) best = hit;
      }
    }
  }
  return best;
}

let _reassignSplitCode: string | undefined;
let _reassignSplitLines: string[] | undefined;
function splitLinesCached(code: string): string[] {
  if (code === _reassignSplitCode && _reassignSplitLines) return _reassignSplitLines;
  _reassignSplitCode = code;
  _reassignSplitLines = code.split('\n');
  return _reassignSplitLines;
}

const CSHARP_ID_KW = new Set([
  'if', 'else', 'for', 'foreach', 'while', 'do', 'switch', 'case', 'default', 'break',
  'return', 'new', 'var', 'string', 'int', 'bool', 'void', 'static', 'public', 'class',
  'using', 'lock', 'try', 'catch', 'finally', 'throw', 'null', 'true', 'false',
]);

function csharpStripStringLiterals(text: string): string {
  return text
    .replace(/\$@?"(?:[^"\\]|\\.)*"/g, ' ')
    .replace(/@?"(?:[^"\\]|\\.)*"/g, ' ')
    .replace(/'(?:[^'\\]|\\.)'/g, ' ')
    .replace(/`(?:[^`\\]|\\.)*`/g, ' ');
}

function csharpIdentifiersInExpr(text: string): string[] {
  const ids = csharpStripStringLiterals(text).match(/\b[A-Za-z_][\w]*\b/g) ?? [];
  return ids.filter(id => !CSHARP_ID_KW.has(id));
}

const CSHARP_ASSIGN_RE =
  /^\s*(?:(?:var|string|String|[\w.<>\[\]?]+\s+)?([A-Za-z_]\w*)|([A-Za-z_]\w*))\s*=\s*(.+)$/;

/**
 * Variables that carry THIS C# flow's taint (path locals plus forward/backward
 * derivation). Pure-literal helpers (`table = "users"` next to tainted `input`)
 * are excluded so their literal assignments cannot drop the flow (#475).
 */
function csharpFlowTaintCarriers(
  code: string,
  flow: {
    path: ReadonlyArray<{ variable?: string | null }>;
    source_line: number;
    sink_line: number;
  },
): Set<string> {
  const carriers = new Set<string>();
  for (const step of flow.path) {
    if (step.variable) carriers.add(step.variable);
  }
  if (carriers.size === 0) return carriers;

  const lines = splitLinesCached(code);
  const lo = Math.max(0, flow.source_line - 1);
  const hi = Math.min(lines.length, flow.sink_line);
  const stripLits = (rhs: string): string => csharpStripStringLiterals(rhs);

  type Assign = { lhs: string; rhsIdents: string[]; literal: boolean };
  const assigns: Assign[] = [];
  for (let i = lo; i < hi; i++) {
    const line = lines[i] ?? '';
    if (/^\s*if\b/.test(line)) continue;
    for (const seg of line.split(';')) {
      const t = seg.trim();
      if (!t) continue;
      const m = CSHARP_ASSIGN_RE.exec(t);
      if (!m) continue;
      const lhs = m[1] ?? m[2];
      const rhs = m[3];
      if (!lhs) continue;
      const rhsCode = stripLits(rhs);
      const literal = rhsCode.replace(/\s+/g, '') === '';
      const rhsIdents = rhsCode.match(/\b[A-Za-z_][\w]*\b/g) ?? [];
      assigns.push({ lhs, rhsIdents, literal });
    }
  }

  const hadNonLiteral = new Set<string>();
  for (const a of assigns) {
    if (!a.literal) hadNonLiteral.add(a.lhs);
  }

  let changed = true;
  for (let guard = 0; changed && guard < assigns.length + 2; guard++) {
    changed = false;
    for (const a of assigns) {
      if (!carriers.has(a.lhs) && a.rhsIdents.some(id => carriers.has(id))) {
        carriers.add(a.lhs);
        changed = true;
      }
      if (carriers.has(a.lhs)) {
        for (const id of a.rhsIdents) {
          if (!carriers.has(id) && hadNonLiteral.has(id)) {
            carriers.add(id);
            changed = true;
          }
        }
      }
    }
  }
  return carriers;
}

/**
 * For each upstream local, the 1-based line of the assignment that copied it
 * into the sink dependency chain (closest to the sink). A literal reset of
 * `v` after `var q = ... + v` must not kill a flow that only reads `q` (#475).
 */
function csharpSinkDependencyKillVars(
  code: string,
  flow: { sink_line: number; source_line: number },
): Map<string, number> {
  const lines = splitLinesCached(code);
  const sinkIdx = flow.sink_line - 1;
  const deriveLine = new Map<string, number>();
  if (sinkIdx < 0 || sinkIdx >= lines.length) return deriveLine;

  const need = new Set(csharpIdentifiersInExpr(lines[sinkIdx] ?? ''));
  for (let i = sinkIdx - 1; i >= flow.source_line - 1; i--) {
    const line = lines[i] ?? '';
    for (const seg of line.split(';')) {
      const t = seg.trim();
      if (!t) continue;
      const m = CSHARP_ASSIGN_RE.exec(t);
      if (!m) continue;
      const lhs = m[1] ?? m[2];
      if (!lhs || !need.has(lhs)) continue;
      for (const id of csharpIdentifiersInExpr(m[3])) {
        if (!deriveLine.has(id)) deriveLine.set(id, i + 1);
        need.add(id);
      }
    }
  }
  return deriveLine;
}

function csharpLastUnconditionalAssignIsLiteral(
  code: string,
  variable: string,
  srcLine: number,
  /** Scan assignments on lines strictly before this 1-based line. */
  beforeLine: number,
  unreachableLines?: ReadonlySet<number>,
): boolean {
  if (!variable || !/^[A-Za-z_][\w]*$/.test(variable)) return false;
  if (beforeLine - srcLine < 1) return false;
  const lines = splitLinesCached(code);
  const reLit = new RegExp(
    '^(?:(?:var|string|String)\\s+)?' + variable + '\\s*(?<![+\\-*/%&|^])=\\s*(?:"(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\'|`(?:[^`\\\\]|\\\\.)*`)\\s*$',
  );
  const rePlain = new RegExp(
    '^(?:(?:var|string|String)\\s+)?' + variable + '\\s*(?<![+\\-*/%&|^])=\\s*(.+)\\s*$',
  );
  const reCompound = new RegExp(
    '^(?:(?:var|string|String)\\s+)?' + variable + '\\s*[+\\-*/%&|^]=\\s*(.+)\\s*$',
  );
  const reRefOut = new RegExp('\\b(?:ref|out)\\s+' + variable + '\\b');

  let last: 'literal' | 'other' | null = null;
  const lo = Math.max(0, srcLine);
  const hi = Math.min(lines.length, beforeLine - 1);
  for (let i = lo; i < hi; i++) {
    if (unreachableLines?.has(i + 1)) continue;
    const line = lines[i];
    if (!line) continue;
    if (/^\s*if\b/.test(line)) continue;

    for (const seg of line.split(';')) {
      const t = seg.trim();
      if (!t) continue;
      if (reCompound.test(t)) {
        last = 'other';
        continue;
      }
      if (reRefOut.test(csharpStripStringLiterals(t))) {
        last = 'other';
        continue;
      }
      if (!rePlain.test(t)) continue;
      if (csharpAssignInConditionalBlock(lines, i)) continue;
      if (reLit.test(t)) {
        last = 'literal';
      } else {
        last = 'other';
      }
    }
  }
  return last === 'literal';
}

/** True when `header` opens a non-bare control-flow block (not a method/type body). */
function csharpBlockHeaderIsConditional(header: string): boolean {
  const h = header.trim();
  if (!h || h === '{') return false;
  if (/^(?:case\b.*|default\s*):$/.test(h)) return true;
  if (/\bswitch\b/.test(h)) return true;
  if (/^(?:\}\s*)?(?:else\s+)?if\s*\(/.test(h)) return true;
  if (/^(?:\}\s*)?else\b/.test(h)) return true;
  if (/\b(?:for|foreach|while|do|using|lock|try|catch|finally)\b/.test(h)) return true;
  return false;
}

/**
 * True when line `idx` sits in a control-flow block. Walks outward through
 * enclosing braces so an Allman `for` / `while` header above a lone `{` line
 * is recognised (#475).
 */
function csharpAssignInConditionalBlock(lines: string[], idx: number): boolean {
  let at = idx;
  for (let guard = 0; guard < 16; guard++) {
    const block = enclosingBrace(lines, at, 0);
    if (!block) return false;
    let header = block.header.trim();
    if (!header || header === '{') {
      const prev = block.headerLine > 0 ? (lines[block.headerLine - 1] ?? '').trim() : '';
      if (prev) header = prev;
    }
    if (csharpBlockHeaderIsConditional(header)) return true;
    if (block.headerLine <= 0) return false;
    at = block.headerLine - 1;
  }
  return false;
}

// String-literal sub-pattern: double-quoted, single-quoted, or backtick.
const STRING_LITERAL =
  `(?:"[^"\\\\]*(?:\\\\.[^"\\\\]*)*"|'[^'\\\\]*(?:\\\\.[^'\\\\]*)*'|\`[^\`\\\\]*(?:\\\\.[^\`\\\\]*)*\`)`;

/** A line that gives a variable a string literal; `guarded` when it does so below an `if` on the line. */
interface LiteralReassignment { at: number; guarded: boolean }

interface LiteralAssignmentIndex {
  code: string;
  /** Lines with a statement `x = "literal"`, by name. */
  naked: Map<string, Set<number>>;
  /** Statements that start with `case` or `default`, and `if` lines, that assign some string. */
  cases: Array<{ at: number; text: string }>;
  ifs: number[];
  byVariable: Map<string, LiteralReassignment[]>;
}

let literalAssignmentIndex: LiteralAssignmentIndex | undefined;

/**
 * Every line of the file that gives `variable` a string literal, in order. The
 * file is read once and each name once: a large file asks for every pair of a
 * source and a sink.
 */
function literalReassignments(code: string, variable: string): LiteralReassignment[] {
  const lines = splitLinesCached(code);
  if (literalAssignmentIndex?.code !== code) {
    const index: LiteralAssignmentIndex = { code, naked: new Map(), cases: [], ifs: [], byVariable: new Map() };
    // (1) Naked literal reassignment, anchored at start of line.
    //     Accepts `=` and `:=` (Go).
    const reNaked = new RegExp(`^\\s*([A-Za-z_]\\w*)\\s*(?::?=)\\s*${STRING_LITERAL}\\s*(?:;\\s*)?$`);
    lines.forEach((line, at) => {
      if (!/=\s*["'`]/.test(line)) return;
      if (/^\s*if\b/.test(line)) index.ifs.push(at);
      // cognium-dev#475: `var v = input; v = "const";` on one line — only the
      // trailing statement is a literal kill, not the whole physical line.
      for (const text of [line, ...line.split(';').map(part => part.trim())]) {
        if (!/=\s*["'`]/.test(text)) continue;
        const name = reNaked.exec(text)?.[1];
        if (name) {
          const found = index.naked.get(name);
          if (found) found.add(at);
          else index.naked.set(name, new Set([at]));
        }
        if (/^\s*(?:case\b|default\s*:)/.test(text)) index.cases.push({ at, text });
      }
    });
    literalAssignmentIndex = index;
  }
  const { naked, cases, ifs, byVariable } = literalAssignmentIndex;
  const known = byVariable.get(variable);
  if (known) return known;
  const found = new Map<number, LiteralReassignment>();
  for (const at of naked.get(variable) ?? []) found.set(at, { at, guarded: false });
  // (2) Switch-case / default literal reassignment (Java/JS/TS/Go).
  //     Matches single-line forms like:
  //       `case "daily":  cmd = "/usr/bin/report-daily";  break;`
  //       `default:       cmd = "/usr/bin/report-default"; break;`
  //     The fall-through `break;` is optional. Used by cognium-dev #101
  //     to suppress the switch→constant FP corpus.
  const reSwitchCase = new RegExp(
    `^\\s*(?:case\\b.*?|default\\s*):\\s*${variable}\\s*=\\s*${STRING_LITERAL}\\s*;?\\s*(?:break\\s*;?)?\\s*$`,
  );
  for (const { at, text } of cases) {
    if (!found.has(at) && text.includes(variable) && reSwitchCase.test(text)) found.set(at, { at, guarded: false });
  }
  // (3) Single-line allowlist guard with literal fallback. We accept any
  //     line that begins with an `if` and ends with `var = "literal"` on
  //     the same line. This matches Java's
  //     `if (!COLUMNS.contains(col)) col = "name";` and equivalents,
  //     including Python's `if col not in COLUMNS: col = "name"`. Greedy
  //     `.*` (not `.*?`) tolerates nested parentheses in the guard
  //     condition without needing a full expression parser.
  const reGuarded = new RegExp(`^\\s*if\\b.*\\b${variable}\\s*=\\s*${STRING_LITERAL}\\s*;?\\s*$`);
  for (const at of ifs) {
    const line = lines[at]!;
    if (line.includes(variable) && reGuarded.test(line)) found.set(at, { at, guarded: true });
  }
  const all = [...found.values()].sort((a, b) => a.at - b.at);
  byVariable.set(variable, all);
  return all;
}

function isReassignedToLiteralBetween(
  code: string,
  variable: string,
  srcLine: number,
  sinkLine: number,
  unreachableLines?: ReadonlySet<number>,
  language?: string,
): boolean {
  if (!variable || sinkLine - srcLine < 2) return false;
  // Bare identifiers only — attribute paths like `obj.attr` are not
  // simple variables and we shouldn't claim they were reassigned.
  if (!/^[A-Za-z_][\w]*$/.test(variable)) return false;
  const lines = splitLinesCached(code);
  const lo = Math.max(0, srcLine); // line numbers are 1-based; lines[] 0-based.
  const hi = Math.min(lines.length, sinkLine - 1);
  const strLit = STRING_LITERAL;
  for (const { at: i, guarded } of literalReassignments(code, variable)) {
    if (i < lo || i >= hi) continue;
    // `if not v: v = "/home"` only replaces an empty value; the tainted one
    // passes the `if` unchanged (Python, Go).
    if (defaultValueBranchKeepsTaint(lines, i, variable, srcLine, sinkLine, language)) continue;
    if (guarded) return true;
    // A literal assigned in one case of a switch only overwrites the value
    // when no case gives the variable anything else. `case 'A': bar = param;`
    // next to `default: bar = "safe";` leaves `bar` tainted on the 'A' path.
    if (language === 'python') {
      // Blocks by indentation: a `{` further up is a dict or stands in a text.
      if (pythonSiblingBranchAssignsNonLiteral(lines, i, variable, strLit, unreachableLines)) continue;
      return true;
    }
    if (javaCatchLiteralHasTaintedTryArm(lines, i, variable, strLit, unreachableLines)) continue;
    if (siblingBranchAssignsNonLiteral(lines, i, variable, strLit, unreachableLines)) continue;
    return true;
  }
  return false;
}

/**
 * True when line `idx` is a literal assignment in a `catch` block and the
 * paired `try` assigns `variable` a non-literal value (cognium-dev#753).
 */
function javaCatchLiteralHasTaintedTryArm(
  lines: string[],
  idx: number,
  variable: string,
  strLit: string,
  unreachableLines?: ReadonlySet<number>,
): boolean {
  const block = enclosingBrace(lines, idx, 0);
  if (!block || !/\bcatch\b/.test(block.header)) return false;
  let h = block.headerLine;
  while (h >= 0 && !/\btry\b/.test(lines[h])) h--;
  if (h < 0) return false;
  const tryIdx = lines[h].search(/\btry\b/);
  let openLine = h;
  let openCol = lines[h].indexOf('{', tryIdx);
  if (openCol < 0) {
    openLine = h + 1;
    while (openLine < lines.length && lines[openLine].trim() === '') openLine++;
    if (openLine >= lines.length) return false;
    openCol = lines[openLine].indexOf('{');
    if (openCol < 0) return false;
  }
  const tryEnd = matchingClose(lines, openLine, openCol);
  if (!tryEnd) return false;
  const assignTry = new RegExp(`(?:^|[^\\w.$])${variable}\\s*(?::?=)(?!=)\\s*(.*?)\\s*;?\\s*$`);
  const literalOnly = new RegExp(`^${strLit}$`);
  for (let i = openLine; i <= tryEnd.line; i++) {
    if (unreachableLines?.has(i + 1)) continue;
    const m = assignTry.exec(lines[i]);
    if (m && m[1] && !literalOnly.test(m[1])) return true;
  }
  return false;
}

/**
 * True when line `idx` assigns `variable` in one arm of a `switch` or one
 * branch of an `if`/`else` chain, and a sibling arm or branch assigns it a
 * value that is not a string literal.
 *
 * A literal in one branch does not overwrite what a sibling branch assigned:
 * `if (c) { data = input; } else { data = "foo"; }` leaves `data` tainted on
 * one path, so the literal must not suppress the flow (cognium-dev#513, #582).
 * A sibling assignment on a line constant propagation proved unreachable does
 * not count, which keeps `if (false) { x = input; } else { x = "safe"; }` clean.
 *
 * Works on raw text by brace matching, for brace-delimited bodies in either
 * brace style. It answers false, keeping the literal as an overwrite, when
 * the line is not inside such a construct or a branch has no braces.
 */
function siblingBranchAssignsNonLiteral(
  lines: string[],
  idx: number,
  variable: string,
  strLit: string,
  unreachableLines?: ReadonlySet<number>,
): boolean {
  let block = enclosingBrace(lines, idx, 0);
  // A braced `case 6: { … }` arm: step out to the switch body.
  if (block && /^(?:case\b.*|default\s*):$/.test(block.header)) {
    block = enclosingBrace(lines, block.line, block.col);
  }
  if (!block) return pythonSiblingBranchAssignsNonLiteral(lines, idx, variable, strLit, unreachableLines);

  let first = block.headerLine;
  let last: number;
  const end = matchingClose(lines, block.line, block.col);
  if (!end) return false;
  last = end.line;

  if (/\bswitch\b/.test(block.header)) {
    // the whole switch body
  } else if (/^(?:\}\s*)?else\b/.test(block.header) || /^(?:\}\s*)?(?:else\s+)?if\s*\(/.test(block.header)) {
    // Walk up through `else` / `else if` to the opening `if`.
    let cur = block;
    for (let guard = 0; guard < 64 && /^(?:\}\s*)?else\b/.test(cur.header); guard++) {
      // The previous branch closes on the header line (`} else {`) or on the
      // last non-blank line above it.
      let closeLine = cur.headerLine;
      let closeCol = lines[closeLine].indexOf('}');
      if (closeCol === -1 || closeCol > lines[closeLine].search(/\belse\b/)) {
        closeLine--;
        while (closeLine >= 0 && lines[closeLine].trim() === '') closeLine--;
        if (closeLine < 0 || !lines[closeLine].trimEnd().endsWith('}')) return false;
        closeCol = lines[closeLine].lastIndexOf('}');
      }
      const prev = enclosingBrace(lines, closeLine, closeCol);
      if (!prev) return false;
      cur = prev;
      first = prev.headerLine;
    }
    // Walk down through following `else` branches.
    let close = end;
    for (let guard = 0; guard < 64; guard++) {
      let l = close.line;
      let rest = lines[l].slice(close.col + 1).trim();
      while (rest === '' && l + 1 < lines.length) { l++; rest = lines[l].trim(); }
      if (!/^else\b/.test(rest)) break;
      let openLine = l;
      let openCol = lines[l].indexOf('{', l === close.line ? close.col + 1 : 0);
      if (openCol === -1) {
        openLine = l + 1;
        while (openLine < lines.length && lines[openLine].trim() === '') openLine++;
        if (openLine >= lines.length || !lines[openLine].trimStart().startsWith('{')) break;
        openCol = lines[openLine].indexOf('{');
      }
      const next = matchingClose(lines, openLine, openCol);
      if (!next) break;
      close = next;
      last = next.line;
    }
  } else if (/\bcatch\b/.test(block.header)) {
    return javaCatchLiteralHasTaintedTryArm(lines, idx, variable, strLit, unreachableLines);
  } else {
    return false;
  }

  const assign = new RegExp(`(?:^|[^\\w.$])${variable}\\s*(?::?=)(?!=)\\s*(.*?)\\s*;?\\s*(?:break\\s*;?)?\\s*$`);
  const literalOnly = new RegExp(`^${strLit}$`);
  // For an if/else chain the literal's own arm is skipped: an earlier
  // assignment in that same arm (`if (a) { if (b) x = input; x = "safe"; }`) is
  // overwritten by the literal, it is not a sibling branch. A switch body shares
  // one brace, so every line of it stays a sibling.
  const isSwitch = /\bswitch\b/.test(block.header);
  const ownStart = block.line;
  const ownEnd = end.line;
  for (let i = first; i <= last; i++) {
    if (i === idx || unreachableLines?.has(i + 1)) continue;
    if (!isSwitch && i > ownStart && i < ownEnd) continue;
    const m = assign.exec(lines[i]);
    if (m && m[1] && !literalOnly.test(m[1])) return true;
  }
  return false;
}

const PY_ARM_OPEN = /^(?:(?:if|elif)\b.*|else\s*):\s*(?:#.*)?$/;

/**
 * The indentation-delimited counterpart of `siblingBranchAssignsNonLiteral`.
 * The arms of one `if` / `elif` / `else` chain are the header lines at one
 * indentation plus the more deeply indented lines under each. True when line
 * `idx` sits directly in one arm of such a chain and another arm assigns
 * `variable` a value that is not a string literal (cognium-dev#582). Answers
 * false, keeping the literal as an overwrite, for anything else: a
 * straight-line assignment, a `for` / `while` / `try` / `def` body, or a header
 * that is not part of an `if` chain.
 */
function pythonSiblingBranchAssignsNonLiteral(
  lines: string[],
  idx: number,
  variable: string,
  strLit: string,
  unreachableLines?: ReadonlySet<number>,
): boolean {
  const indentOf = (t: string): number => t.length - t.trimStart().length;
  const skippable = (t: string): boolean => t.trim() === '' || t.trimStart().startsWith('#');
  const own = lines[idx];
  if (own === undefined) return false;
  const bodyIndent = indentOf(own);
  if (bodyIndent === 0) return false;

  // The header of the arm that holds the literal: the nearest line above with less indentation.
  let h = idx - 1;
  while (h >= 0 && (skippable(lines[h]) || indentOf(lines[h]) >= bodyIndent)) h--;
  if (h < 0 || !PY_ARM_OPEN.test(lines[h].trim())) return false;
  const armIndent = indentOf(lines[h]);

  // The last line of the arm whose header is at `header`.
  const armEnd = (header: number): number => {
    let lastBody = header;
    for (let e = header + 1; e < lines.length; e++) {
      if (skippable(lines[e])) continue;
      if (indentOf(lines[e]) <= armIndent) break;
      lastBody = e;
    }
    return lastBody;
  };

  // Walk up through `elif` / `else` to the opening `if`.
  let first = h;
  while (/^(?:elif\b|else\s*:)/.test(lines[first].trim())) {
    let p = first - 1;
    while (p >= 0 && (skippable(lines[p]) || indentOf(lines[p]) > armIndent)) p--;
    if (p < 0 || indentOf(lines[p]) !== armIndent || !PY_ARM_OPEN.test(lines[p].trim())) return false;
    first = p;
  }
  if (!/^if\b/.test(lines[first].trim())) return false;

  // Walk down through the following `elif` / `else` arms.
  const ownEnd = armEnd(h);
  let last = ownEnd;
  for (let guard = 0; guard < 64; guard++) {
    let n = last + 1;
    while (n < lines.length && skippable(lines[n])) n++;
    if (n >= lines.length || indentOf(lines[n]) !== armIndent) break;
    if (!/^(?:elif\b|else\s*:)/.test(lines[n].trim()) || !PY_ARM_OPEN.test(lines[n].trim())) break;
    last = armEnd(n);
  }

  const assign = new RegExp(`(?:^|[^\\w.$])${variable}\\s*(?::?=)(?!=)\\s*(.*?)\\s*;?\\s*$`);
  const literalOnly = new RegExp(`^${strLit}$`);
  for (let i = first; i <= last; i++) {
    if (i === idx || unreachableLines?.has(i + 1)) continue;
    if (i >= h && i <= ownEnd) continue; // the literal's own arm is not a sibling
    const m = assign.exec(lines[i]);
    if (m && m[1] && !literalOnly.test(m[1])) return true;
  }
  return false;
}

/**
 * Languages whose plain quoted strings cannot interpolate, so blanking the
 * literal text before identifier tokenisation is sound (cognium-dev#353).
 * See `maskStringLiteralsForTokenScan` for why the others are excluded.
 */
const MASKABLE_STRING_LANGUAGES = new Set(['python', 'javascript', 'typescript', 'java']);

/**
 * Does `expr` reference one of `sources`' variables in a CODE position?
 *
 * String-literal bodies are stripped first, so a tainted variable NAME that
 * merely appears as text inside the SQL or markup — `id` in
 * `"… WHERE id=@id"`, which is the parameterized, safe form — does not count.
 * Interpolation holes are kept, because `$"… {id}"` really does splice the
 * value in. Shared by the #271 CommandText seeding and the #530 builder
 * seeding, which need exactly the same judgement.
 */
function argsReferenceTaintedVar(
  expr: string,
  sources: ReadonlyArray<{ variable: string }>,
): boolean {
  // #1718: the C# masker understands verbatim, raw and `$$` interpolated
  // literals, which the old `$"…"` / `"…"` regex pair split apart.
  const codePart = maskCSharpStringLiteralsForTokenScan(expr)
    // Comments are not code. A trailing `// pass `id` through` would otherwise
    // seed taint on the strength of prose. Literals are stripped first, so a
    // `//` inside a string (a URL, say) is already gone by this point.
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');
  return sources.some(s =>
    new RegExp(
      `(?<![\\p{L}\\p{N}_])${s.variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{N}_])`,
      'u',
    ).test(codePart),
  );
}

/** Index of the `)` that closes the `(` at `openParenIndex`, or -1. Respects strings. */
function matchingCloseParen(lineText: string, openParenIndex: number): number {
  let depth = 0;
  let inStr: '"' | '\'' | '`' | null = null;
  let esc = false;
  for (let i = openParenIndex; i < lineText.length; i++) {
    const ch = lineText[i]!;
    if (inStr) {
      if (esc) { esc = false; continue; }
      if (ch === '\\' && (inStr === '"' || inStr === '\'')) { esc = true; continue; }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === '\'' || ch === '`') { inStr = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * The start line of the outermost of `ranges` around a line, -1 for none. Asked
 * for each source and sink pair of a file, so each line is looked up once.
 */
function outermostStart(ranges: ReadonlyArray<readonly [number, number]>): (line: number) => number {
  const starts = new Map<number, number>();
  return (line) => {
    const known = starts.get(line);
    if (known !== undefined) return known;
    let best = -1;
    let bestSpan = -1;
    for (const [start, end] of ranges) {
      if (line >= start && line <= end && end - start > bestSpan) {
        best = start;
        bestSpan = end - start;
      }
    }
    starts.set(line, best);
    return best;
  };
}

/**
 * #1660 — a JS/TS flow whose source and sink sit in two disjoint functions
 * is kept only when a class field carries the value. Locals of the same
 * name in sibling functions are different bindings.
 */
function dropJsCrossFunctionLocalFlows(
  flows: TaintFlowInfo[],
  types: CircleIR['types'] | undefined,
  code?: string,
): TaintFlowInfo[] {
  let ranges: Array<[number, number]> = (types ?? []).flatMap((t) =>
    t.methods.map((m): [number, number] => [m.start_line, m.end_line]),
  );
  if (ranges.length === 0 && typeof code === 'string') {
    ranges = buildJsTsFunctionRangesFromSource(code);
  }
  if (ranges.length === 0) return flows;

  const fields = new Set<string>();
  for (const t of types ?? []) for (const f of t.fields ?? []) if (f?.name) fields.add(f.name);
  const moduleVars = new Set<string>();
  if (typeof code === 'string') {
    for (const m of code.matchAll(/\bthis\.([A-Za-z_$][\w$]*)\b/g)) fields.add(m[1]!);
    for (const line of code.split('\n')) {
      if (/^[ \t]/.test(line)) continue;
      const decl = /(?:^|;)\s*(?:export\s+)?(?:let|var|const)\s+([A-Za-z_$][\w$]*)\b/.exec(line);
      if (decl?.[1]) moduleVars.add(decl[1]);
    }
  }

  const enclosingStart = outermostStart(ranges);

  return flows.filter((f) => {
    const srcFn = enclosingStart(f.source_line);
    const sinkFn = enclosingStart(f.sink_line);
    if (srcFn === -1 || sinkFn === -1 || srcFn === sinkFn) return true;
    for (const step of f.path) {
      const raw = step.variable ?? '';
      if (/^(?:this|self)\./.test(raw)) return true;
      const base = raw.replace(/^this\./, '').split('.')[0];
      if (base && (fields.has(base) || moduleVars.has(base))) return true;
    }
    return false;
  });
}

/**
 * cognium-dev#1223 — when `types[].methods` is empty (common for
 * `module.exports.foo = function` handlers), derive function line ranges from
 * the source so the #472-style same-function gate still applies.
 */
function buildJsTsFunctionRangesFromSource(code: string): Array<[number, number]> {
  const lines = code.split('\n');
  const ranges: Array<[number, number]> = [];
  const startPatterns = [
    /\bfunction\b/,
    /(?:^|\s)(?:module\.)?exports\.\w+\s*=\s*(?:async\s+)?function\b/,
    /(?:^|\s)(?:module\.)?exports\.\w+\s*=\s*(?:async\s+)?\([^)]*\)\s*=>/,
    /(?:^|\s)(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?function\b/,
    /(?:^|\s)(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?\([^)]*\)\s*=>/,
  ];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trimStart().startsWith('//')) continue;
    if (!startPatterns.some((re) => re.test(line))) continue;
    const startLine = i + 1;
    let depth = 0;
    let started = false;
    for (let j = i; j < lines.length; j++) {
      for (const ch of lines[j]!) {
        if (ch === '{') {
          depth++;
          started = true;
        } else if (ch === '}') depth--;
      }
      if (started && depth === 0) {
        ranges.push([startLine, j + 1]);
        break;
      }
    }
  }
  return ranges;
}

/**
 * cognium-dev#1156 — `io_input` at `*.parse(...)` has no `method` tag; `location` is
 * like `parser.parse() in m`. When `path_traversal` (`readFileSync`, …) appears only
 * inside that `.parse(` argument list on the same line, inline colocation must not
 * pair them — the nested sink runs before the parse returns.
 */
function sinkNestedInJsTsParseArgs(lineText: string, sinkMethod: string | undefined): boolean {
  if (!lineText || !sinkMethod?.length) return false;
  const needle = `${sinkMethod}(`;
  let i = 0;
  while (i < lineText.length) {
    const k = lineText.indexOf('parse', i);
    if (k === -1) return false;
    if (k > 0 && /[\w$]/.test(lineText[k - 1]!)) {
      i = k + 5;
      continue;
    }
    if (lineText.slice(k, k + 5) !== 'parse') {
      i = k + 1;
      continue;
    }
    const openParen = k + 5;
    if (lineText[openParen] !== '(') {
      i = k + 5;
      continue;
    }
    const closeIdx = matchingCloseParen(lineText, openParen);
    if (closeIdx === -1) {
      i = k + 5;
      continue;
    }
    const argSpan = lineText.slice(openParen + 1, closeIdx);
    if (argSpan.includes(needle)) return true;
    i = closeIdx + 1;
  }
  return false;
}

/**
 * For a source and a `redos` sink on the same line: the source's expression
 * (`req.query.p` from `req.query.p in handler`) is inside a call argument at
 * one of the sink's pattern positions. Sources tagged with an LHS variable
 * (`re = RegExp(...)`) carry no expression and do not qualify.
 */
function redosColocatedInPatternArg(
  source: CircleIR['taint']['sources'][number],
  sink: CircleIR['taint']['sinks'][number],
  calls: CircleIR['calls'],
): boolean {
  if (source.variable) return false;
  const loc = source.location ?? '';
  const at = loc.indexOf(' in ');
  const expr = (at >= 0 ? loc.slice(0, at) : loc).trim();
  if (expr.length < 3) return false;
  const positions = sink.argPositions && sink.argPositions.length > 0 ? sink.argPositions : [0];
  return calls.some(c =>
    c.location.line === sink.line &&
    c.method_name === sink.method &&
    c.arguments.some(a => positions.includes(a.position) && (a.expression ?? '').includes(expr)));
}

/**
 * #2130: the C# source on the line of `new StreamReader(path)` is the read of
 * that same reader (`new StreamReader(path).ReadToEnd()`), which comes after it
 * was opened. A read inside the constructor's argument
 * (`new StreamReader(Console.ReadLine())`) does reach the path.
 */
function readsOwnStreamReader(
  language: string | undefined,
  source: CircleIR['taint']['sources'][number],
  sink: CircleIR['taint']['sinks'][number],
  calls: CircleIR['calls'],
): boolean {
  if (language !== 'csharp') return false;
  if (source.type !== 'io_input' || sink.type !== 'path_traversal' || sink.method !== 'StreamReader') return false;
  const opened = calls.filter(c => c.location.line === sink.line && c.method_name === 'StreamReader');
  return opened.length > 0 &&
    !opened.some(c => c.arguments.some(a => /\bRead\w*\s*\(/.test(a.expression ?? '')));
}

/**
 * #1893: for a JS/TS source and a query with an array of bound values on the
 * same line (`db.query(sql, [req.query.id])`): the source is read outside the
 * query text, as a bound value or in another statement of the line. A source
 * named by its assignment (`rows = await db.query(…)`) is judged by the reads
 * that `lineSources` name.
 */
function readBesideQueryText(
  source: CircleIR['taint']['sources'][number],
  sink: CircleIR['taint']['sinks'][number],
  calls: CircleIR['calls'],
  lineSources: CircleIR['taint']['sources'],
): boolean {
  const bound = boundQueryCalls(sink, calls);
  if (bound.length === 0) return false;
  const readOf = (s: CircleIR['taint']['sources'][number]): string => {
    const loc = s.location ?? '';
    const at = loc.lastIndexOf(' in ');
    return (at >= 0 ? loc.slice(0, at) : loc).replace(/\.\.\.$/, '').trim();
  };
  const isAssignment = (expr: string): boolean => /^[\w$]+\s*=(?![=>])/.test(expr);
  const args = (query: boolean): string[] => bound.flatMap(c => c.arguments)
    .filter(a => (sink.argPositions ?? []).includes(a.position) === query).map(a => a.expression ?? '');
  const holds = (query: boolean, expr: string): boolean => args(query).some(a => a.includes(expr));
  const expr = readOf(source);
  if (source.type === 'interprocedural_param') {
    // `any v in run`: the parameter `v` of a one-line function.
    const name = new RegExp(`(?<![\\w$.])${(expr.split(/\s+/).pop() ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w$])`);
    const reads = (query: boolean): boolean => args(query).some(a => name.test(maskJsLiterals(a) ?? a));
    return !reads(true) && reads(false);
  }
  if (expr.length < 3) return false;
  if (isAssignment(expr)) {
    const reads = lineSources.map(readOf).filter(e => !isAssignment(e));
    return reads.length > 0 && !reads.some(r => holds(true, r));
  }
  return !holds(true, expr) && (holds(false, expr) || /^[\w$]+(?:\??\.[\w$]+|\[[^\]]*\])+$/.test(expr));
}

/**
 * #1305: true when a `catch (` clause on `raw` (one source line) lies between
 * the sink call at `sinkCol` and every occurrence of the source expression
 * `expr`: the two are in different parts of a one-line `try { … } catch (e)
 * { … }`, so the sink does not receive the source's value inline.
 */
function jsCatchSeparatesColocated(raw: string | undefined, expr: string, sinkCol: number): boolean {
  if (!raw || !expr || !raw.includes('catch')) return false;
  const cuts: number[] = [];
  const re = /\bcatch\s*\(/g;
  for (let m = re.exec(raw); m; m = re.exec(raw)) cuts.push(m.index);
  if (cuts.length === 0) return false;
  const part = (i: number): number => cuts.filter(c => c <= i).length;
  const sinkPart = part(sinkCol);
  let seen = false;
  for (let i = raw.indexOf(expr); i >= 0; i = raw.indexOf(expr, i + 1)) {
    seen = true;
    if (part(i) === sinkPart) return false;
  }
  return seen;
}

function detectExpressionScanFlows(
  calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  sanitizers: CircleIR['taint']['sanitizers'],
  unreachableLines: Set<number>,
  tainted: Set<string>,
  code?: string,
  language?: string,
  types?: CircleIR['types'],
  jsOperandDropped?: JsOperandDropped,
  jsOtherVariable?: JsOtherVariable,
): CircleIR['taint']['flows'] {
  const flows: CircleIR['taint']['flows'] = [];

  // #472 — Go function ranges for the same-function gate below. Returns the
  // start line of the outermost function containing `line`, or -1 when the
  // line is at package level (no scoping then, so package-level sources still
  // reach every function).
  const methodRanges = (langs: string[]): Array<[number, number]> =>
    language && langs.includes(language) && types
      ? types.flatMap((t) => t.methods.map((m): [number, number] => [m.start_line, m.end_line]))
      : [];
  const goFnRanges = methodRanges(['go']);
  const goFnStart = outermostStart(goFnRanges);
  const pyFnRanges = methodRanges(['python']);
  const toldAbout = pythonToldAbout(language, code);
  const pyFnStart = outermostStart(pyFnRanges);

  // cognium-dev#530 — the same gate for C#, used by the builder seeding below.
  // Available only since #539 made C# method ranges actually populate; before
  // that `types[].methods` was empty for any file with a `#if` directive, which
  // is every Juliet C# file.
  const csFnRanges = methodRanges(['csharp']);
  const csFnStart = outermostStart(csFnRanges);

  let jsFnRanges = methodRanges(['javascript', 'typescript']);
  if (
    jsFnRanges.length === 0 &&
    typeof code === 'string' &&
    (language === 'javascript' || language === 'typescript')
  ) {
    jsFnRanges = buildJsTsFunctionRangesFromSource(code);
  }
  const jsFnStart = outermostStart(jsFnRanges);
  const jsFieldNames = new Set<string>();
  const jsModuleVars = new Set<string>();
  if (language === 'javascript' || language === 'typescript') {
    for (const t of types ?? []) for (const f of t.fields ?? []) if (f?.name) jsFieldNames.add(f.name);
    if (typeof code === 'string') {
      for (const m of code.matchAll(/\bthis\.([A-Za-z_$][\w$]*)\b/g)) jsFieldNames.add(m[1]!);
      for (const line of code.split('\n')) {
        if (/^[ \t]/.test(line)) continue;
        const decl = /(?:^|;)\s*(?:export\s+)?(?:let|var|const)\s+([A-Za-z_$][\w$]*)\b/.exec(line);
        if (decl?.[1]) jsModuleVars.add(decl[1]);
      }
    }
  }
  // cognium-dev#548 — names declared as class fields. A field is the one kind
  // of variable whose value legitimately crosses from one method to another, so
  // the per-method gate below must not apply to it.
  const csFieldNames = new Set<string>();
  if (language === 'csharp') {
    for (const t of types ?? []) for (const f of t.fields ?? []) csFieldNames.add(f.name);
  }
  /** True when a C# source and a later line can only be linked by a reused local name. */
  const csDifferentMethod = (variable: string, sourceLine: number, otherLine: number): boolean => {
    if (csFnRanges.length === 0) return false;
    const a = csFnStart(sourceLine);
    const b = csFnStart(otherLine);
    if (a === -1 || b === -1 || a === b) return false;
    const base = variable.replace(/^this\./, '').split('.')[0];
    return !csFieldNames.has(base);
  };

  // Variable-name scan path: only consider sources that carry an explicit
  // variable name. The colocation path below (cognium-dev #83) runs even
  // when this set is empty, so we no longer early-return.
  // A JS loop name (#1955) lives in its loop only, where the graph follows it.
  const sourcesWithVar = sources.filter((s): s is typeof s & { variable: string } =>
    typeof s.variable === 'string' && s.variable.length > 0 && !isJsLoopSource(s)
  );
  // The real sources, before the Python alias expansion below adds to the list.
  const realSourcesWithVar = sourcesWithVar.slice();

  // Per-alias sanitizer coverage (cognium-dev #65 pt2).
  //
  // When Python alias expansion (below) adds a derived variable like
  // `cmd` from `cmd = "ping " + shlex.quote(host)`, the assignment
  // line itself usually carries the sanitizer call. We record which
  // sink types each derived alias is sanitized against so flows of
  // those types can be marked sanitized at emission time. Without
  // this, `subprocess.run(cmd, shell=True)` on the next line is
  // reported as a command-injection FP even though `shlex.quote`
  // wraps the only tainted operand of the concat.
  //
  // Scope: only the alias map populated below uses this; bare-source
  // flows where the user passes the raw tainted var to a separate
  // `shlex.quote(host)` call (not part of an assignment) are
  // unaffected, because the sanitizer call alone does not actually
  // sanitize the original `host` variable.
  const aliasSanitizedFor = new Map<string, Set<string>>();
  // The same, for the Python per-function aliases below, keyed
  // `<function start line>:<alias>` because those aliases are local to one
  // function, and so are the names bound to its own sources.
  // `handlerAliasScopes` lists the functions for each name.
  const handlerAliasSanitizedFor = new Map<string, Set<string>>();
  const handlerAliasScopes = new Map<string, Array<{ start: number; end: number }>>();
  /** The line each of those aliases became tainted, keyed the same way. */
  const handlerAliasOrigin = new Map<string, number>();
  /** `<start>:<alias>` of the innermost function holding `line` that derived `variable`, if any. */
  const handlerAliasKeyAt = (line: number, variable: string): string | undefined => {
    let best: { start: number; end: number } | undefined;
    for (const s of handlerAliasScopes.get(variable) ?? []) {
      if (line < s.start || line > s.end) continue;
      if (!best || s.end - s.start < best.end - best.start) best = s;
    }
    return best ? `${best.start}:${variable}` : undefined;
  };

  // Python alias expansion (#20): seed the scan with not only direct source
  // variables (e.g. `uid` from `uid = request.form.get(...)`) but also any
  // derived/aliased variables produced by simple assignment chains, compound
  // expressions, container set/get round-trips (configparser), list append +
  // subscript reads, dict access, aug-assigns and for-loops. These are already
  // computed deterministically by `buildPythonTaintedVars` for sanitizer and
  // session-boundary checks; here we reuse the same map to fix the long tail
  // of "container round-trip / helper / alias" flows=0 false-negatives that
  // are the dominant driver of OWASP BenchmarkPython misses.
  //
  // We synthesize a virtual source for each derived var, anchored to the
  // earliest real source's line/type so reported flows still point at the
  // original `request.form.get(...)`-style source, not the alias.
  if (language === 'python' && typeof code === 'string') {
    const derived = buildPythonTaintedVars(code);
    if (derived.size > 0) {
      const existingVars = new Set(sourcesWithVar.map(s => s.variable));
      // Earliest real source — used as the anchor for synthetic source lines.
      // When no real source has a `variable` field, we fall back to a per-var
      // synthetic anchor at the derivation line (typical for the for-loop /
      // bare-inline cases targeted by cognium-dev #76 / #83).
      const hasRealSource = sourcesWithVar.length > 0;
      let anchor: typeof sourcesWithVar[0] | undefined = sourcesWithVar[0];
      if (anchor) {
        for (const s of sourcesWithVar) {
          if (s.line < anchor.line) anchor = s;
        }
      }
      // #515: real (non-derived) sources by variable name, earliest first, and
      // the file's lines for reading each derivation's right-hand side.
      const realSourceByVar = new Map<string, typeof sourcesWithVar[0]>();
      for (const s of sourcesWithVar) {
        const prev = realSourceByVar.get(s.variable);
        if (!prev || s.line < prev.line) realSourceByVar.set(s.variable, s);
      }
      const codeLines = code.split('\n');
      for (const [varName, originLine] of derived) {
        if (!varName || existingVars.has(varName)) continue;
        // Don't shadow real sources; build a minimal synthetic record that
        // satisfies the scan loop below. When no real source exists, anchor
        // the synthetic source at the derivation line itself with a generic
        // `http_param` type — the for-loop / bare-inline patterns we want
        // to recover here are all web-request-derived in practice.
        if (hasRealSource && anchor) {
          // #515: anchor to the real source this derivation actually
          // references (through earlier derived vars); the earliest-source
          // anchor stays the fallback when none can be found.
          const referenced = resolvePythonDerivedAnchor(
            varName, derived, realSourceByVar, codeLines, new Set(),
          );
          sourcesWithVar.push({
            ...(referenced ?? anchor),
            variable: varName,
            literal_kill_line: originLine,
          });
        } else {
          sourcesWithVar.push({
            type: 'http_param',
            location: `<derived> ${varName}`,
            severity: 'high',
            line: originLine,
            confidence: 0.9,
            variable: varName,
          });
        }
        existingVars.add(varName);
      }

      // cognium-dev #65 pt2: the sink types each alias is sanitised for, so
      // flows of those types are left out when emitted below.
      if (sanitizers && sanitizers.length > 0) {
        for (const [varName, set] of pythonAliasCoverage(derived, sanitizers, codeLines, 1, codeLines.length)) {
          aliasSanitizedFor.set(varName, set);
        }
      }
    }
  }

  // Python, per function: the file-wide map above is keyed by name, so when
  // two handlers reuse a local (`data = request.get_json()` in each) an alias
  // in one is anchored to the other's source. Aliases are derived again here
  // from each function's own body, seeded with the sources inside it — its
  // request-bound parameters (FastAPI / webargs / flask-apispec,
  // `python-web-params.ts`) and its assignment sources. Each alias is tagged
  // with its function, so it reaches sinks in that function only.
  //
  // Functions are told apart by their start line, not their name: two
  // class-based views each have a `get`, and one's aliases and sanitisers say
  // nothing about the other's. Inside a function that derived an alias here,
  // that function's own sanitiser verdict for the alias decides, not the
  // file-wide one (which reads only the alias's last assignment in the file).
  if (language === 'python' && typeof code === 'string' && types) {
    const seedSources = realSourcesWithVar.filter(s => s.type !== 'interprocedural_param');
    if (seedSources.length > 0) {
      const codeLines = code.split('\n');
      const allMethods = types.flatMap(t => t.methods);
      /** The innermost function holding `line`, named `name` when given. */
      const methodAt = (line: number, name?: string): MethodInfo | undefined => {
        let m: MethodInfo | undefined;
        for (const mm of allMethods) {
          if (line < mm.start_line || line > mm.end_line) continue;
          if (name && mm.name !== name) continue;
          if (!m || mm.end_line - mm.start_line < m.end_line - m.start_line) m = mm;
        }
        return m;
      };
      const have = new Set<string>();
      for (const s of sourcesWithVar) {
        const owner = s.in_method ? methodAt(s.line, s.in_method) : undefined;
        if (owner) have.add(`${owner.start_line}:${s.variable}`);
      }
      const byMethod = new Map<MethodInfo, Array<typeof sourcesWithVar[0]>>();
      for (const s of seedSources) {
        const m = methodAt(s.line, s.in_method);
        if (!m) continue;
        byMethod.set(m, [...(byMethod.get(m) ?? []), s]);
      }
      for (const [m, seeds] of byMethod) {
        // The function's own lines; derivation lines are shifted back to
        // file-relative numbers.
        const offset = m.start_line - 1;
        const body = codeLines.slice(offset, m.end_line).join('\n');
        const seedMap = new Map(seeds.map(s => [s.variable, s.line] as const));
        const seedByVar = new Map(seeds.map(s => [s.variable, s] as const));
        const local = new Map<string, number>();
        const shifted = new Map([...seedMap].map(([v, line]) => [v, line - offset] as const));
        for (const [v, line] of buildPythonTaintedVars(body, shifted)) local.set(v, line + offset);
        for (const [varName, originLine] of new Map([...seedMap, ...local])) {
          const key = `${m.start_line}:${varName}`;
          handlerAliasOrigin.set(key, originLine);
          const scopes = handlerAliasScopes.get(varName);
          if (scopes) scopes.push({ start: m.start_line, end: m.end_line });
          else handlerAliasScopes.set(varName, [{ start: m.start_line, end: m.end_line }]);
          if (!seedMap.has(varName) && !have.has(key)) {
            const anchor = resolvePythonDerivedAnchor(varName, local, seedByVar, codeLines, new Set()) ?? seeds[0];
            sourcesWithVar.push({ ...anchor, variable: varName, in_method: m.name, literal_kill_line: originLine });
            have.add(key);
          }
        }
        // Coverage is read for the seeds too (`leaf_r = basename(request…)`
        // is a source and sanitised), so a copy of one inherits it.
        const covered = pythonAliasCoverage(new Map([...seedMap, ...local]), sanitizers ?? [], codeLines, m.start_line, m.end_line);
        for (const [varName, set] of covered) handlerAliasSanitizedFor.set(`${m.start_line}:${varName}`, set);
      }
    }
  }

  // JS/TS body-parse chains (#1149 IL-22): virtual sources for variables
  // derived from `JSON.parse(req.body)` without widening to all jsTaintedVars.
  if (
    (language === 'javascript' || language === 'typescript') &&
    typeof code === 'string'
  ) {
    const httpTypes = new Set([
      'http_body',
      'http_query',
      'http_param',
      'http_header',
      'http_cookie',
    ]);
    const httpAnchor = sourcesWithVar.find((s) => httpTypes.has(s.type));
    if (httpAnchor) {
      const lines = code.split('\n');
      const chainVars = new Set<string>();
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        if (/\bJSON\.parse\b/.test(line) && /\b(?:req|request)\.body\b/.test(line)) {
          const bind = line.match(/(?:const|let|var)\s+(\w+)\s*=/);
          if (bind?.[1]) chainVars.add(bind[1]);
        }
      }
      let expanded = true;
      while (expanded) {
        expanded = false;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!;
          for (const seed of chainVars) {
            const prop = line.match(
              new RegExp(`(?:const|let|var)\\s+(\\w+)\\s*=\\s*${seed}\\.`),
            );
            const alias = line.match(
              new RegExp(`(?:const|let|var)\\s+(\\w+)\\s*=\\s*\\b${seed}\\b`),
            );
            const lhs = prop?.[1] ?? alias?.[1];
            if (lhs && !chainVars.has(lhs)) {
              chainVars.add(lhs);
              expanded = true;
            }
          }
        }
      }
      if (chainVars.size > 0) {
        const derivedLines = buildJavaScriptTaintedVars(code, language);
        const existingVars = new Set(sourcesWithVar.map((s) => s.variable));
        for (const varName of chainVars) {
          if (!varName || existingVars.has(varName)) continue;
          const originLine = derivedLines.get(varName);
          if (originLine === undefined) continue;
          sourcesWithVar.push({
            ...httpAnchor,
            variable: varName,
            line: originLine,
          });
          existingVars.add(varName);
        }
      }
    }
  }

  // Rust alias expansion (#71): mirror the Python branch above so that
  // multi-level extractor chains like
  //   let form = f.into_inner();
  //   let path = form.path;
  //   fs::write(path, ...);
  // produce a flow back to the original `web::Form<T>` parameter source.
  // `buildRustTaintedVars` does a fixpoint over let-bindings + assignments
  // seeded with the real source variables.
  if (language === 'rust' && typeof code === 'string' && sourcesWithVar.length > 0) {
    const seedVars = new Set(sourcesWithVar.map(s => s.variable));
    const derived = buildRustTaintedVars(code, seedVars);
    if (derived.size > 0) {
      let anchor: typeof sourcesWithVar[0] = sourcesWithVar[0];
      for (const s of sourcesWithVar) {
        if (s.line < anchor.line) anchor = s;
      }
      const existingVars = new Set(sourcesWithVar.map(s => s.variable));
      for (const [varName] of derived) {
        if (!varName || existingVars.has(varName)) continue;
        sourcesWithVar.push({
          ...anchor,
          variable: varName,
        });
        existingVars.add(varName);
      }

      // cognium-dev #249 (rust-synthetic FP #1 — xss_safe_escaped):
      // record per-alias sanitizer coverage for the Rust derivation path,
      // mirroring the Python pattern above (lines 1043-1130).
      //
      // `buildRustTaintedVars` walks `let LHS = RHS` and `LHS = RHS` and
      // marks LHS tainted whenever RHS references a known-tainted var —
      // blind to sanitizers. Shape:
      //   let name = req.query_string();          // source
      //   let escaped = encode_text(name);        // sanitizer wrap → `escaped`
      //   let html = format!("<h1>{}</h1>", escaped);
      //   HttpResponse::Ok().body(html);          // sink
      // Without recording sanitizer coverage on `escaped`, the flow
      // emitter (variable-scan path, lines ~1268) sees `html` in the sink
      // and reports an unsanitized flow.
      //
      // Extract the sanitizer method-name token and substring-match `<name>(`
      // in the RHS of the derived line — same evidence check as Python.
      if (sanitizers && sanitizers.length > 0) {
        const sanitizersByLine = new Map<number, typeof sanitizers>();
        for (const s of sanitizers) {
          const arr = sanitizersByLine.get(s.line) ?? [];
          arr.push(s);
          sanitizersByLine.set(s.line, arr);
        }
        const codeLines = code.split('\n');
        for (const [varName, originLine] of derived) {
          const lineSans = sanitizersByLine.get(originLine);
          if (!lineSans || lineSans.length === 0) continue;
          const lineText = codeLines[originLine - 1] ?? '';
          // Rust let-binding OR bare assignment RHS.
          const rhsMatch = lineText.match(
            /^\s*(?:let\s+(?:mut\s+)?)?[A-Za-z_]\w*(?:\s*:\s*[^=]+)?\s*=\s*(.+?)(?:;\s*)?$/
          );
          if (!rhsMatch) continue;
          const rhs = rhsMatch[1];
          for (const san of lineSans) {
            const sanMatch = san.method.match(/(\w+)\(\)$/);
            if (!sanMatch) continue;
            const sanName = sanMatch[1];
            if (!rhs.includes(`${sanName}(`)) continue;
            let set = aliasSanitizedFor.get(varName);
            if (!set) { set = new Set<string>(); aliasSanitizedFor.set(varName, set); }
            for (const t of san.sanitizes) set.add(t);
          }
        }
      }

      // Transitive alias-chain propagation for Rust `let x = y;` and
      // `x = y;` copies. Once `escaped` has xss coverage, a downstream
      //   let html = format!(..., escaped);
      // does NOT match this rule (RHS is not a bare identifier), so the
      // sanitizer credit is instead conferred through the RHS-references
      // check at flow emission time. We only propagate through pure
      // identifier copies here to keep the rule sound (LATEST-origin gate
      // per Python precedent).
      const aliasChains: Array<{ lhs: string; upstream: string; line: number }> = [];
      {
        const codeLines2 = code.split('\n');
        for (let i = 0; i < codeLines2.length; i++) {
          const ln = codeLines2[i];
          if (ln.trimStart().startsWith('//')) continue;
          const m = ln.match(
            /^\s*(?:let\s+(?:mut\s+)?)?([\p{L}\p{N}_]+)\s*(?::\s*[^=]+)?\s*=\s*([\p{L}\p{N}_]+)\s*;?\s*$/u
          );
          if (!m) continue;
          const lineNum = i + 1;
          const lhs = m[1];
          if (derived.get(lhs) !== lineNum) continue;
          aliasChains.push({ lhs, upstream: m[2], line: lineNum });
        }
      }
      if (aliasChains.length > 0) {
        let changed = true;
        let guard = 0;
        while (changed && guard < aliasChains.length + 2) {
          changed = false;
          guard++;
          for (const { lhs, upstream } of aliasChains) {
            const upCov = aliasSanitizedFor.get(upstream);
            if (!upCov || upCov.size === 0) continue;
            let downCov = aliasSanitizedFor.get(lhs);
            if (!downCov) { downCov = new Set<string>(); aliasSanitizedFor.set(lhs, downCov); }
            for (const t of upCov) {
              if (!downCov.has(t)) { downCov.add(t); changed = true; }
            }
          }
        }
      }

      // cognium-dev #249: RHS-references extension. `format!(..., escaped)`
      // and other compound RHSes that reference a covered alias should
      // inherit the coverage on the LHS. Without this, only pure identifier
      // copies propagate coverage — the common
      //   let escaped = encode_text(name);
      //   let html = format!("<h1>{}</h1>", escaped);
      // shape leaves `html` uncovered and re-emits the FP.
      //
      // Soundness: only credit coverage when the RHS references AT LEAST ONE
      // covered alias AND references no other tainted-but-uncovered var.
      // If the RHS mixes covered + raw tainted operands (e.g.
      //   let x = format!("{} {}", raw, escaped);
      // where `raw` is tainted-but-uncovered), we must NOT credit `x` —
      // the raw operand is still a live flow.
      {
        const codeLines3 = code.split('\n');
        let changed = true;
        let guard = 0;
        const derivedList = [...derived.entries()];
        const taintedVars = new Set<string>([
          ...seedVars,
          ...derivedList.map(([v]) => v),
        ]);
        while (changed && guard < derivedList.length + 2) {
          changed = false;
          guard++;
          for (const [varName, originLine] of derivedList) {
            const lineText = codeLines3[originLine - 1] ?? '';
            if (lineText.trimStart().startsWith('//')) continue;
            const rhsMatch = lineText.match(
              /^\s*(?:let\s+(?:mut\s+)?)?[A-Za-z_]\w*(?:\s*:\s*[^=]+)?\s*=\s*(.+?)(?:;\s*)?$/
            );
            if (!rhsMatch) continue;
            const rhs = rhsMatch[1];
            // Collect covered types from every referenced tainted var.
            // A referenced var contributes its coverage; a referenced
            // tainted var with NO coverage blocks credit (raw operand).
            let anyReferenced = false;
            let intersection: Set<string> | null = null;
            let blocked = false;
            for (const other of taintedVars) {
              if (other === varName) continue;
              const re = new RegExp(`\\b${other.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
              if (!re.test(rhs)) continue;
              anyReferenced = true;
              const cov = aliasSanitizedFor.get(other);
              if (!cov || cov.size === 0) { blocked = true; break; }
              if (intersection === null) {
                intersection = new Set(cov);
              } else {
                for (const t of [...intersection]) {
                  if (!cov.has(t)) intersection.delete(t);
                }
              }
            }
            if (blocked || !anyReferenced || !intersection || intersection.size === 0) continue;
            let downCov = aliasSanitizedFor.get(varName);
            if (!downCov) { downCov = new Set<string>(); aliasSanitizedFor.set(varName, downCov); }
            for (const t of intersection) {
              if (!downCov.has(t)) { downCov.add(t); changed = true; }
            }
          }
        }
      }
    }
  }

  // Java alias expansion (cognium-dev #220): mirror the Rust branch so
  // that the array-form `Runtime.exec(String[])` shape
  //   String cmd = "echo " + arg;
  //   Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", cmd});
  // produces a flow back to `arg`. Without this, the variable-scan below
  // never sees `cmd` (only `arg` is in the source's variable field) and
  // the array literal defeats the sink-arg colocation heuristic. Seeds
  // with real source variables (HTTP source `arg` or the now-populated
  // interprocedural_param parameter name) and iterates to a fixpoint.
  if (language === 'csharp' && typeof code === 'string' && sourcesWithVar.length > 0 && csFnRanges.length > 0) {
    // cognium-dev#548: derive aliases per method. A name tainted in one method
    // says nothing about the same name in another; taint reaches another
    // method only through a field or a return value.
    const csMethods = (types ?? []).flatMap(t => t.methods);
    const seeds = sourcesWithVar.map(sv => ({ variable: sv.variable, line: sv.line }));
    const methodStartOf = (line: number): number => csFnStart(line);
    const aliases = csharpMethodScopedAliases(code, seeds, csMethods, csFieldNames);
    const fileAnchor = sourcesWithVar.reduce((a, sv) => (sv.line < a.line ? sv : a), sourcesWithVar[0]);
    const have = new Set(sourcesWithVar.map(sv => `${sv.variable}@${methodStartOf(sv.line)}`));
    const seedVars = new Set(sourcesWithVar.map(s => s.variable));
    const derivedForAnchor = buildJavaTaintedVars(code, seedVars);
    const codeLinesForAnchor = code.split('\n');
    for (const alias of aliases) {
      const fn = methodStartOf(alias.line);
      const isField = csFieldNames.has(alias.variable);
      const key = `${alias.variable}@${isField ? 'field' : fn}`;
      if (have.has(key)) continue;
      have.add(key);
      // A same-method derivation reports the source it derives from. A carried
      // one starts where the value enters this method (the field read or the
      // call), which also keeps it ahead of a sink in a method declared
      // earlier in the file than the method holding the source.
      const inMethod = sourcesWithVar.filter(sv => methodStartOf(sv.line) === fn && sv.line <= alias.line);
      let from = !alias.carried && inMethod.length > 0
        ? inMethod.reduce((a, sv) => (sv.line < a.line ? sv : a), inMethod[0])
        : fileAnchor;
      // cognium-dev#515: same RHS anchor as Java — do not credit an earlier decoy read.
      if (!alias.carried && derivedForAnchor.size > 0) {
        const methodRealSourceByVar = new Map<string, typeof sourcesWithVar[0]>();
        for (const s of sourcesWithVar) {
          if (methodStartOf(s.line) !== fn) continue;
          const prev = methodRealSourceByVar.get(s.variable);
          if (!prev || s.line < prev.line) methodRealSourceByVar.set(s.variable, s);
        }
        const referenced = resolveJavaDerivedAnchor(
          alias.variable, derivedForAnchor, methodRealSourceByVar, codeLinesForAnchor, new Set(),
        );
        if (referenced) from = referenced;
      }
      const aliasEntry: typeof sourcesWithVar[0] = {
        ...from,
        variable: alias.variable,
        ...(alias.carried || inMethod.length === 0 ? { line: alias.line } : {}),
      };
      // cognium-dev#327: field aliases must not keep the writing method's
      // `in_method` tag — readers in other methods need to see the taint.
      if (isField) {
        delete aliasEntry.in_method;
      }
      sourcesWithVar.push(aliasEntry);
    }
  } else if ((language === 'java' || language === 'csharp') && typeof code === 'string' && sourcesWithVar.length > 0) {
    if (language === 'java') {
      for (const alias of javaFieldCarriedLocals(code, types ?? [], tainted)) {
        if (sourcesWithVar.some(s => s.variable === alias.variable && s.in_method === alias.method)) continue;
        // Credit only the source written to the field; no write found, no flow.
        const from = javaFieldWriterSource(code, types ?? [], alias.field, sourcesWithVar, tainted);
        if (!from) continue;
        sourcesWithVar.push({
          ...from,
          variable: alias.variable,
          line: alias.line,
          in_method: alias.method,
          literal_kill_line: alias.line,
        });
      }
    }
    const seedVars = new Set(sourcesWithVar.map(s => s.variable));
    const derived = buildJavaTaintedVars(code, seedVars);
    if (derived.size > 0) {
      let anchor: typeof sourcesWithVar[0] = sourcesWithVar[0];
      for (const s of sourcesWithVar) {
        if (s.line < anchor.line) anchor = s;
      }
      // cognium-dev #316 (from cognium-ai#326): `buildJavaTaintedVars` is
      // file-global and name-based, and every derived alias used to be
      // pushed as a copy of the globally earliest source — inheriting that
      // source's `in_method`. A `cmd` tainted by an assignment in method
      // Bad therefore matched `cmd.ExecuteReader()` in an unrelated,
      // earlier method Safe (same `in_method` as the anchor, so the #101
      // cross-method guard let it through). Anchor each alias to the
      // earliest source inside the method that encloses the derived
      // assignment instead, and stamp that method as `in_method`, so the
      // alias can only reach sinks in its own method.
      const methodAt = (line: number): string | null => {
        for (const t of types ?? []) {
          for (const m of t.methods) {
            if (line >= m.start_line && line <= m.end_line) return m.name;
          }
        }
        return null;
      };
      const typeAt = (line: number) => {
        for (const t of types ?? []) {
          if (line >= t.start_line && line <= t.end_line) return t;
        }
        return undefined;
      };
      const isDeclaredField = (line: number, name: string): boolean => {
        const t = typeAt(line);
        return t?.fields?.some(f => f.name === name) ?? false;
      };
      const existingVars = new Set(sourcesWithVar.map(s => s.variable));
      const codeLines = code.split('\n');
      const realSourceByVar = new Map<string, typeof sourcesWithVar[0]>();
      for (const s of sourcesWithVar) {
        const prev = realSourceByVar.get(s.variable);
        if (!prev || s.line < prev.line) realSourceByVar.set(s.variable, s);
      }
      for (const [varName, derivedLine] of derived) {
        if (!varName) continue;
        const owner = methodAt(derivedLine);
        const fieldAlias = isDeclaredField(derivedLine, varName);
        if (existingVars.has(varName)) {
          if (!fieldAlias) continue;
          // cognium-dev#626: a bean setter's `interprocedural_param` stub must not
          // block the declared-field alias derived from a tainted `setFoo(...)` /
          // `this.foo =` write — otherwise sinks in other methods never see `foo`.
          const stubIdx = sourcesWithVar.findIndex(
            s => s.variable === varName && s.type === 'interprocedural_param',
          );
          if (stubIdx < 0) continue;
          sourcesWithVar.splice(stubIdx, 1);
          existingVars.delete(varName);
        }
        let scopedAnchor = anchor;
        if (owner) {
          let best: typeof anchor | undefined;
          const methodRealSourceByVar = new Map<string, typeof anchor>();
          for (const s of sourcesWithVar) {
            const sOwner = s.in_method ?? methodAt(s.line);
            if (sOwner !== owner) continue;
            const prev = methodRealSourceByVar.get(s.variable);
            if (!prev || s.line < prev.line) methodRealSourceByVar.set(s.variable, s);
            if (!best || s.line < best.line) best = s;
          }
          const referenced = resolveJavaDerivedAnchor(
            varName, derived, methodRealSourceByVar, codeLines, new Set(),
          );
          if (referenced) scopedAnchor = referenced;
          else if (best) scopedAnchor = best;
        }
        // Keep scopedAnchor.line for in_method / preceding-source matching
        // (#614). Pass derivedLine only for literal-kill (#753), so a safe
        // sibling method's earlier sink cannot pick up this alias by line.
        // cognium-dev#327: a declared field written from a method parameter
        // must not inherit the writing method as `in_method` — same exemption
        // as request sources on fields (4.12.0), so readers in other methods
        // can see the taint.
        if (fieldAlias) {
          const { in_method: _drop, ...rest } = scopedAnchor;
          sourcesWithVar.push({
            ...rest,
            variable: varName,
            literal_kill_line: derivedLine,
          });
        } else {
          // cognium-dev #914 S6 — a derived local assigned before an unrelated
          // env_input (e.g. `bar = helper(param)` then `osName = getProperty`)
          // must not inherit osName's env_input tag for expression-scan pairing
          // (OWASP BenchmarkTest01791: `cmd + bar` at exec mis-attributed to
          // System.getProperty on a later line).
          const unrelatedEnvAnchor =
            scopedAnchor.type === 'env_input' &&
            scopedAnchor.variable !== varName &&
            derivedLine < scopedAnchor.line;
          if (!unrelatedEnvAnchor) {
            sourcesWithVar.push({
              ...scopedAnchor,
              variable: varName,
              literal_kill_line: derivedLine,
              ...(owner ? { in_method: owner } : {}),
            });
          }
        }
        existingVars.add(varName);
      }
    }
  }

  // cognium-dev#271: object-carried taint for ADO.NET commands. When
  // `X.CommandText = <expr referencing a tainted var>`, the SqlCommand instance
  // X carries the taint; a later `X.Execute*()` (its receiver surfaced as arg[0]
  // by extractCSharpCalls, and Execute* registered as a sink) is the injection
  // point. The canonical Juliet C# shape sets CommandText then executes on a
  // later statement, so the taint must ride the command object. Seed X as a
  // tainted var (at the CommandText line) so the arg-scan links the Execute sink.
  if (language === 'csharp' && typeof code === 'string' && sourcesWithVar.length > 0) {
    const lines = code.split('\n');
    // cognium-dev#594: `X.StartInfo.FileName = <tainted>` is the same shape for a
    // `System.Diagnostics.Process`: the executable path rides the process object
    // and the zero-argument `X.Start()` is the injection point. Only the
    // `FileName` write seeds it, and an `Arguments` write when the program is a
    // shell (`ArgumentList` is a separate follow-up), so a constant `FileName`
    // beside an unrelated tainted parameter stays clean.
    // A write only: `+=` or a single `=` that is not part of `==`, `!=`, `<=`, `>=`
    // (`if (p.StartInfo.FileName == tool)` is a comparison, not an assignment).
    // `StartInfo.Arguments` seeds too, but only behind a shell (or a non-constant
    // program), see `argumentsReachShell` below.
    const constCommandTextLines = new Set(
      calls
        .filter(c => c.method_name === 'CommandText' && c.receiver && c.arguments[0]?.literal != null)
        .map(c => `${c.receiver}@${c.location.line}`),
    );
    const ctRe = /(\w+)\s*\.\s*(?:CommandText|StartInfo\s*\.\s*(?:FileName|(Arguments)))\s*(?:\+=|(?<![=!<>])=(?!=))\s*(.+)/;
    // cognium-dev#594: the same two writes on a local `ProcessStartInfo psi`
    // (`psi.FileName = …`, `psi.Arguments = …`), read back by `Process.Start(psi)`.
    // Gated on the receiver being declared as a `ProcessStartInfo`, so a `FileName`
    // or `Arguments` property of any other type seeds nothing.
    const psiVars = new Set<string>();
    for (const line of lines) {
      for (const pm of line.matchAll(/\bProcessStartInfo\s+([\p{L}_][\p{L}\p{N}_]*)/gu)) psiVars.add(pm[1]);
      for (const pm of line.matchAll(/\b([\p{L}_][\p{L}\p{N}_]*)\s*=\s*new\s+ProcessStartInfo\b/gu)) psiVars.add(pm[1]);
    }
    const psiRe = /(?<![\w.])(\w+)\s*\.\s*(?:FileName|(Arguments))\s*(?:\+=|(?<![=!<>])=(?!=))\s*(.+)/;
    const psiOverwrittenByLiteral = (obj: string, prop: string, at: number): boolean => {
      const fn = csFnStart(at + 1);
      const re = new RegExp(`(?<![\\w.])${obj}\\s*\\.\\s*${prop}\\s*=(?!=)\\s*@?"[^"]*"\\s*;\\s*(?://.*)?$`);
      for (let j = at + 1; j < lines.length; j++) {
        if (csFnStart(j + 1) !== fn) break;
        if (re.test(lines[j])) return true;
      }
      return false;
    };
    const fileNameRe = (obj: string): RegExp =>
      new RegExp(`\\b${obj}\\s*\\.\\s*(?:StartInfo\\s*\\.\\s*)?FileName\\s*=(?!=)\\s*(.+)`);
    const shellProgramRe = /^(?:cmd|powershell|pwsh|sh|bash|zsh|dash|ksh|csh|tcsh|fish)(?:\.exe)?$/i;
    // cognium-dev#594: with a constant, non-shell program the argument string is
    // argv (the #272 / #328 safe shape), so a tainted `Arguments` does not by itself
    // reach a shell. A constant shell program, or a program that is not a constant,
    // lets the argument text choose what runs. No `FileName` write in the method
    // (for example a `ProcessStartInfo` built elsewhere) seeds nothing.
    const argumentsReachShell = (obj: string, line: number): boolean => {
      const re = fileNameRe(obj);
      const fnStart = csFnStart(line);
      for (let j = 0; j < lines.length; j++) {
        if (csFnStart(j + 1) !== fnStart) continue;
        const fm = re.exec(lines[j]);
        if (!fm) continue;
        const lit = /^\s*@?"([^"]*)"\s*;?\s*(?:\/\/.*)?$/.exec(fm[1]);
        if (!lit) return true;
        const base = lit[1].split(/[\\/]/).pop() ?? '';
        return shellProgramRe.test(base);
      }
      return false;
    };
    // cognium-dev#594: `X.StartInfo.ArgumentList.Add(<tainted>)` (or `psi.ArgumentList.Add(…)`
    // on a local `ProcessStartInfo`) is argv, so it only reaches a command when the
    // program is a shell that is told to run a command string. Seed only when the
    // method writes `FileName` exactly once, to a constant shell program, and an
    // `ArgumentList.Add` of a command flag (`-c`, `/c`, …) is in the same method.
    // A non-constant or non-shell program, a second `FileName` write, an
    // `ArgumentList.Clear()`, or an `Add(` that wraps over several lines seeds nothing.
    const argListRe = /(?<![\w.])(\w+)\s*\.\s*(StartInfo\s*\.\s*)?ArgumentList\s*\.\s*Add\s*\(\s*(.+?)\s*\)\s*;?\s*(?:\/\/.*)?$/;
    const shellFlagRe = /^(?:[-/](?:c|k|command|encodedcommand|ec))$/i;
    // cognium-dev#750: the program may also be written by the `ProcessStartInfo`
    // constructor's single argument or by a `FileName = …` entry of its object
    // initializer, on the statement that creates `obj` (`var psi = new
    // ProcessStartInfo("/bin/sh");`, `new ProcessStartInfo { FileName = "/bin/sh",
    // … }`, possibly wrapped over several lines). Each counts as one `FileName`
    // write, so the exactly-one-write rule still holds, and they apply only when the
    // method has no explicit `obj.FileName = …` write. Any shape that is not
    // plainly one constant program (two constructor arguments, an `Arguments`
    // entry, a non-literal value) counts as a non-constant write.
    const splitTopLevel = (text: string): string[] => {
      const parts: string[] = [];
      let depth = 0;
      let quote = '';
      let cur = '';
      for (let k = 0; k < text.length; k++) {
        const ch = text[k];
        if (quote) {
          cur += ch;
          if (ch === '\\' && quote === '"' ) { cur += text[++k] ?? ''; continue; }
          if (ch === quote) quote = '';
          continue;
        }
        if (ch === '"') { quote = ch; cur += ch; continue; }
        if (ch === '(' || ch === '{' || ch === '[') depth++;
        if (ch === ')' || ch === '}' || ch === ']') depth--;
        if (ch === ',' && depth === 0) { parts.push(cur.trim()); cur = ''; continue; }
        cur += ch;
      }
      if (cur.trim()) parts.push(cur.trim());
      return parts;
    };
    const constLiteral = (expr: string): string | null => {
      const m = /^@?"([^"]*)"$/.exec(expr.trim());
      return m ? (m[1].split(/[\\/]/).pop() ?? '') : null;
    };
    // Returns null when line j does not create `obj` or the creation writes no program.
    const startInfoCreation = (obj: string, j: number): { program: string | null } | null => {
      const head = new RegExp(`(?<![\\w.])${obj}(?:\\s*\\.\\s*StartInfo)?\\s*=(?!=)\\s*new\\s+ProcessStartInfo\\b`).exec(lines[j]);
      if (!head) return null;
      let text = '';
      for (let k = j; k < lines.length && k < j + 40; k++) {
        text += (k === j ? lines[k].slice(head.index) : ' ' + lines[k]).replace(/\/\/.*$/, '');
        if (text.includes(';')) break;
      }
      const m = /new\s+ProcessStartInfo\s*(?:\(([^()]*)\))?\s*(?:\{([\s\S]*)\})?\s*;/.exec(text);
      if (!m) return { program: null };
      let program: string | null | undefined;
      const ctorArgs = splitTopLevel(m[1] ?? '');
      if (ctorArgs.length > 1) return { program: null };
      if (ctorArgs.length === 1) program = constLiteral(ctorArgs[0]);
      for (const member of splitTopLevel(m[2] ?? '')) {
        const em = /^(\w+)\s*=(?!=)\s*([\s\S]*)$/.exec(member);
        if (!em) return { program: null };
        if (em[1] === 'FileName') {
          if (program !== undefined) return { program: null };
          program = constLiteral(em[2]);
        } else if (em[1] === 'Arguments' || em[1] === 'ArgumentList') {
          return { program: null };
        }
      }
      return program === undefined ? null : { program };
    };
    const constStringFieldProgram = (fieldName: string): string | null => {
      const declRe = new RegExp(
        `\\b(?:\\w+\\s+)*const\\s+string\\s+${fieldName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*=\\s*@?"([^"]*)"\\s*;`,
      );
      let hits = 0;
      let base: string | null = null;
      for (const srcLine of lines) {
        const dm = declRe.exec(srcLine);
        if (!dm) continue;
        hits++;
        base = dm[1].split(/[\\/]/).pop() ?? '';
      }
      return hits === 1 ? base : null;
    };
    const argListReachesShell = (obj: string, line: number): boolean => {
      const fnStart = csFnStart(line);
      const nameRe = fileNameRe(obj);
      const clearRe = new RegExp(`(?<![\\w.])${obj}\\s*\\.\\s*(?:StartInfo\\s*\\.\\s*)?ArgumentList\\s*\\.\\s*(?:Clear|Remove\\w*|Insert\\w*)\\s*\\(`);
      const addRe = new RegExp(`(?<![\\w.])${obj}\\s*\\.\\s*(?:StartInfo\\s*\\.\\s*)?ArgumentList\\s*\\.\\s*Add\\s*\\(\\s*@?"([^"]*)"\\s*\\)`);
      let program: string | null = null;
      let writes = 0;
      let creations = 0;
      let createdProgram: string | null = null;
      let flag = false;
      for (let j = 0; j < lines.length; j++) {
        if (csFnStart(j + 1) !== fnStart) continue;
        if (clearRe.test(lines[j])) return false;
        const fm = nameRe.exec(lines[j]);
        if (fm) {
          writes++;
          const lit = /^\s*@?"([^"]*)"\s*;?\s*(?:\/\/.*)?$/.exec(fm[1]);
          if (lit) {
            program = lit[1].split(/[\\/]/).pop() ?? '';
          } else {
            const id = /^\s*(\w+)\s*;?\s*(?:\/\/.*)?$/.exec(fm[1]);
            program = id ? constStringFieldProgram(id[1]) : null;
          }
        }
        const created = startInfoCreation(obj, j);
        if (created) {
          creations++;
          createdProgram = created.program;
        }
        const am = addRe.exec(lines[j]);
        if (am && shellFlagRe.test(am[1])) flag = true;
      }
      // An explicit `obj.FileName = …` decides the program, as before. Only when the
      // method has none does the creating statement's constant program count, and
      // then it must be the only creation (a second `new ProcessStartInfo(…)` for
      // the same variable could replace it).
      if (writes === 0 && creations > 0) {
        writes = creations;
        program = createdProgram;
      }
      return writes === 1 && program !== null && shellProgramRe.test(program) && flag;
    };

    // cognium-dev#1677: the object seed takes the earliest source. A C# action
    // parameter is two sources on the same line, the `http_*` binding and the
    // generic `interprocedural_param` seed, and the tie went to whichever came
    // first, so `psi.ArgumentList.Add(file)` carried the weaker type and the
    // finding came out high where the constructor form is critical. On a tie
    // the request source wins; the parameter seed is used only when it is alone.
    const earliestSeed = <T extends { line: number; type: string }>(cands: T[]): T =>
      cands.reduce((a, sv) => {
        if (sv.line !== a.line) return sv.line < a.line ? sv : a;
        return a.type === 'interprocedural_param' && sv.type !== 'interprocedural_param' ? sv : a;
      }, cands[0]);

    // cognium-dev#548: seed per method, from sources in that method. The seed
    // used to be made once per file and matched by name, so `cmd.CommandText =
    // … + data` in `Bad()` tainted `cmd.ExecuteScalar()` in `GoodG2B()`, whose
    // own `data` is a constant: all 27 Juliet CWE-89 false positives. Once per
    // file also meant a second vulnerable method reusing the name got no seed.
    const seeded = new Set<string>();
    let added = true;
    let guard = 0;
    while (added && guard < lines.length + 2) {
      added = false;
      guard++;
      for (let i = 0; i < lines.length; i++) {
        const am = argListRe.exec(lines[i]);
        if (am) {
          const [, aobj, viaStartInfo, aargs] = am;
          const akey = `${aobj}@${csFnStart(i + 1)}`;
          if ((viaStartInfo || psiVars.has(aobj)) && !seeded.has(akey) && argListReachesShell(aobj, i + 1)) {
            // A value set to a literal after the source and before this `Add` no longer
            // carries it (`cmd = name; cmd = "uptime"; …Add(cmd)`).
            const literalSince = (v: string, from: number): boolean => {
              const re = new RegExp(`(?<![\\w.])${v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*=(?!=)\\s*@?"[^"]*"\\s*;`);
              const fn = csFnStart(i + 1);
              for (let j = from; j < i; j++) if (csFnStart(j + 1) === fn && re.test(lines[j])) return true;
              return false;
            };
            const reachableA = sourcesWithVar.filter(
              sv => sv.line <= i + 1 && !csDifferentMethod(sv.variable, sv.line, i + 1) && !literalSince(sv.variable, sv.line),
            );
            const maskedArg = aargs.replace(/\b(?:int|uint|long|ulong|short|ushort|byte|double|float|decimal|bool|Int16|Int32|Int64|Double|Decimal|Boolean|Guid)\s*\.\s*(?:Try)?Parse\s*\((?:[^()]|\([^()]*\))*\)|\bConvert\s*\.\s*To(?:Int16|Int32|Int64|Double|Decimal|Boolean|Byte)\s*\((?:[^()]|\([^()]*\))*\)/g, '0');
            if (reachableA.length > 0 && argsReferenceTaintedVar(maskedArg, reachableA)) {
              const fromA = earliestSeed(reachableA);
              // cognium-dev#1705: keep the request binding line on object seeds so
              // argument-scan flows inherit http_* confidence like direct-param paths.
              const seedLine = fromA.type.startsWith('http_') ? fromA.line : i + 1;
              sourcesWithVar.push({ ...fromA, variable: aobj, line: seedLine });
              seeded.add(akey);
              added = true;
            }
          }
          continue;
        }
        let m = ctRe.exec(lines[i]);
        let viaLocal = false;
        if (!m) {
          const pm = psiRe.exec(lines[i]);
          if (pm && psiVars.has(pm[1])) { m = pm; viaLocal = true; }
        }
        if (!m) continue;
        const [, obj, isArguments, rhs] = m;
        // #1718: a CommandText the extractor proved constant (a literal, or an
        // interpolation of constants / generated `@p{i}` placeholders) carries
        // no value, whatever names its text or holes mention.
        if (
          !viaLocal &&
          /\.\s*CommandText\s*(?:\+=|=)/.test(lines[i]) &&
          constCommandTextLines.has(`${obj}@${i + 1}`)
        ) continue;
        // A later plain-literal write of the same property in this method replaces
        // the tainted value before `Process.Start(psi)` reads it: do not credit it.
        if (viaLocal && psiOverwrittenByLiteral(obj, isArguments ? 'Arguments' : 'FileName', i)) continue;
        const key = `${obj}@${csFnStart(i + 1)}`;
        if (seeded.has(key)) continue;
        if (isArguments && !argumentsReachShell(obj, i + 1)) continue;
        const reachable = sourcesWithVar.filter(
          sv => sv.line <= i + 1 && !csDifferentMethod(sv.variable, sv.line, i + 1),
        );
        // A value converted to a number / Guid / bool cannot carry a command; the
        // local-`psi` form masks such conversions so a raw operand beside one still counts.
        const rhsForTaint = viaLocal
          ? rhs.replace(/\b(?:int|uint|long|ulong|short|ushort|byte|double|float|decimal|bool|Int16|Int32|Int64|Double|Decimal|Boolean|Guid)\s*\.\s*(?:Try)?Parse\s*\((?:[^()]|\([^()]*\))*\)|\bConvert\s*\.\s*To(?:Int16|Int32|Int64|Double|Decimal|Boolean|Byte)\s*\((?:[^()]|\([^()]*\))*\)/g, '0')
          : rhs;
        if (reachable.length === 0 || !argsReferenceTaintedVar(rhsForTaint, reachable)) continue;
        const from = earliestSeed(reachable);
        const seedLine = from.type.startsWith('http_') ? from.line : i + 1;
        sourcesWithVar.push({ ...from, variable: obj, line: seedLine });
        seeded.add(key);
        added = true;
      }
    }
  }

  // Keys (`variable@line`) of sources synthesised by the #530 builder seeding
  // below. These need a tighter match rule than a real source: see the gate in
  // the candidate loop.
  const builderSeeds = new Set<string>();

  // cognium-dev#530: builder-carried taint. `sb.Append(<tainted>)` leaves the
  // taint inside the StringBuilder, and `sb.ToString()` reads it back out — so
  // without this, a statement accumulated across several calls is invisible
  // while the same statement concatenated in one expression is caught. That is
  // not a corner case: a StringBuilder is the idiomatic way to build anything
  // multi-line in C#, and NIST Juliet's entire CWE-94 family uses it, which is
  // why that family scored 0.0% for want of propagation rather than a sink.
  //
  // Same shape as #271 above: taint enters an object, is read back later, so it
  // has to ride the object. Seeding the receiver as a tainted var at the append
  // line lets the existing argument scan link `sb.ToString()` to its sink.
  //
  // Receiver-gated to variables declared as a StringBuilder. `Insert` and
  // `Append` are far too common as names to match on a bare receiver — gating
  // on the declared type is what keeps this from tainting arbitrary objects.
  if (language === 'csharp' && typeof code === 'string' && sourcesWithVar.length > 0) {
    const lines = code.split('\n');

    // `StringBuilder sb` covers locals, fields and parameters; the second form
    // covers `var sb = new StringBuilder(...)`, where the type is on the right.
    const builders = new Set<string>();
    for (const line of lines) {
      for (const m of line.matchAll(/\bStringBuilder\s+([\p{L}_][\p{L}\p{N}_]*)/gu)) builders.add(m[1]);
      for (const m of line.matchAll(/\b([\p{L}_][\p{L}\p{N}_]*)\s*=\s*new\s+StringBuilder\b/gu)) builders.add(m[1]);
    }

    if (builders.size > 0) {
      // `Append`, `AppendLine`, `AppendFormat` and `Insert` all write through to
      // the builder's contents. `Replace` is deliberately absent: it can just as
      // easily be removing the tainted text as adding it, so crediting it either
      // way would be a guess.
      const appendRe =
        /([\p{L}_][\p{L}\p{N}_]*)\s*\.\s*(?:Append|AppendLine|AppendFormat|Insert)\s*\(([\s\S]*)/u;
      const anchor = sourcesWithVar.reduce((a, s) => (s.line < a.line ? s : a), sourcesWithVar[0]);
      const builderSeeded = new Set<string>();
      let added = true;
      let guard = 0;
      while (added && guard < lines.length + 2) {
        added = false;
        guard++;
        for (let i = 0; i < lines.length; i++) {
          const m = appendRe.exec(lines[i]);
          if (!m) continue;
          const [, obj, args] = m;
          // Keyed per method (#548): one seed per file skipped a second
          // method that appends tainted text to a builder of the same name.
          const seedKey = `${obj}@${csFnStart(i + 1)}`;
          if (!builders.has(obj) || builderSeeded.has(seedKey)) continue;
          // Same-method gate. `sourcesWithVar` is file-wide, so without this a
          // source named `data` in one method taints a builder appended to in
          // another method that happens to use the same local name — which is
          // precisely the Juliet `Bad` / `GoodG2B` pair, and measured as 186
          // false positives against 82 true ones before the gate.
          const appendFn = csFnStart(i + 1);
          const reachable = sourcesWithVar.filter(
            (sv) => appendFn === -1 || csFnStart(sv.line) === -1 || csFnStart(sv.line) === appendFn,
          );
          if (reachable.length > 0 && argsReferenceTaintedVar(args, reachable)) {
            sourcesWithVar.push({ ...anchor, variable: obj, line: i + 1 });
            builderSeeds.add(`${obj}@${i + 1}`);
            builderSeeded.add(seedKey);
            added = true;
          }
        }
      }
    }
  }

  // A single identifier token; such variables are matched via the fast token
  // index below, where membership is exactly equivalent to a word-boundary
  // regex — so they need no compiled regex at all.
  const SIMPLE_IDENT = /^[\p{L}\p{N}_]+$/u;

  // Pre-compile word-boundary regexes only for COMPLEX source variables
  // (attribute paths like `obj.attr`). Simple identifiers are handled by token
  // lookup, so compiling a regex for each would be wasted work on large files
  // with thousands of sources (cognium-ai#305).
  const reCache = new Map<string, RegExp>();
  for (const s of sourcesWithVar) {
    if (SIMPLE_IDENT.test(s.variable) || reCache.has(s.variable)) continue;
    const escaped = s.variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Unicode-aware word boundary so non-ASCII identifiers (e.g. `café`) match.
    reCache.set(s.variable, new RegExp(`(?<![\\p{L}\\p{N}_])${escaped}(?![\\p{L}\\p{N}_])`, 'u'));
  }

  // Group calls by line for O(1) sink-line lookup.
  const callsByLine = new Map<number, typeof calls>();
  for (const call of calls) {
    const existing = callsByLine.get(call.location.line) ?? [];
    existing.push(call);
    callsByLine.set(call.location.line, existing);
  }

  // Index sources by variable name, retaining original order via `ord`. The
  // sink-arg loop below looks up only the sources whose name actually appears
  // in the argument, instead of scanning every source per sink — the previous
  // O(sinks × sources) inner loop was the last quadratic on large files
  // (cognium-ai#305). Sorting the small candidate list by `ord` preserves the
  // original "first matching source wins" order exactly.
  type OrderedSource = { source: typeof sourcesWithVar[number]; ord: number; complex: boolean };
  const sourcesByVar = new Map<string, OrderedSource[]>();
  // Attribute-path source variables (e.g. `this.tmpl`, `self.url`) are matched
  // by the word-boundary regex as a whole but are NOT single identifier tokens,
  // so they cannot be found by token lookup. Keep them in a separate list that
  // is always considered (the regex gate in the loop body filters them), while
  // simple identifiers use the fast per-name index (cognium-ai#305, and the
  // #104/#105/#78 OOP object-flow cases that regressed without this split).
  const complexSources: OrderedSource[] = [];
  sourcesWithVar.forEach((source, ord) => {
    const complex = !SIMPLE_IDENT.test(source.variable);
    const entry = { source, ord, complex };
    if (!complex) {
      let list = sourcesByVar.get(source.variable);
      if (!list) { list = []; sourcesByVar.set(source.variable, list); }
      list.push(entry);
    } else {
      complexSources.push(entry);
    }
  });

  // O(1) dedup key set replaces an O(flows) `flows.some(...)` scan per
  // candidate — the scan was quadratic in flow count on large files
  // (cognium-ai#305). Key mirrors the original predicate exactly.
  const flowKeys = new Set<string>();

  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    const callsAtSink = callsDecidingSink(sink, callsByLine.get(sink.line) ?? [], language);

    for (const call of callsAtSink) {
      for (const arg of call.arguments) {
        // Respect dangerous-position filtering (e.g. execSync arg 0 only).
        if (sink.argPositions && sink.argPositions.length > 0 &&
            !sink.argPositions.includes(arg.position)) {
          continue;
        }
        const expr = (language === 'javascript' || language === 'typescript') && sink.type === 'ssrf' ? jsRequestAddressText(arg.expression ?? '') : arg.expression;
        if (!expr) continue;

        // Gather only the sources whose variable name occurs as an identifier
        // token in this sink argument (a cached word-boundary regex matches
        // `source.variable` iff the name is such a token). Sorting by original
        // order (`ord`) preserves the previous "first matching source wins"
        // semantics while avoiding the O(sources) scan per sink arg
        // (cognium-ai#305).
        // #353 — tokenise the expression with string-literal TEXT blanked out
        // (interpolations preserved). A name inside a literal is text, not a
        // use of the variable. Gated by language: see the helper's JSDoc —
        // Bash double quotes interpolate, so masking there loses real flows.
        // C# has its own literal grammar (verbatim, raw, `$`/`$$` holes), so it
        // gets its own masker (#1718).
        const scannable =
          language === 'csharp'
            ? maskCSharpStringLiteralsForTokenScan(expr)
            : language !== undefined && MASKABLE_STRING_LANGUAGES.has(language)
              ? maskStringLiteralsForTokenScan(expr)
              : expr;
        const exprIdentMatches = scannable.match(/[\p{L}\p{N}_]+/gu);
        // Complex (attribute-path) sources must be checked against every arg
        // via the regex gate; simple sources are looked up by identifier token.
        let candidates: OrderedSource[] | null =
          complexSources.length > 0 ? complexSources.slice() : null;
        if (exprIdentMatches) {
          for (const id of new Set(exprIdentMatches)) {
            const list = sourcesByVar.get(id);
            if (!list) continue;
            (candidates ??= []).push(...list);
          }
        }
        if (!candidates) continue;
        if (candidates.length > 1) candidates.sort((a, b) => a.ord - b.ord);

        for (const { source, complex } of candidates) {
          // Source must appear before the sink (no backward flows).
          if (source.line >= sink.line) continue;

          // cognium-dev #101 (Sprint 14 Phase B): when both the source and
          // the sink carry a method-scope tag, restrict variable-name
          // matching to within the same method. Without this guard, a
          // common identifier (e.g. `cmd`, `name`, `id`) used in two
          // unrelated methods would link source-A in method-1 to sink-B in
          // method-2 purely by name collision. The new
          // `TaintSource.in_method` field (taint-matcher.ts) plus
          // `call.in_method` make the gate cheap and precise.
          if (
            source.in_method &&
            call.in_method &&
            source.in_method !== call.in_method
          ) {
            continue;
          }

          // #472: the name gate above cannot separate two functions that share
          // a name (`(*A).ServeHTTP` vs `(*C).ServeHTTP`) and never runs for
          // sources with no method tag (`a := os.Args`, `name := f.Name`). In
          // Go, compare the enclosing function by line range instead. Outermost
          // containment keeps closures inside a handler in the same scope.
          if (goFnRanges.length > 0) {
            const srcFn = goFnStart(source.line);
            const sinkFn = goFnStart(sink.line);
            if (srcFn !== -1 && sinkFn !== -1 && srcFn !== sinkFn) continue;
          }

          // Python, the same: two functions' locals of one name are different
          // variables. A module-level source and a `self.` / `cls.` attribute
          // still reach every function by name.
          if (pyFnRanges.length > 0 && !/^(?:self|cls)\./.test(source.variable)) {
            const srcFn = pyFnStart(source.line);
            const sinkFn = pyFnStart(sink.line);
            if (srcFn !== -1 && sinkFn !== -1 && srcFn !== sinkFn) continue;
          }

          // cognium-dev#1660 — two functions that reuse a local name (`p`,
          // `cmd`) are not a flow. The #1223 request-proxy check was a
          // special case of this; a class field is the one binding that
          // legitimately crosses methods.
          if (
            jsFnRanges.length > 0 &&
            source.variable &&
            !complex
          ) {
            const srcFn = jsFnStart(source.line);
            const sinkFn = jsFnStart(sink.line);
            if (srcFn !== -1 && sinkFn !== -1 && srcFn !== sinkFn) {
              if (/^(?:this|self)\./.test(source.variable)) {
                // Field read: the value lives on the instance, not in one method.
              } else {
                const base = source.variable.replace(/^this\./, '').split('.')[0];
                if (!jsFieldNames.has(base) && !jsModuleVars.has(base)) continue;
              }
            }
          }

          // #1963: the same for functions without a name, such as two route handlers.
          if (!complex && jsOtherVariable?.(source.variable, source.line, sink.line)) continue;

          // cognium-dev#752: GraphQL resolver args are seeded by name only; scope
          // them to the resolver (or factory) they came from so a same-named
          // local in another recorded function does not inherit the seed.
          if (
            jsFnRanges.length > 0 &&
            typeof source.location === 'string' &&
            source.location.startsWith('GraphQL ')
          ) {
            const sinkFn = jsFnStart(sink.line);
            if (sinkFn !== -1) {
              const range = jsFnRanges.find(([start]) => start === sinkFn);
              if (range && (source.line < range[0] || source.line > range[1])) continue;
            }
          }

          // cognium-dev#530: a builder-seeded source must not escape its method.
          // The seed stands for "this StringBuilder now holds tainted text",
          // which is true only of the one object in the one method where the
          // append happened. The scan above matches by NAME across the whole
          // file, and Juliet reuses `sourceCode` in `Bad` and in every `Good*`
          // variant — so without this, a seed created correctly inside `Bad`
          // linked to the sink inside `GoodG2B1`, whose own `data` is a
          // hardcoded constant. Measured as 160 false positives.
          //
          // Scoped to seeded sources deliberately. Applying a line-range gate
          // to every C# source would very likely help too, but that changes
          // matching for all C# consumers and deserves its own measurement.
          if (csFnRanges.length > 0 && builderSeeds.has(`${source.variable}@${source.line}`)) {
            const srcFn = csFnStart(source.line);
            const sinkFn = csFnStart(sink.line);
            if (srcFn !== sinkFn) continue;
          }

          // cognium-dev#548: the same gate for every C# source. Two locals of
          // the same name in different methods are different variables; a
          // value that really crosses methods does so through a field
          // (exempt), a parameter or a return, never through a name match.
          if (csDifferentMethod(source.variable, source.line, sink.line)) continue;

          // Simple-identifier sources are already confirmed present by the
          // token index; only complex (attribute-path) sources need the
          // word-boundary regex to confirm they actually occur in the arg.
          if (complex) {
            const re = reCache.get(source.variable);
            if (!re || !re.test(expr)) continue;
          }

          // cognium-dev #138: source-semantics gate. Drop flows whose
          // source was tagged constant / SPI-loaded by
          // SourceSemanticsPass — a compile-time constant cannot carry
          // attacker-controlled data, and SPI-loaded values are
          // provider-controlled configuration (see the predicate's
          // JSDoc in findings.ts for the exact per-sink policy).
          if (!sourceSemanticsAllowed(source, sink.type)) continue;

          // Dedupe by (source_line, sink_line, sink.type) — a single source
          // can reach multiple distinct sinks at the same line (e.g. an
          // execute() call modeled as both `xss` and `sql_injection`).
          const dedupKey = `${source.line}:${sink.line}:${sink.type}`;
          if (flowKeys.has(dedupKey)) continue;

          // cognium-dev #65 pt2: suppress flows where the derived alias
          // was created by an assignment that wraps the tainted operand
          // in a sanitizer covering this sink type (e.g.
          // `cmd = "ping " + shlex.quote(host)` → command_injection).
          // Python: inside a function that derived this alias itself, its own
          // verdict decides (see the per-function alias block).
          const handlerKey = handlerAliasScopes.size > 0 ? handlerAliasKeyAt(sink.line, source.variable) : undefined;
          if (handlerKey !== undefined) {
            if (handlerAliasSanitizedFor.get(handlerKey)?.has(sink.type)) break;
          } else if (aliasSanitizedFor.get(source.variable)?.has(sink.type)) {
            break;
          }

          // #1773: the argument keeps none of this value's text for this sink
          // (`q.length`, `q.split(',').map(Number)`). Checked before the line scan below, which is
          // the slow part when many sources share the name.
          const dropped = jsCallbackMayStore(expr) ? undefined : jsOperandDropped?.(expr, source.variable, sink.line);
          if (isDroppedFor(dropped, sink.type) || toldAboutAtSink(toldAbout, source.variable, arg, call, callsAtSink, sink)) continue;

          // Sprint 9 #58.3 / #56: between the alias derivation (or source)
          // line and sink.line, if the tainted variable is reassigned to a
          // pure string literal (either naked `var = "lit"` or guarded by an
          // allowlist check such as `if (!ALLOWLIST.contains(var)) var = "lit"` /
          // `if var not in ALLOWLIST: var = "lit"`), the original taint
          // no longer reaches the sink — suppress the flow. Derived aliases
          // carry `literal_kill_line` so kill starts at the assignment that
          // created them (#753), while `source.line` stays on the anchor (#614).
          // A Python alias is found by name across the file, so its line counts
          // only for a sink below it; the sink's own function goes first.
          let killFrom = source.literal_kill_line ?? source.line;
          if (language === 'python') {
            killFrom = (handlerKey !== undefined ? handlerAliasOrigin.get(handlerKey) : undefined) ?? killFrom;
            if (killFrom > sink.line) killFrom = source.line;
          }
          if (
            typeof code === 'string' &&
            isReassignedToLiteralBetween(
              code,
              source.variable,
              killFrom,
              sink.line,
              unreachableLines,
              language,
            )
          ) {
            break;
          }

          // Note: DFG-flow filter handles sanitizer-guard suppression
          // via `sanitizedVars` (positive-evidence check).

          const argScanMultiplier =
            language === 'csharp' && source.type.startsWith('http_') ? 1 : 0.7;
          flows.push({
            source_line: source.line,
            sink_line:   sink.line,
            source_type: source.type,
            sink_type:   sink.type,
            path: [
              { variable: source.variable, line: source.line, type: 'source' as const },
              { variable: source.variable, line: sink.line,   type: 'sink'   as const },
            ],
            confidence: source.confidence * sink.confidence * argScanMultiplier,
            sanitized: false,
          });
          flowKeys.add(dedupKey);
          break; // one source per arg is enough
        }
      }
    }
  }

  // cognium-dev#490 — same helper as `splitCSharpDepth0Statements` in language-sources-pass.
  const splitCSharpDepth0Statements = (line: string): string[] => {
    if (line.includes('{')) return [line];
    const statements: string[] = [];
    let start = 0;
    let depth = 0;
    let inStr: '"' | "'" | null = null;
    let esc = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i]!;
      if (inStr) {
        if (esc) { esc = false; continue; }
        if (c === '\\') { esc = true; continue; }
        if (c === inStr) inStr = null;
        continue;
      }
      if (c === '"' || c === "'") { inStr = c; continue; }
      if (c === '(' || c === '[') depth++;
      else if (c === ')' || c === ']') depth = Math.max(0, depth - 1);
      else if (c === ';' && depth === 0) {
        const part = line.slice(start, i + 1).trim();
        if (part) statements.push(part);
        start = i + 1;
      }
    }
    const tail = line.slice(start).trim();
    if (tail) statements.push(tail);
    return statements.length > 1 ? statements : [line];
  };
  const boundInEarlierStatement = (code: string, variable: string, sinkMethod?: string): boolean => {
    if (!variable || variable === '<inline>' || !sinkMethod) return false;
    const stmts = splitCSharpDepth0Statements(code);
    if (stmts.length < 2) return false;
    const methodRe = new RegExp(`\\b${sinkMethod.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`);
    let sinkIdx = -1;
    for (let i = 0; i < stmts.length; i++) {
      if (methodRe.test(stmts[i]!)) { sinkIdx = i; break; }
    }
    if (sinkIdx <= 0) return false;
    const varAssign = new RegExp(`\\b${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*=(?!=)`);
    for (let i = 0; i < sinkIdx; i++) {
      if (varAssign.test(stmts[i]!)) return true;
    }
    return false;
  };

  // Go: the value of `rows, err := db.Query(…)`, also in the header of an `if`
  // (`if _, err := db.Exec(…); err != nil {`), without the names it is bound to.
  const goAssignedText = (row: string): string => {
    const line = row.trim();
    const bound = /^(?:\}\s*else\s)?[\w.*[\]"', ]+(?::=|(?<![=!<>])=(?!=))/.exec(line);
    const value = bound ? line.slice(bound[0].length) : line;
    const test = value.lastIndexOf('; ');
    return bound && /^(?:\}\s*else\s+)?(?:if|switch)\s/.test(line) && test >= 0 ? value.slice(0, test) : value;
  };

  // cognium-dev #83: inline-source colocation.
  //
  // When a source expression is used INLINE as a sink argument — e.g.
  // `Runtime.getRuntime().exec(req.getParameter("u"))` (Java),
  // `eval(req.query.x)` (JS), `os.system(request.args.get("u"))` (Python) —
  // the source pattern matcher emits a source at `sink.line`, and no
  // `variable` is bound (the arg node isn't a simple identifier).
  // The DFG-based `propagateTaint` skips it (no `arg.variable`) and the
  // variable-name scan above ignores it (no `source.variable`).
  //
  // Emit a direct flow when (a) the source line is the sink line, and
  // (b) the source type can reach the sink type. Sanitizer checks are
  // intentionally not applied here because an inline source has no
  // intermediate assignment line for a sanitizer to wrap, and the
  // sink-call expression itself either contains the raw source or
  // doesn't; if a sanitizer wraps the source inside the arg expression
  // (e.g. `exec(escape(req.query.x))`), the sanitizer pass will already
  // mark the sink as sanitized via `sinkSanitizationMap`.
  //
  // Subsumes cognium-dev#76's "Python for-loop iterable inline source"
  // for the simple cases where the source pattern matches the iterable
  // and the loop variable is used on the same line.
  //
  // Sources without a `variable` field are the classic inline-pattern case
  // (e.g. `exec(req.getParameter("u"))`). Sources WITH a `variable` field
  // are also admitted when the LHS-bound identifier does NOT appear in the
  // sink call's source-line `code`. This covers Sprint 93 (#189)
  // `Object o = y.load(req.getParameter("y"))` where Java LHS-binding tags
  // the source with the outer assignment target `o`, yet `o` cannot appear
  // in the sink's own arguments because it is being *defined by* the sink
  // expression. The variable-scan path already emits when the sink args
  // reference the source var, so gating on absence of the var in the sink
  // code preserves the "assignment-after-use is impossible" regression
  // guard (`uid = source(); doSink("x = " + uid)` on the same line would
  // still have `uid` present in the sink code and thus fall to
  // variable-scan, not colocation).
  const codeLines = code?.split('\n');
  const sourcesByLine = new Map<number, typeof sources>();
  for (const s of sources) {
    const arr = sourcesByLine.get(s.line) ?? [];
    arr.push(s);
    sourcesByLine.set(s.line, arr);
  }
  for (const sink of sinks) {
    if (unreachableLines.has(sink.line)) continue;
    const colocSources = sourcesByLine.get(sink.line);
    if (!colocSources || colocSources.length === 0) continue;
    for (const source of colocSources) {
      if (!canSourceReachSink(source.type, sink.type)) continue;
      // cognium-dev #138: source-semantics gate for inline sources.
      // Drop flows tagged constant / SPI (see sourceSemanticsAllowed
      // JSDoc for the per-sink policy).
      if (!sourceSemanticsAllowed(source, sink.type)) continue;
      // A colocated request value reaches a `redos` sink only as the pattern
      // argument: `new RegExp(req.query.p)`, not `req.query.p.match(/x/)` or
      // Java `request.getParameter("x").matches("[a-z]+")`.
      if (sink.type === 'redos' && !redosColocatedInPatternArg(source, sink, calls)) continue;
      // #1893: beside an array of bound values only the query text counts.
      if ((language === 'javascript' || language === 'typescript') && readBesideQueryText(source, sink, calls, colocSources)) continue;
      // cognium-dev#1156 — sink nested only inside `.parse(` args (same line).
      const colocLineText = (sink as { code?: string }).code ?? '';
      if (
        colocLineText &&
        (language === 'javascript' || language === 'typescript') &&
        source.type === 'io_input' &&
        typeof (source as { location?: string }).location === 'string' &&
        (source as { location: string }).location.includes('.parse()') &&
        sinkNestedInJsTsParseArgs(colocLineText, sink.method)
      ) {
        continue;
      }
      // Variable-scan handoff — if the source carries an LHS-bound
      // variable AND that identifier is textually present in the RHS of
      // the sink's own source-line code, the variable-scan path is
      // authoritative for this pair. Skipping the colocation emission
      // here preserves the "assignment-then-same-line-use is impossible"
      // regression guard (`uid = source(); doSink(uid)` collapsed onto
      // one line). When the LHS var is absent from the RHS (i.e. the
      // sink expression IS the RHS being assigned to that var), the
      // source is nested inside the sink expression (Sprint 93 (#189)
      // nested `Object o = y.load(req.getParameter("y"))` pattern) and
      // the colocation emission is the only path that will surface the
      // flow. We strip an optional leading `TYPE ident =` prefix from
      // the sink code so the LHS binding of THIS line does not
      // spuriously match the source var.
      const sourceVar = (source as { variable?: string }).variable;
      if (sourceVar && sourceVar.length > 0) {
        const sinkCode = (sink as { code?: string }).code;
        if (!sinkCode) {
          // Conservative fallback: without sink source-line text we
          // cannot verify the nested-source shape, so preserve the
          // pre-Sprint-93 behaviour of dropping variable-bound sources
          // from colocation. The variable-scan supplement remains
          // authoritative for these cases.
          continue;
        }
        // Strip a possible declaration/assignment LHS: `TYPE var =` or
        // `var =`. Matches single `=` only (not ==, !=, <=, >=).
        const assignMatch = sinkCode.match(/^\s*(?:[A-Za-z_][\w.<>[\]\s,?]*\s+)?[A-Za-z_]\w*\s*=(?!=)\s*/);
        const rhs = language === 'go'
          ? goAssignedText(sinkCode)
          : assignMatch ? sinkCode.slice(assignMatch[0].length) : sinkCode;
        if (new RegExp(`\\b${sourceVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(rhs)) {
          continue;
        }
        if (boundInEarlierStatement(sinkCode, sourceVar, sink.method)) {
          continue;
        }
      }
      // Skip the degenerate `file_input` → `path_traversal` colocation
      // where the source and sink describe the SAME call (one being the
      // chained accessor of the other). Example: Python
      //   open(safe).read()
      // matches both the `file_input` source pattern (`read` on a file
      // object) and the `path_traversal` sink pattern (`open(...)`),
      // but here `open()` is the sink target, not a downstream consumer
      // of itself. We detect this by checking whether `sink.method(`
      // appears INSIDE the source's location string — if it does, the
      // source's call is a chained derivative of the sink's call (i.e.
      // `<sink>(...).<srcMethod>()`), not a distinct consumer at the
      // same line. Real cross-call cases like Java Zip-Slip —
      //   new File(dir, entry.getName())
      // — are unaffected because the sink location is `File() in m`
      // while the source location is `entry.getName() in m`; neither
      // string contains the other's method-name marker, so the flow is
      // still emitted. Sprint 9 #48.2 / #51.1.
      if (
        source.type === 'file_input' &&
        sink.type === 'path_traversal' &&
        sink.method &&
        source.location.includes(`${sink.method}(`)
      ) {
        continue;
      }
      // C#: what a reader reads is not the path it was opened with.
      // Python (#2158): `open(PATHS[request.args["n"]])` gets none of the text.
      if (readsOwnStreamReader(language, source, sink, calls) || toldAboutInline(toldAbout, source, sink, callsByLine.get(sink.line))) continue;
      // Python: the source call is chained on the sink call's own result
      // (`db.session.execute(query).fetchall()` read as a database result).
      // The sink runs first, so that result never reaches its arguments.
      if (language === 'python' && sink.method) {
        const sourceExpr = (source.location ?? '').replace(/ in [^ ]+$/, '');
        const sm = sink.method.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`(?:^|[.\\s])${sm}\\s*\\(.*\\)\\s*\\.\\s*[\\p{L}_][\\p{L}\\p{N}_]*\\s*\\(\\s*\\)$`, 'u').test(sourceExpr)) {
          continue;
        }
      }
      // cognium-dev #914 — OWASP `Runtime.exec(args, env, new File(System.getProperty(...)))`:
      // the working-directory argument is not shell command input; inline colocation
      // would otherwise pair `env_input` getProperty with `command_injection` exec.
      if (
        source.type === 'env_input' &&
        sink.type === 'command_injection' &&
        sink.method === 'exec' &&
        /System\s*\.\s*getProperty\s*\(/.test(source.location ?? '')
      ) {
        const sinkCode = (sink as { code?: string }).code ?? '';
        if (/new\s+(?:java\.io\.)?File\s*\(\s*System\s*\.\s*getProperty\s*\(/.test(sinkCode)) {
          continue;
        }
      }
      // #1305: a one-line `try { x = JSON.parse(req.body.y) } catch (e) {
      // console.log(e.message) }` puts the source in the try body and the
      // sink in the catch body; the sink logs the caught error, not the
      // request value.
      if (
        (language === 'javascript' || language === 'typescript') &&
        sink.callColumn !== undefined &&
        jsCatchSeparatesColocated(codeLines?.[sink.line - 1], (source.location ?? '').replace(/ in [^ ]+$/, ''), sink.callColumn)
      ) {
        continue;
      }
      if (flows.some(f =>
        f.source_line === source.line &&
        f.sink_line === sink.line &&
        f.sink_type === sink.type
      )) continue;
      flows.push({
        source_line: source.line,
        sink_line:   sink.line,
        source_type: source.type,
        sink_type:   sink.type,
        path: [
          { variable: '<inline>', line: source.line, type: 'source' as const },
          { variable: '<inline>', line: sink.line,   type: 'sink'   as const },
        ],
        confidence: source.confidence * sink.confidence * 0.85,
        sanitized: false,
      });
    }
  }

  return flows;
}

// ---------------------------------------------------------------------------
// Sprint 13 #70 — method-scoped source picker.
//
// `detectCollectionFlows` and `detectArrayElementFlows` historically grabbed
// `sources[0]` once they decided a sink was tainted. When a file contained
// multiple methods each with its own source/sink, every supplementary flow
// was misattributed to the first method's source line.
//
// `pickScopedSource` reproduces the matching strategy used by the already-
// correct `detectParameterSinkFlows` / `detectExpressionScanFlows`:
//
//   1. Variable match: if any source carries `source.variable === taintedVar`,
//      prefer it (closest preceding wins).
//   2. Scope match: prefer sources whose `line` falls within the same method
//      as the sink (via `types[].methods[].start_line/end_line`). Closest
//      preceding wins.
//   3. Fallback: closest preceding source globally.
//   4. Last resort: `sources[0]` (preserves pre-fix behaviour when nothing
//      preceding exists — keeps existing test coverage green).
// ---------------------------------------------------------------------------
function pickScopedSource(
  sources: CircleIR['taint']['sources'],
  sinkLine: number,
  methodName: string | null,
  types: CircleIR['types'] | undefined,
  taintedVar: string | undefined,
  code?: string,
  language?: string,
  /** When true (#914 S5), do not pair a sink arg with an unrelated preceding source. */
  strictUnrelatedSourceGuard = false,
  javaDerivedVars?: Map<string, number>,
): CircleIR['taint']['sources'][0] | undefined {
  if (sources.length === 0) return undefined;

  // Closest-preceding selector over a candidate list. Strict-preceding
  // (`s.line < sinkLine`): synthetic same-line sources stamped on the sink
  // itself (e.g. `plugin_param` for `m.get("k")`) are not the true taint
  // origin and would shadow the real upstream source.
  const closestPreceding = (cands: CircleIR['taint']['sources']): CircleIR['taint']['sources'][0] | undefined => {
    let best: CircleIR['taint']['sources'][0] | undefined;
    for (const s of cands) {
      if (s.line >= sinkLine) continue;
      if (!best || s.line > best.line) best = s;
    }
    return best;
  };

  const methodAt = (line: number): string | null => {
    if (!types) return null;
    for (const t of types) {
      for (const m of t.methods) {
        if (line >= m.start_line && line <= m.end_line) return m.name;
      }
    }
    return null;
  };

  // cognium-dev#1198 — stamped heap-field sources (`next.value`) must win over
  // RHS-derived anchor resolution (#515), which would otherwise credit `name`.
  if (language === 'java' && taintedVar?.includes('.')) {
    const byQualified = sources.filter((s) => s.variable === taintedVar);
    const pickQualified = closestPreceding(byQualified);
    if (pickQualified) return pickQualified;
  }

  // cognium-dev#515 — derived locals must credit the RHS read, not an earlier
  // decoy source in the same method (alias entries can still carry a stale anchor).
  if (
    taintedVar &&
    strictUnrelatedSourceGuard &&
    typeof code === 'string' &&
    (language === 'java' || language === 'csharp') &&
    javaDerivedVars?.has(taintedVar)
  ) {
    const owner = methodName ?? methodAt(sinkLine);
    const realSourceByVar = new Map<string, CircleIR['taint']['sources'][0]>();
    for (const s of sources) {
      if (!s.variable) continue;
      const sOwner = s.in_method ?? methodAt(s.line);
      if (owner && sOwner !== owner) continue;
      const prev = realSourceByVar.get(s.variable);
      if (!prev || s.line < prev.line) realSourceByVar.set(s.variable, s);
    }
    const referenced = resolveJavaDerivedAnchor(
      taintedVar,
      javaDerivedVars,
      realSourceByVar,
      code.split('\n'),
      new Set(),
    );
    if (referenced && referenced.line < sinkLine) return referenced;
  }

  // 1. Variable match (preferred — even across methods, falls within the
  //    method scope check below for the tiebreak).
  if (taintedVar) {
    const byVar = sources.filter(s => s.variable === taintedVar);
    const pick = closestPreceding(byVar);
    if (pick) return pick;
  }

  // When the sink arg is a named tainted var, do not attribute it to an unrelated
  // source (cognium-dev #914 — OWASP BenchmarkTest01791: `bar` at exec paired with
  // `osName` from System.getProperty because it was the closest preceding source in doPost).
  // Collection/array flows pass a container name (e.g. `m`) that will not match any
  // source.variable — they keep the scoped / last-resort fallback (strict guard off).
  // Loop/`StringBuilder` locals often have no stamped source; only apply the guard when
  // at least one source carries this variable name on a line before the sink.
  const hasPrecedingNamedSource = Boolean(
    taintedVar && sources.some(s => s.variable === taintedVar && s.line < sinkLine),
  );
  const guardUnrelatedSources = strictUnrelatedSourceGuard && hasPrecedingNamedSource;
  const matchesTaintedVar = (s: CircleIR['taint']['sources'][0]): boolean =>
    !guardUnrelatedSources || !taintedVar || s.variable === taintedVar;

  // 2. Scope match — restrict to sources whose line is inside the same
  //    method as the sink.
  if (methodName && types && types.length > 0) {
    let methodStart = -1;
    let methodEnd = -1;
    for (const t of types) {
      for (const m of t.methods) {
        if (m.name === methodName) {
          methodStart = m.start_line;
          methodEnd = m.end_line;
          break;
        }
      }
      if (methodStart > 0) break;
    }
    if (methodStart > 0 && methodEnd >= methodStart) {
      const inScope = sources.filter(
        s => s.line >= methodStart && s.line <= methodEnd && matchesTaintedVar(s),
      );
      const pick = closestPreceding(inScope);
      if (pick) return pick;
    }
  }

  // 3. Closest preceding source globally.
  const globalPick = closestPreceding(sources.filter(matchesTaintedVar));
  if (globalPick) return globalPick;

  // 4. Last resort — preserve historical behaviour when there's nothing
  //    preceding the sink (e.g. synthetic same-line sources).
  if (guardUnrelatedSources && taintedVar) return undefined;
  return sources[0];
}

/**
 * cognium-dev #1156: true when every call to the sink's method on the sink line
 * sits inside the argument list of a call to the source's method on that line,
 * as in `parser.parse(fs.readFileSync(abs))`. The inner call runs first and the
 * outer call consumes its result, so the source's value cannot reach the sink.
 * When the source text or a sink call outside every source call can't be
 * found, it returns false and the flow is kept.
 */
function sinkNestedInSourceCall(
  source: { location?: string; line: number },
  sink: { method?: string; code?: string; line: number },
): boolean {
  if (source.line !== sink.line || !sink.method || !sink.code) return false;
  const srcMethod = /([A-Za-z_$][\w$]*)\s*\(\)\s+in\b/.exec(source.location ?? '')?.[1];
  if (!srcMethod || srcMethod === sink.method) return false;
  // Blank string literals so parentheses inside them don't count.
  const text = sink.code.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, m => m[0] + ' '.repeat(m.length - 2) + m[0]);
  const callStarts = (name: string): number[] => {
    const re = new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}\\s*\\(`, 'g');
    const out: number[] = [];
    for (let m = re.exec(text); m; m = re.exec(text)) out.push(m.index + m[0].length - 1);
    return out;
  };
  const ranges: Array<[number, number]> = [];
  for (const open of callStarts(srcMethod)) {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
      if (text[i] === '(') depth++;
      else if (text[i] === ')' && --depth === 0) { ranges.push([open, i]); break; }
    }
  }
  if (ranges.length === 0) return false;
  const sinks = callStarts(sink.method);
  if (sinks.length === 0) return false;
  return sinks.every(pos => ranges.some(([a, b]) => pos > a && pos < b));
}

/**
 * #1870: on one JS/TS line, `variable` is set once, to a value that a covering
 * sanitizer wraps whole (`const id = Number(req.params.id);`), before any use
 * of it, and the rest of the line reads no request value itself
 * (`res.send("<b>" + id + "</b>")`): what the sink there reads is the
 * converted value, wherever the flow started. A line that also reads the raw
 * value (`res.send(id + req.params.id)`) or another tainted name keeps its flow.
 */
function jsOneLineDefCleaned(
  line: string, variable: string | undefined, sanitizers: TaintSanitizer[], sinkType: string, tainted: ReadonlySet<string>,
): boolean {
  const masked = maskJsLiterals(line);
  if (!variable || !/^[A-Za-z_$][\w$]*$/.test(variable) || masked === undefined) return false;
  const assign = new RegExp(`(?:^|[;{(]|\\b(?:const|let|var))\\s*(?:const\\s+|let\\s+|var\\s+)?${variable.replace(/\$/g, '\\$')}\\s*=(?![=>])`, 'g');
  const defs = [...masked.matchAll(assign)];
  if (defs.length !== 1) return false;
  const at = defs[0]!.index! + defs[0]![0].length;
  const before = masked.slice(0, defs[0]!.index!);
  if (new RegExp(`(?:^|[^\\w$.])${variable.replace(/\$/g, '\\$')}(?![\\w$])`).test(before)) return false;
  const end = masked.indexOf(';', at);
  if (end < 0) return false;
  const value = line.slice(at, end);
  if (!expressionFullyWrappedBySanitizer(value, sanitizers, sinkType)) return false;
  const rest = masked.slice(0, at) + masked.slice(end);
  if (JS_TAINTED_PATTERNS.some(p => p.pattern.test(rest))) return false;
  const names = rest.match(/[A-Za-z_$][\w$]*/g) ?? [];
  return !names.some(n => n !== variable && tainted.has(n));
}
