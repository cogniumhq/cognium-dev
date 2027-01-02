/**
 * Taint Propagation Engine
 *
 * Tracks taint through variable assignments, method returns, and field accesses
 * using the DFG (Data Flow Graph) to find precise source-to-sink paths.
 */

import type {
  CFGBlock,
  DFG,
  DFGDef,
  DFGUse,
  DFGChain,
  CallInfo,
  TaintSource,
  TaintSink,
  TaintSanitizer,
  SinkType,
} from '../types/index.js';
import { SINK_TYPES } from '../types/index.js';
import { jsAssignedValueText, jsCallbackMayStore, jsObjectLiteralMember, jsOperandVerdict, jsRequestAddressText, jsSingleCallCallee, jsValueIsConverted, jsValueIsCounted, jsValueIsRequestRead, maskJsLiterals } from './js-operand-text.js';
import type { JsOperandScope } from './js-operand-text.js';
import { CodeGraph } from '../graph/index.js';
import { defValueSpan, inPlaceUpdateSpan, isCompoundAssignmentTo, isCompoundDef, walkBackwardDefs } from './dfg-walk.js';
import type { InPlaceUpdateSpan } from './dfg-walk.js';
import { sanitizerCoversSink } from './sanitizer-index.js';
import { callsDecidingSink } from './bound-query.js';
import { constLookupTables } from './const-table-lookup.js';
import { HTML_CONTEXT_ENCODER_METHODS, HTML_CONTEXT_ENCODER_UNCOVERED_SINKS } from './constant-propagation/patterns.js';
import { isPythonWebParamSource } from './python-web-params.js';
import { jsTemplateContinuation } from './js-source-text.js';
import { JS_PASS_THROUGH_STEPS, JS_SYNC_CALLBACK_METHODS } from '../core/extractors/js-sync-callbacks.js';
import { jsPassThroughRoot } from './js-array-steps.js';
import type { JsLineValues } from './js-line-values.js';
import { jsEncoderLeavesRaw, type JsUncoveredEncoder } from './js-html-encoder-context.js';
import { laterArgumentRows } from './argument-rows.js';
import { readsMessageData, windowMessageHandlers } from './js-message-events.js';
import { jsHrefAssignmentPinsJavascriptScheme } from './js-navigation-target.js';

/**
 * Optional context used by checkSanitized to widen its search from a single
 * line to the transitive reaching-def chain of the tainted use.
 *
 * cognium-dev #238 — sanitizer-credit failure.
 */
export interface SanitizerCheckCtx {
  /** DFG def id of the tainted use at the sink. */
  startDefId: number;
  /** graph.chainsByToDef — backward chain index. */
  chainsByToDef: ReadonlyMap<number, DFGChain[]>;
  /** graph.defById — def id → DFGDef lookup. */
  defById: ReadonlyMap<number, DFGDef>;
  /** Max hops for the backward walk. Default 32. */
  maxHops?: number;
  /** Whether raw input that a compound assignment kept still reaches the use. */
  keepsRaw?: () => boolean;
  /**
   * #1792: whether some chain from the use back to the source carries the raw
   * value past every sanitizer on it. When set, a JS/TS numeric conversion on
   * the walk is not credited if this holds.
   */
  rawPathExists?: () => boolean;
}

/**
 * Represents a tainted variable at a specific point in the code.
 */
export interface TaintedVariable {
  variable: string;
  defId: number;
  line: number;
  sourceType: string;
  sourceLine: number;
  confidence: number;
  /**
   * #589: set when the value passed through a context-specific HTML encoder
   * (`escapeHtml`, `encodeForHTML`, …). It is clean for the output-encoding
   * sinks but still reaches the listed sink types (`trust_boundary`), so only
   * those sinks may report it.
   */
  survivesOnlyFor?: ReadonlySet<string>;
  /**
   * The source was read on a line that also has a sanitizer
   * (`h += escape(req.query.b)`). A raw value that reaches the same definition
   * wins over it, or the escaped source would hide the raw one.
   */
  cleanedSeed?: boolean;
  /**
   * #1372: the `JSON.stringify` / `JSON.parse` calls the value passed through
   * on its way to this definition. A hop through one keeps the taint, so the
   * sink check credits these for the sink types their rows name, even when
   * the value was assigned again after the JSON call.
   */
  jsonTransforms?: readonly TaintSanitizer[];
}

/**
 * Represents a taint flow from source to sink.
 */
export interface TaintFlow {
  source: TaintSource;
  sink: TaintSink;
  path: TaintFlowStep[];
  sanitized: boolean;
  sanitizer?: TaintSanitizer;
  confidence: number;
}

/**
 * A step in the taint flow path.
 */
export interface TaintFlowStep {
  variable: string;
  line: number;
  type: 'source' | 'assignment' | 'use' | 'return' | 'field' | 'sink';
  description: string;
}

/**
 * Result of taint propagation analysis.
 */
export interface TaintPropagationResult {
  taintedVars: TaintedVariable[];
  flows: TaintFlow[];
  reachableSinks: Map<TaintSink, TaintSource[]>;
}

/**
 * Build a line → sanitizers index from a list of sanitizers.
 *
 * Used when `CodeGraph` was constructed before TaintMatcherPass ran (the
 * common case in `analyze()`), so `graph.sanitizersByLine` is an empty Map.
 */
function buildSanitizersByLine(sanitizers: TaintSanitizer[]): Map<number, TaintSanitizer[]> {
  const out = new Map<number, TaintSanitizer[]>();
  for (const san of sanitizers) {
    const existing = out.get(san.line);
    if (existing) existing.push(san);
    else out.set(san.line, [san]);
  }
  return out;
}

/**
 * Propagate taint through the dataflow graph.
 *
 * Accepts either a CodeGraph (preferred) or the legacy (dfg, calls, ...) signature
 * for backward compatibility with existing call sites and tests.
 */
/** Number of `${…}` interpolations in a JS/TS template-literal argument. */
function templateInterpolationCount(expression: string): number {
  if (!expression.trimStart().startsWith('`')) return 0;
  return (expression.match(/\$\{/g) ?? []).length;
}

/** True when `+` appears outside string literals. */
function concatOutsideStrings(expression: string): boolean {
  return expression.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, ' ').includes('+');
}

/** `concatOutsideStrings` for JS/TS, where a template literal is a string too. */
function jsConcatOutsideStrings(expression: string): boolean {
  return concatOutsideStrings(expression.replace(/`(?:\\.|[^`\\])*`/g, ' '));
}

/** #1768: true when `name` at `column` of `line` is the operand of `++` or `--`. */
function jsIsCountUpdate(line: string | undefined, column: number, name: string): boolean {
  if (!line || !line.startsWith(name, column)) return false;
  const after = line.slice(column + name.length).trimStart();
  const beforeText = line.slice(0, column).trimEnd();
  return after.startsWith('++') || after.startsWith('--') || beforeText.endsWith('++') || beforeText.endsWith('--');
}

/**
 * JS/TS (cognium-dev#1823): the calls on a sink's line that are part of the
 * sink call: the call itself and the calls inside it (`path.join(DIR, key)` in
 * `fs.readFileSync(path.join(DIR, key))`). A call before it on the line
 * (`file.startsWith(key)` in `if (file.startsWith(key)) out.push(fs.readFileSync(p))`)
 * or after its closing bracket passes nothing to the sink. Every call on the
 * line when the sink call is not found by its method and column.
 */
export function jsSinkCallParts<C extends Pick<CallInfo, 'method_name' | 'location'>>(
  calls: readonly C[],
  sink: Pick<TaintSink, 'method' | 'callColumn'>,
  line: string | undefined,
): readonly C[] {
  const method = sink.method?.replace(/\(\)$/, '').split('.').pop();
  if (!method || sink.callColumn === undefined || line === undefined) return calls;
  const own = calls.filter(c => c.method_name === method && c.location.column === sink.callColumn);
  if (own.length !== 1) return calls;
  const start = sink.callColumn;
  const end = callEnd(line, start, method);
  return calls.filter(c => c === own[0] || (c.location.column !== undefined && c.location.column >= start && c.location.column < end));
}

/** The column after the argument list of the call of `method` that starts at `from`; the line's end when it is not closed on the line. */
function callEnd(line: string, from: number, method: string): number {
  let at = from;
  for (;;) {
    at = line.indexOf(method, at);
    if (at < 0) return Number.POSITIVE_INFINITY;
    const before = line[at - 1];
    let open = at + method.length;
    while (line[open] === ' ' || line[open] === '\t') open++;
    if ((before === undefined || !/[\w$]/.test(before)) && (line[open] === '(' || line[open] === '`')) { at = open; break; }
    at += method.length;
  }
  if (line[at] === '`') return Number.POSITIVE_INFINITY;
  let depth = 0;
  let quote = '';
  for (let i = at; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return i + 1;
  }
  return Number.POSITIVE_INFINITY;
}

export function propagateTaint(
  graphOrDfg: CodeGraph | DFG,
  callsOrSources: CallInfo[] | TaintSource[],
  sourcesOrSinks: TaintSource[] | TaintSink[],
  sinksOrSanitizers: TaintSink[] | TaintSanitizer[],
  sanitizersArg?: TaintSanitizer[],
  /** Optional source text — used when DFG defs lack `expression` (Java locals). */
  sourceCode?: string,
  options: PropagateTaintOptions = {},
): TaintPropagationResult {
  let graph: CodeGraph;
  let sources: TaintSource[];
  let sinks: TaintSink[];
  let sanitizers: TaintSanitizer[];

  if (graphOrDfg instanceof CodeGraph) {
    // New signature: (graph, sources, sinks, sanitizers)
    graph = graphOrDfg;
    sources = callsOrSources as TaintSource[];
    sinks = sourcesOrSinks as TaintSink[];
    sanitizers = sinksOrSanitizers as TaintSanitizer[];
  } else {
    // Legacy signature: (dfg, calls, sources, sinks, sanitizers)
    const dfg = graphOrDfg as DFG;
    const calls = callsOrSources as CallInfo[];
    sources = sourcesOrSinks as TaintSource[];
    sinks = sinksOrSanitizers as TaintSink[];
    sanitizers = sanitizersArg ?? [];
    graph = new CodeGraph({
      meta: { circle_ir: '3.0', file: '', language: 'java', loc: 0, hash: '' },
      types: [], calls, cfg: { blocks: [], edges: [] }, dfg,
      taint: { sources: [], sinks: [], sanitizers },
      imports: [], exports: [], unresolved: [], enriched: {},
    });
  }

  const taintedVars: TaintedVariable[] = [];
  const flows: TaintFlow[] = [];
  const javaConcat = graph.ir.meta.language === 'java';
  const jsLike = graph.ir.meta.language === 'javascript' || graph.ir.meta.language === 'typescript';
  const goLike = graph.ir.meta.language === 'go';
  const readsArgumentRows = jsLike || goLike;
  const reachableSinks = new Map<TaintSink, TaintSource[]>();

  // Use pre-computed indexes from CodeGraph — no local map building needed
  const defsByLine = graph.defsByLine;
  const usesByLine = graph.usesByLine;
  const callsByLine = graph.callsByLine;
  // The CodeGraph is constructed in analyzer.ts BEFORE TaintMatcherPass runs,
  // so `graph.ir.taint.sanitizers` is empty and `graph.sanitizersByLine` is an
  // empty Map. Build the sanitizer index from the `sanitizers` parameter
  // (populated by TaintMatcherPass / SinkFilterPass) instead. Fall back to
  // graph.sanitizersByLine if the parameter is empty (legacy callers).
  const sanitizersByLine: Map<number, TaintSanitizer[]> = sanitizers.length > 0
    ? buildSanitizersByLine(sanitizers)
    : graph.sanitizersByLine;
  const defById = graph.defById;

  const sourceLines = typeof sourceCode === 'string' ? sourceCode.split('\n') : [];
  const lineText = (line: number): string | undefined => {
    const raw = sourceLines[line - 1];
    return raw !== undefined ? raw : undefined;
  };

  // #1773: a callback on the way to the use may have stored the element
  // elsewhere (`ids.map((x) => (seen.push(x), '?'))`); then the use's length
  // or results are not proof that its text was dropped.
  const storedCache = new Map<number, boolean>();
  const callbackStoredOnTheWay = (defId: number): boolean => {
    let v = storedCache.get(defId);
    if (v === undefined) {
      const walk = walkBackwardDefs(defId, graph.chainsByToDef, defById);
      v = walk.hopCapReached || [...walk.visited].some(id => {
        const def = defById.get(id);
        // #1768: a parameter's line is its function's header, not a value.
        if (!def || def.kind === 'param') return false;
        const span = defValueSpan(def, lineText);
        return jsCallbackMayStore(span && !span.open ? span.text : lineText(def.line));
      });
      storedCache.set(defId, v);
    }
    return v;
  };
  const operandDropped = jsLike && typeof sourceCode === 'string'
    ? jsOperandDroppedFinder(graph, sourceCode, options.pointFreeSanitizers)
    : undefined;
  const rawReach = jsLike ? jsRawReachFinder(graph, lineText, sanitizersByLine, operandDropped) : undefined;
  // #1795: the sanitizers of a value written over several lines, credited on
  // its assignment line as they are when the value fits on one line.
  let spanSanitizers: Map<number, TaintSanitizer[]> | undefined;
  const sanitizersWithSpans = (): Map<number, TaintSanitizer[]> =>
    (spanSanitizers ??= jsLike ? withValueSpanSanitizers(graph, lineText, sanitizersByLine) : sanitizersByLine);

  const barrierDefIds = jsLike ? jsWithConstantEntryBarriers(graph, defsByLine, lineText) : graph.taintBarrierDefIds;

  // Step 1: Identify initial tainted definitions (from sources)
  const rawInitialTaint = findInitialTaint(sources, callsByLine, defsByLine, graph.chainsByFromDef, jsLike, lineText);

  // Filter variables added via the "next-line" heuristic that are actually the
  // result of a sanitizer call.  The source variable itself (tv.line ===
  // tv.sourceLine) is always tainted; next-line additions need an extra check.
  const filteredInitialTaint = rawInitialTaint.filter(tv => {
    // #1784: `const v = +req.query.limit`, `v = req.query.n | 0`: the value
    // is only a number or a boolean made of what it reads.
    if (jsLike) {
      const def = defById.get(tv.defId);
      const value = def ? jsAssignedValueText(def, lineText) : undefined;
      if (value !== undefined && jsValueIsConverted(value)) return false;
      // #1768: `n++` / `--n` on the source line makes a number.
      if (def && def.column !== undefined && jsIsCountUpdate(lineText(def.line), def.column, def.variable)) return false;
    }
    if (tv.line === tv.sourceLine) return true;
    if (barrierDefIds.has(tv.defId)) return false;
    const sanCheck = checkSanitized(tv.sourceLine, tv.line, tv.sourceType, sanitizersByLine);
    return !sanCheck.sanitized;
  });
  // Propagation is a BFS that credits each definition to the first seed that
  // reaches it. A bare function parameter (`interprocedural_param`) is only
  // speculative evidence, and its line usually precedes the handler that
  // reads real input, so seeding it first let it claim definitions that a
  // real source also reaches: `const ident = async (x) => x; … v = await
  // ident(req.query.u)` credited `v` to `x`, and the flow was then dropped
  // as parameter-only. Seed real sources first so they win any shared
  // definition; parameter-only reach is unchanged.
  const initialTaint = [
    ...filteredInitialTaint.filter(tv => tv.sourceType !== 'interprocedural_param'),
    ...filteredInitialTaint.filter(tv => tv.sourceType === 'interprocedural_param'),
  ].map(tv => withJsonTransforms(tv, jsonTransformsAt(sanitizersByLine.get(tv.line))))
    .map(tv => isCleanedSeed(tv, graph.chainsByToDef, defById, sanitizersByLine, lineText) ? { ...tv, cleanedSeed: true } : tv)
    .flatMap(tv => operandDropped ? jsMappedSeed(tv, defById, lineText, operandDropped) : [tv]);
  for (const tv of initialTaint) taintedVars.push(tv); // too many for one call in a large file

  // The value of a definition, read once: thousands of chains can lead to it.
  const values = new Map<string, string | undefined>();
  const valueOf = (def: DFGDef, added: boolean, keepTest: boolean): string | undefined => {
    const key = `${def.id}|${added}|${keepTest}`;
    if (!values.has(key)) values.set(key, jsAssignedValueText(def, lineText, { added, keepTest }));
    return values.get(key);
  };

  // Step 2: Propagate taint through def-use chains
  const propagatedTaint = propagateThroughChains(
    initialTaint,
    graph.chainsByFromDef,
    defById,
    sanitizersByLine,
    barrierDefIds,
    lineText,
    jsLike && sourceLines.length > 0 ? jsTemplateSpanFinder(sourceLines) : undefined,
    jsLike,
    operandDropped
      ? (def, via, from) => {
        // #1768: an element parameter after a `map` step holds what its
        // callback returns (`escapeHtml(v)`), set as its expression.
        if (def.kind === 'param' && def.expression !== undefined) {
          return operandDropped(def.expression, via, jsExpressionLine(def.expression, def.line, lineText), true);
        }
        const added = via !== def.variable;
        const value = valueOf(def, added, false);
        // #1768: a parameter of a callback inside the value (`v` in
        // `safe = items.map((v) => escapeHtml(v))`) feeds it only through
        // what the callback returns, which the receiver's own link judges.
        if (value !== undefined && from?.kind === 'param' && from.line === def.line && paramOfCallbackIn(value, via)) return 'all';
        if (value === undefined || jsCallbackMayStore(value)) return undefined;
        // #1893: `value` leaves out the test of a `test ? a : b`, which may be all that reads `via`.
        return operandDropped(value, via, def.line) ??
          operandDropped(valueOf(def, added, true), via, def.line);
      }
      : undefined,
    jsLike || goLike,
  );
  // #589: variables that survived only an HTML-encoder hop (`survivesOnlyFor`)
  // are not general taint, so they stay out of the reported `taintedVars`; they
  // still seed the sink check below, which lets them reach only the sink types
  // the encoder does not clean (`trust_boundary`).
  // #1778: so do values that went through a value-preserving sanitizer: they
  // are clean for the sink types it covers, which the sink check credits.
  for (const tv of propagatedTaint) if (!tv.survivesOnlyFor && !passedSanitizer(tv)) taintedVars.push(tv);

  // Combine all tainted definitions
  const allTaintedDefIds = new Set<number>();
  const taintByDefId = new Map<number, TaintedVariable>();
  for (const tv of [...taintedVars, ...propagatedTaint.filter(tv => tv.survivesOnlyFor || passedSanitizer(tv))]) {
    allTaintedDefIds.add(tv.defId);
    if (!yieldsToRealSource(taintByDefId.get(tv.defId), tv)) taintByDefId.set(tv.defId, tv);
  }

  /**
   * #1928: whether the member read `path` (`o.html`) reads the value `use`
   * holds. A parameter does not count: `req` carries more than its input. The
   * `data` of a window's `message` event does. Nor does a property an object
   * literal fills with something else, one that is given a fixed text before
   * `line`, or any but the one written when only a write of a property made the
   * object hold the value (`o.tag = n`). A length is a count, not text, unless
   * an object literal names a property so.
   */
  let messageHandlers: ReturnType<typeof windowMessageHandlers> | undefined;
  const memberOf = (path: string, use: DFGUse, line: number): boolean => {
    const [root, name] = path.split(/\??\./, 2);
    if (root !== use.variable || !name || use.def_id === null) return false;
    const def = defById.get(use.def_id);
    if (!def) return false;
    const isCount = /\.(?:length|byteLength)$/.test(path);
    if (isCount && (def.kind === 'param' || path !== `${root}.${name}`)) return false;
    if (def.kind === 'param') {
      return readsMessageData(messageHandlers ??= windowMessageHandlers(sourceCode ?? ''), path, def.line);
    }
    const writes: string[] = [];
    // The indent of the def's row: a fixed text written deeper is one of a branch.
    const indentOf = (l: number): number => /^\s*/.exec(lineText(l) ?? '')![0].length;
    let fixed = false;
    const escRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // A literal write to a computed index (`rows[i] = 'x'`) does not make a later read fixed.
    const literalWriteCanPinMember = !/\[(?!\s*(?:\d+|'[^']*'|"[^"]*")\s*\])/.test(name);
    const write = new RegExp(`^\\s*${escRegExp(use.variable)}\\.${escRegExp(name)}\\s*=(?![=>])(.*)$`);
    for (let l = def.line + 1; l < line; l++) {
      const written = write.exec(lineText(l) ?? '')?.[1];
      if (written === undefined) continue;
      writes.push(written);
      fixed = literalWriteCanPinMember
        && indentOf(l) <= indentOf(def.line)
        && /^(?:'[^']*'|"[^"]*"|`[^`$]*`|\d+);?$/.test(written.trim());
    }
    if (fixed) return false;
    const chains = (graph.chainsByToDef.get(def.id) ?? []).filter(c => allTaintedDefIds.has(c.from_def));
    if (chains.length === 0 && !sources.some(s => s.line === def.line)) return writes.length > 0;
    const value = jsAssignedValueText(def, lineText);
    // `const { origin, data } = e; el.innerHTML = data.html;` on one row: the
    // graph links every name of the row to `data`, and only `e` is its value.
    const taken = def.line === line && def.column !== undefined && /^[^{}=]{0,200}\}\s*=\s*([A-Za-z_$][\w$]*)/.exec((lineText(line) ?? '').slice(def.column))?.[1];
    if (taken && !chains.some(c => c.via === taken)) return false;
    const held = value === undefined ? undefined : jsObjectLiteralMember(value, name);
    if (held === undefined) return !isCount;
    if (held === null) return false;
    const read = blankStringLiterals(held);
    return chains.some(c => readsName(read, c.via) &&
      // `{ user: req.user }` holds a part of the request nobody sends.
      (defById.get(c.from_def)?.kind !== 'param' || jsValueIsRequestRead(read) || !new RegExp(`(?<![\\w$.])${c.via.replace(/\$/g, '\\$')}\\s*\\??\\.`).test(read)));
  };

  /**
   * `config.get('api')`: what a `get()` reads from the configuration is the
   * operator's, no reason to follow it into its properties; with a key out of
   * the request it is.
   */
  const readsOnlyConfiguration = (line: number): boolean =>
    sources.filter(s => s.line === line).every(s => s.type === 'plugin_param' || s.type === 'config_param') &&
    !(graph.defsByLine.get(line) ?? []).some(d => (graph.chainsByToDef.get(d.id) ?? [])
      .some(c => allTaintedDefIds.has(c.from_def) && defById.get(c.from_def)?.line !== line));

  // Step 3: Check which sinks are reachable from tainted variables
  const jsLine: JsLineSinks | undefined = jsLike
    ? {
      sinks, values: options.jsLineValues, sources: jsSourceNames(sources),
      uncovered: options.jsHtmlEncoderUncovered, requestObjects: jsRequestObjects(sources),
    } : undefined;
  for (const sink of sinks) {
    const usesAtSink = usesByLine.get(sink.line) ?? [];
    const callsOnLine = callsByLine.get(sink.line) ?? [];
    const callsAtSink = callsDecidingSink(sink, callsOnLine, graph.ir.meta.language);
    const bindsValues = callsAtSink !== callsOnLine;
    const sinkCalls = jsLike ? jsSinkCallParts(callsAtSink, sink, lineText(sink.line)) : callsAtSink;
    const hrefPinsJs = jsLike && sink.type === 'xss'
      && jsHrefAssignmentPinsJavascriptScheme(lineText(sink.line) ?? '');
    const stripHrefJsEncoderCredit = (sans: TaintSanitizer[]): TaintSanitizer[] =>
      hrefPinsJs
        ? sans.filter(s => !isValuePreservingSanitizer(s) || !sanitizerCoversSink(s, sink.type))
        : sans;

    // #1895: beside a sanitizer call, a raw value can get to the sink through
    // another statement of the line (`const v = clean(a), w = a; sink(v + w)`).
    const lineRefs = jsLike && options.jsLineValues && sinkCalls.length < callsAtSink.length
      ? sanitizerCallRefs(sanitizersByLine.get(sink.line) ?? [], sink.type) : [];

    // Check if any argument to the sink call is tainted
    for (const call of lineRefs.length > 0 ? callsAtSink : sinkCalls) {
      const inSink = sinkCalls.includes(call);
      const laterRows = readsArgumentRows ? laterArgumentRows(call, sourceLines) : undefined;
      for (const arg of call.arguments) {
        // Skip safe argument positions when the sink specifies dangerous ones.
        // execSync(cmd, opts) has arg_positions: [0] — only arg 0 (the
        // command string) is a sink; arg 1 (options with cwd) is safe.
        if (inSink && sink.argPositions && sink.argPositions.length > 0) {
          if (!sink.argPositions.includes(arg.position)) {
            continue;
          }
        }
        // Match set:
        //   - bare identifier args → arg.variable
        //   - compound expressions (e.g. `"..." + v`, `fmt.Sprintf(t, v)`) →
        //     any use at the sink line whose reaching def is tainted, since
        //     the compound expression cannot be reduced to a single variable
        //     name but its constituent identifiers appear in usesAtSink.
        //     (cognium-dev #243 — Go loop-carried range / helper-var shapes.)
        //   - `cmd + bar` still has arg.variable set to the first identifier.
        //     A constant prefix must not hide a later tainted operand
        //     (cognium-dev#627).
        const expr = typeof arg.expression === 'string' ? arg.expression : '';
        // cognium-dev#563: a JS/TS template literal names its first
        // interpolated identifier as `arg.variable`; a sanitized first value
        // (`${n}` from `parseInt`) must not hide a raw `${to}` after it.
        // #1770: a JS/TS `+` names the first bare identifier operand, so in
        // `parts.join('') + tail` it is `tail`, and `parts` was never checked.
        const compoundConcat = !!arg.variable && expr !== arg.variable && (
          (javaConcat && concatOutsideStrings(expr)) ||
          (jsLike && (templateInterpolationCount(expr) > 1 || jsConcatOutsideStrings(expr))));
        // A `global.x` read names `global` as its variable; the use the DFG
        // records for it is `global.x` (#1372).
        // #1924: an argument written below the call's row (`db.query(⏎ sql⏎ )`)
        // has its uses, and the sanitizers around them, on its own rows.
        const rows = laterRows?.get(arg.position) ?? [];
        // `http.request({ hostname, headers: { 'Content-Length': body.length } })`:
        // only what names the address counts for ssrf.
        const address = jsLike && sink.type === 'ssrf' ? jsRequestAddressText(expr) : expr;
        const usesOfArg = rows.length === 0 ? usesAtSink : [...usesAtSink, ...rows.flatMap(r => usesByLine.get(r) ?? [])];
        const callsOfArg = rows.length === 0 ? callsAtSink : [...callsAtSink, ...rows.flatMap(r => callsByLine.get(r) ?? [])];
        const candidateUses = arg.variable && !compoundConcat && address === expr
          ? usesOfArg.filter(u => u.variable === arg.variable ||
              (jsLike && /^(?:global|globalThis)\./.test(u.variable) &&
                u.variable.startsWith(`${arg.variable}.`) && expr.includes(u.variable)) ||
              (jsLike && memberOf(arg.variable!, u, sink.line)))
          : usesOfArg;
        {
          // Find if this variable use is tainted
          for (const use of candidateUses) {
            if (use.def_id !== null) {
              if (allTaintedDefIds.has(use.def_id)) {
                // For compound expressions, require the identifier to appear
                // in this arg's expression text (word-boundary) so we don't
                // credit uses that belong to sibling args or unrelated call
                // parts on the same line.
                if (!arg.variable || compoundConcat || address !== expr) {
                  if (typeof arg.expression !== 'string' || arg.expression.length === 0) continue;
                  const re = new RegExp(`(?:^|[^A-Za-z0-9_$])${use.variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`);
                  // #1893: `id` in the query text `'… WHERE id = ? '` is no use of a variable.
                  if (!re.test((bindsValues ? maskJsLiterals(address) : undefined) ?? address)) continue;
                }
                if (!inSink && !jsRawOnLine(jsLine!, sink.line, use.variable, lineRefs, sink.type)) continue;
                // #1773: the argument keeps none of this operand's text for this
                // sink (`ids.map(() => '?').join(',')`, `ids.length`).
                const dropped = inSink ? operandDropped?.(expr, use.variable, sink.line) : undefined;
                if ((dropped === 'all' || dropped?.has(sink.type)) && !jsCallbackMayStore(expr) && !callbackStoredOnTheWay(use.def_id)) continue;
                const taintInfo = taintByDefId.get(use.def_id);
                if (jsLike && taintInfo && arg.variable?.startsWith(`${use.variable}.`) && readsOnlyConfiguration(taintInfo.sourceLine)) continue;
                // #589: taint that survived only an HTML-encoder hop is clean for
                // every sink type except the ones it still reaches.
                if (taintInfo?.survivesOnlyFor && !taintInfo.survivesOnlyFor.has(sink.type)) continue;
                if (taintInfo) {
                  // Check if sanitized.
                  //
                  // cognium-dev #238 — pass a SanitizerCheckCtx so
                  // checkSanitized can walk the DFG backward from the sink
                  // use's reaching def, crediting sanitizers along the
                  // sanitize-then-sink chain (`safe = escape(x); sink(safe)`).
                  // Cycle-safe + bounded (hop cap 32).
                  // A sanitizer on the sink line covers its own operand, not
                  // every operand (#641). `escape(a) + b` still reaches the
                  // sink through `b`. An earlier `b = escape(b)` still credits.
                  let sanMap = sanitizersWithSpans();
                  if (hrefPinsJs) {
                    const at = sanMap.get(sink.line);
                    if (at) {
                      const kept = stripHrefJsEncoderCredit(at);
                      if (kept.length) sanMap.set(sink.line, kept);
                      else sanMap.delete(sink.line);
                    }
                  }
                  const sanitizersOfArg = stripHrefJsEncoderCredit(
                    [sink.line, ...rows].flatMap(r => sanitizersByLine.get(r) ?? []),
                  );
                  if (rows.length > 0 && sanitizersOfArg.length > 0) {
                    sanMap = new Map(sanMap).set(sink.line, sanitizersOfArg);
                  }
                  if (
                    identifierOutsideSanitizerCalls(
                      use.variable,
                      callsOfArg,
                      sanitizersOfArg,
                      sink.type,
                      jsLine,
                    )
                  ) {
                    const stripped = new Map(sanMap);
                    const kept = sanitizersOfArg.filter(
                      s => !sanitizerCoversSink(s, sink.type),
                    );
                    if (kept.length === 0) stripped.delete(sink.line);
                    else stripped.set(sink.line, kept);
                    sanMap = stripped;
                  }
                  const isSanitized = checkSanitized(
                    taintInfo.line,
                    sink.line,
                    sink.type,
                    sanMap,
                    {
                      startDefId: use.def_id,
                      chainsByToDef: graph.chainsByToDef,
                      defById,
                      keepsRaw: () => rawValueReachesThroughCompound(
                        use.def_id as number, taintInfo.sourceLine, sink.type, graph.chainsByToDef, defById, lineText, sanitizersByLine,
                      ),
                      // #1792: `n = Number(a); s = a + n` keeps `a` raw.
                      ...(rawReach ? {
                        rawPathExists: () => rawReach([use.def_id as number], sink.line, taintInfo.sourceLine, sink.type),
                      } : {}),
                    }
                  );
                  // #1372: a JSON call earlier on this value's path, before a
                  // later assignment the walk above starts from.
                  const jsonCredit = taintInfo.jsonTransforms?.some(s => transformCoversSink(s, sink.type)) ?? false;
                  if (!isSanitized.sanitized && !jsonCredit) {
                    // Find the source
                    const source = sources.find(s => s.line === taintInfo.sourceLine);
                    if (source) {
                      // Record the flow
                      const flow = buildTaintFlow(
                        source,
                        sink,
                        taintInfo,
                        jsLike && source.type !== 'interprocedural_param' ? nameAssignedOn(graph, source.line, taintInfo.variable, taintInfo.defId) : undefined,
                      );
                      flows.push(flow);

                      // Record reachable sink
                      const existingSources = reachableSinks.get(sink) ?? [];
                      if (!existingSources.some(s => s.line === source.line)) {
                        existingSources.push(source);
                      }
                      reachableSinks.set(sink, existingSources);
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  // Dedup: multiple uses of the same tainted variable at the same sink line
  // (e.g. `x = f(x)` or repeated identifier occurrences in a concat
  // expression) can emit duplicate flows with the same (source_line,
  // sink_line, path). Collapse on the source/sink/path key so downstream
  // dedup on (source_line, sink_line, sink_type) still sees a single record
  // and reachableSinks reflects unique source→sink pairs.
  const seen = new Set<string>();
  const deduped: TaintFlow[] = [];
  for (const f of flows) {
    const key = `${f.source.line}|${f.sink.line}|${f.sink.type}|${f.path.map(p => p.variable).join('>')}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }

  return { taintedVars, flows: deduped, reachableSinks };
}

/**
 * Find initial tainted definitions from sources.
 */
/**
 * The name a source reads first, from its location: `req` in
 * `req.query in get_handler`, `readFileSync` in `readFileSync() in load`.
 * Undefined when the location does not start with one.
 */
function sourceRootName(source: TaintSource): string | undefined {
  return /^([A-Za-z_$][\w$]*)(?:[.[\]'"][\w$.[\]'"]*)?(?:\(\))? in [^\n]*$/.exec(source.location ?? '')?.[1];
}

/**
 * #1754: `def` is a JS/TS in-place update (`x.push(…)`, `x += …`) on or just
 * after the source's line whose own value does not carry the source:
 * `for (const k of Object.keys(req.query)) { where.push('col = ?'); }` adds a
 * constant. Such a def takes taint only through the values it reads.
 *
 * The value carries the source when it reads the source's root name, or a
 * name that the source's line binds or reads and that is not itself seeded
 * there: a destructured loop variable (`for (const [k, v] of
 * Object.entries(req.query))`) or a callback parameter (`(err, data) => {`)
 * has no seeded def, so the update is where its taint starts. `seeded` holds
 * the names seeded on the source's line; taint reaches the update from those
 * through the graph. False whenever the source's root name is unknown.
 */
function updateLacksSource(
  def: DFGDef,
  source: TaintSource,
  lineText: (line: number) => string | undefined,
  seeded: ReadonlySet<string>,
): boolean {
  const root = sourceRootName(source);
  if (!root) return false;
  const update = inPlaceUpdateSpan(def, lineText);
  const span = update ?? (startsStatementOnConditionRow(def, lineText) ? defValueSpan(def, lineText) : undefined);
  const sourceText = lineText(source.line);
  if (!span || sourceText === undefined) return false;
  const value = blankStringLiterals(span.text);
  // What an assignment holds counts only when all of it was read; a `/` may start a pattern that cuts it short.
  if (!update && (span.open || value.includes('/'))) return false;
  if (readsName(value, root)) return false;
  // The source's line apart from this update's own text.
  let rest = sourceText;
  if (def.line === source.line && def.column !== undefined) {
    const end = span.column + (span.text.split('\n', 1)[0] ?? '').length;
    rest = rest.slice(0, def.column) + ' '.repeat(Math.max(0, end - def.column)) + rest.slice(end);
  }
  rest = blankStringLiterals(rest);
  for (const name of readNames(value)) {
    if (!seeded.has(name) && readsName(rest, name)) return false;
  }
  return true;
}

/** #1768: whether the value of the in-place update `def` reads no name outside `names`. */
function updateReadsOnly(
  def: DFGDef,
  lineText: (line: number) => string | undefined,
  names: ReadonlySet<string>,
): boolean {
  const span = inPlaceUpdateSpan(def, lineText);
  return !!span && [...readNames(blankStringLiterals(span.text))].every(n => names.has(n));
}

/** Whether `text` has `name` as a whole identifier, not after a `.`. */
function readsName(text: string, name: string): boolean {
  return new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(text);
}

/** The identifiers `text` reads: not property names after a `.`, and not names it calls. */
function readNames(text: string): Set<string> {
  const names = new Set<string>();
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (!/[A-Za-z_$]/.test(c) || (i > 0 && /[\w$.]/.test(text[i - 1]))) {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < text.length && /[\w$]/.test(text[j])) j++;
    let k = j;
    while (k < text.length && (text[k] === ' ' || text[k] === '\t')) k++;
    if (text[k] !== '(') names.add(text.slice(i, j));
    i = j;
  }
  return names;
}

/** Locations of sources that name exactly one parameter binding (#586, #587, #2118). */
const PARAM_SCOPED_SOURCE_RE = /^(?:GraphQL \w+\.\w+ resolver args|Express handler destructured request|Express handler request parameter|Go parameter) /;

/** A source of `jsLoopValues`: `id of req.query.ids`. */
export const isJsLoopSource = (source: TaintSource): boolean =>
  source.variable !== undefined && source.location.startsWith(`${source.variable} of `);

const IDENT_START = /[A-Za-z_$]/;
const IDENT_PART = /[\w$]/;
const WORD_CHAR = /\w/;
const isSpace = (ch: string): boolean => ch.trim() === '';

/**
 * The method a call source's location names: `readFileSync` in
 * `"readFileSync() in load"` or `"fs.readFileSync()"`. Same result as
 * `/([A-Za-z_$][\w$]*)\s*\(\)(?:\s+in\b|$)/.exec(location)?.[1]`, scanned by
 * hand so a long run of name characters does not backtrack.
 */
export function calledMethodInLocation(location: string): string | undefined {
  for (let at = location.indexOf('()'); at >= 0; at = location.indexOf('()', at + 1)) {
    const after = at + 2;
    if (after < location.length) {
      let w = after;
      while (w < location.length && isSpace(location[w]!)) w++;
      if (w === after || location.slice(w, w + 2) !== 'in' || WORD_CHAR.test(location[w + 2] ?? '')) continue;
    }
    let end = at;
    while (end > 0 && isSpace(location[end - 1]!)) end--;
    let start = end;
    while (start > 0 && IDENT_PART.test(location[start - 1]!)) start--;
    while (start < end && !IDENT_START.test(location[start]!)) start++;
    if (start < end) return location.slice(start, end);
  }
  return undefined;
}

/**
 * cognium-dev the callback parameters on a call source's line that the
 * source call itself reads. In
 * `fs.readdirSync(dir).map((e) => fs.readFileSync(path.join(dir, e)))` the
 * read is the source and `e` shares its line, but `e` is bound before the read
 * runs, so the read's content cannot define it. Seeding `e` made the content
 * taint the read's own path argument. A parameter the call does not read
 * (`getInput().map((x) => x)`) is still seeded.
 */
function paramsConsumedBySourceCall(
  source: TaintSource,
  defsOnLine: DFGDef[],
  calls: CallInfo[] | undefined,
): Set<string> | null {
  if (source.type === 'interprocedural_param' || !calls) return null;
  const method = source.method ?? calledMethodInLocation(source.location ?? '');
  if (!method) return null;
  const params = defsOnLine.filter(d => d.kind === 'param' && /^[A-Za-z_$][\w$]*$/.test(d.variable));
  if (params.length === 0) return null;
  const out = new Set<string>();
  for (const call of calls) {
    if (call.method_name !== method) continue;
    for (const p of params) {
      const re = new RegExp(String.raw`(?<![.\w$])${p.variable.replace(/\$/g, '\\$')}(?![\w$])`);
      if (call.arguments.some(a => re.test(a.expression))) out.add(p.variable);
    }
  }
  return out.size > 0 ? out : null;
}

/**
 * #1768: the parameters a property read source reads as keys: in
 * `FIELDS.forEach((f) => { … req.body[f] … })` the read of `req.body[f]`
 * reads `f`, so `f` was bound before it and is not its value.
 */
function paramsReadBySource(source: TaintSource, defsOnLine: readonly DFGDef[]): Set<string> | null {
  const root = sourceRootName(source);
  if (!root || source.method || calledMethodInLocation(source.location ?? '')) return null;
  const location = source.location ?? '';
  const read = readNames(blankStringLiterals(location.slice(0, location.lastIndexOf(' in '))));
  read.delete(root);
  const out = new Set<string>();
  for (const d of defsOnLine) if (d.kind === 'param' && read.has(d.variable)) out.add(d.variable);
  return out.size > 0 ? out : null;
}

/** #1768: whether `text` is a list or object of literals only. */
function isJsLiteralList(text: string): boolean {
  let t = text.trim().replace(/;$/, '').replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, '0');
  if (t.startsWith('Object.freeze(') && t.endsWith(')')) t = t.slice('Object.freeze('.length, -1).trim();
  if (!t.startsWith('[') && !t.startsWith('{')) return false;
  // Only brackets, commas, numbers, blanked strings and `key:` names.
  for (let i = 0; i < t.length; i++) {
    const c = t[i]!;
    if (/[\s[\]{},:0-9.-]/.test(c)) continue;
    if (!/[A-Za-z_$]/.test(c)) return false;
    while (i + 1 < t.length && /[\w$]/.test(t[i + 1]!)) i++;
    while (i + 1 < t.length && /\s/.test(t[i + 1]!)) i++;
    if (t[i + 1] !== ':') return false;
  }
  return true;
}

/** #1768: array methods that neither change the list they are called on nor return it. */
const JS_READ_ONLY_LIST_METHODS: ReadonlySet<string> = new Set([
  'at', 'concat', 'entries', 'every', 'filter', 'find', 'findIndex', 'findLast', 'findLastIndex', 'flat', 'flatMap',
  'forEach', 'includes', 'indexOf', 'join', 'keys', 'lastIndexOf', 'map', 'reduce', 'reduceRight', 'slice', 'some',
  'toReversed', 'toSorted', 'toSpliced', 'values', 'with',
]);

/** #1768: answers of `isJsListNeverChanged`, per propagation run. */
const jsListNeverChangedCache = new WeakMap<object, Map<string, boolean>>();

/**
 * #1768: whether no use of the list `name` in the file can change its entries.
 * A `const` keeps the array, not what is in it: `FIELDS.push(x)`,
 * `FIELDS[1] = x`, `const more = FIELDS; more.push(x)` and a callback that
 * writes to it all do. Only uses known to leave it alone are accepted: its
 * declaration, a read-only method, `.length`, an entry read by index, a spread,
 * `for (… of name)` and `new Set(name)`. The text is read as it is, so a use in
 * a string counts too; that only keeps a finding.
 */
function isJsListNeverChanged(
  name: string,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: (line: number) => string | undefined,
): boolean {
  let byName = jsListNeverChangedCache.get(defsByLine);
  if (!byName) { byName = new Map(); jsListNeverChangedCache.set(defsByLine, byName); }
  const known = byName.get(name);
  if (known !== undefined) return known;
  const lines: string[] = [];
  for (let n = 1, line = lineText(n); line !== undefined; line = lineText(++n)) {
    lines.push(/^\s*(?:\/\/|\/?\*)/.test(line) ? '' : line);
  }
  const text = lines.join('\n');
  let unchanged = true;
  for (let at = text.indexOf(name); at >= 0 && unchanged; at = text.indexOf(name, at + name.length)) {
    if (isIdentChar(text[at - 1]) || isIdentChar(text[at + name.length])) continue;
    unchanged = jsUseLeavesList(text.slice(Math.max(0, at - 40), at).trimEnd(), text.slice(at + name.length, at + name.length + 200).trimStart());
  }
  byName.set(name, unchanged);
  return unchanged;
}

/** #1768: whether a list name between `before` and `after` is a use that cannot change the list. */
function jsUseLeavesList(before: string, after: string): boolean {
  if (before.endsWith('...')) return true;
  // `other.NAME` is another object's property.
  if (before.endsWith('.')) return true;
  if (/(?:^|[^\w$.])const$/.test(before)) return true;
  if (after.startsWith('[')) return /^\[[^[\]]*\](?!\s*(?:[.[]|[-+*/%&|^?<>]*=(?!=)|\+\+|--))/.test(after);
  const member = /^\??\.\s*([A-Za-z]+)\s*(\(?)/.exec(after);
  if (member) {
    if (member[1] === 'length') return member[2] === '';
    if (!JS_READ_ONLY_LIST_METHODS.has(member[1]!) || member[2] === '') return false;
    // A callback's third parameter (`reduce`: fourth) is the list itself.
    const params = /^\s*(?:async\s*)?(?:function\b[^(]*)?\(([^()]*)\)/.exec(after.slice(member[0].length));
    return !params || params[1]!.split(',').length < 3;
  }
  if (!after.startsWith(')')) return false;
  return /(?:^|[^\w$])(?:of|new\s+Set\s*\()$/.test(before);
}

/**
 * #1768: whether every entry of `text` is an entry of a constant list: a
 * literal list, or a `const` initialised with one on its own line, past steps
 * that only keep or reorder entries.
 */
function isJsConstantListReceiver(
  text: string,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: (line: number) => string | undefined,
): boolean {
  const receiver = jsPassThroughRoot(text);
  if (receiver.startsWith('[')) return isJsLiteralList(receiver);
  if (!/^[A-Za-z_$][\w$]*$/.test(receiver)) return false;
  let found = false;
  for (const defs of defsByLine.values()) {
    for (const d of defs) {
      if (d.variable !== receiver) continue;
      const m = new RegExp(`^\\s*(?:export\\s+)?const\\s+${receiver.replace(/\$/g, '\\$')}\\s*=(.*)$`).exec(lineText(d.line) ?? '');
      if (!m || !isJsLiteralList(m[1]!)) return false;
      found = true;
    }
  }
  return found && isJsListNeverChanged(receiver, defsByLine, lineText);
}

/**
 * #1768: the graph's barrier definitions, and the JS/TS locals assigned a step
 * over a constant list (`const cols = FIELDS.filter((f) => req.body[f])`):
 * the graph links them to every name on their line, the callback's included,
 * but they hold entries of the list only.
 */
function jsWithConstantEntryBarriers(
  graph: CodeGraph,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: (line: number) => string | undefined,
): ReadonlySet<number> {
  let out: Set<number> | undefined;
  for (const [line, defs] of defsByLine) {
    const text = lineText(line);
    if (!text || ![...JS_PASS_THROUGH_STEPS].some(m => text.includes(`.${m}(`))) continue;
    for (const def of defs) {
      if (def.kind !== 'local' || !jsHoldsConstantEntries(def, defsByLine, lineText)) continue;
      out ??= new Set(graph.taintBarrierDefIds);
      out.add(def.id);
    }
  }
  return out ?? graph.taintBarrierDefIds;
}

/** #1768: `text` is one member and call chain, with no operator outside its brackets. */
function jsIsOneChain(text: string): boolean {
  const masked = maskJsLiterals(text);
  if (masked === undefined) return false;
  let depth = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth === 0 && '+-*/%?:|&,<>=!~^`'.includes(c) && !(c === '?' && masked[i + 1] === '.')) return false;
    else if (depth === 0 && isSpace(c) && i + 1 < masked.length && !isSpace(masked[i + 1]!) && masked[i + 1] !== '.' && i > 0 && masked[i - 1] !== '.') return false;
  }
  return depth === 0;
}

/**
 * #1768: a seed whose value maps the request read
 * through a function (`const safe = req.body.items.map((v) => escapeHtml(v))`)
 * holds what that function returns: it survives only for the sink types the
 * function does not clean, as a hop through such a value does (#1773), and
 * not at all when it returns numbers (`map((n) => parseFloat(n))`).
 */
function jsMappedSeed(
  tv: TaintedVariable,
  defById: ReadonlyMap<number, DFGDef>,
  lineText: (line: number) => string | undefined,
  operandDropped: JsOperandDropped,
): TaintedVariable[] {
  const def = defById.get(tv.defId);
  const value = def ? jsAssignedValueText(def, lineText)?.trim() : undefined;
  if (!value || !(value.includes('.map(') || value.includes('.flatMap(')) || !jsIsOneChain(value)) return [tv];
  let end = 0;
  while (end < value.length && /[\w$]/.test(value[end]!)) end++;
  const dropped = end > 0 ? operandDropped(value, value.slice(0, end), tv.line) : undefined;
  if (dropped === 'all') return [];
  if (!dropped) return [tv];
  return [{ ...tv, survivesOnlyFor: new Set([...(tv.survivesOnlyFor ?? SINK_TYPES)].filter(t => !dropped.has(t))) }];
}

/** #1768: the line at or above `from` where `expression` starts (`from` when not found). */
function jsExpressionLine(expression: string, from: number, lineText: (line: number) => string | undefined): number {
  const first = expression.split('\n', 1)[0]!.trim();
  for (let line = from; line > 0 && line > from - 50; line--) {
    if (lineText(line)?.includes(first)) return line;
  }
  return from;
}

/** #1768: `def` is assigned a value that holds only entries of a constant list. */
function jsHoldsConstantEntries(
  def: DFGDef,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: (line: number) => string | undefined,
): boolean {
  const value = jsAssignedValueText(def, lineText)?.trim();
  return value !== undefined && isJsConstantListReceiver(value.endsWith(';') ? value.slice(0, -1) : value, defsByLine, lineText);
}

/** #1768: those of `params` that the callback text `fn` binds in its parameter list. */
function jsCallbackHeadParams(fn: string, params: readonly DFGDef[]): string[] {
  // The parameter list: the text before `=>`, or before the body of a `function`.
  const arrow = fn.indexOf('=>');
  const head = fn.slice(0, arrow >= 0 ? arrow : Math.max(0, fn.indexOf('{')));
  return params.map(p => p.variable).filter(v =>
    new RegExp(String.raw`(?<![\w$])${v.replace(/\$/g, '\\$')}(?![\w$])`).test(head));
}

/**
 * #1768: the parameters of a callback that a call-argument source on its line
 * stands for, when the call is a synchronous array method over a constant
 * list: in `ALLOWED.forEach((f) => { if (req.body[f]) … })` the callback
 * reads the request, which makes its argument text a source, but `f` is an
 * entry of `ALLOWED`. Such a parameter is not seeded. A receiver that is not a
 * literal list, or a `const` initialised with one on its own line, keeps the
 * seed.
 */
function jsConstantListCallbackParams(
  source: TaintSource,
  defsOnLine: readonly DFGDef[],
  calls: readonly CallInfo[] | undefined,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: ((line: number) => string | undefined) | undefined,
): Set<string> | null {
  if (source.variable || !calls || !lineText) return null;
  const params = defsOnLine.filter(d => d.kind === 'param');
  if (params.length === 0) return null;
  const out = new Set<string>();
  for (const call of calls) {
    if (!JS_SYNC_CALLBACK_METHODS.has(call.method_name) || !call.receiver) continue;
    const fn = call.arguments.find(a => a.position === 0);
    if (!fn || source.location !== `${fn.expression} in ${call.in_method || 'anonymous'}`) continue;
    if (!isJsConstantListReceiver(call.receiver, defsByLine, lineText)) continue;
    for (const v of jsCallbackHeadParams(fn.expression, params)) out.add(v);
  }
  return out.size > 0 ? out : null;
}

/**
 * #1768: the parameters of a callback opened on the line after a callback over
 * a constant list, when its own call is over constant entries too: the same or
 * another constant list, or the local that line keeps from one
 * (`const present = FIELDS.filter((f) => f in req.body);`). Any other receiver
 * (`req.body.extra`, a local that `map` fills) keeps the seed.
 */
function jsConstantListParamsAfter(
  line: number,
  calls: readonly CallInfo[] | undefined,
  defsByLine: ReadonlyMap<number, DFGDef[]>,
  lineText: (line: number) => string | undefined,
): Set<string> {
  const out = new Set<string>();
  const seeded = new Set<string>();
  const params = (defsByLine.get(line + 1) ?? []).filter(d => d.kind === 'param');
  if (params.length === 0) return out;
  const kept = /^\s*const\s+([A-Za-z_$][\w$]*)\s*=(.*)$/.exec(lineText(line) ?? '');
  const keptIsConstant = !!kept && isJsConstantListReceiver(kept[2]!.trim().replace(/;$/, ''), defsByLine, lineText);
  for (const call of calls ?? []) {
    if (!JS_SYNC_CALLBACK_METHODS.has(call.method_name) || !call.receiver) continue;
    const fn = call.arguments.find(a => a.position === 0);
    if (!fn) continue;
    const constant = (keptIsConstant && jsPassThroughRoot(call.receiver) === kept![1])
      || isJsConstantListReceiver(call.receiver, defsByLine, lineText);
    for (const v of jsCallbackHeadParams(fn.expression, params)) (constant ? out : seeded).add(v);
  }
  for (const v of seeded) out.delete(v);
  return out;
}

const isIdentChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c === '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));

const CONDITION_HEADER = /^(?:\}\s*)?(?:else\s+)?(?:if|while)\s*\(/;
/** #1955: in JS/TS, what a `for (…)` header binds is seeded by name. */
const JS_HEADER = /^(?:\}\s*)?(?:else\s+)?(?:if|while|for(?:\s+await)?)\s*\(/;

/**
 * True when `code` (one trimmed source line) is an `if` / `else if` / `while`
 * header (JS/TS: or a `for` header) whose parentheses close on that same line.
 */
function isCompleteConditionHeader(code: string | undefined, jsLike: boolean): boolean {
  if (!code) return false;
  const m = (jsLike ? JS_HEADER : CONDITION_HEADER).exec(code);
  if (!m) return false;
  // Blank out string / char literals so their parens do not count.
  const text = code.slice(m[0].length - 1).replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g, '""');
  let depth = 0;
  for (const ch of text) {
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return true;
  }
  return false;
}

/**
 * True when `code` (one trimmed source line) holds a second statement after a
 * `;` (`a := f(); b := "x"`). A `for (…;…;…)` header and a trailing comment
 * or closing brace do not count.
 */
function hasSecondStatement(code: string | undefined): boolean {
  if (!code || /^for\b/.test(code)) return false;
  const text = code.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g, '""');
  return /;\s*(?!\/\/|\/\*|#|\}|\)|$)\S/.test(text);
}

/**
 * #490: on a line that holds several statements, true when the one statement
 * that defines `variable` is positively known not to read `via`. The data-flow
 * graph links a use to every definition on its line, so in
 * `const q = req.query.q; const tool = "ls";` the handler parameter `req` would
 * otherwise reach `tool`. Returns false whenever the defining statement cannot
 * be isolated (no match, more than one match, a destructuring or other form the
 * scan does not read) so the line-granular behaviour is kept.
 */
function lineDefinitionLacksUse(row: RowScan, variable: string, via: string): boolean {
  if (!/^[A-Za-z_$][\w$]*$/.test(variable) || !/^[A-Za-z_$][\w$]*$/.test(via)) return false;
  let value = row.values.get(variable);
  if (value === undefined) row.values.set(variable, (value = onlyValueOnLine(row, variable) ?? null));
  if (value === null) return false;
  const key = `${variable} ${via}`;
  let lacks = row.lacks.get(key);
  // An identifier inside a literal (`$"make {q}"`, `f"{q}"`, `${q}`) counts as a read.
  if (lacks === undefined) row.lacks.set(key, (lacks = !new RegExp(String.raw`(?<![.\w$])${via.replace(/\$/g, '\\$')}(?![\w$])`).test(value)));
  return lacks;
}

/**
 * What the two scans above found on a row. On a row that holds many functions
 * each of its definitions is linked to each of its uses, so the same questions
 * come again and again for one long text. Only the last row is kept.
 */
interface RowScan {
  code: string;
  hasSecond?: boolean;
  /** The row without the content of its literals; undefined when a `/` is left that may open a regex. */
  text?: string;
  /** By variable, the text of its one initializer; null when it cannot be told. */
  values: Map<string, string | null>;
  /** By `variable via`, whether that initializer does not read `via`. */
  lacks: Map<string, boolean>;
}
let lastRow: RowScan | undefined;
function rowScan(code: string): RowScan {
  if (lastRow?.code !== code) {
    // Blank string / char / template literals so `;` and identifiers inside them do not count.
    // Drop a trailing `//` comment. Any `/` left over may open a regex literal
    // (`/;/.test(q)`) whose `;` or `=` would mislead the scan, so keep the
    // line-granular behaviour.
    const text = code
      .replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g, m => '"' + ' '.repeat(Math.max(0, m.length - 2)) + '"')
      .replace(/(^|[\s;{}])\/\/.*$/, '$1');
    lastRow = { code, values: new Map(), lacks: new Map(), ...(text.includes('/') ? {} : { text }) };
  }
  return lastRow!;
}

/** The text of the one initializer `variable` has on the row, or undefined when it cannot be isolated. */
function onlyValueOnLine({ code, text }: RowScan, variable: string): string | undefined {
  if (text === undefined) return undefined;
  const name = variable.replace(/\$/g, '\\$');
  // A second write to the variable on the line (compound assignment, `++`/`--`,
  // or a destructuring assignment target such as `[a, b] = [b, a]`) means the
  // first initializer is not its only value.
  if (new RegExp(String.raw`(?<![.\w$])${name}\s*(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*%&|^])=`).test(text)) return undefined;
  if (new RegExp(String.raw`(?<![.\w$])${name}\s*(?:\+\+|--)|(?:\+\+|--)\s*${name}(?![\w$])`).test(text)) return undefined;
  for (const d of text.matchAll(/[\[{]([^[\]{}]*)[\]}]\s*=(?![=>])/g)) {
    if (new RegExp(String.raw`(?<![.\w$])${name}(?![\w$])`).test(d[1]!)) return undefined;
  }
  const declRe = new RegExp(String.raw`(?<![.\w$])${name}\s*(?::=|=|:[^=;]*=)(?![=>])`, 'g');
  const matches = [...text.matchAll(declRe)];
  if (matches.length !== 1) return undefined;
  const m = matches[0]!;
  // The initializer runs to the next `;` at its own nesting depth, or to the
  // closer of the block / call it sits in. When neither is on this line the
  // initializer wraps (`'ls ' +` / `(` then `q);` below), so it cannot be judged.
  let depth = 0;
  let end = -1;
  for (let i = m.index! + m[0].length; i < text.length; i++) {
    const c = text[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (--depth < 0) { end = i; break; } }
    else if (c === ';' && depth === 0) { end = i; break; }
  }
  if (end < 0) return undefined;
  const bounded = text.slice(m.index! + m[0].length, end).trim();
  if (bounded === '' || /[-+*%&|^!~<>=?:,.([{]$/.test(bounded)) return undefined;
  // The original text of the initializer: blanking keeps offsets.
  return code.slice(m.index! + m[0].length, end);
}

/**
 * #1305 E2: the names a JavaScript / TypeScript `catch (…)` clause at the start
 * of `code` (one trimmed source line) binds: `e` in `} catch (e: unknown) {`,
 * `message` in `catch ({ message })`. Empty when the line opens no catch clause.
 */
/**
 * The parameter names of a callback whose body opens at the end of `code`
 * (`(req, res) => {`, `async function (req, res) {`), or undefined when the
 * line does not end by opening one.
 */
function callbackOpenedParams(code: string | undefined): string[] | undefined {
  let head = (code ?? '').trimEnd();
  if (!head.endsWith('{')) return undefined;
  head = head.slice(0, -1).trimEnd();
  const arrow = head.endsWith('=>');
  if (arrow) head = head.slice(0, -2).trimEnd();
  if (!head.endsWith(')')) return undefined;
  const open = head.lastIndexOf('(');
  if (open < 0) return undefined;
  const list = head.slice(open + 1, -1);
  if (list.includes(')')) return undefined;
  // `function name(` before the list when it is not an arrow
  if (!arrow && !/\bfunction\b/.test(head.slice(0, open))) return undefined;
  const names = list.split(',')
    .map(p => p.trim().replace(/^\.\.\./, '').split(/[:=\s]/)[0]!)
    .filter(p => /^[A-Za-z_$][\w$]*$/.test(p));
  return names.length > 0 ? names : undefined;
}

/**
 * #1305: true when `def` is the binding of a `catch (…)` clause written on its
 * own line, as in a one-line `try { … } catch (e) { … }`. The caught error is
 * the program's own value, not a continuation of an expression on that line.
 */
function isInlineCatchBinding(def: DFGDef, raw: string | undefined): boolean {
  const column = def.column;
  if (column === undefined || !raw || !raw.includes('catch')) return false;
  // A minified row is asked once for each of its thousands of definitions.
  if (lastCatches?.raw === raw) lastCatches.raw = raw;
  else {
    lastCatches = { raw, at: [...raw.matchAll(/\bcatch\s*\([^)]*\)/g)].map(m => [m.index, m.index + m[0].length]) };
  }
  // The last one that starts at or before the column; they are in order and apart.
  let low = 0;
  let high = lastCatches.at.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (lastCatches.at[middle]![0] <= column) low = middle + 1;
    else high = middle;
  }
  return low > 0 && column < lastCatches.at[low - 1]![1];
}

let lastCatches: { raw: string; at: Array<[from: number, to: number]> } | undefined;

function catchBindingNames(code: string | undefined): Set<string> {
  const m = code ? /^(?:\}\s*)?catch\s*\(([^)]*)\)/.exec(code) : null;
  if (!m) return new Set();
  const binding = /^\s*[{[]/.test(m[1]!) ? m[1]! : m[1]!.split(':')[0]!;
  return new Set(binding.match(/[A-Za-z_$][\w$]*/g) ?? []);
}

function findInitialTaint(
  sources: TaintSource[],
  callsByLine: Map<number, CallInfo[]>,
  defsByLine: Map<number, DFGDef[]>,
  chainsByFromDef: Map<number, DFGChain[]>,
  jsLike = false,
  lineText?: (line: number) => string | undefined,
): TaintedVariable[] {
  const tainted: TaintedVariable[] = [];

  for (const source of sources) {
    // Find definitions on the same line as the source
    const defsOnLine = defsByLine.get(source.line) ?? [];
    // cognium-dev#490: `q := r.FormValue("q"); x := "fixed"` puts two
    // statements on the source line. Only the source's own binding, and a
    // same-line definition the data-flow graph derives from it
    // (`w := r.FormValue("w"); cmd := "x " + w`), is tainted; an unrelated
    // neighbour statement's definition is not.
    let seedable: Set<number> | null = null;
    // The whole line, not just the text from the source: a statement before the
    // read (`const tool = "ls"; const q = req.query.q;`) is a second statement too.
    const lineCode = lineText?.(source.line)?.trim() || source.code;
    if (source.variable && hasSecondStatement(lineCode)) {
      const own = defsOnLine.filter(d => d.variable === source.variable);
      if (own.length > 0) {
        seedable = new Set(own.map(d => d.id));
        for (const d of own) {
          for (const c of chainsByFromDef.get(d.id) ?? []) {
            const to = defsOnLine.find(o => o.id === c.to_def);
            if (!to) continue;
            // The graph links a use to every definition on its line; keep the
            // neighbour only when its own statement reads the linked variable.
            if (c.via && lineCode && lineDefinitionLacksUse(rowScan(lineCode), to.variable, c.via)) continue;
            seedable.add(c.to_def);
          }
        }
      }
    }

    const consumedParams = jsLike ? paramsConsumedBySourceCall(source, defsOnLine, callsByLine.get(source.line)) : null;
    const constantListParams = jsLike
      ? jsConstantListCallbackParams(source, defsOnLine, callsByLine.get(source.line), defsByLine, lineText)
      : null;
    const keyParams = jsLike ? paramsReadBySource(source, defsOnLine) : null;

    // #1754: in-place updates on the source line are decided once the other
    // seeds on the line are known.
    const updatesOnLine: DFGDef[] = [];
    const seededBefore = tainted.length;
    for (const def of defsOnLine) {
      if (seedable && !seedable.has(def.id)) continue;
      if (consumedParams?.has(def.variable)) continue;
      if (def.kind === 'param' && (constantListParams?.has(def.variable) || keyParams?.has(def.variable))) continue;
      // #1768: `const present = FIELDS.filter((f) => f in req.body)` holds
      // entries of `FIELDS` only, whatever the callback reads.
      if (jsLike && lineText && def.kind === 'local' && jsHoldsConstantEntries(def, defsByLine, lineText)) continue;
      if (jsLike && isInlineCatchBinding(def, lineText?.(def.line))) continue;
      // #1955: a loop value is what the header gives that name; what else the
      // row defines gets it through the graph.
      if (jsLike && isJsLoopSource(source) && def.variable !== source.variable) continue;
      // cognium-dev #308 (from cognium-ai#326 / #289): an
      // `interprocedural_param` source names exactly one parameter
      // (`source.variable`, set for Java/C#). Every parameter shares the
      // signature line, so seeding *all* param defs on that line co-tainted
      // non-taintable neighbours — `SqlConnection conn` beside
      // `string input` — and `new SqlCommand(constSql, conn)` then carried
      // the bogus taint into `cmd.ExecuteReader()`. Taintable neighbours
      // (`string tableName`) get their own source, so restricting the seed
      // to the named parameter loses nothing.
      // cognium-dev#586 / #587: framework parameter sources (GraphQL resolver
      // `args`, Express destructured request keys) also name exactly one
      // binding; `parent` / `context` / `res` share the signature line.
      if (
        (source.type === 'interprocedural_param' ||
          PARAM_SCOPED_SOURCE_RE.test(source.location ?? '') ||
          isPythonWebParamSource(source)) &&
        source.variable &&
        def.kind === 'param' &&
        def.variable !== source.variable
      ) {
        continue;
      }
      // A parameter source stands for the parameter's binding only. Other
      // definitions that share the signature line are not the parameter:
      // `const ident = async (x) => x;` defines `ident` there, and seeding it
      // tainted every `ident(…)` result with the parameter's taint (#490).
      if (source.type === 'interprocedural_param' && def.kind !== 'param') {
        continue;
      }
      // #1948: so is an assignment on the row of a condition or a loop's header.
      if (jsLike && lineText && (inPlaceUpdateSpan(def, lineText) || startsStatementOnConditionRow(def, lineText))) {
        updatesOnLine.push(def);
        continue;
      }
      tainted.push({
        variable: def.variable,
        defId: def.id,
        line: def.line,
        sourceType: source.type,
        sourceLine: source.line,
        confidence: source.confidence,
      });
    }
    const seededOnLine = new Set(tainted.slice(seededBefore).map(t => t.variable));
    // #1768: a parameter left unseeded above is bound by its call, not by
    // this source; an update that reads only such parameters does not carry it.
    const boundParams = new Set([...(constantListParams ?? []), ...(keyParams ?? [])]);
    for (const p of boundParams) seededOnLine.add(p);
    for (const def of updatesOnLine) {
      if (lineText && boundParams.size > 0 && updateReadsOnly(def, lineText, boundParams)) continue;
      if (lineText && updateLacksSource(def, source, lineText, seededOnLine)) {
        // What reads it below on this row gets its taint through the graph, too.
        if (!inPlaceUpdateSpan(def, lineText)) seededOnLine.add(def.variable);
        continue;
      }
      tainted.push({
        variable: def.variable,
        defId: def.id,
        line: def.line,
        sourceType: source.type,
        sourceLine: source.line,
        confidence: source.confidence,
      });
    }

    // Also check the next line (for cases like: String x = request.getParameter("foo"))
    //
    // cognium-dev #101 (Sprint 14 Phase E): when the source carries a binding
    // variable (Java/JS/Python now set this via the LHS-recovery postprocess
    // in `taint-matcher.ts`), restrict next-line seeding to defs whose
    // variable matches `source.variable`. Without this guard, a bare
    // declaration on `source.line + 1` (e.g. `String cmd;` immediately after
    // `String type = req.getParameter("type");`) would be marked tainted
    // purely by line adjacency, then `propagateThroughChains` carries the
    // bogus taint forward to any sink that consumes `cmd` later in the
    // method — that was the FP-03 root cause from issue #101.
    //
    // cognium-dev#596: a source inside a complete `if (…)` / `while (…)` header
    // (`if (request.getParameter("a") != null)`) is a condition, not the start
    // of an expression that continues on the next line. The next line is the
    // body, so `target = "safe";` there must not be seeded by adjacency.
    //
    // cognium-dev#563: a source line that is a complete assignment
    // (`const qty = parseInt(req.query.qty, 10);`) does not continue on the
    // next line either; a local declared there (`const label = 'units';`)
    // is a new statement and gets no taint by adjacency. JavaScript /
    // TypeScript only, the languages this was measured on: in Java the next
    // line can overwrite a servlet field (`name = "abc";`) that other
    // requests share, and SecuriBench StrongUpdates4 expects that flow kept.
    // #1768: nor, after a callback over a constant list
    // (`FIELDS.filter((f) => f in req.body);`), is a parameter of a callback
    // opened there, when that call is over constant entries too
    // (`present.forEach((f) => {`).
    const closesOwnStatement = jsLike && defsOnLine.length > 0 && /;\s*(?:\/\/.*)?$/.test(source.code ?? '');
    const nextLineConstantParams = constantListParams && lineText
      ? jsConstantListParamsAfter(source.line, callsByLine.get(source.line + 1), defsByLine, lineText)
      : null;
    const defsNextLine = isCompleteConditionHeader(source.code, jsLike)
      ? []
      : (defsByLine.get(source.line + 1) ?? []).filter(d => !(closesOwnStatement && (d.kind === 'local' || nextLineConstantParams?.has(d.variable))));
    // cognium-dev#490: a source with no binding of its own (a handler signature)
    // seeds the first body line by adjacency. When that line holds several
    // statements, a definition whose own statement reads nothing defined on the
    // source line (`const tool = "ls";` beside `const q = req.query.q;`) is not
    // a continuation of it.
    const nextCode = lineText && !source.variable ? lineText(source.line + 1)?.trim() : undefined;
    const nextMulti = !!nextCode && hasSecondStatement(nextCode);
    const sourceLineNames = [...new Set(defsOnLine.map(d => d.variable))];
    // #1305 E2: a source that ends a `try` body is followed by `} catch (e) {`.
    // The caught error is the program's own value (an `Error` it threw, with its
    // own message), not a continuation of the source's expression.
    const nextCatchNames = jsLike ? catchBindingNames(lineText?.(source.line + 1)?.trim()) : null;
    // #1305 E2: a source line that opens a callback (`app.post('/r', async (req,
    // res) => {`) seeds the first body line only when that line reads one of
    // the callback's parameters: `const started = Date.now();` takes nothing
    // from the request.
    const openedParams = jsLike && !source.variable ? callbackOpenedParams(source.code) : undefined;
    // #2118: the header of a Go function below a one-line handler is no continuation.
    const nextGoHeader = /^func[ (]/.test(lineText?.(source.line + 1) ?? '');
    for (const def of defsNextLine) {
      if (nextGoHeader && def.kind === 'param') continue;
      if (nextCatchNames?.has(def.variable)) continue;
      if (jsLike && isInlineCatchBinding(def, lineText?.(def.line))) continue;
      if (jsLike && lineText && boundParams.size > 0 && updateReadsOnly(def, lineText, boundParams)) continue;
      if (jsLike && lineText && updateLacksSource(def, source, lineText, seededOnLine)) continue;
      if (openedParams && !openedParams.some(p =>
        new RegExp(`(?<![\\w$.])${p.replace(/\$/g, '\\$')}(?![\\w$])`).test(lineText?.(source.line + 1) ?? p))) continue;
      // Only include if there's a call on the source line
      const callsOnSourceLine = callsByLine.get(source.line) ?? [];
      if (callsOnSourceLine.length > 0) {
        if (source.variable && def.variable !== source.variable) continue;
        if (nextMulti && sourceLineNames.length > 0 &&
            sourceLineNames.every(n => lineDefinitionLacksUse(rowScan(nextCode!), def.variable, n))) continue;
        tainted.push({
          variable: def.variable,
          defId: def.id,
          line: def.line,
          sourceType: source.type,
          sourceLine: source.line,
          confidence: source.confidence * 0.9, // Slightly lower confidence
        });
      }
    }

    // Bash positional params ($1..$9, $@, $*) are extracted as synthetic param
    // defs at line 0 in the DFG, but the source emission happens at the use line
    // (the line the param is referenced on). Seed by variable name against line-0
    // param defs so the taint enters the DFG. Guarded on def.kind === 'param' to
    // keep the new path narrow.
    if (source.variable) {
      const paramDefs = defsByLine.get(0) ?? [];
      for (const def of paramDefs) {
        if (def.kind === 'param' && def.variable === source.variable) {
          tainted.push({
            variable: def.variable,
            defId: def.id,
            line: def.line,
            sourceType: source.type,
            sourceLine: source.line,
            confidence: source.confidence,
          });
        }
      }
    }
  }

  return tainted;
}

/**
 * #589: true when `variable` still appears in a def expression after HTML-encoder
 * calls are masked — e.g. `escapeHtml(a) + b` keeps `b` as a raw operand.
 */
function identifierOutsideHtmlEncoderCalls(
  variable: string,
  expression: string | undefined,
  sans: TaintSanitizer[] | undefined,
): boolean {
  if (!expression || !sans || sans.length === 0) return false;
  if (!/^[A-Za-z_$][\w$]*$/.test(variable)) return false;
  const refs: SanitizerCallRef[] = [];
  for (const san of sans) {
    if (!isHtmlContextEncoder(san)) continue;
    const m = /(?:(\w+)\.)?(\w+)\(\)/.exec(san.method);
    if (!m?.[2]) continue;
    refs.push({ receiver: m[1], methodName: m[2] });
  }
  if (refs.length === 0) return false;
  const masked = maskSanitizerCalls(expression, refs);
  if (masked === expression) return false;
  const re = new RegExp(
    `(?:^|[^A-Za-z0-9_$])${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`,
  );
  return re.test(blankStringLiterals(masked));
}

/**
 * #1792: a JS/TS numeric conversion (`Number(a)`, `parseInt(a, 10)`,
 * `parseFloat(a)`, `BigInt(a)`, `Number.parseInt(a)`). It cleans the value it
 * returns, not the variable it reads, so it counts only for the values made
 * from its result.
 */
export function isJsNumericConversion(san: TaintSanitizer): boolean {
  if (san.type !== 'method_call' || !san.method?.endsWith('()')) return false;
  const name = san.method.slice(0, -2);
  return JS_NUMERIC_CONVERSIONS.has(name.startsWith('Number.') ? name.slice(7) : name);
}

const JS_NUMERIC_CONVERSIONS: ReadonlySet<string> = new Set(['Number', 'parseInt', 'parseFloat', 'BigInt']);

/**
 * #1792: true when every sanitizer on `def`'s line is a JS/TS numeric
 * conversion and `variable` enters the value `def` is given outside those
 * calls: `s = a + Number(a)`, or `s = a` beside `n = Number(a)` on one line.
 * False when the value cannot be read, as before.
 */
function rawBesideNumericConversion(
  variable: string,
  def: DFGDef,
  sans: TaintSanitizer[] | undefined,
  lineText: (line: number) => string | undefined,
): boolean {
  if (!sans || sans.length === 0 || !sans.every(isJsNumericConversion)) return false;
  if (!/^[A-Za-z_$][\w$]*$/.test(variable)) return false;
  const span = defValueSpan(def, lineText);
  if (!span || span.open) return false;
  const masked = maskSanitizerCalls(span.text, callRefsOf(sans));
  const re = new RegExp(`(?:^|[^A-Za-z0-9_$])${variable.replace(/\$/g, '\\$')}(?:[^A-Za-z0-9_$]|$)`);
  return re.test(blankStringLiterals(masked));
}

/**
 * #1792: whether the raw value from the source on `sourceLine` reaches a use
 * at `useLine` whose reaching definitions are `starts`, for `sinkType`. True
 * when a chain is positively found that carries the source's text past every
 * sanitizer and numeric conversion on it, and when the walk runs out of budget
 * before it has an answer, so a very long chain keeps its flow (#1824). False
 * when every chain is blocked and when the answer is unsure for another
 * reason (a value it cannot read, a cycle), so the caller then does what it
 * did before.
 */
export type JsRawReach = (starts: readonly number[], useLine: number, sourceLine: number, sinkType: string) => boolean;

/**
 * The `JsRawReach` of one file. Each definition on a chain is judged by its
 * own value:
 * - a definition the control-flow graph shows replaced on every path to the
 *   line that reads it does not reach that line (the data-flow graph keeps
 *   the value from before an if / else that assigns in both arms);
 * - a predecessor whose text the value drops (`operandDropped`: `ids.length`,
 *   `ids.map((x) => parseInt(x, 10))`) is not followed, nor a parameter of a
 *   callback written inside the value;
 * - on a value that calls a covering sanitizer or a numeric conversion, only
 *   the predecessors read outside those calls are followed, and what a
 *   compound assignment (`v += …`) held is kept.
 * Results are cached per definition, source line and sink type. The walk
 * visits at most `RAW_REACH_BUDGET` definitions per question.
 */
export function jsRawReachFinder(
  graph: CodeGraph,
  lineText: (line: number) => string | undefined,
  sanitizersByLine: ReadonlyMap<number, TaintSanitizer[]>,
  operandDropped?: JsOperandDropped,
): JsRawReach {
  const replaced = defReplacedFinder(graph, lineText);
  const valueCache = new Map<number, string | null>();
  const endLines = new Map<number, number>();
  const valueOf = (def: DFGDef): { text: string; endLine: number } | undefined => {
    let v = valueCache.get(def.id);
    if (v === undefined) {
      const span = defValueSpan(def, lineText);
      v = span && !span.open ? span.text : null;
      valueCache.set(def.id, v);
      if (span && !span.open) endLines.set(def.id, span.endLine);
    }
    return v === null ? undefined : { text: v, endLine: endLines.get(def.id) ?? def.line };
  };
  /**
   * What the walk needs to know of a definition for a sink type, whatever the
   * source line: the predecessors to follow and whether the raw value starts
   * here when the source is on its line. Null when the walk ends here unsure.
   */
  interface Step { kept: DFGDef[]; startsRaw: boolean }
  const steps = new Map<string, Map<number, Step | null>>();
  const stepOf = (def: DFGDef, sinkType: string): Step | null => {
    let known = steps.get(sinkType);
    if (!known) steps.set(sinkType, known = new Map());
    let step = known.get(def.id);
    if (step === undefined) known.set(def.id, step = readStep(def, sinkType));
    return step;
  };
  const readStep = (def: DFGDef, sinkType: string): Step | null => {
    const value = valueOf(def);
    const compound = isCompoundDef(def, lineText(def.line));
    let sans: TaintSanitizer[] = [];
    for (let l = def.line; l <= (value?.endLine ?? def.line); l++) {
      for (const san of sanitizersByLine.get(l) ?? []) {
        if (isJsNumericConversion(san) || sanitizerCoversSink(san, sinkType)) sans.push(san);
      }
    }
    if (value) sans = sans.filter(san => sanitizerCalledIn(san, value.text));
    // #1778: a sanitizer called in a callback written in the value
    // (`.map((c) => escapeHtml(c))`) may clean every element; unsure.
    const inCallback = !!value && sans.some(san => !isJsNumericConversion(san)) && /=>|\bfunction\b/.test(value.text);
    if (inCallback || (!value && sans.length > 0)) return null;
    const masked = sans.length > 0 && value ? maskSanitizerCalls(value.text, callRefsOf(sans)) : undefined;
    let outside: string | undefined;
    const kept: DFGDef[] = [];
    for (const chain of graph.chainsByToDef.get(def.id) ?? []) {
      const pred = graph.defById.get(chain.from_def);
      if (!pred || replaced(pred, def.line, def.column)) continue;
      if (value && pred.kind === 'param' && pred.line >= def.line && pred.line <= value.endLine && paramOfCallbackIn(value.text, pred.variable)) continue;
      const keepsOld = compound && pred.variable === def.variable;
      if (!keepsOld && value && operandDropped) {
        const dropped = operandDropped(value.text, pred.variable, def.line);
        if (dropped === 'all' || dropped?.has(sinkType)) continue;
      }
      if (!keepsOld && masked !== undefined && /^[A-Za-z_$][\w$]*$/.test(pred.variable) && !readsName(outside ??= maskJsLiterals(masked) ?? blankStringLiterals(masked), pred.variable)) continue;
      kept.push(pred);
    }
    return { kept, startsRaw: sans.length === 0 || kept.some(p => p.kind === 'param') };
  };

  const memo = new Map<string, Map<number, boolean>>();
  /** A definition whose predecessors are being walked: the next one to try is `kept[next]`. */
  interface Frame { defId: number; kept: DFGDef[]; next: number }
  // #1908: the walk keeps its own stack, so a chain of any length cannot overflow the call stack.
  const raw = (startId: number, sourceLine: number, sinkType: string, budget: { n: number; out: boolean }, onPath: Set<number>): boolean => {
    const stack: Frame[] = [];
    const question = `${sourceLine}|${sinkType}`;
    let answers = memo.get(question);
    if (!answers) memo.set(question, answers = new Map());
    const finish = (defId: number, result: boolean): boolean => {
      onPath.delete(defId);
      if (budget.n >= 0) answers.set(defId, result);
      return result;
    };
    /** The answer for `defId` when it needs no walk of its predecessors; otherwise its frame is pushed. */
    const enter = (defId: number): boolean | undefined => {
      const known = answers.get(defId);
      if (known !== undefined) return known;
      if (onPath.has(defId)) return false;
      if (--budget.n < 0) { budget.out = true; return false; }
      const def = graph.defById.get(defId);
      if (!def || def.line < sourceLine) return false;
      onPath.add(defId);
      const step = stepOf(def, sinkType);
      if (step === null) return finish(defId, false);
      if (def.line === sourceLine) return finish(defId, step.startsRaw);
      stack.push({ defId, kept: step.kept, next: 0 });
      return undefined;
    };
    // `answer` is what the last definition entered gave, or undefined right after a frame is pushed.
    let answer = enter(startId);
    while (stack.length > 0) {
      const top = stack[stack.length - 1]!;
      if (answer !== true && top.next < top.kept.length) {
        answer = enter(top.kept[top.next++]!.id);
        continue;
      }
      stack.pop();
      answer = finish(top.defId, answer === true);
    }
    return answer === true;
  };
  return (starts, useLine, sourceLine, sinkType) => {
    const budget = { n: RAW_REACH_BUDGET, out: false };
    const found = starts.some(id => {
      const def = graph.defById.get(id);
      if (def === undefined) return false;
      // Gone at every read of it on the use line (a line with no column falls back to the line).
      const cols = (graph.usesByLine.get(useLine) ?? []).filter(u => u.def_id === id).map(u => u.column);
      const gone = cols.length > 0 ? cols.every(c => replaced(def, useLine, c)) : replaced(def, useLine);
      return !gone && raw(id, sourceLine, sinkType, budget, new Set());
    });
    // #1824: out of budget, the raw value may still get through: keep the flow.
    return found || budget.out;
  };
}

/** Definitions `jsRawReachFinder` visits per question. */
const RAW_REACH_BUDGET = 1024;

/**
 * Whether `value` declares `name` as a parameter of a function written
 * inside it, as in `.map((x) => Number(x))`: such a parameter belongs to the
 * callback, not to the code around the assignment.
 */
function paramOfCallbackIn(value: string, name: string): boolean {
  const masked = blankStringLiterals(value);
  let at = masked.indexOf(name);
  while (at >= 0) {
    const before = masked.slice(0, at);
    const after = masked.slice(at + name.length);
    const wordStart = at === 0 || !/[\w$]/.test(masked[at - 1]);
    const wordEnd = after.length === 0 || !/[\w$]/.test(after[0]);
    if (wordStart && wordEnd) {
      if (/^\s*=>/.test(after)) return true;
      const open = before.lastIndexOf('(');
      const close = after.indexOf(')');
      if (open >= 0 && close >= 0 && !before.slice(open + 1).includes(')') && !after.slice(0, close).includes('(')) {
        const head = before.slice(0, open);
        if (/^\s*=>/.test(after.slice(close + 1)) || endsWithFunctionKeyword(head)) return true;
      }
    }
    at = masked.indexOf(name, at + 1);
  }
  return false;
}

/**
 * #1795: `sanitizersByLine` plus, on the first line of an assignment whose
 * value runs over several lines, the sanitizers called on its later lines.
 * Only a value that calls nothing else and reads none of its predecessor
 * variables outside those calls gets them, as in
 * `v = cond\n ? escapeHtml(a)\n : escapeHtml(b)`.
 * Returns `byLine` itself when no value qualifies.
 */
export function withValueSpanSanitizers(
  graph: CodeGraph,
  lineText: (line: number) => string | undefined,
  byLine: Map<number, TaintSanitizer[]>,
): Map<number, TaintSanitizer[]> {
  let out: Map<number, TaintSanitizer[]> | undefined;
  for (const def of graph.ir.dfg?.defs ?? []) {
    if (!byLine.has(def.line + 1)) continue;
    const span = defValueSpan(def, lineText);
    if (!span || span.open || span.endLine <= def.line) continue;
    const sans: TaintSanitizer[] = [];
    for (let l = def.line + 1; l <= span.endLine; l++) {
      for (const san of byLine.get(l) ?? []) if (sanitizerCalledIn(san, span.text)) sans.push(san);
    }
    if (sans.length === 0) continue;
    const preds = graph.chainsByToDef.get(def.id) ?? [];
    if (preds.length === 0) continue;
    const masked = blankStringLiterals(maskSanitizerCalls(span.text, callRefsOf(sans)));
    // Any other call may return something new (`(await fetch(enc(a))).json()`).
    if (hasCall(masked) || /\b(?:await|new|yield)\b/.test(masked)) continue;
    if (preds.some(c => {
      const v = graph.defById.get(c.from_def)?.variable ?? c.via;
      return !/^[A-Za-z_$][\w$]*$/.test(v) || readsName(masked, v);
    })) continue;
    out ??= new Map(byLine);
    out.set(def.line, [...(out.get(def.line) ?? []), ...sans]);
  }
  return out ?? byLine;
}

/** Whether `text` ends in `function` or `function name`, with spaces allowed. */
function endsWithFunctionKeyword(text: string): boolean {
  let i = text.length;
  while (i > 0 && /\s/.test(text[i - 1])) i--;
  while (i > 0 && /[\w$]/.test(text[i - 1])) i--;
  const name = text.slice(i).trim();
  if (name === 'function') return i === 0 || !/[\w$]/.test(text[i - 1]);
  while (i > 0 && /\s/.test(text[i - 1])) i--;
  return text.slice(0, i).endsWith('function') && (i === 8 || !/[\w$]/.test(text[i - 9]));
}

/** Whether `text` has a call: a `(` right after a name, `]` or `)`, spaces aside. */
function hasCall(text: string): boolean {
  for (let i = text.indexOf('('); i >= 0; i = text.indexOf('(', i + 1)) {
    let j = i - 1;
    while (j >= 0 && /\s/.test(text[j])) j--;
    if (j >= 0 && /[\w$\])]/.test(text[j])) return true;
  }
  return false;
}

/** The call names of `sans` for `maskSanitizerCalls`. */
function callRefsOf(sans: readonly TaintSanitizer[]): SanitizerCallRef[] {
  const refs: SanitizerCallRef[] = [];
  for (const san of sans) {
    if (!san.method?.endsWith('()')) continue;
    const name = san.method.slice(0, -2);
    const dot = name.lastIndexOf('.');
    refs.push(dot < 0 ? { methodName: name } : { receiver: name.slice(0, dot), methodName: name.slice(dot + 1) });
  }
  return refs;
}

/**
 * #1792: for one file, whether definition `def` is gone at `line` (and
 * `column`, when given): the control-flow graph shows that every path from it
 * to that point passes another plain assignment of its variable. Blocks are placed by line and column, so
 * the arms of a one-line `if (c) { … } else { … }` are told apart. These do
 * not count as a replacement:
 * - a compound assignment (`v += …`), which keeps the old value;
 * - an assignment in a condition or loop header;
 * - an assignment in a `try` block, which an exception may skip;
 * - a `switch` with no `default` lets every case be skipped.
 * A `default:` label alone on the line before a case's block counts. False
 * whenever the graph does not place the lines, gives a reading line with no
 * column more than one block, or does not connect them. The index is built once
 * per file and each answer is cached.
 */
function defReplacedFinder(
  graph: CodeGraph,
  lineText: (line: number) => string | undefined,
): (def: DFGDef, line: number, column?: number) => boolean {
  interface Index {
    byLine: Map<number, CFGBlock[]>;
    succ: Map<number, number[]>;
    throwing: Set<number>;
    skippable: Set<number>;
  }
  let index: Index | undefined;
  const indexOf = (): Index => {
    if (index) return index;
    const byLine = new Map<number, CFGBlock[]>();
    const succ = new Map<number, number[]>();
    const throwing = new Set<number>();
    const skippable = new Set<number>();
    for (const b of graph.ir.cfg?.blocks ?? []) {
      for (let l = b.start_line; l <= b.end_line; l++) {
        const arr = byLine.get(l);
        if (arr) arr.push(b);
        else byLine.set(l, [b]);
      }
    }
    for (const e of graph.ir.cfg?.edges ?? []) {
      const arr = succ.get(e.from);
      if (arr) arr.push(e.to);
      else succ.set(e.from, [e.to]);
      if (e.type === 'exception') throwing.add(e.from);
    }
    const textAt = (b: CFGBlock): string => (lineText(b.start_line) ?? '').slice(b.start_column ?? 0).trimStart();
    for (const b of graph.ir.cfg?.blocks ?? []) {
      if (b.type !== 'conditional' || !/^switch\b/.test(textAt(b))) continue;
      const cases = (succ.get(b.id) ?? []).map(id => graph.blockById.get(id)).filter((x): x is CFGBlock => !!x);
      if (!cases.some(c => /^default\b/.test(textAt(c)) || /\bdefault\s*:/.test(lineText(c.start_line) ?? '') || /^\s*default\s*:\s*$/.test(lineText(c.start_line - 1) ?? ''))) skippable.add(b.id);
    }
    index = { byLine, succ, throwing, skippable };
    return index;
  };
  /** The block that holds the code at `line`, `column`: the latest one to start at or before it. */
  const blockAt = (line: number, column: number): CFGBlock | undefined => {
    let best: CFGBlock | undefined;
    for (const b of indexOf().byLine.get(line) ?? []) {
      const start = b.start_line < line ? -1 : (b.start_column ?? 0);
      if (start > column) continue;
      const bestStart = !best ? -2 : best.start_line < line ? -1 : (best.start_column ?? 0);
      if (start > bestStart || (start === bestStart && b.start_line > best!.start_line)) best = b;
    }
    return best;
  };
  const killsByVar = new Map<string, Map<number, number[]>>();
  /** Per block, the columns (on its start line, or -1 for later lines) of plain assignments of `variable`. */
  const killsOf = (variable: string): Map<number, number[]> => {
    let kills = killsByVar.get(variable);
    if (kills) return kills;
    kills = new Map();
    const { throwing } = indexOf();
    for (const d of graph.defsByVar.get(variable) ?? []) {
      if (d.column === undefined || isCompoundDef(d, lineText(d.line))) continue;
      const b = blockAt(d.line, d.column);
      if (!b || b.type === 'conditional' || b.type === 'loop' || throwing.has(b.id)) continue;
      const at = d.line === b.start_line ? d.column : d.line * 1e6 + d.column;
      const arr = kills.get(b.id);
      if (arr) arr.push(at);
      else kills.set(b.id, [at]);
    }
    killsByVar.set(variable, kills);
    return kills;
  };
  const cache = new Map<string, boolean>();
  return (def, line, column) => {
    const key = `${def.id}|${line}|${column ?? ''}`;
    const hit = cache.get(key);
    if (hit !== undefined) return hit;
    let result = false;
    const { byLine, succ, skippable } = indexOf();
    const from = def.column === undefined ? undefined : blockAt(def.line, def.column);
    const toBlocks = byLine.get(line) ?? [];
    const to = column !== undefined ? blockAt(line, column) : toBlocks.length === 1 ? toBlocks[0] : undefined;
    // The reading position in the encoding of `kills`, or past every kill on the line.
    const readAt = (b: CFGBlock): number => column === undefined
      ? (line === b.start_line ? Number.MAX_SAFE_INTEGER : line * 1e6)
      : (line === b.start_line ? column : line * 1e6 + column);
    if (from && to && from !== to) {
      const kills = killsOf(def.variable);
      const own = def.line === from.start_line ? def.column! : def.line * 1e6 + def.column!;
      const killed = (b: CFGBlock): boolean => (kills.get(b.id) ?? []).length > 0;
      const reaches = (withKills: boolean): boolean => {
        if (withKills && (kills.get(from.id) ?? []).some(at => at > own)) return false;
        const seen = new Set<number>([from.id]);
        const stack = [...(succ.get(from.id) ?? [])];
        while (stack.length > 0) {
          const id = stack.pop()!;
          if (seen.has(id)) continue;
          seen.add(id);
          const b = graph.blockById.get(id);
          if (!b) continue;
          if (b === to) {
            if (!withKills || !(kills.get(b.id) ?? []).some(k => k < readAt(b))) return true;
            continue;
          }
          if (withKills && skippable.has(b.id)) return true;
          if (withKills && killed(b)) continue;
          stack.push(...(succ.get(id) ?? []));
        }
        return false;
      };
      result = reaches(false) && !reaches(true);
    }
    cache.set(key, result);
    return result;
  };
}

/**
 * True when `next` is a bare-parameter seed and `existing` already credits the
 * same definition to a real source: the real source keeps the definition.
 */
function yieldsToRealSource(existing: TaintedVariable | undefined, next: TaintedVariable): boolean {
  return existing !== undefined &&
    next.sourceType === 'interprocedural_param' &&
    existing.sourceType !== 'interprocedural_param';
}

/**
 * The value a JS/TS def is given, when the line alone does not show it: a
 * template literal that runs past the def's line, or the value an in-place
 * update adds (`x.push(…)`, `x += …`).
 */
interface TemplateSpan {
  /** Line the value ends on. */
  endLine: number;
  /** The value text, all its lines. */
  text: string;
  /**
   * An in-place update: only the sanitizers called in `text` clean it. The
   * rest of its line (a loop header, a test, another statement) is not part
   * of the value (#1754).
   */
  update?: true;
}

/**
 * `def` → the multi-line template literal it is initialised with
 * (`const html = \`` then markup lines with `${row.name}`), or the value an
 * in-place update adds, or undefined.
 */
function jsTemplateSpanFinder(lines: readonly string[]): (def: DFGDef) => TemplateSpan | undefined {
  const cache = new Map<number, TemplateSpan | undefined>();
  return (def) => {
    if (cache.has(def.id)) return cache.get(def.id);
    let span: TemplateSpan | undefined;
    const text = lines[def.line - 1];
    if (def.kind === 'local' && text !== undefined && def.column !== undefined) {
      const esc = def.variable.replace(/\$/g, '\\$');
      const m = new RegExp(`^${esc}\\s*(?::[^=;]+?)?=(?![=>])\\s*`).exec(text.slice(def.column));
      const rhs = m ? jsTemplateContinuation(lines, def.line - 1, def.column + m[0].length) : undefined;
      if (rhs !== undefined) span = { endLine: def.line + (rhs.match(/\n/g)?.length ?? 0), text: rhs };
      else {
        const update = inPlaceUpdateSpan(def, line => lines[line - 1]);
        if (update) span = { text: update.text, endLine: update.endLine, update: true };
      }
    }
    cache.set(def.id, span);
    return span;
  };
}

/**
 * Whether `san` is called in `text`. A sanitizer with no call name to look
 * for (a guard, a type check) is taken as present, as the line-level credit
 * did.
 */
function sanitizerCalledIn(san: TaintSanitizer, text: string): boolean {
  const name = sanitizerMethodTail(san);
  if (!/^\w+$/.test(name)) return true;
  return new RegExp(`(?<![\\w$])${name}\\s*\\(`).test(text);
}

/** The sanitizers on the lines of an in-place update's value that it calls itself. */
export function updateSanitizers(
  byLine: ReadonlyMap<number, TaintSanitizer[]>,
  line: number,
  span: Pick<InPlaceUpdateSpan, 'text' | 'endLine'>,
): TaintSanitizer[] {
  const out: TaintSanitizer[] = [];
  for (let l = line; l <= span.endLine; l++) {
    for (const san of byLine.get(l) ?? []) if (sanitizerCalledIn(san, span.text)) out.push(san);
  }
  return out;
}

/** The sanitizers on lines `from`..`to`. */
function sanitizersInSpan(byLine: Map<number, TaintSanitizer[]>, from: number, to: number): TaintSanitizer[] {
  const out: TaintSanitizer[] = [];
  for (let l = from; l <= to; l++) out.push(...(byLine.get(l) ?? []));
  return out;
}

/**
 * #1372: `JSON.stringify` / `JSON.parse` return the same strings they were
 * given, cleaned only for the sink types their rows name. A definition hop
 * through one keeps the taint; the sink check credits them per sink type.
 *
 * So does a leading `'`. It stops a spreadsheet from reading a cell as a
 * formula, but `"'" + name + "'"` is also how a value is quoted by hand into
 * SQL or a shell command.
 */
function isPartialValueTransform(san: TaintSanitizer): boolean {
  return san.type === 'js_csv_formula_prefix' || /^JSON\.(?:parse|stringify)\b/.test(san.method ?? '');
}

/**
 * #1778: sanitizers whose result is no longer the value (a number, a boolean,
 * a hash, a fresh id): they stop the taint for every sink type.
 */
const VALUE_REMOVING_SANITIZER_TAILS = new Set([
  'Number', 'parseInt', 'parseFloat', 'BigInt', 'Boolean', 'int', 'float', 'bool', 'parse',
  'includes', 'has', 'contains', 'indexOf', 'test', 'matcher', 'starts_with', 'ends_with',
  'randomUUID', 'encodeToString', 'encodeHexString', 'isAllowedHost', 'isInternalHost', 'IsLocalUrl',
  'createHash', 'digest', 'hash', 'hashSync', 'md5', 'sha1', 'sha256', 'sha512', 'hmac',
  'min', 'max', 'floor', 'ceil', 'round', 'abs', 'trunc', 'sign',
  // Go: `strconv`, `uuid`, `net`.
  'Atoi', 'ParseInt', 'ParseUint', 'ParseFloat', 'ParseBool', 'Parse', 'MustParse', 'ParseIP', 'Named',
]);

/**
 * #1778: a JS/TS or Go sanitizer that returns the value it was given, changed only
 * for the sink types its row names (`encodeURIComponent`, `escapeHtml`,
 * `name.replace(/[\r\n]/g, '')`, a same-file wrapper of one). A hop through
 * one keeps the taint and records the call, as for `JSON.*` (#1372), so the
 * sink check credits it only for the sink types it covers.
 */
export function isValuePreservingSanitizer(san: TaintSanitizer): boolean {
  if (san.type !== 'method_call' && san.type !== 'derived_html_encoder' && san.type !== 'derived_wrapper') return false;
  const tail = sanitizerMethodTail(san);
  return !VALUE_REMOVING_SANITIZER_TAILS.has(tail) && !/^is[A-Z]/.test(tail);
}

/** The value transforms of a language: JSON calls, and in JS/TS and Go every value-preserving sanitizer. */
function valueTransformTest(keepsThroughSanitizers: boolean): (san: TaintSanitizer) => boolean {
  return keepsThroughSanitizers ? (san) => isPartialValueTransform(san) || isValuePreservingSanitizer(san) : isPartialValueTransform;
}

function jsonTransformsAt(sans: TaintSanitizer[] | undefined, isTransform = isPartialValueTransform): TaintSanitizer[] {
  return sans ? sans.filter(isTransform) : [];
}

/**
 * A recorded transform that cleans `sinkType` (an HTML encoder never cleans
 * `trust_boundary`, #589). #1778: a value-preserving sanitizer is credited by
 * its row only for the sink types whose coverage the rows describe
 * (`KNOWN_SINK_TYPES`). For any other sink type (`open_redirect`,
 * `nosql_injection`, `trust_boundary`, …) every sanitizer counts, as it does
 * in `checkSanitized` and as the hop that stopped the taint did before.
 */
function transformCoversSink(san: TaintSanitizer, sinkType: string): boolean {
  if (HTML_CONTEXT_ENCODER_UNCOVERED_SINKS.has(sinkType) && isHtmlContextEncoder(san)) return false;
  if (!KNOWN_SINK_TYPES.has(sinkType) && !isPartialValueTransform(san)) return san.sanitizes.length > 0;
  return sanitizerCoversSink(san, sinkType);
}

/** #1778: did the value pass through a sanitizer other than a JSON call on its way here? */
function passedSanitizer(tv: TaintedVariable): boolean {
  return !!tv.jsonTransforms?.some(s => !isPartialValueTransform(s));
}

/** `tv` with `added` appended to the JSON calls its value passed through. */
function withJsonTransforms(tv: TaintedVariable, added: readonly TaintSanitizer[]): TaintedVariable {
  if (added.length === 0) return tv;
  return { ...tv, jsonTransforms: [...(tv.jsonTransforms ?? []), ...added] };
}

/**
 * #1372: true when `variable` appears in the right-hand side of `def` outside
 * every `JSON.*` call in `jsonSans`. `JSON.stringify(raw) + raw` keeps `raw`
 * raw, so that hop does not record the JSON call. Without the text, or when
 * no JSON call is found in it, the line-level credit is kept.
 */
function identifierOutsideJsonCalls(
  variable: string,
  def: DFGDef,
  text: string | undefined,
  jsonSans: TaintSanitizer[],
  outsideByDef: Map<number, string | null>,
): boolean {
  if (!text || !/^[A-Za-z_$][\w$]*$/.test(variable)) return false;
  let outside = outsideByDef.get(def.id);
  if (outside === undefined) outsideByDef.set(def.id, outside = textOutsideCalls(def, text, jsonSans));
  if (outside === null) return false;
  const re = new RegExp(
    `(?:^|[^A-Za-z0-9_$])${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`,
  );
  return re.test(outside);
}

/**
 * The right-hand side of `def` in `text` without the calls of `jsonSans` and
 * without the text of its strings, or null when none of the calls is in it. On
 * a minified row thousands of names reach each definition, so the caller keeps
 * the answer per definition.
 */
function textOutsideCalls(def: DFGDef, text: string, jsonSans: TaintSanitizer[]): string | null {
  const v = def.variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const lhs = new RegExp(`(?:^|[^\\w$.])${v}\\s*(?::[^=;]+?)?=(?![=>])`).exec(text);
  const rhs = lhs ? text.slice(lhs.index + lhs[0].length) : text;
  const refs: SanitizerCallRef[] = [];
  for (const san of jsonSans) {
    const m = /^JSON\.(\w+)/.exec(san.method ?? '');
    // Whole `JSON.<m>` as the needle, so `qs.stringify(raw)` is not masked.
    if (m?.[1]) refs.push({ methodName: `JSON.${m[1]}` });
    else if (isValuePreservingSanitizer(san)) {
      // `name.replace(…)` masks its receiver too, so `name` is inside the call.
      const tail = sanitizerMethodTail(san);
      const full = (san.method ?? '').replace(/\(\)$/, '');
      const receiver = full.length > tail.length + 1 ? full.slice(0, full.length - tail.length - 1) : '';
      if (tail) refs.push(/^[\w$.]+$/.test(receiver) ? { receiver, methodName: tail } : { methodName: tail });
    }
  }
  const masked = maskSanitizerCalls(rhs, refs);
  return masked === rhs ? null : blankStringLiterals(masked);
}

function withoutJsonValueTransforms(
  sanitizersByLine: Map<number, TaintSanitizer[]>,
  isTransform: (san: TaintSanitizer) => boolean = isPartialValueTransform,
): Map<number, TaintSanitizer[]> {
  const hasJson = [...sanitizersByLine.values()].some(sans => sans.some(isTransform));
  if (!hasJson) return sanitizersByLine;
  const out = new Map<number, TaintSanitizer[]>();
  for (const [line, sans] of sanitizersByLine) {
    const kept = sans.filter(s => !isTransform(s));
    if (kept.length > 0) out.set(line, kept);
  }
  return out;
}

/** A row that starts with the condition of an `if` or a `switch`, or the header of a loop. */
const CONDITION_ROW = /^\s*(?:\}\s*)?(?:else\s+)?(?:if|while|for(?:\s+await)?|switch)\s*\(/;

/** The rows of these that bind no names: the condition of an `if` or a `while`. */
const BRANCH_ROW = /^\s*(?:\}\s*)?(?:else\s+)?(?:if|while)\s*\(/;

/** What stands before an assignment that is a statement: another one, a header, `else`, a `case`. */
const BEFORE_STATEMENT = /(?:[;)}]|\belse|\bcase\s[^;{}]*:|\bdefault\s*:)\s*(?:\{\s*)?(?:(?:const|let|var)\s+)?$/;

/**
 * #1948: is `def` an assignment that is a statement of its own, behind the
 * header its row starts with: `sql = …` in `for (const k of …) { sql = …; }`?
 * Not a name bound in the header, a default in a pattern (`{ v = '' }`), or
 * what a callback on the row assigns.
 */
function startsStatementOnConditionRow(def: DFGDef, lineText: (line: number) => string | undefined): boolean {
  const row = lineText(def.line);
  if (def.kind !== 'local' || def.column === undefined || !row || !CONDITION_ROW.test(row)) return false;
  const before = blankStringLiterals(row.slice(0, def.column));
  let depth = 0;
  for (const c of before) depth += c === '(' ? 1 : c === ')' ? -1 : 0;
  return depth === 0 && BEFORE_STATEMENT.test(before);
}

/** #1955: `v` in `for (const v of r)`, which holds what `r` does, whatever another header on the row reads. */
function isLoopName(def: DFGDef, lineText: (line: number) => string | undefined): boolean {
  return def.column !== undefined && /^\s+(?:of|in)\s/.test(lineText(def.line)?.slice(def.column + def.variable.length) ?? '');
}

/** Does a line read `via` only beside the value that it gives `def`? */
function valueLacksUse(def: DFGDef, via: string, row: RowScan, lineText: (line: number) => string | undefined, jsLike: boolean): boolean {
  // #490: the graph links a use to every definition on its line; on a line
  // with a second statement the link holds only when the use is in the
  // definition's own statement.
  if ((row.hasSecond ??= hasSecondStatement(row.code)) && lineDefinitionLacksUse(row, def.variable, via)) return true;

  // #1914: `if (req.query.long) { sql = 'SELECT ' + id; } else {` puts the
  // condition and the definition on one line; what only the condition reads
  // is not in the value.
  if (!jsLike || via === def.variable
    || !(BRANCH_ROW.test(lineText(def.line) ?? '') || startsStatementOnConditionRow(def, lineText) || isLoopName(def, lineText))) return false;
  const value = defValueSpan(def, lineText);
  const text = value && !value.open ? maskJsLiterals(value.text) : undefined;
  // A `/` may start a pattern whose brackets end the value too early.
  return text !== undefined && !text.includes('/') && !readsName(text.replaceAll('...', ' '), via);
}

/**
 * Propagate taint through def-use chains.
 * Accepts a pre-computed chainsByFromDef index (from CodeGraph) — no internal
 * adjacency list building needed.
 */
function propagateThroughChains(
  initialTaint: TaintedVariable[],
  chainsByFromDef: Map<number, DFGChain[]>,
  defById: Map<number, DFGDef>,
  sanitizersByLine: Map<number, TaintSanitizer[]>,
  taintBarrierDefIds: ReadonlySet<number>,
  lineText?: (line: number) => string | undefined,
  templateSpan?: (def: DFGDef) => TemplateSpan | undefined,
  jsLike = false,
  /** #1773: the sink types the value of `def` no longer carries `via` to. */
  operandDropped?: (def: DFGDef, via: string, from?: DFGDef) => 'all' | ReadonlySet<string> | undefined,
  /** #1778: a hop through a value-preserving sanitizer keeps the taint. */
  keepsThroughSanitizers = jsLike,
): TaintedVariable[] {
  const propagated: TaintedVariable[] = [];
  const isTransform = valueTransformTest(keepsThroughSanitizers);
  const hopSanitizersByLine = withoutJsonValueTransforms(sanitizersByLine, isTransform);
  const taintedDefIds = new Set<number>(initialTaint.map(t => t.defId));
  const taintInfoByDefId = new Map<number, TaintedVariable>();

  for (const t of initialTaint) {
    if (!yieldsToRealSource(taintInfoByDefId.get(t.defId), t)) taintInfoByDefId.set(t.defId, t);
  }

  // #1778: definitions a source on their own line taints (`f = basename(req.query.f)`).
  const seededOnOwnLine = new Set<number>();
  for (const t of initialTaint) {
    if (t.sourceLine === t.line) seededOnOwnLine.add(t.defId);
  }

  // Does the value of a definition leave out what its line reads? A name with
  // many definitions reaches each of them from all the ones before.
  const unread = new Map<string, boolean>();
  const rows = new Map<number, RowScan>();
  const isUnread = (def: DFGDef, via: string, lineAt: (line: number) => string | undefined): boolean => {
    const key = `${def.id}:${via}`;
    let known = unread.get(key);
    if (known === undefined) {
      let row = rows.get(def.line);
      if (!row) rows.set(def.line, (row = rowScan((lineAt(def.line) ?? '').trim())));
      unread.set(key, (known = valueLacksUse(def, via, row, lineAt, jsLike)));
    }
    return known;
  };

  // BFS to propagate taint
  const queue = [...initialTaint.map(t => t.defId)];
  const visited = new Set<number>(queue);
  const outsideJson = new Map<number, string | null>();
  const outsideSanitizers = new Map<number, string | null>();

  while (queue.length > 0) {
    const currentDefId = queue.shift()!;
    const currentTaint = taintInfoByDefId.get(currentDefId);
    if (!currentTaint) continue;

    const outgoingChains = chainsByFromDef.get(currentDefId) ?? [];

    for (const chain of outgoingChains) {
      // A measure/test of the value or a constant-table lookup (#568, #667).
      if (taintBarrierDefIds.has(chain.to_def)) continue;

      const targetDef = defById.get(chain.to_def);
      if (!targetDef) continue;
      // A plain value is there already: only a restricted one is replaced below.
      const held = visited.has(chain.to_def) ? taintInfoByDefId.get(chain.to_def) : undefined;
      if (held && !held.survivesOnlyFor && !held.jsonTransforms && !held.cleanedSeed) continue;
      // #1305: a use on a one-line `try { … } catch (e) { … }` does not flow
      // into the catch binding.
      if (jsLike && isInlineCatchBinding(targetDef, lineText?.(targetDef.line))) continue;

      if (chain.via && lineText && isUnread(targetDef, chain.via, lineText)) continue;

      // #1773: `marks = ids.map(() => '?').join(',')` keeps none of `ids`;
      // `cells = ids.map(escapeHtml)` keeps it only for the sinks `escapeHtml`
      // does not clean.
      const dropped = operandDropped?.(targetDef, chain.via || currentTaint.variable, defById.get(currentDefId));
      if (dropped === 'all') continue;
      const pointFreeSurvivors = dropped
        ? new Set([...(currentTaint.survivesOnlyFor ?? SINK_TYPES)].filter(t => !dropped.has(t)))
        : undefined;

      // A def initialised by a template literal over several lines: the
      // sanitizers anywhere in the template count as on its line.
      // An in-place update (`x.push(…)`, `x += …`) is cleaned only by the
      // sanitizers it calls, on whichever of its lines they are.
      const span = templateSpan?.(targetDef);
      const spanSans = span?.update ? updateSanitizers(hopSanitizersByLine, targetDef.line, span)
        : span ? sanitizersInSpan(hopSanitizersByLine, targetDef.line, span.endLine) : undefined;

      // Check if there's a sanitizer between source and this def
      const sanitizeCheck = checkSanitized(
        currentTaint.sourceLine,
        targetDef.line,
        currentTaint.sourceType,
        spanSans ? new Map([[targetDef.line, spanSans]]) : hopSanitizersByLine,
      );

      const sansAtTarget = spanSans ?? hopSanitizersByLine.get(targetDef.line);
      // #589: decide encoder-only per operand, not per line. A raw sibling on
      // `escapeHtml(a) + b` is unrestricted even though the line has an encoder.
      const viaName = chain.via || currentTaint.variable;
      const rawOperand = identifierOutsideHtmlEncoderCalls(
        viaName,
        span?.text ?? targetDef.expression ?? lineText?.(targetDef.line),
        sansAtTarget,
      ) || (jsLike && lineText !== undefined && rawBesideNumericConversion(viaName, targetDef, sansAtTarget, lineText));
      // `x += escape(y)` cleans what is added, not what `x` held before.
      const keepsOld = viaName === targetDef.variable && isCompoundAssignmentTo(viaName, lineText?.(targetDef.line));
      const effectivelySanitized = sanitizeCheck.sanitized && !rawOperand && !keepsOld;
      // #589: a hop through a context-specific HTML encoder keeps the taint
      // alive for the sink types the encoder does not clean (`trust_boundary`).
      const encoderOnly = effectivelySanitized && sanitizersAreHtmlContextEncoders(sansAtTarget);

      if (!effectivelySanitized || encoderOnly) {
        // #1372: the hop keeps the taint through a JSON call; remember the call
        // so the sink check can credit it for its own sink types.
        const jsonAtTarget = jsonTransformsAt(
          span?.update ? updateSanitizers(sanitizersByLine, targetDef.line, span)
            : span ? sanitizersInSpan(sanitizersByLine, targetDef.line, span.endLine) : sanitizersByLine.get(targetDef.line),
          isTransform,
        );
        const hopText = span?.text ?? targetDef.expression ?? lineText?.(targetDef.line);
        const jsonCalls = jsonAtTarget.filter(isPartialValueTransform);
        // #1778: a sanitizer counts for this hop only when the definition's own
        // value calls it and reads the value only inside it. What an in-place
        // update (`parts.push(escape(p))`, `h += escape(p)`) keeps of the old
        // value did not go through it.
        const keptOld = keepsOld || (!!span?.update && viaName === targetDef.variable);
        const sanitizerCalls = keptOld ? [] : jsonAtTarget.filter(s => !isPartialValueTransform(s) && !!hopText && sanitizerCalledIn(s, hopText));
        const jsonHop = [
          ...(jsonCalls.length > 0 && !identifierOutsideJsonCalls(viaName, targetDef, hopText, jsonCalls, outsideJson) ? jsonCalls : []),
          ...(sanitizerCalls.length > 0 && !identifierOutsideJsonCalls(viaName, targetDef, hopText, sanitizerCalls, outsideSanitizers) ? sanitizerCalls : []),
        ];
        // #1778: a definition whose own line reads a source inside the
        // sanitizer is reported from that source. Another source reaching it
        // through the sanitizer from an earlier line (the handler's `req`)
        // stops here, as before. A value made on the same line
        // (`{ const s = escapeHtml(p); parts.push(s); }`) still goes on.
        if (jsonHop.some(s => !isPartialValueTransform(s)) && seededOnOwnLine.has(targetDef.id) &&
          currentTaint.sourceLine !== targetDef.line && currentTaint.line < targetDef.line) continue;
        const jsonTransforms = [...(currentTaint.jsonTransforms ?? []), ...jsonHop];
        const newTaint: TaintedVariable = {
          variable: targetDef.variable,
          defId: targetDef.id,
          line: targetDef.line,
          sourceType: currentTaint.sourceType,
          sourceLine: currentTaint.sourceLine,
          confidence: currentTaint.confidence * 0.95, // Decay confidence slightly
          ...(pointFreeSurvivors
            ? { survivesOnlyFor: encoderOnly
              ? new Set([...pointFreeSurvivors].filter(t => HTML_CONTEXT_ENCODER_UNCOVERED_SINKS.has(t)))
              : pointFreeSurvivors }
            : encoderOnly
              ? { survivesOnlyFor: HTML_CONTEXT_ENCODER_UNCOVERED_SINKS }
              : currentTaint.survivesOnlyFor ? { survivesOnlyFor: currentTaint.survivesOnlyFor } : {}),
          ...(jsonTransforms.length > 0 ? { jsonTransforms } : {}),
          ...(currentTaint.cleanedSeed ? { cleanedSeed: true } : {}),
        };

        const existing = taintInfoByDefId.get(targetDef.id);
        if (visited.has(chain.to_def)) {
          // #589: first-wins `visited` kept an encoder-only predecessor; a later
          // unrestricted chain must replace it and keep propagating.
          // #1372: likewise a predecessor that went through a JSON call must
          // not hide a later chain that reaches this def without one.
          const widensEncoder = !!existing?.survivesOnlyFor && !newTaint.survivesOnlyFor;
          const widensJson = !!existing?.jsonTransforms && !newTaint.jsonTransforms &&
            (!newTaint.survivesOnlyFor || !!existing.survivesOnlyFor);
          // See `cleanedSeed`: the raw value `h` held must win.
          // #1778: a chain that went through a value-preserving sanitizer is
          // still the value, so it widens a cleaned seed too.
          const widensOld = !!existing?.cleanedSeed && !newTaint.cleanedSeed && !newTaint.survivesOnlyFor &&
            (!!existing.jsonTransforms || !newTaint.jsonTransforms || passedSanitizer(newTaint));
          if (!widensEncoder && !widensJson && !widensOld) continue;
          const idx = propagated.findIndex(t => t.defId === targetDef.id);
          if (idx >= 0) propagated[idx] = newTaint;
          else propagated.push(newTaint);
          taintedDefIds.add(targetDef.id);
          taintInfoByDefId.set(targetDef.id, newTaint);
          queue.push(targetDef.id);
          continue;
        }

        propagated.push(newTaint);
        taintedDefIds.add(targetDef.id);
        taintInfoByDefId.set(targetDef.id, newTaint);
        visited.add(targetDef.id);
        queue.push(targetDef.id);
      }
    }
  }

  return propagated;
}

// Sink types recognised by the sanitizer patterns.  Used to distinguish
// "propagation context" (sinkType is a source type like 'request_param') from
// "sink-check context" (sinkType is a real sink type like 'sql_injection').
const KNOWN_SINK_TYPES = new Set<string>([
  'sql_injection', 'xss', 'path_traversal', 'command_injection',
  'ssrf', 'ldap_injection', 'xpath_injection', 'log_injection',
  'xxe', 'deserialization', 'code_injection', 'template_injection', 'mybatis_mapper_call',
  'redos', 'format_string', 'crlf', 'mass_assignment',
]);

/**
 * Check if a taint flow is sanitized at the target line.
 *
 * Strategy: check for a sanitizer call AT `toLine` only — NOT a range scan
 * between fromLine and toLine. A range scan is intentionally avoided because
 * it was too aggressive: a sanitizer on a *different* variable (e.g.
 * `clean = sanitize(name); sink(name)`) would incorrectly mark the unsanitized
 * path as safe.
 *
 * Checking AT `toLine` is variable-specific: in the propagation chain
 * `from_def → to_def`, if there is a sanitizer at `to_def.line`, the
 * assignment is `to_def.variable = sanitizer(from_def.variable)` — the
 * result variable is the sanitized output and taint should not propagate.
 *
 * Context differentiation via `sinkType`:
 *   Known sink type (e.g. 'sql_injection') — sink-check context; require the
 *     sanitizer to cover that specific type.
 *   Unknown / source type (e.g. 'request_param') — propagation context; accept
 *     any recognised sanitizer, since the eventual sink type is not yet known.
 *     This may miss cross-type scenarios (XSS sanitizer applied to data that
 *     later flows to a SQL sink) but eliminates false positives for correctly
 *     sanitized code.
 */
function readBalancedArg(text: string, openParen: number): string | null {
  let depth = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (let i = openParen; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (escaped) { escaped = false; continue; }
      if (c === '\\') { escaped = true; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; continue; }
    if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) return text.slice(openParen + 1, i);
    }
  }
  return null;
}

interface SanitizerCallRef {
  receiver?: string;
  methodName: string;
}

function sanitizerCallRefs(sanitizers: TaintSanitizer[], sinkType: string): SanitizerCallRef[] {
  const refs: SanitizerCallRef[] = [];
  for (const san of sanitizers) {
    if (!sanitizerCoversSink(san, sinkType)) continue;
    const m = /(?:(\w+)\.)?(\w+)\(\)/.exec(san.method);
    if (!m?.[2]) continue;
    refs.push({ receiver: m[1], methodName: m[2] });
  }
  return refs;
}

function sanitizerCallRefsForTextMask(
  sanitizers: TaintSanitizer[],
  sinkType: string,
): SanitizerCallRef[] {
  const refs = sanitizerCallRefs(sanitizers, sinkType);
  const seen = new Set(refs.map(r => `${r.receiver ?? ''}:${r.methodName}`));
  for (const san of sanitizers) {
    if (!sanitizerCoversSink(san, sinkType)) continue;
    const methodSansParens = (san.method ?? '').replace(/\(\)$/, '');
    if (!methodSansParens.includes('.')) continue;
    const tail = sanitizerMethodTail(san);
    if (!tail) continue;
    const key = `:${tail}`;
    if (seen.has(key)) continue;
    seen.add(key);
    refs.push({ receiver: undefined, methodName: tail });
  }
  return refs;
}

function maskSanitizerCalls(expr: string, refs: SanitizerCallRef[]): string {
  let out = expr;
  // Every `receiver.method` first: a bare `replace` would otherwise mask only
  // the call part of `b.replace(…)` and leave its receiver `b` behind. The
  // member chain before a match goes with it: `req.query.n.replace(…)` (#1778).
  // Each name once: a dense line has one sanitizer entry for every call on it.
  const needles = new Set([
    ...refs.flatMap(ref => ref.receiver ? [`${ref.receiver}.${ref.methodName}`] : []),
    ...refs.map(ref => ref.methodName),
  ]);
  for (const needle of needles) {
    const re = new RegExp(`\\b${needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`, 'g');
    // Each round takes one call out of the text. Nothing before the call is a
    // match, so the next round starts there, or at the name that now stands
    // right before the gap.
    for (;;) {
      const m = re.exec(out);
      if (!m) break;
      const open = m.index + m[0].length - 1;
      const arg = readBalancedArg(out, open);
      if (arg === null) break;
      let start = m.index;
      while (out[start - 1] === '.' && /[\w$]/.test(out[start - 2] ?? '')) {
        start--;
        while (start > 0 && /[\w$]/.test(out[start - 1]!)) start--;
      }
      out = out.slice(0, start) + ' ' + out.slice(open + arg.length + 2);
      while (start > 0 && /\s/.test(out[start - 1]!)) start--;
      re.lastIndex = Math.max(0, start - needle.length);
    }
  }
  return out;
}

function maskLengthOf(expr: string): string {
  return expr
    .replace(/\b(?:len|strlen|count)\s*\(\s*[\w$.]+\s*\)/g, ' 0 ')
    .replace(/[\w$.]+\s*\.\s*(?:length|size|count)\s*(?:\(\s*\))?(?![\w$(])/g, ' 0 ');
}

function blankStringLiterals(expr: string): string {
  return expr
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/'(?:[^'\\]|\\.)*'/g, "''");
}

/** The calls in `text`, by the parts of what is called: `['res', 'write']`; `['', 'send']` after a call. */
function calledPaths(text: string): string[][] {
  return [...text.matchAll(/([\w$.]+)\s*(\()?/g)].filter((word) => word[2]).map((word) => word[1]!.split('.'));
}

/** The end of the `(…)` that opens at `open`, or -1. */
function closingParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return -1;
}

/**
 * #1842: does the raw `variable` stay outside the sanitizer calls of a JS/TS
 * callback that is written on the sink's line
 * (`app.get('/x', (req, res) => { …; res.send(clean(req.query.a)); … })`)?
 * Undefined when `expr` is no callback.
 *
 * The parameters and the test of an `if` put nothing into a sink that is not in
 * the test itself. Neither does
 * a plain call on something that no sink of this type is called on
 * (`count(req.query.id);`), but what it is called on may keep the value (`rows.push(a);`), as a local does
 * (`const b = req.query.b;`). A raw read anywhere else counts.
 */
/** Argument texts of `method(...)` calls nested in `expr` (e.g. `readFileSync` inside `send(...)`). */
/** True when a nested `readFileSync(…)` argument is a #2005-safe path (join/parseInt/fixed prefix). */
function jsInnerLooksPathTraversalSafe(inner: string): boolean {
  return /\bjoin\s*\(/.test(inner)
    || /'\/[^']*'\s*\+/.test(inner)
    || /\bparseInt\s*\(/.test(inner)
    || /\bString\s*\(\s*parseInt/.test(inner);
}

function jsExprInnerSinkArgs(expr: string, method: string): string[] {
  const out: string[] = [];
  const reMethod = new RegExp(`\\b${method.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`, 'g');
  let match: RegExpExecArray | null;
  while ((match = reMethod.exec(expr)) !== null) {
    const open = match.index + match[0].length - 1;
    const close = closingParen(expr, open);
    if (close < 0) continue;
    out.push(expr.slice(open + 1, close));
  }
  return out;
}

function jsCallbackReadsRaw(expr: string, refs: SanitizerCallRef[], variable: string, sinkMethods: ReadonlySet<string>): boolean | undefined {
  const head = /^\s*(?:async\s+)?(?:function\b[^(]*\([^()]*\)|(?:\([^()]*\)|[\w$]+)\s*=>)/.exec(expr);
  if (!head) return undefined;
  const statements = blankStringLiterals(expr.slice(head[0].length)).split(';').flatMap((statement) => {
    const tests: Array<{ text: string; sanitizes: boolean; isTest: boolean }> = [];
    let text = maskSanitizerCalls(statement, refs);
    const sanitizes = text !== statement;
    for (;;) {
      text = text.replace(/^[\s{}]+/, '').replace(/^else\b/, '').trimStart();
      const test = /^if\s*\(/.exec(text);
      const end = test ? closingParen(text, test[0].length - 1) : -1;
      if (end < 0) break;
      tests.push({ text: text.slice(test![0].length, end), sanitizes: false, isTest: true });
      text = text.slice(end + 1);
    }
    return [...tests, { text, sanitizes, isTest: false }];
  });
  // What a sink on the line is called on (`res`): another call on it may write too.
  const isSink = (path: readonly string[]): boolean => sinkMethods.has(path[path.length - 1]!);
  const written = new Set(statements.flatMap(({ text }) => calledPaths(text)).filter((path) => path.length > 1 && isSink(path)).map((path) => path[0]!));
  const names = new Set([variable]);
  // Twice: in a loop, a statement can read what a later one keeps.
  for (let pass = 0; pass < 2; pass++) {
    for (const { text, sanitizes, isTest } of statements) {
      if (![...names].some((name) => readsName(text, name))) continue;
      if (sanitizes || calledPaths(text).some((path) => isSink(path) || (path.length > 1 && written.has(path[0]!)))) return true;
      if (isTest) {
        if (/(?<![=!<>])=(?![=>])/.test(text)) return true;
        continue;
      }
      const local = /^(?:const|let|var)\s+([\w$]+|\{[\w$\s,:]*\}|\[[\w$\s,]*\])\s*=([^=;,{}]*)$/.exec(text);
      const call = local ? null : /^(?:await\s+)?([\w$]+)(?:\.[\w$]+)*\s*\([^{}=]*\)[\s}]*$/.exec(text);
      if (local) for (const name of local[1]!.match(/[\w$]+/g) ?? []) names.add(name);
      else if (call) names.add(call[1]!);
      else return true;
    }
  }
  return false;
}

/**
 * The sinks of a JS/TS file, and which raw values reach them on a line (#1895).
 * `uncovered`: the HTML encoder calls whose output is not clean where it lands
 * (#1901); a value in one of them gets past the sanitizer calls of the line.
 */
export interface JsLineSinks {
  sinks: readonly TaintSink[]; values?: JsLineValues; sources?: ReadonlySet<string>;
  uncovered?: readonly JsUncoveredEncoder[];
  /** The request objects (`req`), which a call on does not make raw (`req.csrfToken()`). */
  requestObjects?: ReadonlySet<string>;
}

/** The objects the sources of a JS/TS file read from (`req` of `req.query.a`). */
export function jsRequestObjects(sources: readonly TaintSource[]): ReadonlySet<string> {
  const names = new Set<string>();
  for (const { location } of sources) {
    for (const [, object] of (location ?? '').slice(0, 300).matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\??\.(?:query|body|params|param|headers|header|get|cookies|url|originalUrl|request)\b/g)) names.add(object!);
  }
  return names;
}

/** The names that the sources of a JS/TS file are read into, or read from (`req`). */
export function jsSourceNames(sources: readonly TaintSource[]): ReadonlySet<string> {
  const names = new Set<string>();
  for (const { variable, location } of sources) {
    if (variable) names.add(variable);
    for (const [, object] of (location ?? '').slice(0, 300).matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\??\.(?:query|body|params|param|headers|header|get|cookies|url|originalUrl|request)\b/g)) names.add(object!);
  }
  return names;
}

/** #1895: does `value` reach a sink of `sinkType` on `line` without going through one of the sanitizer calls? */
function jsRawOnLine(js: JsLineSinks, line: number, value: string, refs: readonly SanitizerCallRef[], sinkType: string): boolean {
  return js.values?.({
    line, value, cleaning: refs.map(r => r.methodName), sources: js.sources,
    sinks: js.sinks.filter(s => s.line === line && s.type === sinkType)
      .map(s => ({ name: (s.method ?? '').replace('()', '').split('.').pop()!, positions: s.argPositions })),
  }) ?? false;
}

/** Express/Fastify-style route registration; not a taint sink call. */
const JS_ROUTE_REGISTER_METHODS = new Set([
  'get', 'post', 'put', 'delete', 'patch', 'use', 'all', 'head', 'options',
]);

/**
 * #2005 / #2019: skip a route-registration call when deciding if a same-line
 * sanitizer fully wraps a sink — the handler callback text contains inner
 * sanitizer uses that must not count as wrapping a different sink call.
 */
export function jsSkipRouteHandlerInSanitizerWrapCheck(
  call: CallInfo,
  sinks: readonly TaintSink[] | undefined,
  line: number,
): boolean {
  return !!(sinks && JS_ROUTE_REGISTER_METHODS.has(call.method_name)
    && jsMultipleSinkTypesOnLine(sinks, line));
}

function jsMultipleSinkTypesOnLine(sinks: readonly TaintSink[], line: number): boolean {
  const types = new Set<string>();
  for (const sink of sinks) {
    if (sink.line === line) types.add(sink.type);
    if (types.size > 1) return true;
  }
  return false;
}

/** True when `methodName` on `line` is a sink of some type other than `sinkType`. */
function jsSinkOfOtherType(
  sinks: readonly TaintSink[],
  line: number,
  methodName: string,
  sinkType: string,
): boolean {
  for (const sink of sinks) {
    if (sink.line !== line || sink.type === sinkType) continue;
    const name = (sink.method ?? '').replace('()', '').split('.').pop()!;
    if (name === methodName) return true;
  }
  return false;
}

/** The names of the calls that are sinks of `sinkType` on `line`; undefined when one is not a call by name. */
function sinkMethodsOn(sinks: readonly TaintSink[], line: number, sinkType: string): ReadonlySet<string> | undefined {
  const methods = new Set<string>();
  for (const sink of sinks) {
    if (sink.line !== line || sink.type !== sinkType) continue;
    const name = (sink.method ?? '').replace('()', '').split('.').pop()!;
    if (!/^[\w$]+$/.test(name)) return undefined;
    methods.add(name);
  }
  return methods.size > 0 ? methods : undefined;
}

/**
 * True when `variable` still appears in a sink-call argument after covering
 * sanitizer calls on that line are removed (cognium-dev#641).
 *
 * `println(escapeHtml4(a) + b)` keeps `b`. `escapeHtml4(a) + escapeHtml4(b)`
 * keeps nothing. The sanitizer call itself is skipped, so its own argument
 * is not a raw operand.
 *
 * `js`: the sinks of a JS/TS file, for a callback or another statement on the
 * sink's line. `read`: the request read that `variable` is the object of.
 */
export function identifierOutsideSanitizerCalls(
  variable: string,
  calls: CallInfo[],
  sanitizers: TaintSanitizer[],
  sinkType: string,
  js?: JsLineSinks,
  read?: string,
): boolean {
  const jsSinks = js?.sinks;
  if (!/^[A-Za-z_$][\w$]*$/.test(variable)) return false;
  const refs = sanitizerCallRefs(sanitizers, sinkType);
  if (refs.length === 0) return false;
  // #1901: `<script>${escapeHtml(a)}</script>`: the encoder's output is raw there.
  if (sinkType === 'xss' && calls.length > 0
    && jsEncoderLeavesRaw(js?.uncovered, calls[0]!.location.line, read ?? variable, read ? 'read' : js?.requestObjects?.has(variable) ? 'request' : 'name')) return true;
  const re = new RegExp(
    `(?:^|[^A-Za-z0-9_$])${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`,
  );
  let wrapped = false;
  for (const call of calls) {
    if (refs.some(r => r.methodName === call.method_name)) continue;
    if (jsSinks && jsSinkOfOtherType(jsSinks, call.location.line, call.method_name, sinkType)) {
      const methods = sinkMethodsOn(jsSinks, call.location.line, sinkType);
      if (methods) {
        let sawInner = false;
        let innerHasRaw = false;
        for (const { expression } of call.arguments) {
          const expr = expression ?? '';
          if (!expr) continue;
          for (const method of methods) {
            for (const inner of jsExprInnerSinkArgs(expr, method)) {
              sawInner = true;
              const raw = jsCallbackReadsRaw(inner, refs, variable, methods);
              if (raw === true) { innerHasRaw = true; break; }
              if (raw === false) continue;
              if (re.test(blankStringLiterals(maskLengthOf(maskSanitizerCalls(inner, refs))))) innerHasRaw = true;
            }
            if (innerHasRaw) break;
          }
          if (innerHasRaw) break;
        }
        if (innerHasRaw) return true;
        if (sawInner) {
          let allSafe = true;
          for (const { expression } of call.arguments) {
            const expr = expression ?? '';
            if (!expr) continue;
            for (const method of methods) {
              for (const inner of jsExprInnerSinkArgs(expr, method)) {
                if (!jsInnerLooksPathTraversalSafe(inner)) allSafe = false;
              }
            }
          }
          if (allSafe) {
            wrapped = true;
            continue;
          }
        } else {
          if (call.arguments.some(({ expression }) => {
            const expr = expression ?? '';
            return expr && maskSanitizerCalls(expr, refs) !== expr;
          })) wrapped = true;
          continue;
        }
      } else {
        continue;
      }
    }
    // cognium-dev#2005: when two sink types share one physical line (`send(read(…))`
    // inside `app.get(…, () => { … })`), skip the route call so its handler text does
    // not revoke inner sanitizers (#1842/#1870 keep one sink type per line as before).
    if (jsSkipRouteHandlerInSanitizerWrapCheck(call, jsSinks, call.location.line)) continue;
    // A same-line guard (`IsLocalUrl(next); Redirect(next)`) is not a
    // partial wrap. Only a call with an argument that itself contains the
    // sanitizer call can leave a raw operand: in that argument, or in a
    // sibling argument of the same call (`Printf("%s %s", clean(a), b)`).
    const masked = call.arguments.map(arg => {
      const expr = arg.expression ?? '';
      return { expr, masked: expr ? maskSanitizerCalls(expr, refs) : expr };
    });
    if (!masked.some(m => m.masked !== m.expr)) {
      const sanitizerOnlyNestedInSinkArg = (other: CallInfo): boolean => {
        for (const arg of call.arguments) {
          const expr = arg.expression ?? '';
          if (expr && expr.includes(`${other.method_name}(`)) return true;
        }
        return false;
      };
      const separateSanitizerCall = calls.some(
        (c) => c !== call
          && refs.some((r) => r.methodName === c.method_name)
          && !sanitizerOnlyNestedInSinkArg(c),
      );
      // #2019: credit a same-line request read only when another sanitizer call
      // on the line leaves the read raw in a sink operand (not locals like `m`).
      if (separateSanitizerCall && read && jsSinks) {
        const sinkMethods = sinkMethodsOn(jsSinks, call.location.line, sinkType);
        if (sinkMethods?.has(call.method_name)) {
        const path = jsReadPath(read);
        const readRe = new RegExp(
          `(?:^|[^A-Za-z0-9_$])${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`,
        );
        for (const arg of call.arguments) {
          const expr = arg.expression ?? '';
          if (!expr) continue;
          // #2019: bracket member reads before blanking literals — otherwise
          // `req.query['name']` loses its key when `'name'` is stripped.
          const rawText = blankStringLiterals(maskLengthOf(jsReadPath(expr)));
          if (!readRe.test(rawText)) continue;
          const maskedExpr = maskSanitizerCalls(expr, refs);
          const maskedText = blankStringLiterals(maskLengthOf(jsReadPath(maskedExpr)));
          // #1842 / ReDoS quiet: read inside `escapeRegExp(req…)` in this operand.
          if (readRe.test(maskedText)) return true;
        }
        }
      }
      continue;
    }
    for (const m of masked) {
      if (!m.masked) continue;
      if (jsSinks && m.masked !== m.expr) {
        const methods = sinkMethodsOn(jsSinks, call.location.line, sinkType);
        const raw = methods && jsCallbackReadsRaw(m.expr, refs, variable, methods);
        if (raw) return true;
        if (raw === false) continue;
      }
      // A sibling that passes only the value's length (`len(s)`,
      // `s.length()`, `s.size()`) carries no attacker-controlled text.
      const text = m.masked === m.expr ? maskLengthOf(m.masked) : m.masked;
      if (re.test(blankStringLiterals(text))) return true;
    }
    wrapped ||= masked.some(m => m.masked !== m.expr && re.test(blankStringLiterals(m.expr)));
  }
  // #1895: `const v = clean(a); res.write(v + a);` on one line.
  if (js && calls.length > 0 && jsRawOnLine(js, calls[0]!.location.line, read ?? variable, refs, sinkType)) return true;
  // #1842: `res.write(clean(a)); res.write(a);` on one line. Not after
  // `a = clean(a);`.
  if (!wrapped || !jsSinks) return false;
  const line = calls[0]!.location.line;
  const methods = sinkMethodsOn(jsSinks, line, sinkType);
  const code = jsSinks.find(s => s.line === line && s.code)?.code;
  if (!methods || !code || new RegExp(`(?<![\\w$.])${variable.replace(/\$/g, '\\$')}\\s*=(?![=>])`).test(blankStringLiterals(code))) return false;
  return calls.some(call => methods.has(call.method_name) && call.arguments.some(({ expression }) =>
    !!expression && maskSanitizerCalls(expression, refs) === expression && !/=>|\bfunction\b/.test(expression) &&
    re.test(blankStringLiterals(maskLengthOf(expression)))));
}

/** `req.query.a` for `req.query['a']` and `req?.query.a`. */
export function jsReadPath(read: string): string {
  return read.replace(/\?\./g, '.').replace(/\[(?:'([^'\]]*)'|"([^"\]]*)"|(\d+))\]/g, (_, a, b, c) => `.${a ?? b ?? c}`);
}

/**
 * #1842: `identifierOutsideSanitizerCalls` for a JS/TS request read written in
 * the sink call itself. It has no variable; its object (`req` of `req.query.a`)
 * is the operand to check.
 */
export function jsInlineReadOutsideSanitizerCalls(
  flow: { source_line: number; sink_type: string },
  sources: readonly TaintSource[],
  calls: CallInfo[],
  sanitizers: TaintSanitizer[],
  js: JsLineSinks,
): boolean {
  const reads = new Map<string, string>();
  for (const source of sources) {
    const read = source.line === flow.source_line && !source.variable
      ? /^([A-Za-z_$][\w$]*)[?.[][^\s()]*(?:\(\))?(?= in |$)/.exec(source.location ?? '') : null;
    if (read) reads.set(read[0], read[1]!);
  }
  return [...reads].some(([read, root]) => identifierOutsideSanitizerCalls(root, calls, sanitizers, flow.sink_type, js, jsReadPath(read)));
}

/** Operand identifier tokens for sanitizer prefilter (#2054: quote-blanking must not shrink this set). */
function jsSinkOperandIdentifierWords(text: string): ReadonlySet<string> {
  return new Set(text.match(/[A-Za-z0-9_$]+/g) ?? []);
}

/**
 * Step 6a (sink-filter): whether any `sourceNames` operand is still raw on a
 * line that already has a covering sanitizer. Uses one word-set read of the
 * sink call operands; the old check runs only for source names the set names
 * (#2048 S1).
 */
export function jsSourceNamesRawOutsideSanitizerCalls(
  sourceNames: readonly string[],
  ownRow: string,
  calls: CallInfo[],
  sanitizers: TaintSanitizer[],
  sinkType: string,
  js?: JsLineSinks,
): boolean {
  const argText = calls.flatMap(c => c.arguments.map(a => a.expression ?? '')).filter(e => e.length > 0).join(' ');
  const operandWords = argText.length > 0 ? jsSinkOperandIdentifierWords(argText) : null;
  const rowWords = ownRow.length > 0 ? jsSinkOperandIdentifierWords(ownRow) : null;
  return sourceNames.some(name => {
    if (!/^[A-Za-z_$][\w$]*$/.test(name)) return false;
    const inOperands = operandWords !== null && operandWords.has(name);
    const onRow = rowWords !== null && rowWords.has(name);
    if (!inOperands && !onRow) return false;
    return identifierOutsideSanitizerCalls(name, calls, sanitizers, sinkType, js);
  });
}

/**
 * `filterSanitizedSinks`: whether any source variable still has a raw operand
 * on the sink line (#2048 S2). Uses one word-set read of call operands before
 * `identifierOutsideSanitizerCalls` per name.
 */
export function jsSourceVarsRawOutsideSanitizerCalls(
  sourceVars: Iterable<string>,
  calls: CallInfo[],
  sanitizers: TaintSanitizer[],
  sinkType: string,
  js?: JsLineSinks,
  ownRow = '',
): boolean {
  const argText = calls.flatMap(c => c.arguments.map(a => a.expression ?? '')).filter(e => e.length > 0).join(' ');
  const operandWords = argText.length > 0 ? jsSinkOperandIdentifierWords(argText) : null;
  const rowWords = ownRow.length > 0 ? jsSinkOperandIdentifierWords(ownRow) : null;
  for (const variable of sourceVars) {
    if (!/^[A-Za-z_$][\w$]*$/.test(variable)) continue;
    const inOperands = operandWords !== null && operandWords.has(variable);
    const onRow = rowWords !== null && rowWords.has(variable);
    if (!inOperands && !onRow) continue;
    if (identifierOutsideSanitizerCalls(variable, calls, sanitizers, sinkType, js)) return true;
  }
  return false;
}

/**
 * Inline request read on the sink line (#2048 S2): same word-set prefilter as
 * {@link jsSourceVarsRawOutsideSanitizerCalls}.
 */
export function jsInlineRootsRawOutsideSanitizerCalls(
  roots: Iterable<readonly [string, string]>,
  calls: CallInfo[],
  sanitizers: TaintSanitizer[],
  sinkType: string,
  js?: JsLineSinks,
  ownRow = '',
): boolean {
  const argText = calls.flatMap(c => c.arguments.map(a => a.expression ?? '')).filter(e => e.length > 0).join(' ');
  const operandWords = argText.length > 0 ? jsSinkOperandIdentifierWords(argText) : null;
  const rowWords = ownRow.length > 0 ? jsSinkOperandIdentifierWords(ownRow) : null;
  for (const [read, root] of roots) {
    if (!/^[A-Za-z_$][\w$]*$/.test(root)) continue;
    const inOperands = operandWords !== null && operandWords.has(root);
    const onRow = rowWords !== null && rowWords.has(root);
    if (!inOperands && !onRow) continue;
    if (identifierOutsideSanitizerCalls(root, calls, sanitizers, sinkType, js, read)) return true;
  }
  return false;
}

/**
 * True when `variable` appears in `text` once covering sanitizer calls are
 * removed. Returns `null` when no covering sanitizer call is found in `text`
 * (the caller cannot tell a wrapped operand from a raw one).
 *
 * #589: `mixed = escapeHtml(a) + b` keeps `b`; `both = escapeHtml(a) +
 * escapeHtml(b)` keeps nothing.
 */
export function identifierOutsideSanitizerCallsInConcatOperand(
  variable: string,
  text: string,
  sanitizers: TaintSanitizer[],
  sinkType: string,
): boolean | null {
  const refs = sanitizerCallRefsForTextMask(sanitizers, sinkType);
  if (refs.length === 0) return null;
  const masked = maskSanitizerCalls(text, refs);
  if (masked === text) return null;
  if (!/^[A-Za-z_$][\w$]*$/.test(variable)) return true;
  const re = new RegExp(
    `(?:^|[^A-Za-z0-9_$])${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_$]|$)`,
  );
  return re.test(blankStringLiterals(masked));
}

export function identifierOutsideSanitizerCallsInText(
  variable: string,
  text: string,
  sanitizers: TaintSanitizer[],
  sinkType: string,
): boolean | null {
  return isOutside(variable, wordsOutsideSanitizerCalls(text, sanitizers, sinkType));
}

/** The answer of `identifierOutsideSanitizerCallsInText` from the words of the text. */
function isOutside(variable: string, words: ReadonlySet<string> | null): boolean | null {
  if (words === null) return null;
  return !/^[A-Za-z_$][\w$]*$/.test(variable) || words.has(variable);
}

/**
 * Every word (a run of letters, digits, `_` and `$`) that `text` holds outside
 * its strings and outside the covering sanitizer calls, or null when it has no
 * such call. One read of the text answers for all names.
 */
function wordsOutsideSanitizerCalls(
  text: string,
  sanitizers: TaintSanitizer[],
  sinkType: string,
): ReadonlySet<string> | null {
  const refs = sanitizerCallRefsForTextMask(sanitizers, sinkType);
  if (refs.length === 0) return null;
  const masked = maskSanitizerCalls(text, refs);
  if (masked === text) return null;
  return new Set(blankStringLiterals(masked).match(/[A-Za-z0-9_$]+/g) ?? []);
}

/**
 * Whether the source on `seed`'s own line is read inside a sanitizer call:
 * `h += escape(req.query.b)`, and not `h += req.query.b + escape(…)`, where
 * the request is also used outside the call.
 */
function isCleanedSeed(
  seed: TaintedVariable,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  defById: ReadonlyMap<number, DFGDef>,
  sanitizersByLine: ReadonlyMap<number, TaintSanitizer[]>,
  lineText: (line: number) => string | undefined,
): boolean {
  if (seed.line !== seed.sourceLine) return false;
  const def = defById.get(seed.defId);
  const span = inPlaceUpdateSpan(def, lineText);
  const sans = span && def ? updateSanitizers(sanitizersByLine, def.line, span) : sanitizersByLine.get(seed.line);
  if (!sans || sans.length === 0) return false;
  const text = lineText(seed.line);
  const rhs = span?.text ?? text?.slice(text.indexOf('=') + 1);
  if (!rhs) return true;
  const sinkTypes = new Set(sans.flatMap(s => s.sanitizes));
  return !(chainsByToDef.get(seed.defId) ?? []).some(chain => {
    const from = defById.get(chain.from_def);
    return from?.kind === 'param'
      && [...sinkTypes].some(type => identifierOutsideSanitizerCallsInText(from.variable, rhs, sans, type) === true);
  });
}

/**
 * Whether raw input from `sourceLine` still reaches `startDefId` past the
 * sanitizers on the way, through a chain that has a compound assignment:
 * `x += escape(y)` cleans what is added, not what `x` held, and in
 * `x = raw + escape(y); x += "…"` the raw operand stays raw. On a line with a
 * covering sanitizer only the values used outside its call are followed.
 */
export function rawValueReachesThroughCompound(
  startDefId: number,
  sourceLine: number,
  sinkType: string,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  defById: ReadonlyMap<number, DFGDef>,
  lineText: (line: number) => string | undefined,
  sanitizersByLine: ReadonlyMap<number, TaintSanitizer[]>,
): boolean {
  return compoundWalks(chainsByToDef, defById, lineText, sanitizersByLine)(startDefId, sinkType).has(sourceLine);
}

/** What `rawValueReachesThroughCompound` needs to know of one definition; it depends on no flow. */
interface CompoundStep {
  line: number;
  /** The definition keeps what the variable held before (`x += …`). */
  isCompound: boolean;
  /** No covering sanitizer applies, or a parameter is read outside them. */
  startsRaw: boolean;
  /** The definitions whose raw value this one takes. */
  from: number[];
}

/** The source lines whose raw value reaches a definition through a chain with a compound assignment. */
type CompoundWalks = (startDefId: number, sinkType: string) => ReadonlySet<number>;

const compoundWalksCache = new WeakMap<ReadonlyMap<number, TaintSanitizer[]>, {
  chainsByToDef: ReadonlyMap<number, DFGChain[]>;
  defById: ReadonlyMap<number, DFGDef>;
  walks: CompoundWalks;
}>();

/**
 * The walks of one file: one for each definition and sink type, whatever the
 * number of sources, and each definition on them read once. Thousands of flows
 * share them, and on a dense line reading a definition reads the whole line.
 */
function compoundWalks(
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  defById: ReadonlyMap<number, DFGDef>,
  lineText: (line: number) => string | undefined,
  sanitizersByLine: ReadonlyMap<number, TaintSanitizer[]>,
): CompoundWalks {
  const known = compoundWalksCache.get(sanitizersByLine);
  if (known && known.chainsByToDef === chainsByToDef && known.defById === defById) return known.walks;
  const bySink = new Map<string, { steps: Map<number, CompoundStep | null>; lines: Map<number, Set<number>> }>();
  const walks: CompoundWalks = (startDefId, sinkType) => {
    let memo = bySink.get(sinkType);
    if (!memo) bySink.set(sinkType, memo = { steps: new Map(), lines: new Map() });
    const { steps } = memo;
    const done = memo.lines.get(startDefId);
    if (done) return done;
    const lines = new Set<number>();
    // Two marks for a definition: reached with a compound assignment on the way, and without.
    const seen = { plain: new Set<number>(), compound: new Set<number>() };
    const stack: Array<{ id: number; compound: boolean }> = [{ id: startDefId, compound: false }];
    while (stack.length > 0 && seen.plain.size + seen.compound.size < 256) {
      const { id, compound: before } = stack.pop()!;
      const marks = before ? seen.compound : seen.plain;
      if (marks.has(id)) continue;
      marks.add(id);
      let step = steps.get(id);
      if (step === undefined) {
        step = compoundStep(id, sinkType, chainsByToDef, defById, lineText, sanitizersByLine) ?? null;
        steps.set(id, step);
      }
      if (step === null) continue;
      const compound = before || step.isCompound;
      if (compound && step.startsRaw) lines.add(step.line);
      const next = compound ? seen.compound : seen.plain;
      for (const from of step.from) if (!next.has(from)) stack.push({ id: from, compound });
    }
    memo.lines.set(startDefId, lines);
    return lines;
  };
  compoundWalksCache.set(sanitizersByLine, { chainsByToDef, defById, walks });
  return walks;
}

function compoundStep(
  id: number,
  sinkType: string,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  defById: ReadonlyMap<number, DFGDef>,
  lineText: (line: number) => string | undefined,
  sanitizersByLine: ReadonlyMap<number, TaintSanitizer[]>,
): CompoundStep | undefined {
  const def = defById.get(id);
  if (!def) return undefined;
  const text = lineText(def.line);
  const isCompound = isCompoundDef(def, text);
  // An in-place update is cleaned only by the sanitizers it calls (#1754).
  const span = isCompound ? inPlaceUpdateSpan(def, lineText) : undefined;
  let sans = (span ? updateSanitizers(sanitizersByLine, def.line, span) : sanitizersByLine.get(def.line) ?? [])
    .filter(s => sanitizerCoversSink(s, sinkType));
  // Nor is another def on the walk cleaned by a sanitizer that only another
  // statement on its line calls: in `for (const p of …) { const s = escape(p);
  // parts.push(p); }` the call cleans `s`, not the loop variable `p`.
  const own = !span && sans.length > 0 ? defValueSpan(def, lineText) : undefined;
  if (own) sans = sans.filter(san => sanitizerCalledIn(san, own.text));
  else if (!span && sans.length > 0 && text !== undefined) {
    const rest = textOutsideUpdates(text, def, defsOnLineOf(defById, def.line), lineText);
    if (rest !== text) sans = sans.filter(san => sanitizerCalledIn(san, rest));
  }
  let from = (chainsByToDef.get(id) ?? []).map(chain => defById.get(chain.from_def)).filter(d => d !== undefined);
  if (sans.length > 0) {
    const rhs = (span ?? own)?.text ?? (text === undefined ? undefined : text.slice(text.indexOf('=') + 1));
    let words: ReadonlySet<string> | null | undefined;
    from = from.filter(d => {
      if (d.variable === def.variable) return isCompound;
      if (rhs === undefined) return false;
      if (words === undefined) words = wordsOutsideSanitizerCalls(rhs, sans, sinkType);
      return isOutside(d.variable, words) === true;
    });
    // `h = escape(h); h += "x";` on one line: the old value is the one the
    // line itself wrote. Other values the line adds are still followed.
    const sameLine = from.filter(d => d.id < id && d.line === def.line && d.variable === def.variable);
    if (sameLine.length > 0) from = [...sameLine, ...from.filter(d => d.variable !== def.variable)];
  }
  return {
    line: def.line,
    isCompound,
    startsRaw: sans.length === 0 || from.some(d => d.kind === 'param'),
    from: from.map(d => d.id),
  };
}

const defsByLineCache = new WeakMap<ReadonlyMap<number, DFGDef>, Map<number, DFGDef[]>>();

/** The defs on `line`, from an index built once per def map. */
function defsOnLineOf(defById: ReadonlyMap<number, DFGDef>, line: number): DFGDef[] {
  let byLine = defsByLineCache.get(defById);
  if (!byLine) {
    byLine = new Map();
    for (const d of defById.values()) {
      const arr = byLine.get(d.line);
      if (arr) arr.push(d);
      else byLine.set(d.line, [d]);
    }
    defsByLineCache.set(defById, byLine);
  }
  return byLine.get(line) ?? [];
}

/**
 * `text`, the line of `def`, with every other in-place update on it blanked
 * from its receiver to the end of its value on this line.
 */
function textOutsideUpdates(
  text: string,
  def: DFGDef,
  defsOnLine: readonly DFGDef[],
  lineText: (line: number) => string | undefined,
): string {
  let out = text;
  for (const d of defsOnLine) {
    if (d.id === def.id || d.column === undefined) continue;
    const span = inPlaceUpdateSpan(d, lineText);
    if (!span) continue;
    const end = span.column + (span.text.split('\n', 1)[0] ?? '').length;
    out = out.slice(0, d.column) + ' '.repeat(end - d.column) + out.slice(end);
  }
  return out;
}

/**
 * True when every operand of `text` sits inside a covering sanitizer call:
 * after those calls are removed and string literals blanked, no identifier is
 * left. `shlex.quote(request.args.get("t"))` qualifies; `quote(a) + b` does
 * not (#582).
 */
export function expressionFullyWrappedBySanitizer(
  text: string,
  sanitizers: TaintSanitizer[],
  sinkType: string,
): boolean {
  const refs = sanitizerCallRefs(sanitizers, sinkType);
  if (refs.length === 0) return false;
  const masked = maskSanitizerCalls(text, refs);
  if (masked === text) return false;
  // A qualified call (`os.path.basename(x)`) leaves its module prefix (`os. `) behind.
  const rest = blankStringLiterals(masked).replace(/\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.(?=\s)/g, ' ');
  return !/[A-Za-z_]/.test(rest);
}

/** Last segment of a sanitizer's method name, without the call parens (`ESAPI.encoder().encodeForHTML()` -> `encodeForHTML`). */
function sanitizerMethodTail(san: TaintSanitizer): string {
  const m = san.method ?? '';
  return m.replace(/\(\)$/, '').split('.').pop() ?? '';
}

const htmlEncoderCache = new WeakMap<TaintSanitizer, boolean>();

/** #589: a method-call sanitizer that is a context-specific HTML / markup encoder. */
function isHtmlContextEncoder(san: TaintSanitizer): boolean {
  if (san.type === 'derived_html_encoder') return true; // same-file wrapper of an HTML encoder (#589)
  if (san.type !== 'method_call') return false;
  let known = htmlEncoderCache.get(san);
  if (known === undefined) htmlEncoderCache.set(san, known = HTML_CONTEXT_ENCODER_METHODS.has(sanitizerMethodTail(san)));
  return known;
}

function sanitizersAreHtmlContextEncoders(sans: TaintSanitizer[] | undefined): boolean {
  return !!sans && sans.length > 0 && sans.every(isHtmlContextEncoder);
}

/** Optional inputs to `propagateTaint`. */
export interface PropagateTaintOptions {
  /**
   * #1773: the sanitizers a JS/TS function passed by name on `line`
   * (`ids.map(escapeHtml)`) counts as. Without it no such function is credited.
   */
  pointFreeSanitizers?: (callee: string, line: number) => readonly TaintSanitizer[];
  /** #1895: which raw values reach a sink on a line of a JS/TS file that also calls a sanitizer. */
  jsLineValues?: JsLineValues;
  /** #1901: the HTML encoder calls of a JS/TS file whose output is not clean where it lands. */
  jsHtmlEncoderUncovered?: readonly JsUncoveredEncoder[];
}

/**
 * Names a JS/TS file binds in ways the data-flow graph has no definition for: a
 * destructuring declaration or assignment, a loop variable, a `catch` binding.
 * Every name inside a pattern is included, so the set can only be too large.
 */
function jsBindingsWithoutDef(code: string): Set<string> {
  const MAX_PATTERN = 2000;
  const names = new Set<string>();
  const addAll = (text: string): void => {
    for (const m of text.matchAll(/[A-Za-z_$][\w$]*/g)) names.add(m[0]);
  };
  for (const m of code.matchAll(/\b(?:const|let|var)\s*[{[]/g)) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let i = open;
    for (; i < code.length && i - open < MAX_PATTERN; i++) {
      if (code[i] === '{' || code[i] === '[') depth++;
      else if ((code[i] === '}' || code[i] === ']') && --depth === 0) break;
    }
    addAll(code.slice(open, i));
  }
  for (const m of code.matchAll(/[}\]]\s*=(?![=>])/g)) {
    let depth = 0;
    let i = m.index;
    for (; i >= 0 && m.index - i < MAX_PATTERN; i--) {
      if (code[i] === '}' || code[i] === ']') depth++;
      else if ((code[i] === '{' || code[i] === '[') && --depth === 0) break;
    }
    addAll(code.slice(Math.max(i, 0), m.index));
  }
  for (const m of code.matchAll(/\bfor\s*(?:await\s*)?\(\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s+(?:of|in)\b/g)) names.add(m[1]!);
  for (const m of code.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)/g)) names.add(m[1]!);
  return names;
}

/** How many names `isCounted` judges inside one another before it answers no. */
const MAX_COUNTED_DEPTH = 200;

/** The JS/TS bindings of a file that `jsOperandVerdict` asks about. */
function jsOperandScopeOf(graph: CodeGraph, code: string): JsOperandScope {
  const defined = new Set(graph.ir.dfg.defs.map(d => d.variable));
  for (const imp of graph.ir.imports) defined.add(imp.alias ?? imp.imported_name);
  const esc = (name: string) => name.replace(/\$/g, '\\$');
  const binds = new Map<string, boolean>();
  const fns = new Map<string, boolean>();
  const definesFunction = (name: string): boolean => {
    let v = fns.get(name);
    if (v === undefined) {
      const n = esc(name);
      v = new RegExp(`\\bfunction[\\s*]+${n}\\s*\\(`).test(code) ||
        new RegExp(`\\b${n}\\s*=\\s*(?:async\\s+)?(?:function\\b|\\([^()]*\\)\\s*=>|[A-Za-z_$][\\w$]*\\s*=>)`).test(code);
      fns.set(name, v);
    }
    return v;
  };
  const lines = code.split('\n');
  const lineText = (line: number): string | undefined => lines[line - 1];
  const defsByName = new Map<string, DFGDef[]>();
  for (const d of graph.ir.dfg.defs) {
    const list = defsByName.get(d.variable);
    if (list) list.push(d);
    else defsByName.set(d.variable, [d]);
  }
  const undefinedBindings = jsBindingsWithoutDef(code);
  const lineStarts = [0];
  for (const l of lines) lineStarts.push(lineStarts[lineStarts.length - 1]! + l.length + 1);
  /** True when every `name = …` in the text is a definition the graph has (`if ((v = req.query.q))` is not). */
  const everyWriteHasDef = (name: string, defs: readonly DFGDef[]): boolean => {
    const at = new Set(defs.map(d => (d.column === undefined ? -1 : lineStarts[d.line - 1]! + d.column)));
    const writes = new RegExp(`(?<![\\w$.])${esc(name)}\\s*(?:\\|\\||&&|\\?\\?)?=(?![=>])`, 'g');
    for (const m of code.matchAll(writes)) if (!at.has(m.index)) return false;
    return true;
  };
  const tables = constLookupTables(code, 'javascript');
  const counted = new Map<string, boolean>();
  const mayHold = new Map<string, boolean>();
  const requestRead = new Map<string, boolean>();
  // #1908: names judged inside one another; past `MAX_COUNTED_DEPTH` a name is
  // not counted, as for a name that reads itself, so a long chain of locals
  // cannot overflow the call stack.
  let countedDepth = 0;
  const scope: JsOperandScope = {
    isCounted(name) {
      let v = counted.get(name);
      if (v === undefined) {
        if (countedDepth >= MAX_COUNTED_DEPTH) return false;
        // A value that reads the name itself is judged without it.
        counted.set(name, false);
        countedDepth++;
        const defs = defsByName.get(name) ?? [];
        // Every definition of the name in the file, so `if (…) ids = ids.split(',')`
        // after `let ids = req.query.ids` does not qualify.
        let assigned = 0;
        v = !undefinedBindings.has(name) && everyWriteHasDef(name, defs) && defs.every((d) => {
          // `+=` and `push` leave an array or a string what it was; `||=` and
          // `??=` can replace it.
          const after = d.column === undefined ? undefined : lineText(d.line)?.slice(d.column + d.variable.length);
          if (after !== undefined && /^\s*(?:\+=|\.\s*(?:push|unshift)\s*\()/.test(after)) return true;
          assigned++;
          const value = jsAssignedValueText(d, lineText);
          return value !== undefined && jsValueIsCounted(value, scope);
        }) && assigned > 0;
        countedDepth--;
        counted.set(name, v);
      }
      return v;
    },
    isRequestRead(name) {
      let v = requestRead.get(name);
      if (v === undefined) {
        const defs = defsByName.get(name) ?? [];
        v = defs.length > 0 && !undefinedBindings.has(name) && everyWriteHasDef(name, defs) && defs.every((d) => {
          const value = jsAssignedValueText(d, lineText);
          return value !== undefined && jsValueIsRequestRead(value);
        });
        requestRead.set(name, v);
      }
      return v;
    },
    mayHoldObject(name) {
      let v = mayHold.get(name);
      if (v === undefined) {
        // Only a name the file binds; a global (`String`) is judged as before.
        mayHold.set(name, false);
        v = scope.binds(name) && !scope.isCounted(name) && !scope.isRequestRead(name);
        mayHold.set(name, v);
      }
      return v;
    },
    binds(name) {
      let v = binds.get(name);
      if (v === undefined) {
        const n = esc(name);
        v = defined.has(name) || definesFunction(name) ||
          new RegExp(`\\b(?:class|const|let|var)\\s+${n}\\b`).test(code) ||
          new RegExp(`\\b(?:const|let|var)\\s*[{[][^}\\]=]*\\b${n}\\b`).test(code);
        binds.set(name, v);
      }
      return v;
    },
    definesFunction,
    isConstantTable: name => tables.has(name),
  };
  return scope;
}

/** The sink types a JS/TS operand no longer reaches: all of them, a set, or none (undefined). */
export type JsOperandDropped = (
  text: string | undefined, name: string, line: number,
  /** #1768: `text` is what a `map` callback returns; a single call of `name` counts as the function passed by name. */
  elementValue?: boolean,
) => 'all' | ReadonlySet<string> | undefined;

/**
 * #1773: for an operand `name` read in the JS/TS value `text` on `line`, the
 * sink types it can no longer reach. 'all' when only constants or numbers
 * derived from it are kept (`ids.map(() => '?')`, `ids.length`); the types a
 * function passed by name cleans (`ids.map(escapeHtml)`); undefined when its
 * text is kept.
 */
export function jsOperandDroppedFinder(
  graph: CodeGraph,
  code: string,
  pointFreeSanitizers?: PropagateTaintOptions['pointFreeSanitizers'],
): JsOperandDropped {
  const scope = jsOperandScopeOf(graph, code);
  const coverCache = new Map<string, ReadonlySet<string>>();
  const pointFreeCover = (callee: string, line: number): ReadonlySet<string> => {
    const key = `${line}:${callee}`;
    let covered = coverCache.get(key);
    if (!covered) {
      const sans = pointFreeSanitizers?.(callee, line) ?? [];
      covered = new Set(SINK_TYPES.filter(t => sans.some(san =>
        !(HTML_CONTEXT_ENCODER_UNCOVERED_SINKS.has(t) && isHtmlContextEncoder(san)) && sanitizerCoversSink(san, t))));
      coverCache.set(key, covered);
    }
    return covered;
  };
  return (text, name, line, elementValue) => {
    if (!text) return undefined;
    const verdict = jsOperandVerdict(text, name, scope);
    if (verdict.kind === 'none') return 'all';
    const single = elementValue && verdict.kind === 'raw' ? jsSingleCallCallee(text, name) : undefined;
    if (verdict.kind === 'raw' && !single) return undefined;
    let covered: Set<string> | undefined;
    for (const callee of single ? [single] : verdict.kind === 'raw' ? [] : verdict.callees) {
      const c = pointFreeCover(callee, line);
      covered = covered ? new Set([...covered].filter(t => c.has(t))) : new Set(c);
    }
    return covered && covered.size > 0 ? covered : undefined;
  };
}

function checkSanitized(
  fromLine: number,
  toLine: number,
  sinkType: string,
  sanitizersByLine: Map<number, TaintSanitizer[]>,
  ctx?: SanitizerCheckCtx
): { sanitized: boolean; sanitizer?: TaintSanitizer } {
  const isKnownSinkType = KNOWN_SINK_TYPES.has(sinkType);

  // Per-line fast path — preserves 3.154.0 semantics for site #1 (propagation
  // hop check) and site #3 (interprocedural fallback), and remains the primary
  // hit for site #2 whenever the sanitizer lives at the sink line itself.
  const sanitizersAtTarget = sanitizersByLine.get(toLine);
  if (sanitizersAtTarget && sanitizersAtTarget.length > 0) {
    for (const san of sanitizersAtTarget) {
      // #589: an HTML-context encoder does not clean a `trust_boundary` sink.
      if (HTML_CONTEXT_ENCODER_UNCOVERED_SINKS.has(sinkType) && isHtmlContextEncoder(san)) continue;
      if (isKnownSinkType) {
        // H8 (#254 3.171.0): Set-backed lookup — O(1) after first call.
        if (sanitizerCoversSink(san, sinkType)) {
          return { sanitized: true, sanitizer: san };
        }
      } else if (san.sanitizes.length > 0) {
        return { sanitized: true, sanitizer: san };
      }
    }
  }

  // cognium-dev #238 — widen the search to the transitive reaching-def chain
  // of the tainted use. Only fires when the caller opts in via `ctx` (site #2
  // sink-reachability check). Cycle-safe + bounded via walkBackwardDefs.
  //
  // cognium-dev #249 3.162.0 — bound sanitizer credit to lines >= fromLine.
  // When a re-taint source (e.g. `URLDecoder.decode` on a previously-encoded
  // value) sits between an upstream sanitizer and the sink, the backward
  // reaching-def walk crosses through the re-taint source. Sanitizers on
  // lines strictly before the current taint's origin cannot cover the
  // freshly re-introduced taint (SecuriBench Micro `sanitizers/Sanitizers5.java`
  // encode-then-decode bypass). The upper hop cap already bounds the walk;
  // this lower bound closes the semantic gap without affecting the classical
  // `safe = escape(x); sink(safe)` credit path (that sanitizer is at
  // `fromLine == taintInfo.line`, which the `>=` check preserves).
  if (ctx) {
    const walk = walkBackwardDefs(
      ctx.startDefId,
      ctx.chainsByToDef,
      ctx.defById,
      { maxHops: ctx.maxHops ?? 32 }
    );
    for (const line of walk.lines) {
      if (line === toLine) continue; // already checked above
      if (line < fromLine) continue; // upstream of the current taint's origin
      const sansAtLine = sanitizersByLine.get(line);
      if (!sansAtLine || sansAtLine.length === 0) continue;
      if (ctx.keepsRaw?.()) break;
      for (const san of sansAtLine) {
        if (HTML_CONTEXT_ENCODER_UNCOVERED_SINKS.has(sinkType) && isHtmlContextEncoder(san)) continue;
        // #1778: likewise a value-preserving sanitizer (one `if` arm) for a sink
        // type whose coverage is known.
        if (ctx.rawPathExists && (isJsNumericConversion(san) || (isKnownSinkType && isValuePreservingSanitizer(san))) &&
          ctx.rawPathExists()) continue;
        if (isKnownSinkType) {
          // H8 (#254 3.171.0): Set-backed lookup — O(1) after first call.
          if (sanitizerCoversSink(san, sinkType)) {
            return { sanitized: true, sanitizer: san };
          }
        } else if (san.sanitizes.length > 0) {
          return { sanitized: true, sanitizer: san };
        }
      }
    }
  }

  return { sanitized: false };
}

/**
 * The variable assigned on `line`, when `variable` is not. Of several, the one
 * whose value reaches `variable` at `defId` (`for (const [k, v] of Object.entries(req.query))`).
 */
function nameAssignedOn(graph: CodeGraph, line: number, variable: string, defId: number): string | undefined {
  const defs = graph.defsByLine.get(line) ?? [];
  const names = new Set(defs.map(d => d.variable));
  if (names.has(variable)) return undefined;
  if (names.size === 1) return defs[0]!.variable;
  const seen = new Set([defId]);
  for (const id of seen) {
    const giver = defs.find(d => d.id === id);
    if (giver) return giver.variable;
    for (const chain of graph.chainsByToDef.get(id) ?? []) {
      if ((graph.defById.get(chain.from_def)?.line ?? 0) >= line) seen.add(chain.from_def);
    }
  }
  return undefined;
}

/**
 * Build a taint flow path from source to sink.
 */
function buildTaintFlow(
  source: TaintSource,
  sink: TaintSink,
  taintInfo: TaintedVariable,
  sourceName?: string,
): TaintFlow {
  const path: TaintFlowStep[] = [];

  // Start with source.
  //
  // Label this step with the SOURCE's own variable, not the propagated one.
  // Using `taintInfo.variable` here named the sink-side variable at the
  // source's line — for `void Run(string input) { var v = input; … sink(v); }`
  // the first step read `v@4`, a variable that does not exist on line 4.
  //
  // That is not only wrong in rendered output: `TaintPropagationPass` runs
  // every path step through the const-prop FP check, so the check was asked
  // "is `v` tainted at line 4?" instead of "is `input` tainted at line 4?".
  // For a reassigned local const-prop tracks but never marks tainted (its
  // intra-procedural seeding does not model `interprocedural_param`), the
  // answer suppressed a real flow. Same class as the two FN regressions
  // already recorded on that check — cognium-dev#77 (JS) and #104 (OOP field
  // paths) — with the fix here at the mislabelled input rather than by
  // weakening the guard. cognium-dev#287.
  //
  // A source without a variable of its own (`params.get("next")`) is named by
  // what is assigned on its line, `sourceName` (#1931).
  path.push({
    variable: source.variable ?? sourceName ?? taintInfo.variable,
    line: source.line,
    type: 'source',
    description: `Tainted data enters via ${source.type}`,
  });

  // Add intermediate assignments if we can trace them
  // For now, just add the tainted variable assignment
  if (taintInfo.line !== source.line) {
    path.push({
      variable: taintInfo.variable,
      line: taintInfo.line,
      type: 'assignment',
      description: `Tainted value assigned to ${taintInfo.variable}`,
    });
  }

  // End with sink
  path.push({
    variable: taintInfo.variable,
    line: sink.line,
    type: 'sink',
    description: `Tainted value reaches ${sink.type} sink`,
  });

  return {
    source,
    sink,
    path,
    sanitized: false,
    confidence: taintInfo.confidence * 0.9, // Factor in path length
  };
}

/**
 * Analyze method returns to propagate taint through return values.
 */
export function analyzeMethodReturns(
  dfg: DFG,
  calls: CallInfo[],
  taintedVars: TaintedVariable[]
): TaintedVariable[] {
  const additionalTaint: TaintedVariable[] = [];
  const taintedDefIds = new Set(taintedVars.map(t => t.defId));

  // Find return statements that return tainted values
  const returnDefs = dfg.defs.filter(d => d.kind === 'return');

  // For each return def, check if the returned value is tainted
  for (const returnDef of returnDefs) {
    // Find uses on the same line that might be the returned value
    const usesOnLine = dfg.uses.filter(u => u.line === returnDef.line);

    for (const use of usesOnLine) {
      if (use.def_id !== null && taintedDefIds.has(use.def_id)) {
        // This return statement returns a tainted value
        // Now find calls to this method and taint their results
        // (This would require method-level analysis which we'll add later)
      }
    }
  }

  return additionalTaint;
}

/**
 * Calculate confidence score for a taint flow.
 */
export function calculateFlowConfidence(flow: TaintFlow): number {
  let confidence = 1.0;

  // Factor 1: Source confidence
  confidence *= flow.source.confidence;

  // Factor 2: Path length (longer paths = less confident)
  const pathLength = flow.path.length;
  confidence *= Math.pow(0.95, pathLength - 2); // -2 for source and sink

  // Factor 3: Sanitization
  if (flow.sanitized) {
    confidence = 0;
  }

  return Math.max(0, Math.min(1, confidence));
}

/**
 * Get summary statistics for taint propagation.
 */
export function getTaintStats(result: TaintPropagationResult): {
  totalTaintedVars: number;
  totalFlows: number;
  flowsBySinkType: Map<string, number>;
  avgConfidence: number;
} {
  const flowsBySinkType = new Map<string, number>();

  for (const flow of result.flows) {
    const count = flowsBySinkType.get(flow.sink.type) ?? 0;
    flowsBySinkType.set(flow.sink.type, count + 1);
  }

  const avgConfidence = result.flows.length > 0
    ? result.flows.reduce((sum, f) => sum + f.confidence, 0) / result.flows.length
    : 0;

  return {
    totalTaintedVars: result.taintedVars.length,
    totalFlows: result.flows.length,
    flowsBySinkType,
    avgConfidence,
  };
}
