/**
 * Finding generator
 *
 * Combines taint sources, sinks, and data flow analysis to generate
 * vulnerability findings with paths and remediation suggestions.
 */

import type {
  TaintSource,
  TaintSink,
  TaintSanitizer,
  DFG,
  DFGDef,
  DFGUse,
  DFGChain,
  Finding,
  TaintHop,
  SinkType,
  TypeInfo,
  TaintFlowInfo,
  MethodReturnSummary,
} from '../types/index.js';
import {
  calculateSeverity as calcSeverity,
  getRemediation,
  getSourceDescription,
  getSinkDescription,
} from './rules.js';
import { isNonExecutableSourceLine } from './non-executable-lines.js';
import { pythonImportAliases, xxeRemediation } from './xxe-remediation.js';
import {
  ARGV_NO_SHELL_TAG,
  JS_SPAWN_METHODS,
  classifyJsSpawnTaint,
  stripInMethodSuffix,
} from './js-spawn-argv.js';
import { REACT_BLOCKS_JAVASCRIPT_URL_TAG } from './jsx-url-attribute-gate.js';
import { sanitizerCoversSink } from './sanitizer-index.js';
import { walkBackwardDefs } from './dfg-walk.js';
import { isProvablyLiteralExpression } from './literal-expression.js';
import { ruleSinkType } from './template-injection.js';
import { OPERATOR_INPUT_TAG, operatorInputSeverity } from './tool-arguments.js';
import { declAt } from '../path-set/path-set.js';
import { digest128 } from '../stable-ids/hash.js';
import { buildHelperReturnDefs, valueEscapesChains } from './java-helper-return-gate.js';
import type { StableIdFile } from '../stable-ids/types.js';

/**
 * Remediation for a sink. XXE names the parser kind and its one-line
 * hardening when the sink identifies the parser; every other type keeps the
 * rule's generic text. `pyAliases` resolves Python `etree` receivers to lxml
 * or the stdlib ElementTree.
 */
function remediationFor(sink: TaintSink, pyAliases: () => ReadonlyMap<string, string> | undefined): string {
  const generic = getRemediation(sink.type);
  return sink.type === 'xxe' ? xxeRemediation(sink, generic, pyAliases()) : generic;
}

/**
 * Generate vulnerability findings from taint analysis results.
 *
 * cognium-dev#250 — When `sourceCode` and `language` are supplied,
 * candidate sources whose `line` points at an import/package/comment/
 * annotation-only/const-literal-declaration line are dropped before
 * pair emission. This is a defense-in-depth gate against fabricated
 * flows introduced upstream (LLM enrichment hallucinations or
 * detector regressions). Both parameters are optional to preserve
 * backward compatibility with pre-3.165 callers.
 *
 * cognium-dev#1443 — each finding's id is derived from
 * `CWE|file|declaration|rule` ({@link Finding.key}). Pass the file's
 * `deriveStableIds` result as `stableIds` to key on the `ids@0.1` declaration
 * (the same key `cognium-dev recheck` writes); without it the declaration is
 * the `qualified@0.1` name read from `types`.
 */
export function generateFindings(
  sources: TaintSource[],
  sinks: TaintSink[],
  dfg: DFG,
  fileName: string,
  sourceCode?: string,
  language?: string,
  sanitizers: TaintSanitizer[] = [],
  types: TypeInfo[] = [],
  flowsArg?: TaintFlowInfo[],
  stableIds?: StableIdFile,
  methodReturns?: readonly MethodReturnSummary[],
): Finding[] {
  const flows = flowsArg ?? [];
  const findings: Finding[] = [];
  // Python import bindings, read once and only when an xxe finding needs them.
  let pyAliasMap: ReadonlyMap<string, string> | undefined;
  const pyAliases = (): ReadonlyMap<string, string> | undefined => {
    if (language !== 'python' || sourceCode === undefined) return undefined;
    pyAliasMap ??= pythonImportAliases(sourceCode);
    return pyAliasMap;
  };
  // cognium-dev#361 — method ranges for the proximity gate below. Optional and
  // trailing: a caller that does not pass `types` keeps the pre-existing
  // line-window behaviour exactly.
  // cognium-dev#387 — sink-level flow backing. `generateFindings` accepts a
  // pair on a DFG path OR the proximity fallback, while the taint layer's flow
  // builders refuse most of those pairs; measured on OWASP Benchmark Java,
  // 2800 flow rows against 8801 findings rows, 75.4% of findings with no flow
  // reaching the same sink. Recording which side a finding falls on is the
  // cheapest way to let a consumer rank on proven detections, and it is pure
  // metadata: no finding is added, removed, re-severitied or re-ordered.
  //
  // Keyed on (sink_type, sink_line), NOT the source line: a finding whose
  // source was re-attributed by #361/#372 is still the same proven detection.
  const flowBackedSinks = new Set<string>();
  //
  // A `sanitized` flow is the taint layer proving the value is cleaned before
  // the sink, so it backs nothing: `matchingFlow` and the flow-derived loop
  // below both skip it, and so does this set.
  for (const fl of flows) {
    if (fl.sanitized) continue;
    if (typeof fl.sink_line === 'number') flowBackedSinks.add(`${fl.sink_type}@${fl.sink_line}`);
  }
  // `flows` is an optional trailing parameter, so distinguish "no flow reaches
  // this sink" from "the caller never gave us flows to check against". Keyed on
  // whether the argument was PASSED, not on its length: an empty array is the
  // taint layer saying it proved nothing in this file, which is exactly where
  // unbacked pairings concentrate — those must read `false`, not "unknown".
  const flowsKnown = flowsArg !== undefined;
  const isFlowBacked = (t: string, line: number): boolean | undefined =>
    flowsKnown ? flowBackedSinks.has(`${t}@${line}`) : undefined;

  const methodRanges = buildMethodRanges(types);
  const fieldNames = buildFieldNames(types);

  // cognium-dev#387 — Java same-file helpers the taint layer resolved. Pass
  // `ir.taint.method_returns` as `methodReturns`; without it, or without
  // `flows`, nothing below changes.
  const helperReturnDefs =
    language === 'java' && flowsKnown && methodReturns && sourceCode
      ? buildHelperReturnDefs(methodReturns, types, dfg, sourceCode)
      : null;

  const defByIdForProximity = new Map<number, DFGDef>();
  const chainsByToDefForProximity = new Map<number, DFGChain[]>();
  const usesByLineForProximity = new Map<number, DFGUse[]>();
  const proximityArgGate =
    language === 'java' && flowsKnown && sourceCode !== undefined && sourceCode.length > 0;
  if (proximityArgGate) {
    for (const d of dfg.defs) defByIdForProximity.set(d.id, d);
    for (const c of dfg.chains ?? []) {
      const arr = chainsByToDefForProximity.get(c.to_def) ?? [];
      arr.push(c);
      chainsByToDefForProximity.set(c.to_def, arr);
    }
    for (const u of dfg.uses) {
      const arr = usesByLineForProximity.get(u.line) ?? [];
      arr.push(u);
      usesByLineForProximity.set(u.line, arr);
    }
  }

  // cognium-dev: sanitizer-awareness for the scan path. Historically
  // `generateFindings` did its own source→sink DFG path-finding and ignored the
  // pass-level `TaintSanitizer`s that `taint.flows` honors — so a guarded value
  // that `taint.flows` correctly suppressed still surfaced here (the scan path
  // downstream consumers build reports from). This mirrors the two
  // `taint-propagation-pass` filter tiers. Backward-compatible: callers that
  // pass no `sanitizers` get the pre-existing behavior.
  const sanitizersByLine = new Map<number, TaintSanitizer[]>();
  for (const san of sanitizers) {
    const arr = sanitizersByLine.get(san.line) ?? [];
    arr.push(san);
    sanitizersByLine.set(san.line, arr);
  }
  // Reaching-def indexes for the DFG-walk tier, built from the `dfg` argument.
  const defById = new Map<number, DFGDef>();
  const chainsByToDef = new Map<number, DFGChain[]>();
  const usesByLine = new Map<number, DFGUse[]>();
  if (sanitizers.length > 0) {
    for (const d of dfg.defs) defById.set(d.id, d);
    for (const c of dfg.chains ?? []) {
      const arr = chainsByToDef.get(c.to_def) ?? [];
      arr.push(c);
      chainsByToDef.set(c.to_def, arr);
    }
    for (const u of dfg.uses) {
      const arr = usesByLine.get(u.line) ?? [];
      arr.push(u);
      usesByLine.set(u.line, arr);
    }
  }
  const lineCoversSink = (line: number, sinkType: SinkType): boolean => {
    const sans = sanitizersByLine.get(line);
    if (!sans) return false;
    for (const san of sans) if (sanitizerCoversSink(san, sinkType)) return true;
    return false;
  };
  const isPairSanitized = (
    source: TaintSource,
    sink: TaintSink,
    pathResult: PathResult,
  ): boolean => {
    if (sanitizers.length === 0) return false;
    // Tier 1 — a sanitizer AT the sink line covering the sink type.
    if (lineCoversSink(sink.line, sink.type)) return true;
    // Tier 2 — DFG reaching-def walk: a sanitizer on a def line feeding the
    // sink's tainted variable, bounded to `[source.line, sink.line)`. Mirrors
    // the taint-propagation-pass DFG-walk credit (the `n = sanitize(x); sink(n)`
    // shape where the sanitizer is on the assignment line, not the sink line).
    const sinkVar = pathResult.hops.length > 0
      ? pathResult.hops[pathResult.hops.length - 1].variable
      : undefined;
    for (const use of usesByLine.get(sink.line) ?? []) {
      if (sinkVar && use.variable !== sinkVar) continue;
      if (use.def_id === null || use.def_id === undefined) continue;
      const walk = walkBackwardDefs(use.def_id, chainsByToDef, defById, { maxHops: 32 });
      for (const line of walk.lines) {
        if (line === sink.line || line < source.line) continue;
        if (lineCoversSink(line, sink.type)) return true;
      }
    }
    return false;
  };

  // cognium-dev#250 — drop sources whose line is provably non-executable
  // (import, package, comment, annotation-only, const-with-literal).
  // No-op when `sourceCode` / `language` aren't supplied (legacy callers).
  const gatedSources = (sourceCode && language)
    ? sources.filter(s => !isNonExecutableSourceLine(sourceCode, s.line, language))
    : sources;

  // cognium-dev#509 — one C# SQL injection emitted TWO findings, because both
  // the command constructor and the execute call are registered sinks and the
  // same source pairs with each:
  //
  //   var cmd = new SqlCommand(q, conn);   // sink: method 'SqlCommand'
  //   cmd.ExecuteReader();                 // sink: class  'SqlCommand'
  //
  // That is one vulnerability reported twice — 2x inflation on C# SQL true
  // positives and 2x verification spend. #302 stated the intent ("one finding,
  // at the Execute* call") but the dedup below groups by (sink.line, type), so
  // two different lines survive as two findings.
  //
  // Suppress the CONSTRUCTOR sink when an execute-style sink of the same type
  // is class-scoped to that same command type in this file, keeping the
  // execute call as the reported location. When there is no execute sink —
  // `new SqlCommand(tainted)` with nothing run on it — the constructor is the
  // only sink and still reports.
  const constructorSinkLinesToSkip = new Set<number>();
  if (language === 'csharp') {
    const classScopedTypes = new Map<string, Set<string>>();
    for (const sk of sinks) {
      if (!sk.class) continue;
      const set = classScopedTypes.get(sk.class) ?? new Set<string>();
      set.add(sk.type);
      classScopedTypes.set(sk.class, set);
    }
    for (const sk of sinks) {
      if (!sk.method) continue;
      if (classScopedTypes.get(sk.method)?.has(sk.type)) {
        constructorSinkLinesToSkip.add(sk.line);
      }
    }
  }

  // For each source, find potential paths to sinks
  for (const source of gatedSources) {
    for (const sink of sinks) {
      // #509 — the constructor half of a constructor+execute pair. The
      // constructor sink has `method` set and no `class`; the execute sink is
      // class-scoped to the command type.
      if (
        constructorSinkLinesToSkip.has(sink.line) &&
        sink.method !== undefined &&
        sink.class === undefined
      ) {
        continue;
      }
      // Check if this source type can reach this sink type
      if (!canSourceReachSink(source.type, sink.type)) {
        continue;
      }

      // cognium-dev#1661 — a C# source and sink in different methods are
      // not a pair just because they share a parameter name (`cmd` in
      // Exec2 and Exec3). Field-carried taint is the exception: a field
      // write in one method is read in another. `findTaintPath`'s
      // name-match fallback does not check method bounds, so this gate
      // has to run even when that fallback reports a path.
      if (
        language === 'csharp' &&
        methodRanges.length > 0 &&
        anyMethodContains(source.line, methodRanges) &&
        anyMethodContains(sink.line, methodRanges) &&
        !sharedMethod(source.line, sink.line, methodRanges) &&
        !(source.variable && fieldNames.has(source.variable))
      ) {
        continue;
      }

      // A file read is not the path used to open it. `fs.readFileSync` is
      // both a `file_input` source (its return value) and a
      // `path_traversal` sink (its path argument); pairing those two on
      // the same call credits the finding to the read result instead of
      // the HTTP request that supplied the path (cognium-dev#1661).
      if (
        source.type === 'file_input' &&
        sink.type === 'path_traversal' &&
        source.line === sink.line &&
        sink.method &&
        ((source.location ?? '').includes(`${sink.method}(`) ||
          (source.location ?? '').includes(`${sink.method}()`))
      ) {
        continue;
      }

      // Bash: `key=$(cat "$f")` is a source and a sink in the same way.
      if (language === 'bash' && source.line === sink.line && sink.method && !flows.some(fl => fl.sink_line === sink.line && fl.sink_type === sink.type && fl.source_type === source.type)
        && ((source.location ?? '').includes(`=$(${sink.method} `) || source.location === `${sink.method}()`)) {
        continue;
      }

      // Try to find a path through the DFG. Only the source's own binding
      // counts (#1660): a nearby unrelated def is not a data path.
      const pathResult = findTaintPath(source, sink, dfg, methodRanges, fieldNames);
      const matchingFlow = flowsKnown && flows.some(fl =>
        !fl.sanitized &&
        fl.source_line === source.line &&
        fl.sink_line === sink.line &&
        fl.sink_type === sink.type,
      );
      const realPath = Boolean(matchingFlow) || pathResult.pathExists;
      const pathKind: 'flow' | 'dfg_chain' | 'proximity' = matchingFlow
        ? 'flow'
        : pathResult.pathExists
          ? 'dfg_chain'
          : 'proximity';
      const scoredPath: PathResult = realPath
        ? { ...pathResult, pathExists: true }
        : pathResult;

      // cognium-dev#361 left the DIRECTION of the proximity window open, noting
      // that a field or `interprocedural_param` source legitimately sits
      // outside the method body and that a loop can carry a later line's value
      // back round. Both of those are covered by requiring no flow backing: if
      // the taint layer can prove the loop-carried or field-carried flow, the
      // finding is flow-backed and survives this gate untouched.
      //
      // What is left is a pairing that claims a value read AFTER the sink
      // reached it, with nothing proving it. The clearest instance is a read
      // taken from the very stream the sink opened:
      //
      //   using (StreamReader sr = new StreamReader(data))   // path sink, line N
      //   {   IO.WriteLine(sr.ReadLine());   }               // io_input source, line N+2
      //
      // The value read out of the file cannot be the path used to open it.
      // Measured on Juliet C#, 1,658 such pairings — 1,338 of them
      // path_traversal, and every one findings-only with no flow behind it.
      //
      // Scoped to C# and, for Java, to request-derived and line-read sources
      // (#387).
      //
      // Java's broader form was measured and rejected: on OWASP BenchmarkJava
      // it also removed pairings whose "source" is a `file_input` / `db_input`
      // read AFTER the sink (e.g. `is.read(b)` after the `Paths.get` it opened),
      // and five `real=true` files (path_traversal, sql_injection) lost their
      // only detection. Those pairings are coincidental, but they stand in for
      // the SeparateClassRequest / helper-method flow the taint layer does not
      // yet prove (#590), so removing them is a true-positive loss. A
      // request-derived source (`http_*`) read after the sink can only reach it
      // through a loop or a field, and both of those are flow-backed or
      // exempted below, so that direction is safe to drop. Java
      // `pref.setPath(request.getRequestURI())` after `new Cookie(n, v)` is the
      // shape this removes. Java `io_input` (`readLine`, `Scanner.next*`) read
      // after the sink is the C# stream case above: on Juliet Java every such
      // pairing reads from the stream the sink just opened, and OWASP
      // BenchmarkJava has none.
      if (
        (language === 'csharp' ||
          (language === 'java' && (source.type.startsWith('http_') || source.type === 'io_input'))) &&
        flowsKnown &&
        source.line > sink.line &&
        !isFlowBacked(sink.type, sink.line) &&
        source.type !== 'interprocedural_param' &&
        !(source.variable && fieldNames.has(source.variable))
      ) {
        continue;
      }

      // JS/TS: the same for a value that is read below the sink, with no path
      // between them, unless its name is used on the sink's line (a variable
      // that an earlier call, or another function, has set by then).
      if (
        (language === 'javascript' || language === 'typescript') &&
        flowsKnown &&
        sourceCode !== undefined &&
        source.line > sink.line &&
        !realPath &&
        !isFlowBacked(sink.type, sink.line) &&
        source.type !== 'interprocedural_param' &&
        !(source.variable && (fieldNames.has(source.variable) || lineTextAt(sourceCode, sink.line).includes(source.variable)))
      ) {
        continue;
      }

      // #508 — an argument-less sink (`cmd.ExecuteReader()`) can only be
      // reached through its receiver, and the sink row is identical whether
      // that receiver is constant or tainted. Only the taint layer can tell,
      // so require flow backing rather than accepting a proximity pairing.
      // Skipped entirely when the caller did not pass `flows` (the 8-argument
      // signature), so legacy callers keep their previous behaviour.
      //
      // MEASURED AND SCOPED TO C#. Applied to Java this costs real detections:
      // OWASP Benchmark, 2740 files, `--surface both` — removed=244, added=0,
      // **tp_loss=133** on `real=true` files (e.g. BenchmarkTest02632
      // `F:sql_injection@68->79 expected=true/sqli`). Java's
      // `stmt.executeQuery()` shape does carry genuine object-carried flows
      // that the taint layer does not prove but the pairing did, so requiring
      // flow backing there silences them. On Juliet C# the same rule removes
      // 502 findings with zero recall change (13/123 -> unchanged, and 97/123
      // when stacked with #502), so it is right for C# and wrong for Java.
      // Widening it needs the Java object-carried gap fixed first (#387).
      if (
        language === 'csharp' &&
        flowsKnown &&
        isArgumentLessSinkCall(sink) &&
        !isFlowBacked(sink.type, sink.line)
      ) {
        continue;
      }

      const proximityHit =
        !pathResult.pathExists &&
        isProximityVulnerability(source, sink, methodRanges, fieldNames);

      // cognium-dev#1434 / #292 — bare `interprocedural_param` sources must not
      // become findings via the proximity window on JS/TS when the taint layer
      // already refused to emit a flow for that pair.
      if (
        flowsKnown &&
        (language === 'javascript' || language === 'typescript') &&
        proximityHit &&
        (source.type === 'interprocedural_param' || source.type === 'constructor_field')
      ) {
        continue;
      }

      // cognium-dev#1810 / cognium-ai#1663 — spawn-family proximity pairings
      // reuse the same shape gate as taint flows: env spread in `options` only
      // is not command injection, even when no flow was emitted.
      if (
        (language === 'javascript' || language === 'typescript') &&
        proximityHit &&
        sink.type === 'command_injection' &&
        sink.method &&
        JS_SPAWN_METHODS.has(sink.method) &&
        sourceCode
      ) {
        const carriers: string[] = [];
        if (source.variable) carriers.push(source.variable);
        if (source.location) carriers.push(stripInMethodSuffix(source.location));
        const shape = classifyJsSpawnTaint(
          sourceCode,
          sink.line,
          sink.method,
          carriers,
          source.type === 'env_input',
        );
        if (shape === 'options-only') continue;
      }

      // cognium-dev#387 — Java: a proximity-only pairing (no def-use chain
      // from the source's own binding, no flow) at a sink no flow reaches is
      // a position match, not a data path: the tainted value never shows up
      // at the sink. Measured on OWASP BenchmarkJava (2,740 files, all nine
      // arguments): 4,534 of 6,425 findings rows were this shape, and
      // dropping them loses no on-category true positive in any of the seven
      // taint categories, because every one of those files also has a
      // flow-backed finding. Field sources stay exempt (the field carries the
      // value to another method, SecuriBench `Refl2`), and so does a sink
      // that any flow reaches. Callers that pass no `flows` keep the old
      // behaviour.
      if (
        language === 'java' &&
        flowsKnown &&
        proximityHit &&
        !matchingFlow &&
        !isFlowBacked(sink.type, sink.line) &&
        !(source.variable && fieldNames.has(source.variable))
      ) {
        continue;
      }

      // cognium-dev#387 — Java: a def-use chain at a sink no flow reaches,
      // where EVERY chain from the source to the sink passes through a call to
      // a same-file helper whose return the taint layer resolved as clean for
      // this sink (a constant, a value independent of its parameters, or an
      // HTML encoder for `xss`). The chain is real but carries the helper's
      // return, not the source. Kept when any chain bypasses the helper, when
      // the value is also handed to a field or another object on the way
      // (`list.add(param)`, `this.f = param`), and for field sources.
      if (
        helperReturnDefs &&
        pathResult.pathExists &&
        !matchingFlow &&
        isFlowBacked(sink.type, sink.line) === false &&
        !(source.variable && fieldNames.has(source.variable))
      ) {
        const blocked = helperReturnDefs(sink.type);
        if (
          blocked.size > 0 &&
          !findTaintPath(source, sink, dfg, methodRanges, fieldNames, blocked).pathExists &&
          !valueEscapesChains(sourceDefIds(source, dfg, methodRanges, fieldNames), blocked, dfg, sourceCode!)
        ) {
          continue;
        }
      }

      if (pathResult.pathExists || proximityHit) {
        // cognium-dev#387 — proximity-only pairings whose sink arguments are
        // locals with no tainted reaching defs (literals, UUID, etc.) are not
        // backed by flows and are dropped.
        if (
          proximityArgGate &&
          !pathResult.pathExists &&
          isFlowBacked(sink.type, sink.line) === false &&
          proximitySinkArgsAllUntaintedLocals(
            sink,
            sourceCode!,
            fieldNames,
            defByIdForProximity,
            chainsByToDefForProximity,
            usesByLineForProximity,
          )
        ) {
          continue;
        }
        // Drop the pair when a sanitizer covers the sink (at the sink line, or
        // on a reaching-def line feeding the sink var) — aligns the scan path
        // with taint.flows. No-op when the caller passed no sanitizers.
        if (isPairSanitized(source, sink, pathResult)) {
          continue;
        }
        // cognium-dev #281 — thread `confidence` into the severity rules.
        // `calculateSeverity` accepts it and gates two escalations on
        // `confidence > 0.8`, but this call site never passed it, so it always
        // fell back to the 0.5 default and neither rule could fire. The
        // practical consequence was that every HIGH_SINKS type (`xss`,
        // `path_traversal`, `xxe`, `ssrf`, `ldap_injection`, `xpath_injection`)
        // was structurally incapable of being rated `high` on this path — it
        // capped at `medium` no matter how strong the evidence.
        //
        // The value was already being computed one statement below; only the
        // order changed. Note this is monotonic: every confidence gate is a
        // `> 0.8` escalation placed ahead of the lower fallbacks, and no rule
        // tests for LOW confidence, so threading it can raise a severity but
        // never lower one, and the finding SET is untouched.
        const confidence = calculateConfidence(source, sink, scoredPath);
        const severity = calcSeverity({
          sourceType: source.type,
          sinkType: sink.type,
          pathExists: realPath,
          confidence,
        });

        findings.push({
          id: '', // assigned by assignStableIds once deduplicated
          type: sink.type,
          cwe: sink.cwe,
          severity,
          confidence,
          // #134: canonical "go-to-line" coordinate. For taint findings
          // this is the sink line (primary actionable location).
          line: sink.line,
          source: {
            type: source.type,
            file: fileName,
            line: source.line,
            code: source.location,
          },
          sink: {
            type: sink.type,
            file: fileName,
            line: sink.line,
            code: sink.location,
          },
          path: pathResult.hops.length > 0 ? pathResult.hops : undefined,
          exploitable: realPath && confidence > 0.7,
          explanation: generateExplanation(source, sink, scoredPath),
          remediation: remediationFor(sink, pyAliases),
          verification: {
            graph_path_exists: realPath,
            path_kind: pathKind,
            flow_backed: isFlowBacked(sink.type, sink.line),
            llm_verified: false,
            llm_confidence: 0,
            discoveryMethod: computeDiscoveryMethod(source, sink),
          },
        });
      }
    }
  }

  // cognium-dev#372 — emit findings for DFG-backed flows the source x sink
  // pairing cannot reach.
  //
  // That loop iterates `sources`, and that list is not always the one
  // `taint.flows` used. Measured on BenchmarkTest01193.py:
  //
  //     taint.sources = [interprocedural_param@21]   <- init()'s `app` param
  //     taint.flows   = [http_param@42->45]          <- the real source
  //
  // So the only pair formable was 21 -> 45: right sink, wrong source, credited
  // purely by the 50-line proximity window. Scoping proximity to the enclosing
  // method (#361) correctly rejects that pair — and the finding then vanished
  // instead of being re-attributed, because the real line-42 source is absent
  // from `sources`. Measured cost of that alone: 433 file-level true positives
  // (OWASP 305, BenchmarkPython 125, SecuriBench 3).
  //
  // A flow is the stronger signal: DFG-backed, already sanitizer-checked by the
  // propagation layer, and carrying the correct source line. Pushed BEFORE the
  // grouping below so it merges with any pair on the same (sink line, type) —
  // and since the grouping keeps the highest-confidence source, a flow's
  // correct attribution wins over a proximity guess rather than duplicating it.
  for (const fl of flows) {
    if (fl.sanitized) continue;
    const sink = sinks.find(sk => sk.line === fl.sink_line && sk.type === fl.sink_type);
    if (!sink) continue;
    // #509 — the constructor half of a C# constructor+execute pair. The taint
    // layer proves a flow to BOTH sinks, so this loop emits both unless the
    // constructor is suppressed here as well as in the pairing loop above.
    if (
      constructorSinkLinesToSkip.has(sink.line) &&
      sink.method !== undefined &&
      sink.class === undefined
    ) {
      continue;
    }
    const src = sources.find(sc => sc.line === fl.source_line)
      ?? { type: fl.source_type, location: `${fl.source_type} at line ${fl.source_line}`,
           severity: 'high' as const, line: fl.source_line, confidence: fl.confidence };
    const hops = (fl.path ?? []).map(st => ({ variable: st.variable, line: st.line, type: st.type }));
    // PathResult needs `variables` too — `generateExplanation` reads it.
    const pathResult: PathResult = {
      pathExists: true,
      hops: hops as never[],
      variables: (fl.path ?? []).map(st => st.variable).filter(Boolean),
    };
    findings.push({
      id: '', // assigned by assignStableIds once deduplicated
      type: sink.type,
      cwe: sink.cwe,
      severity: calcSeverity({
        sourceType: fl.source_type,
        sinkType: fl.sink_type,
        pathExists: true,
        confidence: fl.confidence,
      }),
      confidence: fl.confidence,
      line: sink.line,
      source: { type: fl.source_type, file: fileName, line: fl.source_line, code: src.location },
      sink: { type: sink.type, file: fileName, line: sink.line, code: sink.location },
      path: hops.length > 0 ? (hops as never[]) : undefined,
      exploitable: fl.confidence > 0.7,
      explanation: generateExplanation(src as TaintSource, sink, pathResult),
      remediation: remediationFor(sink, pyAliases),
      verification: {
        graph_path_exists: true,
        path_kind: 'flow',
        // #387 — derived FROM a flow by construction, so backed by definition.
        flow_backed: true,
        llm_verified: false,
        llm_confidence: 0,
        discoveryMethod: computeDiscoveryMethod(src as TaintSource, sink),
      },
      ...(fl.tags && fl.tags.length > 0 ? { tags: fl.tags } : {}),
    } as Finding);
  }

  // Deduplicate: group by (sink.line, type), keep highest confidence,
  // aggregate all contributing sources into evidence
  const grouped = new Map<string, Finding>();
  for (const f of findings) {
    const key = `${f.sink.line}:${f.type}`;
    const existing = grouped.get(key);
    if (!existing) {
      f.evidence = {
        ...f.evidence,
        sources: [{ file: f.source.file, line: f.source.line }],
      };
      grouped.set(key, f);
    } else {
      const sources = ((existing.evidence?.sources as Array<{ file: string; line: number }>) ?? []);
      sources.push({ file: f.source.file, line: f.source.line });
      existing.evidence = { ...existing.evidence, sources };
      const mergedDiscovery = mergeDiscoveryMethod(
        existing.verification.discoveryMethod,
        f.verification.discoveryMethod,
      );
      const incomingHttp = typeof f.source.type === 'string' && f.source.type.startsWith('http_');
      const existingHttp = typeof existing.source.type === 'string' && existing.source.type.startsWith('http_');
      const existingParam = existing.source.type === 'interprocedural_param';
      const incomingParam = f.source.type === 'interprocedural_param';
      const sameSourceLine = f.source.line === existing.source.line;
      // A C# action parameter and a flow anchored later in the same action
      // (`p.StartInfo.FileName = binFile`) name the same request input.
      const sameActionSource =
        sameSourceLine ||
        (language === 'csharp' && sharedMethod(f.source.line, existing.source.line, methodRanges));
      // #1660 — a real path beats a proximity pairing even when the pairing
      // scored a higher confidence, so a proven flow is not overwritten by a
      // same-name guess from another function.
      const existingReal = existing.verification.graph_path_exists;
      const incomingReal = f.verification.graph_path_exists;
      const realWins = incomingReal && !existingReal;
      const samePathKind = incomingReal === existingReal;
      const httpOverParam = incomingHttp && existingParam && sameActionSource;
      // Keep a confirmed HTTP source over the speculative param seed of the
      // same action even when the seed's flow carries higher confidence
      // (cognium-dev#1661). Otherwise the original confidence rule applies.
      const keepHttpSource = existingHttp && incomingParam && sameActionSource;
      if (keepHttpSource && !realWins) {
        existing.confidence = Math.max(existing.confidence, f.confidence);
      } else if (realWins || (samePathKind && (f.confidence > existing.confidence || httpOverParam))) {
        existing.confidence = realWins ? f.confidence : Math.max(existing.confidence, f.confidence);
        // A proven param flow replaces the HTTP pairing's path, not its source.
        existing.source = keepHttpSource ? existing.source : f.source;
        existing.path = f.path;
        existing.explanation = f.explanation;
        existing.verification = f.verification;
        existing.exploitable = f.exploitable;
        existing.severity = f.severity;
      } else if (httpOverParam) {
        // The proven flow keeps its path; the finding cites the HTTP input
        // of the same action instead of the speculative param seed.
        existing.source = f.source;
      }
      existing.verification.discoveryMethod = mergedDiscovery;
    }
  }

  const deduped = Array.from(grouped.values());

  // cognium-dev #1659 — identical (rule, file, line) findings collapse to one.
  // The sink-line grouping above already keys on (sink.line, type); this
  // second pass also covers findings whose reported `line` was rewritten to
  // the source (the petclinic `@PathVariable` XSS shape).
  {
    const byRuleFileLine = new Map<string, Finding>();
    for (const f of deduped) {
      const key = `${f.type}\0${f.sink.file}\0${f.line}`;
      const existing = byRuleFileLine.get(key);
      // #1660 — as in the sink-line merge above, a proven path beats a
      // proximity pairing even when the pairing scored higher.
      const existingReal = existing?.verification.graph_path_exists === true;
      const incomingReal = f.verification.graph_path_exists === true;
      if (
        !existing ||
        (incomingReal && !existingReal) ||
        (incomingReal === existingReal && f.confidence > existing.confidence)
      ) {
        byRuleFileLine.set(key, f);
      }
    }
    deduped.length = 0;
    deduped.push(...byRuleFileLine.values());
  }

  // a sink whose every flow is argv with no shell is argument
  // injection at most: report it at medium.
  const argvOnlyKeys = new Set<string>();
  const otherFlowKeys = new Set<string>();
  for (const fl of flows) {
    const key = `${fl.sink_line}:${fl.sink_type}`;
    if (fl.tags?.includes(ARGV_NO_SHELL_TAG)) argvOnlyKeys.add(key);
    else otherFlowKeys.add(key);
  }
  for (const f of deduped) {
    const key = `${f.sink.line}:${f.type}`;
    if (argvOnlyKeys.has(key) && !otherFlowKeys.has(key) && (f.severity === 'critical' || f.severity === 'high')) {
      f.severity = 'medium';
    }
  }

  // a sink whose every flow starts at the program's own arguments or
  // environment: at most medium (#1995).
  const flowsAt = new Map<string, TaintFlowInfo[]>();
  for (const fl of flows) {
    const key = `${fl.sink_line}:${fl.sink_type}`;
    const at = flowsAt.get(key);
    if (at) at.push(fl);
    else flowsAt.set(key, [fl]);
  }
  // A Bash sink carries the tag itself: many have no flow of their own.
  const operatorSinks = new Set(sinks.filter(s => s.tags?.includes(OPERATOR_INPUT_TAG)).map(s => `${s.line}:${s.type}`));
  for (const f of deduped) {
    const all = flowsAt.get(`${f.sink.line}:${f.type}`) ?? [];
    if (all.length === 0 && operatorSinks.has(`${f.sink.line}:${f.type}`)) f.severity = operatorInputSeverity(f.severity, [OPERATOR_INPUT_TAG]);
    if (all.length > 0 && all.every(fl => operatorInputSeverity('high', fl.tags) === 'medium')) {
      f.severity = operatorInputSeverity(f.severity, all[0].tags);
    }
  }

  // a JSX `href` sink whose every flow is tagged as guarded by React 19's
  // `javascript:` URL blocking: report it at low.
  const reactGuarded = new Set<string>();
  const reactUnguarded = new Set<string>();
  for (const fl of flows) {
    const key = `${fl.sink_line}:${fl.sink_type}`;
    (fl.tags?.includes(REACT_BLOCKS_JAVASCRIPT_URL_TAG) ? reactGuarded : reactUnguarded).add(key);
  }
  for (const f of deduped) {
    const key = `${f.sink.line}:${f.type}`;
    if (reactGuarded.has(key) && !reactUnguarded.has(key)) f.severity = 'low';
  }

  // Sort by severity and confidence
  deduped.sort((a, b) => {
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    const severityDiff = severityOrder[a.severity] - severityOrder[b.severity];
    if (severityDiff !== 0) return severityDiff;
    return b.confidence - a.confidence;
  });

  assignStableIds(deduped, fileName, types, stableIds);
  return deduped;
}

/**
 * cognium-dev#1443 — set `key` (`CWE|file|declaration|rule`) and `id` (its
 * digest) on each finding. No line goes into either, so an edit above the
 * sink, or another finding coming or going, leaves them alone. Findings that
 * share a key (one rule twice in one declaration) are numbered in sink line
 * order and the number goes into the digest; the first keeps the bare one.
 */
function assignStableIds(
  findings: Finding[],
  fileName: string,
  types: TypeInfo[],
  stableIds: StableIdFile | undefined,
): void {
  const ir = { types, calls: [] };
  const byKey = new Map<string, Finding[]>();
  for (const f of findings) {
    const decl = declAt(fileName, ir, f.sink.line, stableIds);
    const key = `${f.cwe}|${fileName}|${decl.id}|${f.type}`;
    f.key = key;
    const group = byKey.get(key) ?? [];
    group.push(f);
    byKey.set(key, group);
  }
  for (const [key, group] of byKey) {
    group.sort((a, b) => a.sink.line - b.sink.line);
    group.forEach((f, i) => {
      f.id = digest128(i === 0 ? ['finding', key] : ['finding', key, String(i + 1)]);
    });
  }
}

/**
 * Compute the provenance label for a finding from its contributing
 * source and sink. Absent `discoveryMethod` on an input is treated as
 * `'static'` (preserves pre-3.45.0 behavior for callers that don't tag
 * their inputs).
 */
function computeDiscoveryMethod(
  source: TaintSource,
  sink: TaintSink,
): 'static' | 'llm' | 'mixed' {
  const src = source.discoveryMethod ?? 'static';
  const snk = sink.discoveryMethod ?? 'static';
  if (src === snk) return src;
  return 'mixed';
}

/**
 * Combine two finding-level discoveryMethod values during dedup. Any
 * disagreement (including 'mixed' meeting either base label) collapses
 * to 'mixed'; identical labels are preserved.
 */
function mergeDiscoveryMethod(
  a: 'static' | 'llm' | 'mixed' | undefined,
  b: 'static' | 'llm' | 'mixed' | undefined,
): 'static' | 'llm' | 'mixed' {
  const left = a ?? 'static';
  const right = b ?? 'static';
  if (left === right) return left;
  return 'mixed';
}

/**
 * Check if a source type can potentially reach a sink type.
 *
 * Exported so detection passes (e.g. `detectExpressionScanFlows` in
 * `taint-propagation-pass.ts`) can gate emit-time flows on the same
 * source-to-sink coverage matrix that `generateFindings` uses below.
 */
export function canSourceReachSink(sourceType: string, sinkType: SinkType): boolean {
  const sourceToSinkMapping: Record<string, SinkType[]> = {
    // redos added to http_*: a request value used as
    // the pattern of `new RegExp(req.query.p)` on one line never produced the
    // inline flow. The colocation detector only emits it when the value sits
    // in the sink's pattern argument (`redosColocatedInPatternArg`).
    // code_injection added to http_param/http_query/http_header/http_cookie:
    // `eval(req.query.x)`, `Function(req.header('x'))`, `vm.runInThisContext(req.cookies.c)`
    // are all real RCE patterns in JS web apps (cognium-dev #83).
    // crlf added to http_param/http_query/http_header/http_cookie/http_body:
    // setHeader/setCookie/redirect of any user-controlled string is CRLF / response
    // splitting (CWE-113) — Sprint 6, issue #86.
    // mass_assignment added to http_body / http_param: Object.assign(user, req.body),
    // User(**request.form) — CWE-915.
    // open_redirect added to http_param/http_query/http_header/http_cookie/http_body/http_path
    // Sprint 82 (#189): a user-controlled value reaching res.sendRedirect /
    // res.redirect / Location header / append_header(("Location", x)) /
    // Header().Set("Location", x) IS open_redirect (CWE-601). The reach map
    // previously omitted open_redirect so the inline-colocation flow detector
    // silently skipped all `http_* → open_redirect` co-located flows
    // (java sendRedirect, JS res.redirect, Rust append_header tuple, etc.).
    // trust_boundary added Sprint 91 (#117): a user-controlled value reaching
    // HttpSession.setAttribute / ServletContext.setAttribute /
    // HttpServletRequest.setAttribute IS a Trust Boundary Violation (CWE-501).
    // The reach map previously omitted trust_boundary so the inline-colocation
    // flow detector silently dropped `http_* → trust_boundary` co-located
    // flows like `req.getSession().setAttribute("u", req.getParameter("u"))`
    // (0% recall on OWASP Java trustbound category).
    // deserialization added Sprint 93 (#189): SnakeYAML/Jackson/etc. sinks
    // like `new Yaml().load(req.getParameter("y"))` are real RCE gadget chains
    // (CWE-502). The reach map previously restricted deserialization to
    // http_body so http_param/http_query request-derived values feeding
    // Yaml.load, ObjectInputStream ctor, XMLDecoder ctor, etc. silently
    // dropped their inline-colocation flow. Typed-overload FPs are gated by
    // the sink pattern's `safe_if_class_literal_at` flag (Jackson readValue,
    // Yaml.loadAs, Gson.fromJson) so the wider reach does not regress.
    // log_injection / format_string / nosql_injection added (cognium-ai#129):
    // these families were absent from the whole reach map, so `generateFindings`
    // (and the colocation flow detector that shares this predicate) dropped
    // every `http_* → {log_injection,format_string,nosql_injection}` flow even
    // though `taint.flows` already validated reachability — the two paths
    // disagreed. log_injection (CWE-117) and format_string (CWE-134) are
    // reachable from any user-controlled value that is logged / used as a
    // format string; nosql_injection (CWE-943) mirrors sql_injection's sources.
    // prompt_injection (CWE-1427 / OWASP LLM01) added cognium-ai#281: an
    // attacker-controlled value reaching an LLM prompt sink (CreateChatCompletion
    // et al.) is prompt injection. The reach map omitted it entirely, so the
    // scan path (`generateFindings`) dropped every `http_*/io/network/interproc →
    // prompt_injection` flow even though `taint.flows` / the trust pass reported
    // it — the same "two paths disagree" shape as #129. Now emitted from scan too.
    // xxe added (cognium-dev #282): `request.getParameter("xml")` reaching an
    // XML parser (DocumentBuilder.parse etc.) is XXE, but xxe was absent from
    // http_param/http_query (present on http_body/io_input/file_input), so the
    // pairing was gated out and generateFindings dropped it — same class as the
    // #129 log_injection/format_string/nosql_injection drop. Mirrors how
    // deserialization already sits on both http_param and http_query.
    // deserialization added to http_cookie: a cookie value reaching node-serialize's
    // unserialize (or any deserialization sink) is the classic JS RCE (CVE-2017-5941 came in
    // through a cookie). The reach map had it on http_param/http_query/http_body only, so
    // `serialize.unserialize(req.cookies.profile)` was dropped while the req.body form fired.
    // cache_poisoning added (cognium-dev #900): request-derived strings written
    // into a shared in-memory cache (Map.set value arg, OIDC/mr-title-frag shapes).
    http_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'xpath_injection', 'ldap_injection', 'ssrf', 'mybatis_mapper_call', 'code_injection', 'crlf', 'mass_assignment', 'open_redirect', 'trust_boundary', 'deserialization', 'xxe', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'cache_poisoning', 'redos', 'improper_type_validation'],
    http_body: ['sql_injection', 'command_injection', 'deserialization', 'xxe', 'xss', 'code_injection', 'mybatis_mapper_call', 'crlf', 'mass_assignment', 'open_redirect', 'trust_boundary', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'cache_poisoning', 'redos'],
    http_header: ['sql_injection', 'xss', 'ssrf', 'mybatis_mapper_call', 'code_injection', 'crlf', 'open_redirect', 'trust_boundary', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'cache_poisoning', 'redos'],
    http_cookie: ['sql_injection', 'xss', 'mybatis_mapper_call', 'code_injection', 'crlf', 'open_redirect', 'trust_boundary', 'deserialization', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'redos'],
    // xss added cognium-dev 3.163.0: URL path components (getRequestURI,
    // getRequestURL, getPathInfo, getServletPath) reflected back into HTML
    // output are a classic reflected-XSS vector — cf. Basic35 in
    // SecuriBench Micro where `writer.println(req.getRequestURL())` is
    // annotated `/* BAD */`. Prior to 3.163.0 the reach map omitted xss
    // so http_path → xss inline-colocation flows were silently dropped.
    // command_injection added cognium-dev#1661: an ASP.NET `[FromRoute]` or
    // route-template action parameter reaching `Process.Start` is command
    // injection, and the finding must keep the HTTP source type.
    http_path: ['path_traversal', 'sql_injection', 'ssrf', 'mybatis_mapper_call', 'open_redirect', 'trust_boundary', 'xss', 'log_injection', 'format_string', 'prompt_injection', 'redos', 'command_injection'],
    http_query: ['sql_injection', 'command_injection', 'xss', 'ssrf', 'mybatis_mapper_call', 'code_injection', 'crlf', 'mass_assignment', 'open_redirect', 'trust_boundary', 'deserialization', 'xxe', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'cache_poisoning', 'redos'],
    // ssrf added Sprint 57 #200: bash CGI/webhook handlers and scripts that
    // take a URL on stdin or as a positional CLI arg (`curl "$1"`,
    // `wget "$(read line)"`) and curl/wget it server-side are textbook SSRF
    // (CVE-2022-41040 ProxyShell-class). Cross-language: `socket.urlopen(input())`
    // (Python), `axios.get(readline())` (JS) etc. also benefit.
    io_input: ['command_injection', 'path_traversal', 'deserialization', 'xxe', 'code_injection', 'xss', 'ssrf', 'log_injection', 'format_string', 'prompt_injection'],
    env_input: ['command_injection', 'path_traversal'],
    db_input: ['xss', 'sql_injection', 'log_injection'], // Second-order injection
    file_input: ['deserialization', 'xxe', 'path_traversal', 'command_injection', 'code_injection'],
    network_input: ['sql_injection', 'command_injection', 'xss', 'ssrf', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'code_injection'],
    config_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'ssrf', 'log_injection', 'format_string'], // Servlet init params
    interprocedural_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'xpath_injection', 'ldap_injection', 'ssrf', 'code_injection', 'mybatis_mapper_call', 'crlf', 'mass_assignment', 'open_redirect', 'trust_boundary', 'log_injection', 'format_string', 'nosql_injection', 'prompt_injection', 'xxe', 'deserialization', 'cache_poisoning'], // Cross-method taint; Sprint 82 (#189) — open_redirect added; Sprint 91 (#117) — trust_boundary added; cognium-ai#129 — log_injection/format_string/nosql_injection added; cognium-ai#281 — prompt_injection added; cognium-ai#317 — xxe/deserialization added (C# xxe/deser sinks are reached via param-seeded sources and were silently dropped, 0% finding conversion); cognium-dev#900 — cache_poisoning for caller-controlled shared-cache writes
    plugin_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'code_injection', 'log_injection', 'format_string'], // Plugin/config parameters
  };

  const validSinks = sourceToSinkMapping[sourceType];
  return validSinks ? validSinks.includes(ruleSinkType(sinkType)) : false;
}

/**
 * Source-semantics gate (cognium-dev #138).
 *
 * Consumed by `taint-propagation-pass.ts` (both colocation and
 * variable-scan flow generators) to drop flows whose source has been
 * tagged as a compile-time constant or an SPI-loaded value by
 * `SourceSemanticsPass`. The `demoPath` tag is deliberately NOT
 * consumed here — it is used by `scan-secrets-pass.ts` to downgrade
 * hardcoded-credential severity but never to drop flows.
 *
 * Policy (hardcoded per-sink allowlist):
 *   - `source.constant === true`  → drop for every taint sink type.
 *     Compile-time constants cannot carry attacker-controlled data,
 *     so no taint flow is possible. Hardcoded-credential emission
 *     happens in `scan-secrets-pass` and does not go through this
 *     predicate, so it is unaffected.
 *   - `source.spi === true`       → drop for every sink EXCEPT
 *     `code_injection`. Stage 9f in `sink-filter-pass.ts` already
 *     downgrades `Class.forName(spiLoaded)` to a library-API-surface
 *     tag; dropping again here would double-suppress real reflection
 *     bugs.
 *   - No relevant tags set        → allowed (default is to preserve
 *     the flow — this predicate is a subtractive gate only).
 *
 * The predicate must be called AFTER `canSourceReachSink` (which is
 * the coarse sink-type reachability check). Both must pass for the
 * flow to be emitted.
 */
export function sourceSemanticsAllowed(
  source: { constant?: boolean; spi?: boolean },
  sinkType: SinkType,
): boolean {
  if (source.constant === true) {
    // Compile-time constants cannot carry attacker input.
    return false;
  }
  if (source.spi === true) {
    // SPI-loaded values are provider-controlled configuration, not
    // attacker-controlled input. `code_injection` is preserved so
    // Stage 9f's library-API-surface downgrade remains the single
    // decision point for reflection-based RCE.
    return ruleSinkType(sinkType) === 'code_injection';
  }
  return true;
}

interface PathResult {
  pathExists: boolean;
  hops: TaintHop[];
  variables: string[];
}

/**
 * Find a taint path from source to sink through the DFG.
 */
/**
 * True when the sink call takes NO arguments, e.g. `cmd.ExecuteReader()`.
 *
 * cognium-dev#508 — such a sink cannot carry taint through an argument, so the
 * tainted value has to ride the RECEIVER (the #302 object-carried model:
 * `new SqlCommand(q, conn)` then `cmd.ExecuteNonQuery()`). Nothing about the
 * sink itself distinguishes a dangerous `cmd` from a constant one — both emit
 * the identical sink row:
 *
 *   D4  var cmd = new SqlCommand("SELECT * FROM u", conn); cmd.ExecuteReader();  // safe
 *   D5  var cmd = new SqlCommand($"SELECT {input}", conn); cmd.ExecuteReader();  // SQLi
 *
 * so pairing a source with it by proximity reports CWE-89 for any method that
 * merely has a `string` parameter and an ADO.NET execute call. Only the taint
 * layer can tell the two apart, and it does: D4 yields `flows = 0`, D5 yields
 * `flows = 2`. Hence an argument-less sink requires flow backing.
 */
function isArgumentLessSinkCall(sink: TaintSink): boolean {
  const code = sink.code ?? '';
  const method = sink.method ?? '';
  if (!code || !method) return false;
  // `Method()` / `Method ( )` with nothing between the parentheses. A word
  // boundary, NOT a negated-class guard: the receiver dot in
  // `cmd.ExecuteReader()` must be allowed to precede the name.
  return new RegExp(`\\b${method.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(\\s*\\)`).test(code);
}

function findTaintPath(
  source: TaintSource,
  sink: TaintSink,
  dfg: DFG,
  methodRanges: MethodRange[] = [],
  fieldNames: Set<string> = new Set(),
  blocked: ReadonlySet<number> = new Set(),
): PathResult {
  const hops: TaintHop[] = [];
  const variables: string[] = [];

  // #1660 — a graph path starts at the source's own binding. The previous
  // ±1-line window treated a neighbouring parameter (`dir` on the line above
  // `fs.readFileSync(...)`) as the source def, then a zero-hop match
  // (`fromDefId === toDefId`) reported a path because that same parameter is
  // used at the sink.
  //
  // Named sources bind `source.variable`. An unnamed call source
  // (`request.getParameter(...)`) binds the local assigned on its own line.
  // A bare `interprocedural_param` binds the parameter on the signature
  // line. Callback parameters that merely share the source line (`e` in
  // `.map((e) => fs.readFileSync(...))`) are not the source's binding.
  const sourceDefs = sourceBindingDefs(source, dfg, methodRanges, fieldNames).filter(d => !blocked.has(d.id));

  // Sink uses on the sink line itself. The old ±1 window picked up a use of
  // the request object on the line above the query (`c.env.TABLE`).
  const sinkUses = dfg.uses.filter(u => u.line === sink.line);

  if (sourceDefs.length === 0 || sinkUses.length === 0) {
    return { pathExists: false, hops: [], variables: [] };
  }

  const chains = dfg.chains ?? [];
  const defById = new Map(dfg.defs.map(d => [d.id, d]));

  const recordPath = (path: number[]): PathResult => {
    for (const defId of path) {
      const def = defById.get(defId);
      if (def) {
        hops.push({
          file: '',
          method: '',
          line: def.line,
          code: `${def.variable} = ...`,
          variable: def.variable,
        });
        variables.push(def.variable);
      }
    }
    // Include the sink use so a one-def path still reports the two ends of
    // the def-use hop (`xml = source; parse(xml)`).
    const sinkVar = sinkUses.find(u => u.def_id === path[path.length - 1])?.variable
      ?? variables[variables.length - 1];
    if (sinkVar) {
      hops.push({
        file: '',
        method: '',
        line: sink.line,
        code: `sink(${sinkVar})`,
        variable: sinkVar,
      });
    }
    return { pathExists: true, hops, variables };
  };

  for (const sourceDef of sourceDefs) {
    for (const sinkUse of sinkUses) {
      if (sinkUse.def_id === null || sinkUse.def_id === undefined) continue;
      if (!defsShareScope(sourceDef.line, sink.line, methodRanges, fieldNames, sourceDef.variable)) {
        continue;
      }
      // Direct def-use of the source's own binding is one hop: `const p = src;
      // sink(p)`. That is a real path. The #1660 zero-hop defect was matching
      // an unrelated nearby def to itself, which the own-binding filter above
      // already excludes.
      if (blocked.has(sinkUse.def_id)) continue;
      if (sourceDef.id === sinkUse.def_id) {
        return recordPath([sourceDef.id]);
      }
      const path = findPathThroughChains(sourceDef.id, sinkUse.def_id, chains, dfg, new Set(blocked));
      if (path.length > 0) {
        const crosses = path.some(id => {
          const def = defById.get(id);
          return !!def && !defsShareScope(sourceDef.line, def.line, methodRanges, fieldNames, def.variable);
        });
        if (!crosses) return recordPath(path);
      }
    }
  }

  // #1660 — proximity / name-only matches are not a graph path. The caller
  // still emits the pairing through `isProximityVulnerability`, with
  // `graph_path_exists: false` and `path_kind: "proximity"`.
  return { pathExists: false, hops: [], variables: [] };
}

/** The defs that bind a source's own value (see `findTaintPath`, #1660). */
function sourceBindingDefs(
  source: TaintSource,
  dfg: DFG,
  methodRanges: MethodRange[],
  fieldNames: Set<string>,
): DFGDef[] {
  return dfg.defs.filter(d => {
    if (!defsShareScope(d.line, source.line, methodRanges, fieldNames, d.variable)) return false;
    if (source.variable) {
      return d.variable === source.variable && d.line >= source.line && d.line <= source.line + 1;
    }
    if (source.type === 'interprocedural_param') {
      return d.kind === 'param' && d.line === source.line;
    }
    return d.kind === 'local' && d.line === source.line;
  });
}

function sourceDefIds(
  source: TaintSource,
  dfg: DFG,
  methodRanges: MethodRange[],
  fieldNames: Set<string>,
): number[] {
  return sourceBindingDefs(source, dfg, methodRanges, fieldNames).map(d => d.id);
}

/** True when two lines sit in one function, or the name is a field. */
function defsShareScope(
  a: number,
  b: number,
  methodRanges: MethodRange[],
  fieldNames: Set<string>,
  variable?: string,
): boolean {
  if (variable && fieldNames.has(variable)) return true;
  if (methodRanges.length === 0) return true;
  const aKnown = anyMethodContains(a, methodRanges);
  const bKnown = anyMethodContains(b, methodRanges);
  if (aKnown && bKnown && !sharedMethod(a, b, methodRanges)) return false;
  return true;
}

/**
 * Find a path through DFG chains from source def to target def.
 */
function findPathThroughChains(
  fromDefId: number,
  toDefId: number | null,
  chains: DFGChain[],
  dfg: DFG,
  visited: Set<number> = new Set(),
  path: number[] = []
): number[] {
  if (toDefId === null) return [];
  if (fromDefId === toDefId) return [...path, fromDefId];
  if (visited.has(fromDefId)) return [];

  visited.add(fromDefId);
  path.push(fromDefId);

  // Find chains that start from this def
  const outgoingChains = chains.filter(c => c.from_def === fromDefId);

  for (const chain of outgoingChains) {
    const result = findPathThroughChains(chain.to_def, toDefId, chains, dfg, visited, [...path]);
    if (result.length > 0) {
      return result;
    }
  }

  return [];
}

/**
 * Check if source and sink are close enough to suggest vulnerability.
 */
/**
 * Flat list of method line ranges, used to answer "are these two lines in the
 * same method?" without trusting `in_method`, which is populated unevenly:
 * Java sources carry it, Java SINKS do not, and C# carries it on neither
 * (verified on both). `ir.types[].methods[]` has reliable `start_line` /
 * `end_line` for every language that populates `types`.
 */
interface MethodRange { start: number; end: number; key: string }

/**
 * Names of every declared field across the file's types.
 *
 * A source that writes a FIELD is not scoped to the method that writes it —
 * the taint lives on the object, so any other method can read it back. See
 * `isProximityVulnerability` for why that exempts the pair from method
 * scoping entirely.
 */
function buildFieldNames(types: TypeInfo[]): Set<string> {
  const out = new Set<string>();
  for (const t of types ?? []) {
    for (const f of t.fields ?? []) {
      if (f?.name) out.add(f.name);
    }
  }
  return out;
}

function buildMethodRanges(types: TypeInfo[]): MethodRange[] {
  const out: MethodRange[] = [];
  for (const t of types ?? []) {
    for (const m of t.methods ?? []) {
      if (typeof m.start_line !== 'number' || typeof m.end_line !== 'number') continue;
      out.push({ start: m.start_line, end: m.end_line, key: `${t.name}.${m.name}` });
    }
  }
  return out;
}

/** True when at least one known method range contains `line`. */
function anyMethodContains(line: number, ranges: MethodRange[]): boolean {
  return ranges.some((r) => line >= r.start && line <= r.end);
}

/**
 * True when a SINGLE method range contains both lines.
 *
 * Containment, not innermost-method identity: methods nest. A Flask
 * `def init(app)` wraps its route handlers, and a Java/C# local function or
 * lambda body sits inside its declaring method. In every such case the outer
 * range contains both lines and the pair is genuinely reachable, even though
 * the innermost range around each line differs.
 */
function sharedMethod(a: number, b: number, ranges: MethodRange[]): boolean {
  return ranges.some((r) => a >= r.start && a <= r.end && b >= r.start && b <= r.end);
}

/**
 * Proximity fallback for a source/sink pair with no DFG path.
 *
 * cognium-dev#361 — the comment here used to say "within same method" while
 * the code checked only `Math.abs(source.line - sink.line) <= 50`, in EITHER
 * direction. So any source within 50 lines of a type-compatible sink became a
 * finding: across method boundaries, and even when the source appears AFTER
 * the sink. Observed consequence — a `BinaryFormatter.Deserialize` sink in one
 * controller action reported against a `Request.Query` read in the NEXT
 * action, six lines below it.
 *
 * Now the comment is enforced when the information exists: if BOTH lines fall
 * inside some known method and NO single method contains both, the pair is
 * rejected. When either side falls outside every known range — no `types`
 * passed, a top-level script, a language that does not populate `types` — the
 * original line window is used unchanged, so nothing regresses for callers
 * that cannot supply ranges.
 *
 * The test is containment rather than innermost-method identity, because
 * methods nest (BenchmarkPython wraps every route handler in `def init(app)`;
 * local functions and lambdas nest the same way). Comparing innermost methods
 * rejected 63 real detections across 46 files of BenchmarkPython where the
 * source sat on the enclosing function and the sink in a nested handler.
 *
 * Deliberately NOT changed here: the direction. A source below its sink looks
 * wrong, but a field or `interprocedural_param` source legitimately sits
 * outside the method body, and a loop can carry a later line's value back
 * round. Method scoping already rejects the reported case; ordering needs its
 * own evidence.
 */
/** Request / user-input shapes in a Java expression — not an untainted initializer. */
const JAVA_UNTAINTED_BLOCK =
  /\b(getParameter|getHeader|getQueryString|getCookies|getReader|getInputStream|getAttribute|getParameterValues|getParameterMap|getRequestURI|getRequestURL|getPathInfo|getServletPath|getCookie)\s*\(|\b(request|req)\s*\./i;

function lineTextAt(sourceCode: string, line: number): string {
  const lines = sourceCode.split(/\r?\n/);
  return lines[line - 1] ?? '';
}

/** Argument expressions inside the sink call on `sink.line` (Java). */
function javaSinkCallArguments(sink: TaintSink, sourceCode: string): string[] | null {
  const method = sink.method;
  if (!method) return null;
  const line = lineTextAt(sourceCode, sink.line);
  const escaped = method.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`\\b${escaped}\\s*\\(([^)]*)\\)`);
  const m = re.exec(line);
  if (!m) return null;
  const inner = m[1].trim();
  if (inner.length === 0) return [];
  const args: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of inner) {
    if (ch === '(' || ch === '<') depth++;
    else if (ch === ')' || ch === '>') depth--;
    if (ch === ',' && depth === 0) {
      args.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim().length > 0) args.push(cur.trim());
  return args;
}

function javaArgIsUntaintedLocal(
  arg: string,
  sinkLine: number,
  sourceCode: string,
  fieldNames: Set<string>,
  defById: ReadonlyMap<number, DFGDef>,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  usesByLine: ReadonlyMap<number, DFGUse[]>,
): boolean {
  const trimmed = arg.trim();
  if (trimmed.length === 0) return true;
  if (/^["']/.test(trimmed) && /["']$/.test(trimmed)) return true;
  if (!/^[a-zA-Z_][\w$]*$/.test(trimmed)) return false;
  if (fieldNames.has(trimmed)) return false;

  const uses = (usesByLine.get(sinkLine) ?? []).filter((u) => u.variable === trimmed);
  if (uses.length === 0) return false;

  for (const use of uses) {
    if (use.def_id === null || use.def_id === undefined) return false;
    const walk = walkBackwardDefs(use.def_id, chainsByToDef, defById, { maxHops: 32 });
    for (const defId of walk.visited) {
      const def = defById.get(defId);
      if (!def) continue;
      if (def.kind === 'param' || def.kind === 'field') return false;
      const expr = (def.expression ?? lineTextAt(sourceCode, def.line)).trim();
      if (expr.length === 0) return false;
      if (JAVA_UNTAINTED_BLOCK.test(expr)) return false;
      const rhs = expr.includes('=') ? expr.slice(expr.indexOf('=') + 1).trim() : expr;
      if (isProvablyLiteralExpression(rhs)) continue;
      // Safe non-user patterns (e.g. UUID.randomUUID().toString()).
      if (!/\b(getParameter|getHeader|getQueryString|request\.|req\.)\b/i.test(rhs)) {
        if (/UUID|randomUUID|toString\s*\(/.test(rhs) && !JAVA_UNTAINTED_BLOCK.test(rhs)) {
          continue;
        }
      }
      // Helper / call-shaped initializer — not provably untainted.
      if (/\w+\s*\(/.test(rhs) && JAVA_UNTAINTED_BLOCK.test(rhs)) return false;
      if (/\b\w+\s*\([^)]*\)/.test(rhs) && /decorate|helper|sanitize|escape/i.test(rhs)) {
        return false;
      }
      if (!isProvablyLiteralExpression(rhs) && /\w+\s*\(/.test(rhs)) {
        // Unknown call (not UUID-only) — keep proximity pairing.
        if (!/^java\.util\.UUID\.randomUUID\s*\(\s*\)/.test(rhs.replace(/\s+/g, ''))) {
          return false;
        }
      }
    }
  }
  return true;
}

function proximitySinkArgsAllUntaintedLocals(
  sink: TaintSink,
  sourceCode: string,
  fieldNames: Set<string>,
  defById: ReadonlyMap<number, DFGDef>,
  chainsByToDef: ReadonlyMap<number, DFGChain[]>,
  usesByLine: ReadonlyMap<number, DFGUse[]>,
): boolean {
  const args = javaSinkCallArguments(sink, sourceCode);
  if (args === null) return false;
  if (args.length === 0) return false;
  for (const arg of args) {
    if (!javaArgIsUntaintedLocal(
      arg, sink.line, sourceCode, fieldNames, defById, chainsByToDef, usesByLine,
    )) {
      return false;
    }
  }
  return true;
}

function isProximityVulnerability(
  source: TaintSource,
  sink: TaintSink,
  methodRanges: MethodRange[] = [],
  fieldNames: Set<string> = new Set(),
): boolean {
  if (Math.abs(source.line - sink.line) > 50) return false;
  // A source that writes a field escapes its writing method by construction,
  // so method scoping must not apply. SecuriBench `Refl2` is the case:
  //
  //   41  protected void doGet(...)          { name = req.getParameter(...); }  // field write
  //   51  private void f(ServletResponse r)  { writer.println(myName); }        // reads it back
  //
  // `doGet` and `f` are disjoint siblings, yet the flow is real (and marked
  // BAD in the corpus) because the taint travels through the field `name`.
  // Rejecting on method boundaries lost this true positive.
  if (source.variable && fieldNames.has(source.variable)) return true;
  if (methodRanges.length > 0) {
    const sourceKnown = anyMethodContains(source.line, methodRanges);
    const sinkKnown = anyMethodContains(sink.line, methodRanges);
    if (sourceKnown && sinkKnown && !sharedMethod(source.line, sink.line, methodRanges)) {
      return false;
    }
  }
  return true;
}


/**
 * Calculate confidence score.
 */
function calculateConfidence(source: TaintSource, sink: TaintSink, pathResult: PathResult): number {
  let confidence = 0.5; // Base confidence

  // Path exists: high confidence
  if (pathResult.pathExists) {
    confidence += 0.3;
  }

  // More hops = more confidence in the path
  if (pathResult.hops.length > 0) {
    confidence += Math.min(pathResult.hops.length * 0.05, 0.1);
  }

  // Source and sink confidence
  confidence = confidence * source.confidence * sink.confidence;

  // Proximity bonus
  const lineDiff = Math.abs(source.line - sink.line);
  if (lineDiff <= 5) {
    confidence += 0.1;
  } else if (lineDiff <= 15) {
    confidence += 0.05;
  }

  return Math.min(confidence, 1.0);
}

/**
 * Generate explanation for the finding.
 */
function generateExplanation(source: TaintSource, sink: TaintSink, pathResult: PathResult): string {
  const sourceDesc = getSourceDescription(source.type);
  const sinkDesc = getSinkDescription(sink.type);

  if (pathResult.pathExists && pathResult.variables.length > 0) {
    const vars = pathResult.variables.join(' -> ');
    return `${sourceDesc} flows through variables (${vars}) to ${sinkDesc} without proper sanitization.`;
  }

  if (pathResult.pathExists) {
    return `${sourceDesc} flows to ${sinkDesc} without proper sanitization.`;
  }

  return `${sourceDesc} may reach ${sinkDesc}. Manual verification recommended.`;
}

