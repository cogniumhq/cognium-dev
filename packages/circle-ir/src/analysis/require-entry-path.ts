/**
 * Require-entry-path anchor (cognium-dev#234, ships 3.153.0).
 *
 * Post-pipeline, project-level helper that:
 *   1. Annotates high+critical (H+C) taint findings with an
 *      `entryPath[]` chain of methods traversed from a classified
 *      Tier-1 entry point (Spring MVC handler, JAX-RS resource,
 *      Servlet lifecycle method, Netty channel handler, `main(String[])`,
 *      …) down to the finding's sink method.
 *   2. Drops H+C findings under `application` / `server` / `cli` /
 *      `plugin` / `unknown` project profiles when the reverse-BFS
 *      conclusively returns no such chain — i.e. the finding lives on a
 *      method that no HTTP / RPC / lifecycle entry point in the scan can
 *      reach. A finding inside nested methods is dropped only when none of
 *      them is reachable.
 *   3. Names the project taint paths that report the same defect as a
 *      dropped flow, so `analyzeProject` can leave them out of
 *      `taint_paths` (cognium-dev#1752).
 *
 * # Why
 *
 * cognium-ai#189 §1 (2026-07 Tier-2 Java cohort — hutool, Sentinel,
 * plantuml, mockserver) surfaced 1942 H+C findings on hutool with
 * *zero* classified HTTP/RPC entry point and no reachable path from
 * `main`. #236 (source-side profile gate, 3.151.0) and #232
 * (sink-side profile gate, 3.152.0) each attacked the problem via
 * profile-conditional per-file drops, but both leave the residual
 * signal on files whose profile is `application/*` or `unknown` even
 * though the enclosing method is manifestly unreachable from any
 * classified boundary.
 *
 * This helper closes that hole: no entry point → no path from an
 * entry point → no H+C finding. Every remaining H+C finding under
 * `application/*` carries a demonstrable call chain from a real
 * boundary as evidence, materialised on `entryPath[]` for consumers
 * (CLI, SARIF, cognium-ai) to display.
 *
 * # Scope
 *
 * - Java + Python + JS/TS + Go + Bash (as of 3.166.0, #237). Rust /
 *   HTML / Vue / unknown languages pass through unchanged. The
 *   `SUPPORTED_LANGUAGES` set below controls language admission; the
 *   per-language safety guard (`entryPointKeysByLanguage.get(lang) === 0
 *   → keep`) preserves recall on library-only bundles where the
 *   classifier truly has no signal.
 * - Project-level only. Per-file `analyze()` never runs this helper —
 *   the reachability question is meaningful only across a full scan.
 * - Only H+C findings from taint passes are candidates for drop. Metric
 *   findings, `medium` / `low` taint findings, and findings without a
 *   resolved containing method are always preserved.
 *
 * # Interaction with #236 / #232
 *
 * Both #236 and #232 fire when `projectProfile` starts with `library/`:
 * the source / sink is dropped BEFORE the flow is materialised. This
 * helper therefore no-ops under `library/*` (an already-dropped flow
 * never reaches us) but still ANNOTATES findings with `entryPath[]`
 * whenever a chain is available, so downstream consumers can see the
 * anchor regardless of the drop decision.
 *
 * # Reference
 *
 * - cognium-dev#234 — this ticket.
 * - cognium-dev#128 — entry-point tier classifier.
 * - cognium-dev#236 (3.151.0) — source-side library-profile gate.
 * - cognium-dev#232 (3.152.0) — sink-side library-profile gate.
 * - cognium-ai#189  — Tier-2 Java cohort audit.
 * - `docs/ARCHITECTURE.md` ADR-010.
 */

import type {
  CircleIR,
  MethodInfo,
  ProjectProfile,
  SastFinding,
  SinkType,
  TaintFlowInfo,
  TaintHop,
  TaintPath,
  TypeInfo,
} from '../types/index.js';
import { classifyEntryPointTier, isSupertypeLifecycleMethod } from './entry-point-detection.js';
import { findJenkinsLifecycleMethods } from './jenkins-lifecycle-entries.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { findRequestReaders } from './request-reader-entries.js';

// ---------------------------------------------------------------------------
// Public rule id + constants
// ---------------------------------------------------------------------------

/** Rule identifier used for `disabledPasses` lookups. */
export const RULE_ID_REQUIRE_ENTRY_PATH = 'require-entry-path';

/**
 * BFS visit budget. Chosen empirically to comfortably cover the
 * largest-repo call graphs we see on the Tier-2 cohort (`plantuml`
 * ~7k methods, `sentinel` ~6k) while still guaranteeing the pass
 * terminates in bounded time. Findings whose BFS hits the budget are
 * treated as `unknown` and preserved — never dropped on a bailout.
 */
const MAX_VISITED_METHODS = 2000;

/**
 * Taint-flow `rule_id` allowlist (cognium-dev #246 REG-155-02).
 *
 * The docstring at the top of this module scopes the reachability drop
 * to "H+C findings from taint passes". Structurally, taint findings
 * carry a `rule_id` matching the `SinkType` union (underscore-cased
 * sink name), while rule-based crypto / config-anti-pattern passes
 * (`weak-crypto`, `weak-hash`, `weak-random`, `tls-verify-disabled`,
 * `jwt-verify-disabled`, `csrf-protection-disabled`, `security-headers`,
 * `insecure-cookie`, `scan-secrets`, …) emit their pass name as
 * `rule_id`. Those passes flag defects that exist regardless of
 * reachability from an HTTP / RPC / lifecycle boundary — an
 * `AES/ECB/PKCS5Padding` construction, a disabled TLS check, or a
 * plaintext credential is a bug whether or not any classified entry
 * point can reach the enclosing method.
 *
 * Before 3.158.0 the drop was scoped only on `category === 'security'`,
 * which over-broadly captured every rule-based crypto finding as well.
 * cognium-dev #246 REG-155-02 reproduced the mask on a plain
 * `AES/ECB` sink (`weak-crypto`, CWE-327) in an `unknown`-profile
 * scan with no entry point in the corpus. Restricting the drop to
 * this taint-only allowlist restores rule-based crypto/config
 * findings to full recall under `unknown` / `application` profiles
 * while preserving the H+C taint-drop behaviour that #234 was
 * designed for.
 */
const TAINT_FLOW_RULE_IDS: ReadonlySet<string> = new Set([
  // Underscore-cased (SinkType convention — used by production emitters
  // in language-sources-pass and the sink→finding lowering path).
  'sql_injection',
  'nosql_injection',
  'command_injection',
  'path_traversal',
  'xss',
  'xxe',
  'deserialization',
  'insecure_deserialization',
  'ldap_injection',
  'xpath_injection',
  'ssrf',
  'open_redirect',
  'code_injection',
  'log_injection',
  'redos',
  'format_string',
  'crlf',
  'mass_assignment',
  'mybatis_mapper_call',
  'external_taint_escape',
  'template_injection',
  'xml_entity_expansion',
  // Dash-cased (used by some test fixtures and a handful of emitters
  // in the language-sources / cross-file paths for consistency with
  // metric-style rule ids). Kept side-by-side with the underscore
  // forms so both conventions are honoured until a future refactor
  // canonicalises on one spelling.
  'sql-injection',
  'nosql-injection',
  'command-injection',
  'path-traversal',
  'ldap-injection',
  'xpath-injection',
  'open-redirect',
  'code-injection',
  'log-injection',
  'format-string',
  'mass-assignment',
  'template-injection',
  'insecure-deserialization',
  'xml-entity-expansion',
]);

// ---------------------------------------------------------------------------
// Public entrypoint
// ---------------------------------------------------------------------------

export interface ApplyRequireEntryPathOptions {
  /**
   * Caller-resolved profile for each file. Same semantics as
   * `AnalyzerOptions.projectProfile`. When absent, the helper treats
   * every file as `'unknown'` — i.e. drops still apply.
   */
  projectProfile?: ProjectProfile | Map<string, ProjectProfile>;
  /**
   * Set of disabled pass ids (from `AnalyzerOptions.disabledPasses`).
   * If it contains `'require-entry-path'`, the helper is a full no-op
   * (no annotation, no drop).
   */
  disabledPasses?: ReadonlySet<string> | ReadonlyArray<string>;
  /**
   * The project's cross-file taint paths. A JS/TS flow that mirrors one of
   * them on its sink file (see `promoteCrossFilePathsToSinkFlows`) is decided
   * at the path's source: the value came from that source, so the sink is
   * reachable when the source is. An inline route handler or other code
   * outside any method cannot be classified, and keeps the flow.
   */
  crossFileTaintPaths?: ReadonlyArray<TaintPath>;
  /**
   * Collects the members of `crossFileTaintPaths` the gate drops: those whose
   * per-file flow (same sink file and line, sink type, source line and source
   * type) is or would be dropped (cognium-dev#1752). The list itself is not
   * changed, so the caller can still use the full one before it removes them.
   */
  droppedTaintPaths?: Set<TaintPath>;
  /** Each file's source lines, to see whether a JS/TS file exports anything. */
  sourceLinesByFile?: ReadonlyMap<string, ReadonlyArray<string>>;
}

/**
 * Apply the entry-path gate + annotation to every file's findings in
 * `fileAnalyses`, mutating each `analysis.findings` array in place.
 *
 * The mutation is idempotent — running twice produces the same result
 * (BFS is deterministic; annotation always overwrites prior fields
 * with the same values).
 *
 * Returns how many findings and taint flows were dropped, so a caller
 * can report the gate's effect instead of leaving it invisible. A path put in
 * `droppedTaintPaths` is counted only when no dropped flow has its sink.
 */
export function applyRequireEntryPath(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  options: ApplyRequireEntryPathOptions = {},
): number {
  const disabledSet = normalizeDisabled(options.disabledPasses);
  if (disabledSet.has(RULE_ID_REQUIRE_ENTRY_PATH)) return 0;

  // Build the project-wide method index + reverse-caller adjacency once.
  const graph = buildProjectMethodGraph(fileAnalyses);
  if (graph.methodsByKey.size === 0) return 0;
  let dropped = 0;

  // Per-file classifier context (calls, runtime_registrations) — used
  // by the polyglot classifier for Go inline call walks and JS/TS +
  // Python handler resolution. Added 3.166.0 (#237).
  const fileContext = buildFileContext(fileAnalyses);

  // Classify entry points once — reused for every finding.
  const sourceLinesByFile = options.sourceLinesByFile ?? new Map<string, ReadonlyArray<string>>();
  const defaultExportHandlers = new Set<string>();
  const entryPointKeys = collectEntryPointKeys(
    graph,
    fileContext,
    indexTypesByName(fileAnalyses),
    fileAnalyses,
    sourceLinesByFile,
    defaultExportHandlers,
  );

  // Per-language entry-point-key count — used by the safety guard
  // (#237): if a language has ZERO classified entry points across the
  // whole scan, findings on that language MUST be preserved regardless
  // of profile / BFS. Otherwise, the polyglot expansion could over-drop
  // on languages where the classifier's positive signal is thin.
  const entryPointKeysByLanguage = countEntryPointKeysByLanguage(graph, entryPointKeys);

  // Methods Jenkins calls on a plugin's steps and builders (#1757). Added
  // after the count, so they keep flows and never cause a drop: a plugin
  // whose only entry points are these still falls under the guard above.
  for (const { file, type, method } of findJenkinsLifecycleMethods(fileAnalyses)) {
    entryPointKeys.add(makeMethodKey(file, type.name, method.name, method.start_line));
  }
  // Handlers registered through a default export (#1985), after the count too.
  for (const key of defaultExportHandlers) entryPointKeys.add(key);
  // Functions that read an HTTP request, for a scan without the file that
  // registers them (#1982). After the count for the same reason.
  for (const { file, type, method } of findRequestReaders(fileAnalyses, sourceLinesByFile)) {
    entryPointKeys.add(makeMethodKey(file, type.name, method.name, method.start_line));
  }

  const profileResolver = makeProfileResolver(options.projectProfile);
  const byFile = new Map(fileAnalyses.map(fa => [fa.file, fa.analysis]));
  const pathsBySink = new Map<string, TaintPath[]>();
  for (const tp of options.crossFileTaintPaths ?? []) {
    const key = `${tp.sink.file}:${tp.sink.line}`;
    const list = pathsBySink.get(key);
    if (list) list.push(tp);
    else pathsBySink.set(key, [tp]);
  }

  /**
   * Whether the gate drops `flow`, reported in `fa`. `mirrored` is the path
   * the flow stands for, when the question is asked for a path: its own
   * source decides, not that of another path with the same lines and types.
   */
  const dropsFlow = (
    fa: { file: string; analysis: CircleIR },
    flow: FlowEnds,
    mirrored?: TaintPath,
  ): boolean => {
    // Low/medium sink severity — never a drop candidate under the H+C
    // predicate.
    const pseudo = flowToPseudoFinding(fa.file, flow);
    if (!pseudo) return false;
    // A write into the page runs in the browser, where opening the page
    // is the entry: no route or `main` of the scan leads to it.
    if (flow.sink_type === 'xss' && isBrowserSink(fa.analysis, flow.sink_line)) return false;
    // A JS/TS flow mirrored from a cross-file path is decided at the
    // path's source (see `crossFileTaintPaths`).
    const origin = (mirrored && crossFileOrigin(fa, flow, [mirrored], byFile))
      ?? crossFileOrigin(fa, flow, pathsBySink.get(`${fa.file}:${flow.sink_line}`), byFile);
    const decision = classifyFinding(
      origin ? { ...pseudo, file: origin.file, line: origin.line } : pseudo,
      origin ? origin.analysis : fa.analysis,
      graph,
      entryPointKeys,
      entryPointKeysByLanguage,
      profileResolver(origin ? origin.file : fa.file),
    );
    return decision.action === 'drop';
  };
  const droppedFlowSinks = new Set<string>();

  for (const fa of fileAnalyses) {
    const profile = profileResolver(fa.file);

    // ------------------------------------------------------------------
    // Channel 1 — `analysis.findings[]` (rule-based emitters and
    // language-sources / sink→finding lowering path).
    // ------------------------------------------------------------------
    const findings = fa.analysis.findings;
    if (findings && findings.length > 0) {
      const kept: SastFinding[] = [];
      for (const finding of findings) {
        const decision = classifyFinding(
          finding,
          fa.analysis,
          graph,
          entryPointKeys,
          entryPointKeysByLanguage,
          profile,
        );
        switch (decision.action) {
          case 'keep':
            kept.push(finding);
            break;
          case 'annotate':
            kept.push({
              ...finding,
              entryPath: decision.entryPath,
              entryPathTier: decision.tier,
            });
            break;
          case 'drop':
            // The finding itself is removed; only the returned count
            // (`ProjectAnalysis.entry_path_dropped`) records it.
            dropped++;
            break;
        }
      }
      fa.analysis.findings = kept.length > 0 ? kept : undefined;
    }

    // ------------------------------------------------------------------
    // Channel 2 — `analysis.taint.flows[]` (cognium-dev #237 follow-up,
    // 3.167.0). The CLI, cognium-ai harness, and downstream SARIF/JSON
    // consumers all read taint flows as first-class vulnerabilities.
    // Prior to 3.167.0, `applyRequireEntryPath` only mutated
    // `findings[]`, which meant SSRF / SQL-injection / XSS / path-
    // traversal signal produced by `TaintPropagationPass` bypassed the
    // reachability gate entirely — the JS / interop FPs in #237 that
    // shipped as unresolved in 3.166.1 turned out to be dropped
    // correctly from `findings[]` but retained on `taint.flows[]`.
    // ------------------------------------------------------------------
    const flows = fa.analysis.taint?.flows;
    if (flows && flows.length > 0) {
      const keptFlows: TaintFlowInfo[] = [];
      for (const flow of flows) {
        if (!dropsFlow(fa, flow)) {
          keptFlows.push(flow);
          continue;
        }
        dropped++;
        droppedFlowSinks.add(sinkKey(fa.file, flow.sink_line, flow.sink_type));
      }
      fa.analysis.taint.flows = keptFlows;
    }
  }

  // --------------------------------------------------------------------
  // Channel 3 — the project's taint paths (cognium-dev#1752). Consumers
  // report each one as a finding, so a path follows its per-file flow. It is
  // decided here and not by looking for a dropped flow: a same-file path may
  // have no flow with its source line, and of two paths that differ only in
  // their source file one is mirrored.
  // --------------------------------------------------------------------
  const droppedPaths = options.droppedTaintPaths;
  if (droppedPaths) {
    for (const tp of options.crossFileTaintPaths ?? []) {
      const analysis = byFile.get(tp.sink.file);
      if (!analysis) continue;
      const ends: FlowEnds = {
        source_line: tp.source.line,
        source_type: tp.source.type,
        sink_line: tp.sink.line,
        sink_type: tp.sink.type,
      };
      if (!dropsFlow({ file: tp.sink.file, analysis }, ends, tp)) continue;
      droppedPaths.add(tp);
      if (!droppedFlowSinks.has(sinkKey(tp.sink.file, tp.sink.line, tp.sink.type))) dropped++;
    }
  }
  return dropped;
}

/** The ends of a taint flow: all the gate reads of one. */
type FlowEnds = Pick<TaintFlowInfo, 'source_line' | 'source_type' | 'sink_line' | 'sink_type'>;

const sinkKey = (file: string, line: number, type: SinkType): string => `${file}:${line}:${type}`;

/** Sink methods and properties that exist only in a browser page. */
const BROWSER_SINKS: ReadonlySet<string> = new Set([
  'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'bypassSecurityTrustHtml', 'bypassSecurityTrustScript',
]);

/** Whether the `xss` sink on `line` of a JS/TS file is one of a browser page. */
function isBrowserSink(ir: CircleIR, line: number): boolean {
  const language = (ir.meta.language ?? '').toLowerCase();
  if (language !== 'javascript' && language !== 'typescript') return false;
  return (ir.taint?.sinks ?? []).some((s) => s.line === line && s.type === 'xss' && s.method !== undefined && BROWSER_SINKS.has(s.method));
}

/**
 * The source end of the cross-file path a JS/TS flow on `fa` mirrors, when
 * it mirrors one that passes through another scanned file (its source is
 * there, or it returns to `fa` through a callback).
 */
function crossFileOrigin(
  fa: { file: string; analysis: CircleIR },
  flow: FlowEnds,
  /** The cross-file paths whose sink is at the flow's sink line in `fa`. */
  paths: ReadonlyArray<TaintPath> | undefined,
  byFile: ReadonlyMap<string, CircleIR>,
): { file: string; line: number; analysis: CircleIR } | null {
  if (!paths || paths.length === 0) return null;
  const language = (fa.analysis.meta.language ?? '').toLowerCase();
  if (language !== 'javascript' && language !== 'typescript') return null;
  for (const tp of paths) {
    if (tp.sink.file !== fa.file) continue;
    if (tp.source.file === fa.file && tp.hops.every(h => h.file === fa.file)) continue;
    if (tp.sink.line !== flow.sink_line || tp.sink.type !== flow.sink_type) continue;
    if (tp.source.line !== flow.source_line || tp.source.type !== flow.source_type) continue;
    const analysis = byFile.get(tp.source.file);
    if (analysis) return { file: tp.source.file, line: tp.source.line, analysis };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Taint-flow → pseudo-finding synthesis
// ---------------------------------------------------------------------------

/**
 * Minimal H+C severity map for `TaintFlowInfo.sink_type`. Only sink
 * types whose canonical severity is `high` or `critical` are drop
 * candidates under the entry-path gate — medium/low sinks (e.g.
 * `open_redirect`, `log_injection`, `redos`, `crlf`) are always
 * preserved regardless of reachability, matching the H+C predicate
 * enforced by `classifyFinding`.
 *
 * Sourced from `packages/cli/src/formatters.ts:SINK_SEVERITY`. Kept in
 * sync manually — the CLI copy is the source of truth for user-facing
 * severity, this copy is only used to decide whether the entry-path
 * gate is even in scope for a given flow.
 */
const SINK_HC_SEVERITY: Partial<Record<SinkType, 'high' | 'critical'>> = {
  sql_injection: 'critical',
  nosql_injection: 'high',
  command_injection: 'critical',
  path_traversal: 'high',
  xss: 'high',
  xxe: 'critical',
  deserialization: 'critical',
  ldap_injection: 'high',
  xpath_injection: 'high',
  ssrf: 'high',
  code_injection: 'critical',
  template_injection: 'critical',
  format_string: 'high',
  mass_assignment: 'high',
};

/**
 * Synthesize a minimal `SastFinding` shape from a taint flow so the
 * shared `classifyFinding()` reachability logic can run over it.
 * Returns `null` when the sink type is not in `SINK_HC_SEVERITY` — in
 * that case the flow is not an H+C drop candidate and must be
 * preserved unconditionally.
 *
 * Only fields actually consulted by `classifyFinding` are populated
 * (`category`, `rule_id`, `severity`, `file`, `line`, `message`). All
 * other `SastFinding` fields (`id`, `pass`, `cwe`, `level`, `fix`,
 * `snippet`, …) are set to safe placeholders — this object never
 * escapes this module.
 */
function flowToPseudoFinding(
  file: string,
  flow: FlowEnds,
): SastFinding | null {
  const severity = SINK_HC_SEVERITY[flow.sink_type];
  if (!severity) return null;
  return {
    id: `taint-flow:${file}:${flow.sink_line}:${flow.sink_type}`,
    pass: 'taint-propagation',
    category: 'security',
    rule_id: flow.sink_type,
    cwe: '',
    severity,
    level: 'error',
    message: `${flow.sink_type} at line ${flow.sink_line}`,
    file,
    line: flow.sink_line,
  };
}

// ---------------------------------------------------------------------------
// Method graph
// ---------------------------------------------------------------------------

interface MethodRecord {
  key: string;               // `${file}|${className}#${methodName}@${startLine}`
  file: string;
  className: string;
  method: MethodInfo;
  enclosingType: TypeInfo;
  language: string;
}

interface CallEdge {
  callerKey: string;
  /** Position in call order: decides between two calls from one method. */
  order: number;
  callSiteLine: number;
  code: string;
}

/** The calls to one dispatch target. */
interface TargetCalls {
  /** The first call of each calling method, sorted by caller key. */
  calls: CallEdge[];
  /** The first of `calls` made by an entry point; undefined until looked up. */
  entryCall?: CallEdge | null;
}

interface ProjectMethodGraph {
  /** Method key → record. */
  methodsByKey: Map<string, MethodRecord>;
  /** Method simple name → candidate method keys. */
  methodsByName: Map<string, string[]>;
  /**
   * Incoming calls by dispatch target: `Type#name` for a call on a receiver
   * of a type that declares the method, `*#name` for one whose receiver does
   * not tell. A call is stored once however many methods it may run;
   * `dispatchTargetsOf` gives the targets that run a method.
   */
  callersOf: Map<string, TargetCalls>;
  /**
   * The targets whose calls may run the method: any receiver, its own type,
   * and each type its own derives from.
   */
  dispatchTargetsOf: (method: MethodRecord) => string[];
}

const dispatchTarget = (typeName: string, methodName: string): string => `${typeName}#${methodName}`;
/** Stands for the type of a call whose receiver does not tell. */
const ANY_TYPE = '*';

/** Exported for tests, which check how the number of edges grows. */
export function buildProjectMethodGraph(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): ProjectMethodGraph {
  const methodsByKey = new Map<string, MethodRecord>();
  const methodsByName = new Map<string, string[]>();
  const callersOf = new Map<string, TargetCalls>();
  /** The `Type#name` targets the project declares. */
  const declared = new Set<string>();

  // Pass 1 — index every method.
  for (const fa of fileAnalyses) {
    const language = (fa.analysis.meta.language ?? '').toLowerCase();
    for (const type of fa.analysis.types ?? []) {
      for (const method of type.methods ?? []) {
        const key = makeMethodKey(fa.file, type.name, method.name, method.start_line);
        methodsByKey.set(key, {
          key,
          file: fa.file,
          className: type.name,
          method,
          enclosingType: type,
          language,
        });
        declared.add(dispatchTarget(type.name, method.name));
        const bucket = methodsByName.get(method.name);
        if (bucket) bucket.push(key);
        else methodsByName.set(method.name, [key]);
      }
    }
  }

  // Pass 2 — index every call by its dispatch target.
  let order = 0;
  for (const fa of fileAnalyses) {
    const calls = fa.analysis.calls ?? [];
    for (const call of calls) {
      if (!call.in_method) continue;
      const callerKey = resolveCallerKey(fa, call.in_method, call.location.line);
      if (!callerKey) continue;

      const target = resolveDispatchTarget(call, methodsByName, declared);
      if (!target) continue;

      const code = call.receiver
        ? `${call.receiver}.${call.method_name}(...)`
        : `${call.method_name}(...)`;

      const edge: CallEdge = { callerKey, order: order++, callSiteLine: call.location.line, code };
      const bucket = callersOf.get(target);
      if (bucket) bucket.calls.push(edge);
      else callersOf.set(target, { calls: [edge] });
    }
  }
  // Deterministic ordering — sort by caller key for reproducibility.
  for (const target of callersOf.values()) {
    target.calls = target.calls
      .sort(byCaller)
      .filter((edge, i, all) => i === 0 || edge.callerKey !== all[i - 1].callerKey);
  }

  const supertypesOf = makeSupertypeResolver(fileAnalyses);
  const dispatchTargetsOf = ({ className, method }: MethodRecord): string[] =>
    [...new Set([ANY_TYPE, className, ...supertypesOf(className)])]
      .map(typeName => dispatchTarget(typeName, method.name));

  return { methodsByKey, methodsByName, callersOf, dispatchTargetsOf };
}

const byCaller = (a: CallEdge, b: CallEdge): number =>
  a.callerKey.localeCompare(b.callerKey) || a.order - b.order;

function makeMethodKey(
  file: string,
  className: string,
  methodName: string,
  startLine: number,
): string {
  return `${file}|${className}#${methodName}@${startLine}`;
}

function resolveCallerKey(
  fa: { file: string; analysis: CircleIR },
  inMethod: string,
  callLine: number,
): string | null {
  // `in_method` is the simple method name of the enclosing method.
  // Disambiguate by finding the type whose method range contains
  // `callLine` (handles overloaded methods sharing the same name).
  for (const type of fa.analysis.types ?? []) {
    for (const method of type.methods ?? []) {
      if (method.name !== inMethod) continue;
      if (callLine >= method.start_line && callLine <= method.end_line) {
        return makeMethodKey(fa.file, type.name, method.name, method.start_line);
      }
    }
  }
  return null;
}

/**
 * The dispatch target of a call, or null when no project method has its name.
 *
 * A receiver type that declares the method cuts the fan-out on common names
 * like `execute` / `run` / `handle` from ~50 to ~1. Such a call also runs the
 * overrides in the type's project subtypes (`store.find(q)` on an `ItemStore`
 * runs `JpaItemStore.find`), which `dispatchTargetsOf` accounts for
 * (cognium-dev#1752).
 *
 * Fallback — name-only. Duplicates fan out the BFS but the visit budget
 * bounds it. Wrong callees do not corrupt correctness: a spurious edge only
 * expands the reachable set, never contracts it, and this helper only DROPS
 * on empty-reachable.
 */
function resolveDispatchTarget(
  call: { method_name: string; receiver_type?: string | null },
  methodsByName: ReadonlyMap<string, string[]>,
  declared: ReadonlySet<string>,
): string | null {
  if (!methodsByName.has(call.method_name)) return null;
  if (call.receiver_type) {
    const simple = call.receiver_type.replace(/<.*$/, '').trim();
    const target = dispatchTarget(simple, call.method_name);
    if (declared.has(target)) return target;
  }
  return dispatchTarget(ANY_TYPE, call.method_name);
}

/** Simple names of the types a project type derives from, at any depth. */
function makeSupertypeResolver(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): (typeName: string) => ReadonlySet<string> {
  const direct = new Map<string, Set<string>>();
  for (const fa of fileAnalyses) {
    for (const type of fa.analysis.types ?? []) {
      for (const sup of [type.extends, ...(type.implements ?? [])]) {
        if (!sup) continue;
        const names = direct.get(type.name);
        if (names) names.add(simpleName(sup));
        else direct.set(type.name, new Set([simpleName(sup)]));
      }
    }
  }
  const resolved = new Map<string, ReadonlySet<string>>();
  return typeName => {
    const known = resolved.get(typeName);
    if (known) return known;
    const all = new Set(direct.get(typeName));
    // A Set visits the members added while it is iterated.
    for (const sup of all) for (const next of direct.get(sup) ?? []) all.add(next);
    resolved.set(typeName, all);
    return all;
  };
}

// ---------------------------------------------------------------------------
// Entry-point classification
// ---------------------------------------------------------------------------

function collectEntryPointKeys(
  graph: ProjectMethodGraph,
  fileContext: Map<string, FileClassifierContext>,
  typesByName: Map<string, TypeInfo[]>,
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, ReadonlyArray<string>>,
  defaultExportHandlers: Set<string>,
): Set<string> {
  const entryPoints = new Set<string>();
  for (const rec of graph.methodsByKey.values()) {
    const fileCtx = fileContext.get(rec.file);
    const tier = classifyEntryPointTier(rec.method, rec.enclosingType, {
      types: [rec.enclosingType],
      language: rec.language,
      filePath: rec.file,
      calls: fileCtx?.calls ?? null,
      runtimeRegistrations: fileCtx?.runtimeRegistrations ?? null,
    });
    if (tier === 'TIER_1_ENTRY_POINT' || inheritsLifecycleEntry(rec.method.name, rec.enclosingType, typesByName)) {
      entryPoints.add(rec.key);
    }
  }
  addCrossFileJsTsRouteHandlerEntryPoints(fileAnalyses, graph, entryPoints, sourceLinesByFile, defaultExportHandlers);
  addDjangoUrlconfEntryPoints(fileAnalyses, graph, entryPoints);
  return entryPoints;
}

/** Django URLconf route functions: `path`, `re_path`, and the older `url`. */
const DJANGO_ROUTE_CALLS: ReadonlySet<string> = new Set(['path', 're_path', 'url']);
const DJANGO_URL_MODULES: ReadonlySet<string> = new Set(['django.urls', 'django.conf.urls']);

/**
 * A Django function-based view is wired in a URLconf
 * (`path("lab", views.lab)` in `urls.py`), not by a decorator, so the
 * per-method classifier sees an undecorated module function and cannot call
 * it an entry point. When the same project also has decorated views
 * (`@csrf_exempt`), Python has Tier-1 entry points, and every finding in an
 * undecorated view was dropped as unreachable. Classify the view a URLconf
 * names as a Tier-1 entry point.
 *
 * Only files that import `django.urls` / `django.conf.urls` are read, and only
 * a view given as `module.func` (module imported) or as an imported `func`.
 * `include(...)` and `View.as_view()` are not function views and are skipped.
 */
function addDjangoUrlconfEntryPoints(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  graph: ProjectMethodGraph,
  entryPoints: Set<string>,
): void {
  let knownFiles: ReadonlySet<string> | null = null;

  for (const fa of fileAnalyses) {
    if ((fa.analysis.meta.language ?? '').toLowerCase() !== 'python') continue;
    const imports = fa.analysis.imports ?? [];
    if (!imports.some(i => i.from_package !== null && DJANGO_URL_MODULES.has(i.from_package))) continue;

    for (const call of fa.analysis.calls ?? []) {
      if (call.receiver || !DJANGO_ROUTE_CALLS.has(call.method_name)) continue;
      const view = call.arguments.find(a => a.position === 1)?.expression?.trim();
      const ref = view?.match(/^([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?$/);
      if (!ref) continue;
      const [, head, member] = ref;
      const imp = imports.find(i => i.from_package && (i.alias ?? i.imported_name) === head);
      if (!imp?.from_package) continue;

      // `views.lab` with `from . import views` / `import app.views as views`:
      // the module is the import itself. A bare `lab` with
      // `from .views import lab`: the module is the import's package.
      let modulePath: string;
      let symbol: string;
      if (member) {
        modulePath = imp.imported_name === imp.from_package
          ? imp.from_package
          : imp.from_package.endsWith('.')
            ? imp.from_package + imp.imported_name
            : `${imp.from_package}.${imp.imported_name}`;
        symbol = member;
      } else {
        modulePath = imp.from_package;
        symbol = imp.imported_name;
      }

      knownFiles ??= new Set(fileAnalyses.map(f => f.file));
      for (const target of resolvePythonModuleToScanFiles(fa.file, modulePath, knownFiles)) {
        for (const key of graph.methodsByName.get(symbol) ?? []) {
          const rec = graph.methodsByKey.get(key);
          if (rec?.file === target && rec.className === '<module>') entryPoints.add(key);
        }
      }
    }
  }
}

/**
 * Resolve a Python module path (`.views`, `..app.views`, `app.views`) to the
 * scan file(s) that define it (`views.py` or `views/__init__.py`). A relative
 * path resolves against the importing file's directory. An absolute one
 * matches by path suffix; when several files match, the ones sharing the
 * longest directory prefix with the importing file win.
 */
function resolvePythonModuleToScanFiles(
  fromFile: string,
  modulePath: string,
  knownFiles: ReadonlySet<string>,
): string[] {
  const norm = (p: string): string => p.replace(/\\/g, '/');
  const from = norm(fromFile);
  const dots = modulePath.match(/^\.*/)![0].length;
  const segments = modulePath.slice(dots).split('.').filter(Boolean);
  if (segments.length === 0) return [];

  if (dots > 0) {
    let base = from.includes('/') ? from.slice(0, from.lastIndexOf('/')) : '';
    for (let i = 1; i < dots; i++) base = base.includes('/') ? base.slice(0, base.lastIndexOf('/')) : '';
    const stem = [base, ...segments].filter(Boolean).join('/');
    for (const f of knownFiles) {
      const nf = norm(f);
      if (nf === `${stem}.py` || nf === `${stem}/__init__.py`) return [f];
    }
    return [];
  }

  const rel = segments.join('/');
  const matches = [...knownFiles].filter(f => {
    const nf = norm(f);
    return nf === `${rel}.py` || nf === `${rel}/__init__.py` || nf.endsWith(`/${rel}.py`) || nf.endsWith(`/${rel}/__init__.py`);
  });
  if (matches.length <= 1) return matches;
  const shared = (f: string): number => {
    const a = norm(f).split('/');
    const b = from.split('/');
    let n = 0;
    while (n < a.length - 1 && n < b.length - 1 && a[n] === b[n]) n++;
    return n;
  };
  const best = Math.max(...matches.map(shared));
  return matches.filter(f => shared(f) === best);
}

/**
 * When an Express-family route registers an imported handler
 * (`router.get(path, run)` with `run` from `./handler`), classify the
 * exported function in the other file as a Tier-1 entry point
 * (cognium-dev#1323). Also resolves a member handler on a namespace or
 * class import (`handlers.run`, `Controller.run`), a default export whose
 * name differs from the local binding, and one re-export hop (`index.ts`).
 */
function addCrossFileJsTsRouteHandlerEntryPoints(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  graph: ProjectMethodGraph,
  entryPoints: Set<string>,
  sourceLinesByFile: ReadonlyMap<string, ReadonlyArray<string>>,
  /** Collects the handlers found through the text of a default export. */
  defaultExportHandlers: Set<string>,
): void {
  const knownFiles = new Set(fileAnalyses.map(fa => fa.file));
  const byFile = new Map(fileAnalyses.map(fa => [fa.file, fa.analysis]));

  for (const fa of fileAnalyses) {
    const language = (fa.analysis.meta.language ?? '').toLowerCase();
    if (
      language !== 'javascript' &&
      language !== 'typescript' &&
      language !== 'tsx' &&
      language !== 'jsx'
    ) {
      continue;
    }
    const regs = fa.analysis.runtime_registrations ?? [];
    if (regs.length === 0) continue;
    const imports = fa.analysis.imports ?? [];

    for (const reg of regs) {
      if (
        reg.kind !== 'http_route' &&
        reg.kind !== 'middleware' &&
        reg.kind !== 'event_listener'
      ) {
        continue;
      }
      const handlerName = reg.handler?.name;
      const ref = handlerName?.match(/^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?$/);
      if (!ref) continue;
      const [, head, member] = ref;

      if (!member) {
        const localKeys = (graph.methodsByName.get(head) ?? []).filter(
          key => graph.methodsByKey.get(key)?.file === fa.file,
        );
        const alreadyEntry = localKeys.some(key => entryPoints.has(key));
        if (alreadyEntry) continue;
      }

      const imp = imports.find(
        i => !i.is_type_only && (i.alias ?? i.imported_name) === head && i.from_package,
      );
      if (!imp?.from_package) continue;

      const targetFile = resolveRelativeImportToScanFile(fa.file, imp.from_package, knownFiles);
      if (!targetFile) continue;

      if (!member) {
        if (!imp.is_wildcard) addExportedHandler(targetFile, imp.imported_name, head, 0);
        // `const t = require('./t')` or `import t from './t'`, then `t`.
        if (imp.is_wildcard || imp.imported_name === 'default') addDefaultExport(targetFile);
      } else if (imp.is_wildcard) {
        // `import * as handlers` / `const handlers = require(...)`, then `handlers.run`.
        addExportedHandler(targetFile, member, member, 0);
      } else {
        // `import { Controller }`, then `Controller.run`.
        for (const key of graph.methodsByName.get(member) ?? []) {
          const rec = graph.methodsByKey.get(key);
          if (rec?.file === targetFile && rec.className === imp.imported_name) entryPoints.add(key);
        }
      }
    }
  }

  /** Collect the module-scope function `file` exports as the module itself or as `default`. */
  function addDefaultExport(file: string): void {
    const name = defaultExportName(sourceLinesByFile.get(file) ?? []);
    for (const key of (name && graph.methodsByName.get(name)) || []) {
      const rec = graph.methodsByKey.get(key);
      if (rec?.file === file && rec.className === '<module>') defaultExportHandlers.add(key);
    }
  }

  /**
   * Mark `symbol` exported from `file`. A default export whose name differs
   * from the local binding falls back to the file's only module-scope
   * function. When nothing matches, follow one hop of the file's re-exports
   * (`export { run } from './run'`, `export * from …`, both recorded as
   * un-aliased wildcard imports) and its imports of the same name.
   */
  function addExportedHandler(file: string, symbol: string, local: string, hop: number): void {
    const name = symbol === 'default' ? local : symbol;
    let keys = (graph.methodsByName.get(name) ?? []).filter(key => graph.methodsByKey.get(key)?.file === file);
    if (keys.length === 0 && symbol === 'default') {
      const moduleMethods = (byFile.get(file)?.types ?? []).find(t => t.name === '<module>')?.methods ?? [];
      if (moduleMethods.length === 1) {
        keys = [makeMethodKey(file, '<module>', moduleMethods[0].name, moduleMethods[0].start_line)];
      }
    }
    if (keys.length > 0) {
      for (const key of keys) entryPoints.add(key);
      return;
    }
    if (hop > 0 || symbol === 'default') return;
    for (const imp of byFile.get(file)?.imports ?? []) {
      if (!imp.from_package || imp.is_type_only) continue;
      const reExport = imp.is_wildcard && imp.alias === null;
      if (!reExport && (imp.alias ?? imp.imported_name) !== symbol) continue;
      const next = resolveRelativeImportToScanFile(file, imp.from_package, knownFiles);
      if (next && next !== file) addExportedHandler(next, reExport ? symbol : imp.imported_name, symbol, hop + 1);
    }
  }
}

/** The start of `module.exports = …`, `exports = module.exports = …`, `export = …` or `export default …`. */
const DEFAULT_EXPORT =
  /^\s*(?:(?:exports\s*=\s*)?module\.exports\s*=(?!=)\s*(?:exports\s*=(?!=)\s*)?|export\s*=\s*|export\s+default\s+)/;

/** Rows after the export that are read for its value: a formatter puts each parameter on its own row. */
const VALUE_ROWS = 10;

/**
 * The name the IR gives the function a JS/TS file exports as a whole: that of
 * `= track`, `= function track (…)` and the first argument of `= wrap(track)`,
 * `default` for a function without a name. Null for anything else.
 */
function defaultExportName(source: ReadonlyArray<string>): string | null {
  if (!source.some(l => DEFAULT_EXPORT.test(l))) return null;
  const lines = maskLiterals(source.join('\n')).split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const start = DEFAULT_EXPORT.exec(lines[i]!);
    if (!start) continue;
    const value = [lines[i]!.slice(start[0].length), ...lines.slice(i + 1, i + 1 + VALUE_ROWS)].join(' ').trim();
    const fn = /^(?:async\s+)?function\s*\*?\s*([\w$]*)/.exec(value);
    if (fn) return fn[1] || 'default';
    if (/^(?:async\s*)?(?:\([^()]*\)[^=;]*|[\w$]+\s*)=>/.test(value)) return 'default';
    return /^(?:[\w$.]+\(\s*)?([A-Za-z_$][\w$]*)\s*(?:[;,)]|$|\s)/.exec(value)?.[1] ?? null;
  }
  return null;
}

/** Resolve a relative ES module import to a file path present in the scan. */
function resolveRelativeImportToScanFile(
  fromFile: string,
  fromPackage: string,
  knownFiles: ReadonlySet<string>,
): string | null {
  if (!fromPackage.startsWith('.')) return null;

  const dir = fromFile.includes('/') ? fromFile.slice(0, fromFile.lastIndexOf('/')) : '';
  let base = dir;
  for (const segment of fromPackage.split('/')) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      base = base.includes('/') ? base.slice(0, base.lastIndexOf('/')) : '';
    } else {
      base = base ? `${base}/${segment}` : segment;
    }
  }

  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.js`,
    `${base}.jsx`,
    `${base}/index.ts`,
    `${base}/index.tsx`,
    `${base}/index.js`,
  ];
  for (const c of candidates) {
    if (knownFiles.has(c)) return c;
  }
  for (const f of knownFiles) {
    if (f === base || f.endsWith(`/${base}`) || f.endsWith(`/${base}.ts`)) return f;
  }
  return null;
}

/** Every type in the scan, by simple name (several when packages differ). */
function indexTypesByName(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): Map<string, TypeInfo[]> {
  const byName = new Map<string, TypeInfo[]>();
  for (const fa of fileAnalyses) {
    for (const t of fa.analysis.types ?? []) {
      const list = byName.get(t.name) ?? [];
      list.push(t);
      byName.set(t.name, list);
    }
  }
  return byName;
}

const simpleName = (ref: string): string => {
  const name = ref.replace(/<.*$/, '').trim();
  return name.substring(name.lastIndexOf('.') + 1);
};

/**
 * True when `methodName` is a lifecycle entry of a framework supertype that
 * the enclosing type reaches through in-project base classes:
 * `Basic1 extends BasicTestCase` where `BasicTestCase extends HttpServlet`
 * makes `Basic1.doGet` a servlet entry point. The per-type classifier sees
 * only the direct parent, so before this every handler behind a project base
 * servlet was gated as unreachable and its findings dropped.
 */
function inheritsLifecycleEntry(
  methodName: string,
  enclosingType: TypeInfo | undefined,
  typesByName: Map<string, TypeInfo[]>,
): boolean {
  if (!methodName || !enclosingType?.extends) return false;
  const seen = new Set<TypeInfo>([enclosingType]);
  let frontier = typesByName.get(simpleName(enclosingType.extends)) ?? [];
  for (let depth = 0; depth < 8 && frontier.length > 0; depth++) {
    const next: TypeInfo[] = [];
    for (const ancestor of frontier) {
      if (seen.has(ancestor)) continue;
      seen.add(ancestor);
      const supers = [ancestor.extends, ...(ancestor.implements ?? [])].filter((x): x is string => !!x);
      if (supers.some(sup => isSupertypeLifecycleMethod(sup, methodName))) return true;
      if (ancestor.extends) next.push(...(typesByName.get(simpleName(ancestor.extends)) ?? []));
    }
    frontier = next;
  }
  return false;
}

/**
 * Per-file context bag consumed by the polyglot classifier — the Go
 * classifier walks `ir.calls`, the JS/TS + Python classifiers consume
 * `ir.runtime_registrations`. Built once per project in
 * `buildFileContext`.
 */
interface FileClassifierContext {
  language: string;
  calls: ReadonlyArray<import('../types/index.js').CallInfo> | null;
  runtimeRegistrations: ReadonlyArray<import('../types/index.js').RuntimeRegistration> | null;
}

function buildFileContext(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): Map<string, FileClassifierContext> {
  const out = new Map<string, FileClassifierContext>();
  for (const fa of fileAnalyses) {
    out.set(fa.file, {
      language: (fa.analysis.meta.language ?? '').toLowerCase(),
      calls: fa.analysis.calls ?? null,
      runtimeRegistrations: fa.analysis.runtime_registrations ?? null,
    });
  }
  return out;
}

/**
 * Bucket the entry-point-keys set by the language of each key's method
 * record. Used by `classifyFinding` to enforce the per-language safety
 * guard: if a language has zero Tier-1 entry points, keep every
 * finding on that language (preserves recall — see #237 plan).
 */
function countEntryPointKeysByLanguage(
  graph: ProjectMethodGraph,
  entryPointKeys: Set<string>,
): Map<string, number> {
  const out = new Map<string, number>();
  for (const key of entryPointKeys) {
    const rec = graph.methodsByKey.get(key);
    if (!rec) continue;
    out.set(rec.language, (out.get(rec.language) ?? 0) + 1);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Finding classification
// ---------------------------------------------------------------------------

type FindingDecision =
  | { action: 'keep' }
  | { action: 'annotate'; entryPath: TaintHop[]; tier: NonNullable<SastFinding['entryPathTier']> }
  | { action: 'drop' };

/**
 * Languages whose entry-point classifier is expected to emit at least
 * some Tier-1 signal on a well-formed application. Files whose
 * language is NOT in this set short-circuit to `keep` — the classifier
 * would return `TIER_UNKNOWN` and dropping on the miss branch would
 * strip legitimate signal on languages we haven't taught the
 * classifier yet (Rust, HTML, Vue).
 *
 * Added 3.166.0 for cognium-dev #237 polyglot expansion — replaces the
 * hardcoded `if (language !== 'java')` gate.
 */
const SUPPORTED_LANGUAGES: ReadonlySet<string> = new Set([
  'java',
  'python',
  'javascript',
  'typescript',
  'tsx',
  'jsx',
  'go',
  'bash',
  'shell',
]);

function classifyFinding(
  finding: SastFinding,
  ir: CircleIR,
  graph: ProjectMethodGraph,
  entryPointKeys: Set<string>,
  entryPointKeysByLanguage: Map<string, number>,
  profile: ProjectProfile,
): FindingDecision {
  // Only taint findings from the security category are in scope.
  if (finding.category !== 'security') return { action: 'keep' };

  // cognium-dev #246 REG-155-02 — restrict to taint-flow findings.
  // Rule-based crypto / config-anti-pattern findings (`weak-crypto`,
  // `weak-hash`, `tls-verify-disabled`, `scan-secrets`, …) do not
  // depend on source→sink reachability and must not be dropped by
  // this gate. See the `TAINT_FLOW_RULE_IDS` docstring.
  if (!TAINT_FLOW_RULE_IDS.has(finding.rule_id)) return { action: 'keep' };

  // Only H+C findings are candidates for drop; lower-severity findings
  // are preserved regardless of reachability (may still be annotated
  // when we can).
  const isHighOrCritical = finding.severity === 'high' || finding.severity === 'critical';

  // Polyglot-supported languages (#237). Rust / HTML / Vue / unknown
  // route via `keep` — the classifier lacks the framework tables to
  // decide, and misclassifying to TIER_UNKNOWN cannot support a drop.
  const language = (ir.meta.language ?? '').toLowerCase();
  if (!SUPPORTED_LANGUAGES.has(language)) return { action: 'keep' };

  // Safety guard (#237). If the language's classifier found ZERO
  // Tier-1 entry points across the whole scan, the reachability
  // question has no answer we can trust — preserve the finding. This
  // is what keeps recall on library / helper-only bundles where the
  // classifier truly has no signal, and matches the plan's per-file-
  // language guard specification.
  if ((entryPointKeysByLanguage.get(language) ?? 0) === 0) {
    return { action: 'keep' };
  }

  // Resolve the containing methods by (file, line-range) lookup.
  const containing = findContainingMethods(finding, ir, graph);
  if (containing.length === 0) {
    // Sink lives in a field initializer, static block, or another
    // no-method context — cannot classify. Never drop.
    return { action: 'keep' };
  }

  // Reverse BFS from each containing method. Method ranges overlap when a
  // function is defined inside another one, and either end can be the
  // reachable one: a route handler inside an uncalled `def init(app):`
  // (#1753), or a plain local function inside a route handler. The finding
  // is unreachable only when no containing method is reached.
  let bailedOut = false;
  for (const method of containing) {
    const bfs = reverseBfsToEntryPoint(method.key, graph, entryPointKeys);
    if (bfs.status === 'hit') {
      const entryPath = reconstructPath(bfs.entryKey!, method.key, bfs.parent, graph, finding);
      return {
        action: 'annotate',
        entryPath,
        tier: 'tier1-entry-point',
      };
    }
    if (bfs.status === 'budget') bailedOut = true;
  }

  // Depth bailout — insufficient evidence, preserve.
  if (bailedOut) return { action: 'keep' };

  // Every BFS missed — no entry point reaches a containing method.
  if (!isHighOrCritical) return { action: 'keep' };
  if (!shouldDropUnderProfile(profile)) return { action: 'keep' };

  return { action: 'drop' };
}

/**
 * Every method whose line range contains the finding, in IR order. IR order
 * says nothing about nesting: module functions come out outermost first, while
 * a Python class is listed before the function it is defined in.
 */
function findContainingMethods(
  finding: SastFinding,
  ir: CircleIR,
  graph: ProjectMethodGraph,
): MethodRecord[] {
  const line = finding.line;
  const containing: MethodRecord[] = [];
  for (const type of ir.types ?? []) {
    for (const method of type.methods ?? []) {
      if (line >= method.start_line && line <= method.end_line) {
        const key = makeMethodKey(finding.file, type.name, method.name, method.start_line);
        const rec = graph.methodsByKey.get(key);
        if (rec) containing.push(rec);
      }
    }
  }
  return containing;
}

// ---------------------------------------------------------------------------
// Reverse BFS
// ---------------------------------------------------------------------------

interface BfsResult {
  status: 'hit' | 'miss' | 'budget';
  entryKey: string | null;
  parent: Map<string, BfsStep>;
}

/** The call a visited method was reached by, and the method it runs. */
interface BfsStep {
  edge: CallEdge;
  calleeKey: string;
}

function reverseBfsToEntryPoint(
  startKey: string,
  graph: ProjectMethodGraph,
  entryPointKeys: Set<string>,
): BfsResult {
  const parent = new Map<string, BfsStep>();
  const visited = new Set<string>([startKey]);
  // Targets already followed: every caller of theirs is in `visited`.
  const followed = new Set<string>();
  const queue: string[] = [startKey];

  // Corner case: the sink method is itself an entry point.
  if (entryPointKeys.has(startKey)) {
    return { status: 'hit', entryKey: startKey, parent };
  }

  while (queue.length > 0) {
    if (visited.size > MAX_VISITED_METHODS) {
      return { status: 'budget', entryKey: null, parent };
    }
    const current = queue.shift()!;
    const targets = targetsToFollow(current, graph, followed);

    // Decide from the targets where that is possible, so a finding does not
    // cost a walk over every caller of a widely called method.
    const entryCall = targets
      .map(target => entryCallOf(target, entryPointKeys))
      .filter(edge => edge !== null)
      .sort(byCaller)[0];
    if (entryCall) {
      parent.set(entryCall.callerKey, { edge: entryCall, calleeKey: current });
      return { status: 'hit', entryKey: entryCall.callerKey, parent };
    }
    if (targets.some(target => target.calls.length > MAX_VISITED_METHODS)) {
      return { status: 'budget', entryKey: null, parent };
    }

    const incoming = targets.length === 1 ? targets[0].calls : targets.flatMap(t => t.calls).sort(byCaller);
    for (const edge of incoming) {
      if (visited.has(edge.callerKey)) continue;
      visited.add(edge.callerKey);
      parent.set(edge.callerKey, { edge, calleeKey: current });
      queue.push(edge.callerKey);
    }
  }

  return { status: 'miss', entryKey: null, parent };
}

/** The called targets that run a method and are not in `followed`, which they join. */
function targetsToFollow(key: string, graph: ProjectMethodGraph, followed: Set<string>): TargetCalls[] {
  const rec = graph.methodsByKey.get(key);
  if (!rec) return [];
  const targets: TargetCalls[] = [];
  for (const name of graph.dispatchTargetsOf(rec)) {
    const target = graph.callersOf.get(name);
    if (!target || followed.has(name)) continue;
    followed.add(name);
    targets.push(target);
  }
  return targets;
}

function entryCallOf(target: TargetCalls, entryPointKeys: ReadonlySet<string>): CallEdge | null {
  if (target.entryCall === undefined) {
    target.entryCall = target.calls.find(edge => entryPointKeys.has(edge.callerKey)) ?? null;
  }
  return target.entryCall;
}

function reconstructPath(
  entryKey: string,
  sinkKey: string,
  parent: Map<string, BfsStep>,
  graph: ProjectMethodGraph,
  finding: SastFinding,
): TaintHop[] {
  // Walk from entry down to sink by iteratively following the parent
  // map forward. `parent.get(x)` yields the call FROM x and its callee on
  // the path.
  const hops: TaintHop[] = [];
  let cursor = entryKey;
  const guard = new Set<string>();
  while (cursor !== sinkKey) {
    if (guard.has(cursor)) break; // paranoia — should never cycle
    guard.add(cursor);
    const rec = graph.methodsByKey.get(cursor);
    const step = parent.get(cursor);
    if (!rec || !step) break;
    hops.push({
      file: rec.file,
      method: `${rec.className}.${rec.method.name}`,
      line: step.edge.callSiteLine,
      code: step.edge.code,
      variable: '',
    });
    cursor = step.calleeKey;
  }

  // Terminal hop — the sink method itself, at the finding's line.
  const sinkRec = graph.methodsByKey.get(sinkKey);
  if (sinkRec) {
    hops.push({
      file: sinkRec.file,
      method: `${sinkRec.className}.${sinkRec.method.name}`,
      line: finding.line,
      code: finding.message,
      variable: '',
    });
  }

  return hops;
}

// ---------------------------------------------------------------------------
// Profile predicate
// ---------------------------------------------------------------------------

function shouldDropUnderProfile(profile: ProjectProfile): boolean {
  // #236 / #232 already own the `library/*` drop path — this helper
  // must not double-drop findings that survived those gates on
  // library files, so we only fire on non-library profiles.
  if (profile === 'unknown') return true;
  if (profile.startsWith('library/')) return false;
  return true;
}

function makeProfileResolver(
  input: ProjectProfile | Map<string, ProjectProfile> | undefined,
): (file: string) => ProjectProfile {
  if (input === undefined) return () => 'unknown';
  if (typeof input === 'string') return () => input;
  return (file) => input.get(file) ?? 'unknown';
}

function normalizeDisabled(
  input: ReadonlySet<string> | ReadonlyArray<string> | undefined,
): ReadonlySet<string> {
  if (!input) return new Set<string>();
  if (input instanceof Set) return input;
  return new Set(input);
}
