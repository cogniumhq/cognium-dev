/**
 * Circle-IR 3.0 TypeScript Type Definitions
 *
 * These types conform to docs/SPEC.md
 */

// =============================================================================
// 1. Meta
// =============================================================================

export type SupportedLanguage = "java" | "c" | "cpp" | "csharp" | "javascript" | "typescript" | "tsx" | "python" | "rust" | "bash" | "html" | "vue" | "go";

export interface Meta {
  circle_ir: "3.0";
  file: string;
  language: SupportedLanguage;
  loc: number;
  hash: string;  // SHA256 prefix (16 chars)
  package?: string;

  /**
   * Resolved `ProjectProfile` for this file, when
   * `analyzeOptions.projectProfile` is supplied by the caller. Absent
   * when the caller does not supply a profile — signals that the
   * ADR-008 profile transform was a no-op for this file.
   *
   * Populated by `analyze()` from `makeProfileResolver(options.projectProfile)`.
   * Value is exactly what the resolver returned (may be `'unknown'` when
   * the caller supplied a per-file map that did not cover this file).
   *
   * See `docs/ARCHITECTURE.md` ADR-008.
   *
   * Added in 3.150.1 (#235).
   */
  projectProfile?: ProjectProfile;

  /**
   * True for minified JavaScript: named `*.min.js` or `*-min.js`, and written in
   * long rows. Such a file has no taint, and no findings but credentials and what
   * it does when it is loaded. Absent otherwise.
   */
  minified?: true;
}

// =============================================================================
// 2. Types (Classes, Interfaces, Enums)
// =============================================================================

/** A decorator with its arguments (TypeScript; under `AnalyzerOptions.declarationDetail`). */
export interface DecoratorInfo {
  name: string;
  /** Each argument's source text, and its value when it is a string literal. */
  arguments: { text: string; value?: string }[];
}

export interface TypeInfo {
  name: string;
  kind: "class" | "interface" | "enum";
  package: string | null;
  extends: string | null;
  implements: string[];
  annotations: string[];
  methods: MethodInfo[];
  fields: FieldInfo[];
  start_line: number;
  end_line: number;
  /**
   * Dotted path of the types this one is declared inside, outermost first —
   * `"Outer"` for `Outer.Inner`, `"A.B"` for `A.B.C`. Absent for a top-level
   * type, and absent entirely unless `AnalyzerOptions.navigationTypes` is set.
   *
   * Without it a nested type's fully-qualified name is indistinguishable from
   * a top-level one (`app.Inner`, not `app.Outer.Inner`), which is why a
   * `import static app.Outer.Inner.make` cannot be bound to the method it
   * names. Off by default because every consumer of `ir.types[].name` would
   * otherwise see a changed identity.
   */
  enclosing_type?: string;
  /**
   * `true` when this type was declared as a Java `record`. `kind` stays
   * `"class"`, because a record is a class to every consumer that reads
   * `kind`. A record's components are declared as its fields and as
   * accessor methods on the record's header line.
   */
  is_record?: boolean;
  /**
   * `true` when this type is a Java enum constant's own body
   * (`ADD { int apply(int a, int b) { … } }`): an anonymous subclass of the
   * enum, declared as a class named after the constant (`ADD`) whose
   * `extends` is the enum. Calls in its initializers carry `in_type`
   * `Op.ADD`, and under `AnalyzerOptions.navigationTypes` its
   * `enclosing_type` is the enum's path.
   */
  is_enum_constant?: boolean;
  /**
   * The type's own type parameter names, in order — `["T"]` for
   * `class Box<T extends Serializable>`. Present only under
   * `AnalyzerOptions.navigationTypes`, and only on a generic type: a
   * supertype's type arguments (`extends Box<Long>`) are mapped onto them to
   * type what an inherited member returns.
   */
  type_parameters?: string[];
  /**
   * Each bounded type parameter's leftmost bound, as written —
   * `{ T: "Comparable<T>" }` for `class Box<T extends Comparable<T> & Serializable>`.
   * A type parameter with no bound is absent: it erases to `Object`. Present
   * only under `AnalyzerOptions.navigationTypes`, and only when some type
   * parameter is bounded.
   */
  type_parameter_bounds?: Record<string, string>;
  /**
   * TypeScript/JavaScript: `export`, `default`, `abstract`, `declare`.
   * Present only under `AnalyzerOptions.declarationDetail`.
   */
  modifiers?: string[];
  /** Class decorators with arguments. Present only under `AnalyzerOptions.declarationDetail`. */
  decorators?: DecoratorInfo[];
}

export interface MethodInfo {
  name: string;
  return_type: string | null;
  parameters: ParameterInfo[];
  annotations: string[];
  modifiers: string[];  // ["public", "static", etc.]
  start_line: number;
  end_line: number;
  /**
   * The method's (or constructor's) own type parameter names, in order —
   * `["K", "M"]` for `<K, M extends Map<K, ?>> M invert(…)`. A parameter
   * declared with one of these types is matched by its erasure. Present only
   * under `AnalyzerOptions.navigationTypes` (Java), and only on a generic
   * method.
   */
  type_parameters?: string[];
  /** Each bounded method type parameter's leftmost bound, as written. See `TypeInfo.type_parameter_bounds`. */
  type_parameter_bounds?: Record<string, string>;
  /** Method decorators with arguments. Present only under `AnalyzerOptions.declarationDetail`. */
  decorators?: DecoratorInfo[];
}

export interface ParameterInfo {
  name: string;
  type: string | null;
  annotations: string[];  // ["RequestParam", "PathVariable", etc.]
  line?: number;  // Line number where parameter is defined (for taint tracking)
  /** Parameter decorators with arguments. Present only under `AnalyzerOptions.declarationDetail`. */
  decorators?: DecoratorInfo[];
}

export interface FieldInfo {
  name: string;
  type: string | null;
  modifiers: string[];
  annotations: string[];
  /** Field decorators with arguments. Present only under `AnalyzerOptions.declarationDetail`. */
  decorators?: DecoratorInfo[];
}

// =============================================================================
// 3. Calls
// =============================================================================

export interface CallInfo {
  method_name: string;
  receiver: string | null;
  /**
   * Resolved class/interface name of the receiver — the simple type name
   * the receiver expression was declared as (local variable type, method
   * parameter type, field type, or static class). `null` when the receiver
   * cannot be resolved (dynamic dispatch, complex expression, missing decl).
   */
  receiver_type?: string | null;
  /**
   * Fully-qualified name of `receiver_type` when resolvable via the file's
   * import declarations or by being declared in the same package. `null`
   * when the simple type was resolved but its FQN cannot be determined
   * (e.g. wildcard imports, same-package types without explicit imports).
   */
  receiver_type_fqn?: string | null;
  arguments: ArgumentInfo[];
  location: {
    line: number;
    column: number;
  };
  in_method?: string | null;
  /**
   * Java only: the nesting path (`Outer.Inner`) of the type that holds the
   * call, when `in_method` alone does not name it. Present on a call in code
   * outside any method (a field initializer or an initializer block, whose
   * `in_method` is `<init>` or `<clinit>`; an enum constant's body counts as
   * a type named after the constant, `Op.ADD`), and, under
   * `AnalyzerOptions.navigationTypes`, on an explicit constructor invocation
   * (`super(…)` / `this(…)`): the scope its superclass name is resolved in.
   */
  in_type?: string | null;
  is_constructor?: boolean;
  /**
   * Java only: the call site is a method reference, not an invocation, and
   * this is its form. `method` is `X::m` (`System.out::println`,
   * `String::length`, `this::f`), with `X` as the receiver; `super` is
   * `super::m`; `constructor` is `T::new`, named like `new T(…)`. A method
   * reference passes no arguments where it is written, so `arguments` is
   * empty. `T[]::new` creates an array and is not a call site.
   */
  reference_form?: 'method' | 'super' | 'constructor';
  // PENDING: Call resolution
  resolved?: boolean;
  resolution?: CallResolution;
}

export interface ArgumentInfo {
  position: number;  // 0-indexed
  expression: string;  // Full expression text
  variable?: string | null;  // Variable name if simple reference
  literal?: string | null;  // Literal value if constant
  value?: string | null;  // Argument value (for simple values)
  /** C# only: the parameter that the argument names, `cmd` in `Run(cmd: q)`. Left out when it names none. */
  name?: string;
  /**
   * The argument's static type as the source spells it (`String`, `long`,
   * `Money`, `List<Foo>`), or `null` where it cannot be read off the syntax
   * and the declarations in scope. `null` (the literal) is spelled `null`.
   * Java only. Present under `AnalyzerOptions.navigationTypes`, and without
   * it on a call to a method name the file declares more than once;
   * overload selection (navigation and inter-procedural taint) reads it.
   */
  type?: string | null;
  /**
   * Where the argument expression starts. Java only, and present only under
   * `AnalyzerOptions.navigationTypes`: an argument that is itself a call is
   * typed by binding that call, which is found in `calls` at this position.
   */
  location?: { line: number; column: number };
}

export interface CallResolution {
  status: "resolved" | "external_method" | "interface_method" | "reflection";
  target?: string;  // Fully qualified method name
  candidates?: string[];  // For interface/virtual dispatch
}

// =============================================================================
// 4. CFG (Control Flow Graph)
// =============================================================================

export interface CFG {
  blocks: CFGBlock[];
  edges: CFGEdge[];
}

export interface CFGBlock {
  id: number;
  type: "entry" | "exit" | "normal" | "conditional" | "loop";
  start_line: number;
  end_line: number;
  /**
   * 0-based column (UTF-16 code units) where the block starts on `start_line`: the statement's
   * first character, or for a block placed on a statement's end (an exit
   * block, a do-while condition) its last character. Absent on synthetic
   * blocks no single statement gives (a Bash script's entry and exit, Go's
   * block of top-level declarations).
   */
  start_column?: number;
}

export interface CFGEdge {
  from: number;
  to: number;
  type: "sequential" | "true" | "false" | "exception" | "back" | "break" | "continue";
}

// =============================================================================
// 5. DFG (Data Flow Graph)
// =============================================================================

export interface DFG {
  defs: DFGDef[];
  uses: DFGUse[];
  chains?: DFGChain[];  // PENDING
}

export interface DFGDef {
  id: number;
  variable: string;
  line: number;
  /** 0-based column on `line`, in UTF-16 code units. Always set for JavaScript/TypeScript; other languages set it where noted in their builders. */
  column?: number;
  kind: "param" | "local" | "field" | "return";
  expression?: string;
}

export interface DFGUse {
  id: number;
  variable: string;
  line: number;
  /** 0-based column on `line`, in UTF-16 code units. Always set for JavaScript/TypeScript. */
  column?: number;
  def_id: number | null;  // Reaching definition
}

export interface DFGChain {
  from_def: number;  // Definition ID
  to_def: number;  // Downstream definition ID
  via: string;  // Variable name
}

// =============================================================================
// 6. Taint
// =============================================================================

export interface Taint {
  sources: TaintSource[];
  sinks: TaintSink[];
  sanitizers?: TaintSanitizer[];
  flows?: TaintFlowInfo[];  // Verified dataflow paths from sources to sinks
  interprocedural?: InterproceduralInfo;  // Cross-method taint tracking
  /**
   * Java only: per-declaration verdicts on what a method of this file returns,
   * from the taint layer's per-method return analysis (the one that already
   * clears `bar = doSomething(param)` when `doSomething` cannot hand `param`
   * back). One entry per method declaration that has a verdict; a method with
   * no entry is unresolved. Pass it as the last argument of
   * `generateFindings` so the scan path agrees with `flows` on these helpers.
   */
  method_returns?: MethodReturnSummary[];
}

/**
 * What a method's return value can carry, judged with every parameter
 * treated as tainted (see `Taint.method_returns`).
 *
 * - `constant`: every reachable `return` is a compile-time constant.
 * - `param_independent`: no reachable `return` carries a parameter's value,
 *   and the body reads nothing but its own parameters and locals (no field,
 *   `this`, unqualified call or static member), so the value cannot arrive
 *   through shared state either.
 * - `html_encoded`: every reachable `return` is an HTML encoder applied to a
 *   parameter. Clean for `xss` only.
 */
export interface MethodReturnSummary {
  /** Simple method name. */
  method: string;
  /** 1-based line of the declaration (where its modifiers start). */
  line: number;
  returns: 'constant' | 'param_independent' | 'html_encoded';
}

export interface InterproceduralInfo {
  tainted_methods: string[];  // Methods that handle tainted data
  taint_bridges: string[];  // Methods that receive and propagate taint
  method_flows: MethodTaintFlow[];  // Taint flow through method calls
}

export interface MethodTaintFlow {
  caller: string;
  callee: string;
  call_line: number;
  tainted_args: number[];  // Argument positions that are tainted
  returns_taint: boolean;
}

export interface TaintFlowInfo {
  source_line: number;
  /**
   * File of the source when it is not the file this flow is reported in: a
   * cross-file path mirrored onto its sink file by `analyzeProject`. Absent
   * when the source is in the same file.
   */
  source_file?: string;
  sink_line: number;
  source_type: SourceType;
  sink_type: SinkType;
  path: TaintFlowStep[];
  confidence: number;
  sanitized: boolean;
  /**
   * The places between the source and the sink that the value passes
   * through, in order: the assignments in the source's function that carry
   * it, and for a cross-file path mirrored here the call that hands it to
   * this file. A step on the source's or the sink's own line is not listed.
   * Python, JavaScript / TypeScript and Go; optional and additive.
   */
  steps?: FindingStep[];
  /**
   * Optional metadata tags carried from the originating `TaintSink` (added
   * in 3.105.0). Used by CLI/SARIF consumers for policy-aware presentation
   * (e.g. `'library-api-surface:caller-responsibility'` causes a severity
   * downgrade to MEDIUM and a `[library-api-surface]` text badge).
   */
  tags?: string[];
}

export interface TaintFlowStep {
  variable: string;
  line: number;
  /**
   * File of this step when it is not the file the flow is reported in: a hop
   * of a cross-file path mirrored onto its sink file by `analyzeProject`.
   * Absent when the step is in the same file, so `line` is read against that
   * file (cognium-dev#1652).
   */
  file?: string;
  type: 'source' | 'assignment' | 'use' | 'return' | 'field' | 'sink';
}

/**
 * Every taint-source category the engine can emit.
 *
 * Exported as a runtime array, not just a type, for two reasons: the
 * conformance test needs to check emitted values against it, and consumers
 * switching on `TaintSource.type` can build an exhaustive map from it instead
 * of hand-copying the list. An unmatched source type is a *silent* failure
 * downstream — it falls through to a default branch rather than throwing —
 * so having the set available at runtime is what makes that checkable.
 */
export const SOURCE_TYPES = [
  "http_param",
  "http_body",
  "http_header",
  "http_cookie",
  "http_path",
  "http_query",
  "io_input",
  "env_input",
  "db_input",
  "network_input",
  "file_input",
  "dom_input",
  "config_param",
  "interprocedural_param",
  "plugin_param",
  "constructor_field",
  "cli_arg",
  "file_upload",
  "http_response",
  "message_input",
  "navigation_param",
  "storage_input",
  "url_param",
  "user_input",
  "env_var",
] as const;

export type SourceType = (typeof SOURCE_TYPES)[number];


/**
 * Every sink category the engine can emit.
 *
 * Exported as a runtime array for the same reason as `SOURCE_TYPES`: a
 * consumer switching on `TaintSink.type` can build an exhaustive map from it
 * rather than hand-copying, and an unmatched sink type is a silent
 * fall-through downstream (a severity gate that skips unknown types will
 * quietly stop applying its ceiling) rather than an error.
 */
export const SINK_TYPES = [
  "sql_injection",
  "nosql_injection",
  "command_injection",
  "path_traversal",
  "xss",
  "xxe",
  "deserialization",
  "ldap_injection",
  "xpath_injection",
  "ssrf",
  "open_redirect",
  "code_injection",
  "template_injection",
  "log_injection",
  "redos",
  "format_string",
  "crlf",
  "mass_assignment",
  "idor",
  "mybatis_mapper_call",
  "weak_random",
  "weak_hash",
  "weak_crypto",
  "insecure_cookie",
  "trust_boundary",
  "cache_poisoning",
  "prompt_injection",
  "insecure_storage",
  "prototype_pollution",
  "regex_dos",
  "unsafe_memory",
  "improper_type_validation",
  "external_taint_escape",
] as const;

export type SinkType = (typeof SINK_TYPES)[number];


export type Severity = "critical" | "high" | "medium" | "low";

/**
 * Project shape axis of the project-profile model (added in 3.106.0).
 * See `docs/ARCHITECTURE.md` ADR-008.
 */
export type ProjectShape = 'library' | 'application' | 'cli' | 'server' | 'plugin';

/**
 * Project environment axis of the project-profile model (added in 3.106.0).
 * See `docs/ARCHITECTURE.md` ADR-008.
 */
export type ProjectEnv = 'production' | 'dev' | 'sample' | 'benchmark' | 'test';

/**
 * Project profile for a file or scan (added in 3.106.0).
 *
 * Format: `<shape>/<env>` (e.g. 'library/production') or 'unknown'.
 * The 'unknown' value preserves pre-3.106.0 behavior — no
 * profile-conditional severity transform is applied.
 *
 * The profile is **caller-supplied**: circle-ir never reads the
 * filesystem (Pillar I + browser/Node compatibility). cognium-dev CLI
 * and circle-ir-ai detect the profile and pass it through
 * `analyzeOptions.projectProfile`.
 *
 * See `docs/ARCHITECTURE.md` ADR-008 for the full decision tree and
 * detection contract.
 */
export type ProjectProfile = `${ProjectShape}/${ProjectEnv}` | 'unknown';

export interface TaintSource {
  type: SourceType;
  location: string;  // Human-readable description
  severity: Severity;
  line: number;
  confidence: number;  // 0.0 - 1.0

  // Optional fields for LLM enrichment
  variable?: string;       // Variable name that is tainted
  method?: string;         // Method that produces tainted data
  annotation?: string;     // Annotation that marks parameter as tainted
  code?: string;           // Trimmed source-line text at `line` (when available)

  /**
   * Name of the enclosing method/function that contains this source. When set,
   * variable-name-based flow detectors (e.g. `detectExpressionScanFlows`)
   * restrict source→sink matching to sinks in the same method, so that
   * unrelated methods that happen to reuse a common variable name (e.g. `cmd`,
   * `name`, `id`) don't produce spurious cross-method flows. cognium-dev #101.
   */
  in_method?: string;

  /**
   * For a derived alias source (Java/C# name-keyed expansion), the 1-based line
   * of the assignment that created the alias. Literal-kill scans from this line
   * rather than `line`, so an earlier literal init of the alias does not erase
   * taint that only begins at the derivation — while `line` stays on the
   * in-method anchor for method-scoped matching (cognium-dev #753 / #614).
   */
  literal_kill_line?: number;

  /**
   * How this source was discovered. `'static'` (or absent) = identified by
   * circle-ir's deterministic pattern-matching. `'llm'` = identified by an
   * upstream LLM-enhanced consumer (e.g. circle-ir-ai). Used by
   * `generateFindings` to stamp provenance onto the resulting Finding so
   * downstream reporters can filter/weight LLM-discovered vulnerabilities
   * differently. Has no effect on the DFG-reachability gate.
   */
  discoveryMethod?: 'static' | 'llm';

  /**
   * Source-semantics tags set by `SourceSemanticsPass` (cognium-dev #138).
   * These are consumed by `sourceSemanticsAllowed(source, sinkType)` in
   * `findings.ts` to gate flow emission at the taint-propagation stage,
   * and by `ScanSecretsPass` to downgrade hardcoded-credential severity
   * on demo/example paths.
   *
   * - `constant`  — source value resolves to a compile-time constant
   *                 (string literal, `static final` initialized from a
   *                 literal, enum-constant reference). Constant sources
   *                 cannot carry attacker-controlled data and are dropped
   *                 for all taint sinks; `hardcoded-credential` continues
   *                 to fire (that is precisely the rule's purpose).
   * - `spi`       — source value came from a Service Provider Interface
   *                 lookup (`ServiceLoader.load/loadInstalled/stream`,
   *                 or `Class.forName` co-located with a
   *                 `META-INF/services/…` resource lookup). SPI-loaded
   *                 values are provider-controlled configuration, not
   *                 attacker-controlled input; dropped for all sinks
   *                 EXCEPT `code_injection` (already tagged
   *                 library-API-surface by Stage 9f — dropping again
   *                 would double-suppress).
   * - `demoPath`  — source file's path contains `/demo/`, `/example/`,
   *                 `/examples/`, `/samples/`, `/integration-tests/`, or
   *                 `/integration_tests/`. Never dropped by the gate;
   *                 `scan-secrets-pass` downgrades hardcoded-credential
   *                 findings on demo paths from `high` → `info` and
   *                 `warning/error` → `note`.
   */
  constant?: boolean;
  spi?: boolean;
  demoPath?: boolean;
}

export interface TaintSink {
  type: SinkType;
  cwe: string;  // "CWE-89", etc.
  location: string;
  line: number;
  confidence: number;
  /** Start column of the matched call (disambiguates multiple sinks on one line). */
  callColumn?: number;

  // Optional fields for LLM enrichment
  method?: string;          // Method being called
  argPositions?: number[];  // Which arguments are dangerous
  code?: string;            // Trimmed source-line text at `line` (when available)

  /**
   * Simple-name receiver type at the sink call site (e.g. `Jedis`,
   * `Runtime`, `ProcessBuilder`). Populated from the taint-matcher's
   * resolved `call.receiver_type` (fully-qualified names are reduced
   * to the tail segment). Nullable when the receiver cannot be
   * resolved statically. Consumed by `SinkSemanticsPass`
   * (cognium-dev #139) to key into the sink-semantics registry — a
   * missing value falls through to the normal flow generator
   * (false-negative-safe).
   */
  class?: string;

  /**
   * How this sink was discovered. `'static'` (or absent) = identified by
   * circle-ir's deterministic pattern-matching. `'llm'` = identified by an
   * upstream LLM-enhanced consumer (e.g. circle-ir-ai). Used by
   * `generateFindings` to stamp provenance onto the resulting Finding so
   * downstream reporters can filter/weight LLM-discovered vulnerabilities
   * differently. Has no effect on the DFG-reachability gate.
   */
  discoveryMethod?: 'static' | 'llm';

  /**
   * Optional metadata tags carried by the sink, propagated onto any
   * `SastFinding` emitted from it. Used by post-processing hooks (e.g.
   * `applyLibraryApiSurfaceDowngrade`) to adjust severity and by downstream
   * consumers (SARIF properties, CLI badges) to surface policy context.
   * Example: `'library-api-surface:caller-responsibility'`.
   */
  tags?: string[];
}

export interface TaintSanitizer {
  type: string;
  method: string;
  line: number;
  sanitizes: SinkType[];  // Which sink types it sanitizes
}

// =============================================================================
// 7. Imports
// =============================================================================

export interface ImportInfo {
  imported_name: string;
  from_package: string | null;
  alias: string | null;
  is_wildcard: boolean;
  line_number: number | null;
  /**
   * TypeScript type-only import (`import type { X } …` or `import { type X } …`):
   * it binds no runtime value. Absent for every other import.
   */
  is_type_only?: true;
}

// =============================================================================
// 8. Exports (PENDING)
// =============================================================================

export interface ExportInfo {
  symbol: string;
  kind: "class" | "interface" | "method" | "field";
  visibility: "public" | "protected" | "package";
}

// =============================================================================
// 9. Unresolved (PENDING)
// =============================================================================

export interface UnresolvedItem {
  type: "virtual_dispatch" | "taint_propagation" | "reflection" | "dynamic_call";
  call_id?: number;
  reason: string;
  context: {
    code: string;
    line: number;
    candidates?: string[];
  };
  llm_question: string;
}

// =============================================================================
// 10. Enriched (PENDING)
// =============================================================================

export interface Enriched {
  functions?: EnrichedFunction[];
  additional_sources?: TaintSource[];
  additional_sinks?: TaintSink[];
  resolved_calls?: ResolvedCall[];
  llmVerification?: LLMVerificationResult;
}

export interface LLMVerificationResult {
  verified: LLMVerifiedVulnerability[];
  stats?: {
    enrichmentTimeMs?: number;
    verificationTimeMs?: number;
    totalTimeMs?: number;
    sourcesFound?: number;
    sinksFound?: number;
    vulnerabilitiesVerified?: number;
  };
}

export interface LLMVerifiedVulnerability {
  sourceFile: string;
  sourceLine: number;
  sinkLine: number;
  cwe: string;
  type: string;
  verdict: 'TRUE_POSITIVE' | 'FALSE_POSITIVE' | 'UNCERTAIN';
  confidence: number;
  reasoning: string;
  exploitability: 'high' | 'medium' | 'low' | 'none';
  attackVector?: string;
  prerequisites?: string[];
}

export interface EnrichedFunction {
  method_name: string;
  role: "controller" | "service" | "repository" | "utility";
  risk: Severity;
  trust_boundary: "entry_point" | "internal" | "external";
  summary: string;
}

export interface ResolvedCall {
  call_id: number;
  resolved_to: string;
  confidence: number;
  reason: string;
}

// =============================================================================
// 11a. SAST Pass Taxonomy (CWE + ISO 25010 aligned)
// =============================================================================

/**
 * Category of an analysis pass, aligned with ISO/IEC 25010:2023 quality
 * characteristics and SonarQube/PMD conventions.
 *
 * - security       → Confidentiality / Integrity (CWE vulnerability classes)
 * - reliability    → Faultlessness, resource safety (CWE-4xx / CWE-7xx)
 * - performance    → Performance Efficiency (CWE-10xx)
 * - maintainability → Analysability, Modifiability (documentation, complexity)
 * - architecture   → Modularity, reusability (dependency / coupling issues)
 */
export type PassCategory =
  | 'security'
  | 'reliability'
  | 'performance'
  | 'maintainability'
  | 'architecture';

/**
 * SARIF 2.1.0 result level (OASIS standard).
 * Maps to SonarQube severity: error→blocker/critical, warning→major, note→minor/info.
 */
export type SarifLevel = 'error' | 'warning' | 'note' | 'none';

/**
 * A finding produced directly by an analysis pass — no LLM enrichment required.
 *
 * Field alignment:
 *  - `cwe`      → CWE Base-level ID (e.g. "CWE-89", "CWE-476", "CWE-1047")
 *  - `level`    → SARIF 2.1.0 result.level
 *  - `severity` → circle-ir Severity (maps from level: error→critical/high,
 *                 warning→medium, note→low)
 *  - `evidence` → pass-specific structured details (non-breaking extensibility)
 *
 * CWE mapping guide by category:
 *  security:       CWE-89 SQL inj, CWE-79 XSS, CWE-78 command inj, …
 *  reliability:    CWE-476 null-deref, CWE-772 resource-leak, CWE-561 dead-code,
 *                  CWE-252 unchecked-return, CWE-391 unchecked-exception
 *  performance:    CWE-1049 N+1 query, CWE-1046 string-concat-loop,
 *                  CWE-1050 resource-consumption-in-loop
 *  maintainability: CWE-1109 variable-shadowing, CWE-1041 duplicate-code
 *  architecture:   CWE-1047 circular-deps, CWE-1060 excessive-coupling
 */
export interface SastFinding {
  /** Unique finding ID: `<rule_id>-<hash(file+line)>` */
  id: string;
  /** Name of the AnalysisPass that produced this finding. */
  pass: string;
  /** ISO 25010 category. */
  category: PassCategory;
  /** Rule identifier, e.g. "dead-code", "n-plus-one", "missing-await". */
  rule_id: string;
  /** CWE reference (optional for findings without a CWE mapping). */
  cwe?: string;
  /** Actionable severity aligned with circle-ir Severity type. */
  severity: Severity;
  /** SARIF 2.1.0 level for tool-chain integration. */
  level: SarifLevel;
  /** Human-readable description of the finding. */
  message: string;
  /** Source file path. */
  file: string;
  /** 1-based line number of the finding. */
  line: number;
  /** 1-based end line (for multi-line findings). */
  end_line?: number;
  /** 0-based column offset. */
  column?: number;
  /** Code snippet at the finding location. */
  snippet?: string;
  /** Suggested remediation (optional). */
  fix?: string;
  /** Pass-specific structured details for downstream consumers. */
  evidence?: Record<string, unknown>;
  /**
   * Confidence that this finding represents a real, actionable defect.
   *
   * Semantics (added in 3.94.0 — speculative-finding suppression infra):
   *  - `'high'` (or omitted): pass is structurally confident. Always emitted.
   *  - `'medium'`: dominator/heuristic pattern with known FP modes; emitted
   *    only when the consumer opts into `AnalyzerOptions.includeSpeculative`.
   *    Intended for findings that should be adjudicated by a downstream
   *    verifier (e.g., the forthcoming `missing-sanitizer-gate` pass tracked
   *    by #153) before user presentation.
   *  - `'low'`: experimental; same suppression behaviour as `'medium'`.
   *
   * Existing passes (pre-3.94.0) do not set this field and therefore retain
   * their default `'high'` treatment — no behavioural change for the 40-pass
   * pipeline. Filtering happens in `analyze()` between the instrumentation
   * hook and the per-file finding cap, so the diagnostic stream still
   * observes the uncapped, unfiltered findings.
   */
  confidence?: 'high' | 'medium' | 'low';
  /**
   * Optional metadata tags carried by the finding (added in 3.105.0). Tags
   * are pass-emitted strings (e.g. `'library-api-surface:caller-responsibility'`)
   * consumed by post-processing hooks for centralized severity adjustment
   * (`applyLibraryApiSurfaceDowngrade`) and by downstream consumers (SARIF
   * `properties.tags`, CLI text badges) for policy-aware presentation.
   *
   * Pre-3.105.0 passes do not set this field; consumers MUST treat it as
   * optional. The field is additive and non-breaking.
   */
  tags?: string[];
  /**
   * Severity of the finding before any post-pipeline transform (added in
   * 3.106.0). Set automatically by `applyLibraryApiSurfaceDowngrade` so
   * downstream `applyProjectProfileTransform` can restore the pre-downgrade
   * severity under `application` profile.
   *
   * Consumers should always read `severity` for display; this field is
   * metadata for the transform pipeline and downstream auditors who want
   * to recover the engine's original signal. See `docs/ARCHITECTURE.md`
   * ADR-008 for the composition rules.
   */
  original_severity?: Severity;
  /**
   * Chain of methods traversed from a classified entry point (Spring MVC
   * handler, JAX-RS resource, Servlet lifecycle, `main(String[])`, …) down
   * to the method containing this finding's sink. Added in 3.153.0
   * (cognium-dev #234).
   *
   * When present, the finding has a demonstrable call chain from an
   * application entry point to the sink. When absent, either:
   *   - the finding was emitted by a non-taint pass (metric-shape, dead
   *     code, …) where the concept does not apply, or
   *   - `applyRequireEntryPath` did not run (no `projectGraph`, disabled
   *     via `disabledPasses`, or `library/*` profile — already handled by
   *     #236 / #232).
   *
   * Pre-3.153.0 findings do not set this field. Consumers MUST treat it
   * as optional. Additive and non-breaking.
   */
  entryPath?: TaintHop[];
  /**
   * Tier of the entry point that anchors `entryPath[0]` (added 3.153.0).
   * Semantics mirror `entry-point-detection.EntryPointTier`. `'unknown'`
   * means the classifier could not decide — findings with this tier are
   * kept and never dropped by the require-entry-path gate.
   */
  entryPathTier?: 'tier1-entry-point' | 'tier2-reachable' | 'tier3-library-api' | 'unknown';
  /**
   * Additional rule identifiers that were coalesced into this finding at
   * the same `(file, line)` location (added 3.178.0, cognium-dev #143).
   *
   * Present only when the note-level coalescer folded two or more
   * `level === 'note'` findings sharing the same `(file, line)` into
   * a single record. The primary `rule_id` is kept as-is; the additional
   * co-located rule_ids appear here.
   *
   * Consumers that key on `rule_id` continue to work unchanged. Consumers
   * that want to surface every co-located rule (SARIF `properties`,
   * text-formatter badges, dashboards) should read both `rule_id` and
   * `labels` and union them.
   *
   * Empirical basis: the OWASP-Benchmark instrumentation capture on
   * cognium-dev#145 recorded 5,481 `(file, line)` locations (31.3% of
   * files) hit by ≥ 2 distinct advisory rules — most commonly
   * `missing-public-doc + naming-convention` and
   * `missing-csp-frame-ancestors + missing-x-frame-options`. Coalescing
   * cuts advisory-bucket cardinality by ~30% without losing any
   * rule-hit information. HIGH-severity findings are never coalesced
   * (measured 0 co-locations at HIGH in the same capture).
   */
  labels?: string[];
  /**
   * Where the untrusted value behind a security finding is read: the file
   * and line of the request or browser read (added 4.25.0). Set by pattern
   * passes that follow the value themselves (`prototype-pollution`,
   * `redos-regex-literal`); a taint flow carries its source in
   * `TaintFlowInfo.source_line`. Optional and additive.
   */
  source?: { file: string; line: number };
  /**
   * The places between `source` and the finding's own line that the value
   * passes through, in order: a binding, a lazy initialisation, a call, a
   * recursive write (added 4.25.0). A step on the source's or the finding's
   * own line is not repeated here.
   */
  steps?: FindingStep[];
}

/** One place an untrusted value passes through on its way to a finding (`SastFinding.steps`). */
export interface FindingStep {
  file: string;
  line: number;
  /** What happens there, in a few words. */
  note: string;
}

// =============================================================================
// 11b. Metrics Taxonomy (CK suite + Halstead + ISO 25010 aligned)
// =============================================================================

/**
 * Category of a software metric, aligned with ISO/IEC 25010:2023
 * quality sub-characteristics.
 *
 * | Category        | ISO 25010 sub-characteristic | Standard metric family |
 * |----------------|-------------------------------|------------------------|
 * | complexity      | Analysability, Testability    | McCabe v(G), Halstead  |
 * | size            | Analysability                 | LOC, NLOC, WMC         |
 * | coupling        | Modularity                    | CBO, RFC (CK suite)    |
 * | inheritance     | Reusability                   | DIT, NOC (CK suite)    |
 * | cohesion        | Modularity                    | LCOM (CK suite)        |
 * | documentation   | Analysability                 | doc_coverage ratio     |
 * | duplication     | Analysability, Modifiability  | duplicate_ratio        |
 */
export type MetricCategory =
  | 'complexity'
  | 'size'
  | 'coupling'
  | 'inheritance'
  | 'cohesion'
  | 'documentation'
  | 'duplication';

/**
 * A single metric observation.
 *
 * Standard `name` values (use these exact strings for interoperability):
 *
 * Complexity (McCabe / Halstead):
 *   "v(G)"                 McCabe Cyclomatic Complexity (IEEE Std 1008)
 *   "cognitive_complexity"  SonarSource Cognitive Complexity
 *   "halstead_volume"       Halstead Volume (V = N × log₂ n)
 *   "halstead_difficulty"   Halstead Difficulty (D)
 *   "halstead_effort"       Halstead Effort (E)
 *   "halstead_bugs"         Halstead Bug estimate (B = E^(2/3) / 3000)
 *
 * Size (Chidamber & Kemerer + standard):
 *   "LOC"      Lines of Code (total, including comments/blanks)
 *   "NLOC"     Non-comment Non-blank Lines of Code
 *   "WMC"      Weighted Methods per Class (sum of v(G) per method)
 *   "statements" Statement count
 *
 * Coupling (CK suite):
 *   "CBO"      Coupling Between Objects
 *   "RFC"      Response For a Class
 *
 * Inheritance (CK suite):
 *   "DIT"      Depth of Inheritance Tree
 *   "NOC"      Number of Children
 *
 * Cohesion (CK suite):
 *   "LCOM"     Lack of Cohesion in Methods
 *
 * Documentation:
 *   "doc_coverage"  Ratio 0–1 of public methods/types with doc comments
 *
 * Duplication:
 *   "duplicate_ratio"  Ratio 0–1 of duplicate lines in the file
 */
export interface MetricValue {
  /** Standard metric name (see JSDoc above for canonical values). */
  name: string;
  /** ISO 25010 category. */
  category: MetricCategory;
  /** Numeric value of the metric. */
  value: number;
  /**
   * Unit of measurement.
   * Common values: "lines", "count", "ratio" (0–1), "bits", "tokens"
   */
  unit?: string;
  /**
   * ISO 25010:2023 sub-characteristic path, e.g.
   * "Maintainability.Analysability" or "Reliability.Faultlessness".
   */
  iso_25010?: string;
  /** Optional human-readable description. */
  description?: string;
}

/**
 * Metrics for a single file, aggregated across all metric passes.
 * The `metrics` array may contain both method-level and file-level values —
 * method-level entries carry a `method` field in `evidence` if needed.
 */
export interface FileMetrics {
  file: string;
  metrics: MetricValue[];
}

// =============================================================================
// 11. Findings (PENDING — LLM-enriched findings, distinct from SastFinding)
// =============================================================================

export interface Finding {
  /**
   * Stable id: a digest of {@link Finding.key}, so it carries no line and no
   * per-file ordinal. Unchanged when lines move or another finding comes or
   * goes. Findings that share a key are told apart by sink line order; only
   * those can renumber each other. Before #1443 this was `vuln<N>`, a per-file
   * counter in emit order.
   */
  id: string;
  /**
   * `CWE|file|declaration|rule` — the identity `cognium-dev recheck` keys a
   * finding by. The declaration is the enclosing method's `ids@0.1` id when
   * the caller passed stable ids to `generateFindings`, else its
   * `qualified@0.1` id; the rule is the sink type. Optional for findings built
   * outside `generateFindings`.
   */
  key?: string;
  type: SinkType;
  cwe: string;
  severity: Severity;
  confidence: number;
  /**
   * Canonical "go-to-line" coordinate for this finding. For taint findings
   * mirrors `sink.line` (the primary actionable location); for single-point
   * findings mirrors the sole location. Added in 3.87.0 (#134) to give
   * downstream renderers a stable top-level line without an inconsistent
   * `source.line` / `sink.line` fallback chain.
   */
  line: number;
  source: {
    /**
     * Engine-internal taint-source classification (e.g. `'http_param'`,
     * `'interprocedural_param'`, `'env_input'`). Added in 3.87.0 (#134)
     * so triage scripts and downstream classifiers can filter by source
     * kind without re-deriving from debug logs. Optional for backwards
     * compatibility with consumers that construct `Finding` objects
     * outside `generateFindings`.
     */
    type?: SourceType;
    file: string;
    line: number;
    code: string;
  };
  sink: {
    /**
     * Engine-internal taint-sink classification (e.g. `'sql_injection'`,
     * `'command_injection'`). Mirrors the top-level `Finding.type` field
     * (kept for `source`/`sink` parity). Added in 3.87.0 (#134).
     */
    type?: SinkType;
    file: string;
    line: number;
    code: string;
  };
  path?: TaintHop[];
  exploitable: boolean;
  explanation: string;
  remediation: string;
  verification: {
    graph_path_exists: boolean;
    /**
     * Whether the taint layer independently proved a flow reaching this
     * finding's sink (cognium-dev#387). Added in 4.9.21; OPTIONAL, so a
     * consumer that ignores it sees no change.
     *
     * `generateFindings` rebuilds its own source/sink pairs and emits one
     * whenever a DFG path *or* the proximity fallback accepts it. The taint
     * layer's flow builders refuse most of those pairs, so the two surfaces
     * disagree badly — measured on OWASP Benchmark Java: 2800 `taint.flows`
     * rows against 8801 findings rows, with **6635 (75.4%) of findings having
     * no flow reaching the same sink**.
     *
     * That gap is the dominant driver of Java over-prediction (~353
     * security-typed findings per repo against ~8 genuinely vulnerable files
     * on the 500-repo vuln-localization benchmark), and it is invisible from
     * the finding alone — an unbacked pairing looks exactly like a proven one.
     *
     * Backing is judged at SINK level: true when some flow of the same
     * `sink_type` reaches the same line. Deliberately not an exact
     * source-line match, because a finding whose source line was
     * re-attributed (see #361/#372) is still the same proven detection.
     *
     * `undefined` means the question was not asked — the caller passed no
     * `flows` argument to `generateFindings`. Treat that as "unknown", never
     * as false. An EMPTY `flows` array is an answer, not an omission: the
     * taint layer proved nothing in the file, so every finding reads `false`.
     */
    flow_backed?: boolean;
    /**
     * How this finding's source/sink pair was connected (cognium-dev#1660).
     * Additive and optional so existing consumers keep working.
     *
     * - `'flow'`: a `taint.flows` entry joins this source line to this sink.
     * - `'dfg_chain'`: a def-use chain from the source's own binding reaches
     *   the sink argument, inside one function or through a field.
     * - `'proximity'`: the pair was accepted by line proximity or a zero-hop
     *   name match, with no data path behind it.
     *
     * `graph_path_exists` is true only for `'flow'` and `'dfg_chain'`.
     */
    path_kind?: 'flow' | 'dfg_chain' | 'proximity';
    llm_verified: boolean;
    llm_confidence: number;
    /**
     * Provenance of the source/sink pair that produced this finding.
     * `'static'` (or absent) = both inputs came from circle-ir's
     * pattern-matching. `'llm'` = both inputs came from an LLM-enhanced
     * consumer. `'mixed'` = one of each (e.g. LLM-discovered source flowing
     * to a statically-detected sink). Lets downstream reporters filter or
     * weight LLM-influenced findings without re-deriving provenance.
     */
    discoveryMethod?: 'static' | 'llm' | 'mixed';
  };
  evidence?: Record<string, unknown>;
}

export interface TaintHop {
  file: string;
  method: string;
  line: number;
  code: string;
  /** The names the hop binds, when it is an assignment that carries the value; else ''. */
  variable: string;
  /** What happens at the hop, in a few words, when the hop says (`` `data` holds the tainted value ``). */
  note?: string;
  /**
   * The method called at this hop that hands the value to the next one (when
   * known): the call's name and its start column. Two calls on one line
   * (`helper(v); metrics.Count(v)`) are then told apart.
   */
  callee?: string;
  column?: number;
}

// =============================================================================
// 12. Project-Level Analysis
// =============================================================================

/**
 * Rollup of resolved `ProjectProfile` values across every file in a
 * project scan. Populated on `ProjectMeta.projectProfileSummary` when
 * the caller supplies `analyzeOptions.projectProfile`; absent otherwise.
 *
 * Each bucket counts the number of files whose resolved profile
 * matched that shape / env. `unknown` collects files that either had
 * no per-file map entry or resolved to the literal `'unknown'` value.
 *
 * Consumers use this to verify what fraction of a repo was classified
 * as `library/*` before treating downstream findings as caller-driven
 * FPs — see cognium-ai#189 §2 for the Tier 2 use case.
 *
 * Added in 3.150.1 (#235).
 */
export interface ProjectProfileSummary {
  byShape: Record<ProjectShape | 'unknown', number>;
  byEnv: Record<ProjectEnv | 'unknown', number>;
  totalFiles: number;
}

export interface ProjectMeta {
  name: string;
  root: string;
  language: SupportedLanguage;
  framework?: string;
  framework_version?: string;
  build_tool?: "maven" | "gradle" | "ant" | "unknown";
  total_files: number;
  total_loc: number;
  analyzed_at: string;  // ISO timestamp

  /**
   * Per-scan rollup of resolved `ProjectProfile` values. Populated by
   * `analyzeProject()` when `analyzeOptions.projectProfile` is supplied.
   * Absent when the caller does not supply a profile.
   *
   * Added in 3.150.1 (#235).
   */
  projectProfileSummary?: ProjectProfileSummary;
}

export interface CrossFileCall {
  id: string;
  from: {
    file: string;
    method: string;
    line: number;
  };
  to: {
    file: string;
    method: string;
    line: number;
  };
  args_mapping: ArgMapping[];
  resolved: boolean;
}

export interface ArgMapping {
  caller_arg: number;
  callee_param: number;
  taint_propagates: boolean;
}

export interface TypeHierarchy {
  classes: Record<string, ClassHierarchyInfo>;
  interfaces: Record<string, InterfaceHierarchyInfo>;
}

export interface ClassHierarchyInfo {
  file: string;
  extends: string | null;
  implements: string[];
  subclasses: string[];  // Classes that extend this class
}

export interface InterfaceHierarchyInfo {
  file: string;
  extends: string[];  // Interfaces this interface extends
  implementations: string[];  // Classes that implement this interface
}

export interface TaintPath {
  id: string;
  source: {
    file: string;
    line: number;
    type: SourceType;
    code: string;
  };
  sink: {
    file: string;
    line: number;
    type: SinkType;
    cwe: string;
    code: string;
  };
  hops: TaintHop[];
  sanitizers_in_path: string[];
  path_exists: boolean;
  confidence: number;
  /**
   * Optional metadata tags, as on `TaintFlowInfo.tags`. For example
   * `'tool-arguments:local-input'`: the source is the tool's own arguments.
   */
  tags?: string[];
}

export interface ProjectAnalysis {
  meta: ProjectMeta;
  files: FileAnalysis[];
  type_hierarchy: TypeHierarchy;
  cross_file_calls: CrossFileCall[];
  /**
   * Source-to-sink paths the project phase resolved, in one file or across
   * files. The `require-entry-path` gate applies as it does to per-file flows:
   * a path to a high/critical sink that no classified entry point reaches is
   * left out (cognium-dev#1752). `disabledPasses: ['require-entry-path']`
   * keeps it.
   */
  taint_paths: TaintPath[];
  findings: Finding[];
  /**
   * Set to `true` when the cross-file phase exceeded a budget the caller set
   * (`AnalyzerOptions.crossFileBudgetMs`, `crossFileWorkBudget`). When `true`, `taint_paths`
   * may be incomplete — remaining inter-procedural / field-binding / aliasing
   * sub-phases were skipped. Downstream consumers should not treat
   * `taint_paths` as authoritative when this flag is set.
   *
   * Added in circle-ir 3.89.0 (mitigates #141 langchain4j hang).
   */
  cross_file_budget_exceeded?: boolean;
  /**
   * `true` when the PER-FILE phase of `analyzeProject` exceeded its wall-time
   * budget (see `AnalyzerOptions.perFileBudgetMs`). When `true`, files were
   * skipped: `files` covers only what was analysed, and every downstream
   * result — findings, `taint_paths`, `cross_file_calls` — is over that subset
   * only. A consumer must not report this as a clean scan.
   *
   * Distinct from `cross_file_budget_exceeded`, which means all files were
   * analysed but the cross-file walks were cut short.
   *
   * Added in circle-ir 4.9.15 (cognium-dev#366).
   */
  per_file_budget_exceeded?: boolean;
  /**
   * Files skipped because their own analysis passed
   * `AnalyzerOptions.fileTimeoutMs` (cognium-dev#1007). Present only when the
   * option is set and at least one file timed out. These files are absent from
   * `files`; a consumer must report them, not treat them as clean.
   */
  timed_out_files?: Array<{ file: string; elapsed_ms: number; phase: string }>;
  /**
   * Files skipped because `analyze()` (or `analyzeFile`) threw an error other
   * than {@link AnalysisTimeoutError} (cognium-dev#1351). Present only when at
   * least one file failed. These files are absent from `files`; a consumer must
   * report them, not treat them as clean.
   */
  failed_files?: Array<{ file: string; message: string }>;
  /**
   * Files skipped because their analysis passed
   * `AnalyzerOptions.fileWorkBudget` (cognium-dev#1328): the work charged, the
   * budget, and the phase or pass whose charge passed it. Present only when
   * the option is set and at least one file passed it. The same files are
   * listed on every run with the same input and options. These files are
   * absent from `files`; a consumer must report them, not treat them as clean.
   */
  work_budget_files?: Array<{ file: string; work: number; budget: number; phase: string }>;
  /**
   * Files the HTTP-route phase (`cross-service-taint`) did not read because
   * they pass its size budget (a file over 512 KiB, or past 24 MiB of source
   * read in all), with the reason. Their per-file results are unchanged;
   * only taint across a route into or out of them was not looked for.
   * Present only when at least one file was skipped.
   */
  cross_service_skipped?: Array<{ file: string; reason: string }>;
  /**
   * `true` when the PER-FILE phase of `analyzeProject` stopped at a size
   * ceiling (see `AnalyzerOptions.maxProjectSourceChars` /
   * `maxProjectFiles`). As with `per_file_budget_exceeded`, files were
   * skipped: `files` covers only what was analysed, and every downstream
   * result is over that subset only. A consumer must not report this as a
   * clean scan.
   *
   * Distinct from `per_file_budget_exceeded`, which is a wall-clock bound.
   * This one is about heap: `analyzeProject` retains every file's full IR for
   * the whole run, and past a certain project size V8 aborts the process
   * outright (cognium-dev#424, NIST Juliet Java). The ceiling turns that
   * abort into a partial result the caller can act on.
   *
   * Added in circle-ir 4.9.27 (cognium-dev#424).
   */
  project_size_budget_exceeded?: boolean;
  /**
   * How many high/critical security findings and taint flows the
   * `require-entry-path` gate removed because no classified entry point
   * reaches them. A removed `taint_paths` entry is counted only when no
   * removed flow has the same sink file, line and type, so one defect is not
   * counted twice. Present only when at least one was removed. Disabling the
   * gate (`disabledPasses: ['require-entry-path']`) keeps them.
   */
  entry_path_dropped?: number;
  /**
   * Findings in resource files from `AnalyzerOptions.resources` that are not
   * source files, so have no entry in `files`: hardcoded credentials in
   * `*.plist` property lists (cognium-dev#1311). Present only when at least one
   * was found; `disabledPasses: ['scan-secrets']` turns it off.
   */
  resource_findings?: SastFinding[];
}

export interface FileAnalysis {
  file: string;
  analysis: CircleIR;
}

// =============================================================================
// Top-Level Circle-IR Structure (Single File)
// =============================================================================

export interface CircleIR {
  meta: Meta;
  types: TypeInfo[];
  /**
   * Go only: the methods of this file that are in none of its `types`, as one
   * incomplete type per receiver. Their type is declared in another file of the
   * package, or is neither a struct nor an interface (cognium-dev#2097). Kept
   * apart because the entry says nothing of the type itself: no fields, and
   * the lines are those of its methods.
   */
  partial_types?: TypeInfo[];
  calls: CallInfo[];
  cfg: CFG;
  dfg: DFG;
  taint: Taint;
  imports: ImportInfo[];
  exports: ExportInfo[];
  unresolved: UnresolvedItem[];
  enriched: Enriched;
  /** SAST findings produced by analysis passes (no LLM enrichment required). */
  findings?: SastFinding[];
  /** Software metrics computed by metric passes (CK suite, Halstead, etc.). */
  metrics?: FileMetrics;
  /**
   * Runtime registration patterns (HTTP routes, middlewares, event listeners)
   * that establish call-graph edges not visible in the static AST.
   *
   * Phase 1 (issue #15): JS/TS Express-family route registration.
   * Phase 2: Python decorators (Flask/FastAPI routes, pytest fixtures, …).
   * Phase 3: Rust trait dispatch (`impl Trait for Type`, `inventory::submit!`,
   *          `#[linkme::distributed_slice]`).
   * Consumers (e.g. cognium-ai dead-code) treat `handler` targets as virtual
   * entry roots when computing reachability.
   */
  runtime_registrations?: RuntimeRegistration[];
  /**
   * Structured report of tree-sitter parse health for this file (issue #27).
   * Populated on every `analyze()` call. When `success: false`, downstream
   * IR fields (`types`, `calls`, `cfg`, `dfg`) were derived from a partial
   * parse and may be incomplete — extractors run on whatever ERROR / MISSING
   * nodes tree-sitter recovered, so taint sources/sinks can be silently
   * dropped. Consumers (CLI, circle-ir-ai) should surface this to the user
   * instead of treating an empty `findings` array as a clean bill of health.
   */
  parse_status?: ParseStatus;
}

/**
 * Tree-sitter parse health for a single analyzed file. See `CircleIR.parse_status`.
 *
 * `tree.rootNode.hasError` returns true when tree-sitter encountered any
 * grammar mismatch and inserted ERROR or MISSING nodes during error
 * recovery. The parse still produces a Tree (extractors run), but the
 * sub-tree under every ERROR node is opaque to the extractors.
 */
export interface ParseStatus {
  /**
   * `complete`: parsed without ERROR or MISSING nodes. `partial`: parsed with
   * recovered errors, so IR may be incomplete. `unsupported`: not parsed at
   * all because no grammar is available for the language (#1307); every IR
   * field is empty and `reason` says why. Set on every `analyze()` result;
   * optional only so hand-built statuses stay valid.
   */
  state?: 'complete' | 'partial' | 'unsupported';
  /** Why the file was not fully parsed. Set when `state` is `unsupported`. */
  reason?: string;
  /**
   * `true` when tree-sitter parsed the file without any ERROR or MISSING
   * nodes. Equivalent to `!tree.rootNode.hasError`.
   */
  success: boolean;
  /**
   * Mirror of `tree.rootNode.hasError`. `true` indicates the parse is
   * partial — at least one ERROR or MISSING node exists somewhere in the
   * tree and IR derived from it may be incomplete.
   */
  has_errors: boolean;
  /**
   * Total count of ERROR and MISSING nodes the recovery walk found. `0`
   * when `success: true`. Useful for ranking which files in a project
   * scan have the worst parse health.
   */
  error_count: number;
  /**
   * 1-based line / 0-based column of each ERROR or MISSING node, in
   * source order, capped at the first 50 to bound memory. Lets consumers
   * highlight specific lines without re-walking the tree.
   */
  error_locations: ParseErrorLocation[];
}

/**
 * Where one ERROR or MISSING node sits. `end_line` / `end_column` give the
 * node's span (cognium-dev#1307); a MISSING node has an empty span.
 */
export interface ParseErrorLocation {
  /** 1-based start line. */
  line: number;
  /** 0-based start column. */
  column: number;
  /** 1-based end line. */
  end_line?: number;
  /** 0-based end column (exclusive). */
  end_column?: number;
}

/**
 * A runtime registration recording that a handler is wired into a framework
 * dispatch table at module-load time. See issue #15.
 */
export interface RuntimeRegistration {
  kind: 'http_route' | 'middleware' | 'event_listener' | 'decorator' | 'trait_impl';
  framework?:
    | 'express' | 'fastify' | 'koa' | 'nestjs'
    | 'flask' | 'fastapi' | 'django' | 'click' | 'pytest' | 'celery' | 'numba'
    | 'actix' | 'axum' | 'rocket' | 'tokio' | 'serde' | 'inventory' | 'linkme'
    | 'servlet'
    | 'stdlib' | 'unknown';
  /**
   * The registration call site itself.
   *  - JS Phase 1: `app.get(...)`, `router.use(...)`, `server.on(...)` — receiver
   *    is the runtime object, method is the verb.
   *  - Python Phase 2: a `@receiver.method` decorator — receiver is everything
   *    before the last dotted segment (empty string for bare `@name`),
   *    method is the last segment.
   *  - Rust Phase 3: an `impl Trait for Type` block — receiver is the Self type
   *    (e.g. `'PingHandler'`), method is the trait method name (e.g. `'handle'`).
   *    For `inventory::submit!` / `#[linkme::distributed_slice]`, receiver is
   *    the collector module (`'inventory'` / `'linkme'`) and method is the
   *    registration verb (`'submit'` / `'distributed_slice'`).
   *  - Java `@WebServlet`: receiver is the servlet class, method is the HTTP
   *    verb (`'get'`, `'post'`, …), and `path` is one URL pattern.
   */
  registrar: {
    method: string;     // 'get' | 'post' | 'use' | 'on' | 'route' | 'fixture' | 'handle' | 'submit' | ...
    receiver: string;   // 'app' | 'router' | 'pytest' | 'PingHandler' | 'inventory' | '' (bare)
    line: number;
    column: number;
  };
  /**
   * Literal route path, event name, or — for `trait_impl` — the trait path
   * (e.g. `'Handler'`, `'std::fmt::Display'`).
   */
  path?: string;
  /** Resolved handler. `name === null` for inline arrow / function expression. */
  handler: {
    name: string | null;
    line: number;
    column: number;
  };
}

// =============================================================================
// API Response Format (for CF Workers)
// =============================================================================

export interface AnalysisResponse {
  success: boolean;
  analysis: {
    sources: TaintSource[];
    sinks: TaintSink[];
    vulnerabilities: Vulnerability[];
  };
  meta: {
    parseTimeMs: number;
    analysisTimeMs: number;
    totalTimeMs: number;
  };
}

export interface Vulnerability {
  type: SinkType;
  cwe: string;
  severity: Severity;
  source: { line: number; type: SourceType };
  sink: { line: number; type: SinkType };
  confidence: number;
  path?: string[];
}
