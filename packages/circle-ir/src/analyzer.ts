/**
 * Circle-IR Analyzer
 *
 * Main entry point for analyzing source code and producing Circle-IR output.
 * This is the core static analyzer. LLM-based verification and discovery are out of scope for this library.
 *
 * The analysis pipeline runs forty sequential passes over a shared CodeGraph:
 *   1. TaintMatcherPass        — config-based source/sink extraction
 *   2. ConstantPropagationPass — dead-code detection, symbol table, field taint
 *   3. LanguageSourcesPass     — language-specific sources/sinks (JS, Python, getters)
 *   4. SinkFilterPass          — four-stage false-positive elimination
 *   5. TaintPropagationPass    — DFG-based flow verification
 *   6. InterproceduralPass     — cross-method taint propagation
 *   7. DeadCodePass            — CFG blocks unreachable from entry (CWE-561)
 *   8. MissingAwaitPass        — unawaited async calls in JS/TS (CWE-252)
 *   9. NPlusOnePass            — DB/HTTP calls inside loop bodies (CWE-1049)
 *  10. MissingPublicDocPass    — public methods/types without doc comments
 *  11. TodoInProdPass          — TODO/FIXME/HACK markers in production code
 *  12. StringConcatLoopPass    — string += inside loops, O(n²) allocations (CWE-1046)
 *  13. SyncIoAsyncPass         — blocking *Sync calls inside async functions (CWE-1050)
 *  14. UncheckedReturnPass     — ignored boolean return from File.delete etc. (CWE-252)
 *  15. NullDerefPass           — null-assigned var dereferenced without guard (CWE-476)
 *  16. ResourceLeakPass        — stream/connection opened but never closed (CWE-772)
 *  17. VariableShadowingPass   — inner scope re-declares outer name (CWE-1109)
 *  18. LeakedGlobalPass        — assignment without declaration in JS/TS (CWE-1109)
 *  19. UnusedVariablePass      — local variable declared but value never read (CWE-561)
 *  20. DependencyFanOutPass    — module imports 20+ other modules (architecture smell)
 *  21. StaleDocRefPass         — doc comment references unknown symbol (CWE: none)
 *  22. InfiniteLoopPass        — loops that nothing ends (CWE-835)
 *  23. DeepInheritancePass     — class inheritance depth > 5 (CWE-1086)
 *  24. RedundantLoopPass       — loop-invariant .length/.size()/Math.* (CWE-1050)
 *  25. UnboundedCollectionPass — collection grows in loop with no size limit (CWE-770)
 *  26. SerialAwaitPass         — sequential awaits with no data dependency (performance)
 *  27. ReactInlineJsxPass      — inline objects/functions in JSX props (performance)
 *  28. SwallowedExceptionPass  — catch blocks with no throw/log/return (CWE-390)
 *  29. BroadCatchPass          — catch(Exception) / bare except (CWE-396)
 *  30. UnhandledExceptionPass  — throw/raise outside any try/catch (CWE-390)
 *  31. DoubleClosePass         — resource closed twice in same method (CWE-675)
 *  32. UseAfterClosePass       — method call on resource after close() (CWE-672)
 *  33. CleanupVerifyPass       — close() does not post-dominate acquisition (CWE-772)
 *  34. MissingOverridePass     — overriding method lacks @Override (Java)
 *  35. UnusedInterfaceMethodPass — interface method never called in file
 *  36. BlockingMainThreadPass  — blocking crypto/*Sync calls in request handlers (CWE-1050)
 *  37. ExcessiveAllocationPass — collection/object allocation inside loop bodies (CWE-770)
 *  38. MissingStreamPass       — whole-file read without streaming (performance)
 *  39. GodClassPass            — class with high WMC/LCOM2/CBO metrics (CWE-1060)
 *  40. NamingConventionPass    — class/method names violate language conventions
 *  41. ScanSecretsPass         — hardcoded credentials: provider regexes + Shannon entropy (CWE-798)
 *  42. Spring4ShellPass        — Spring MVC implicit form-data binding RCE (CVE-2022-22965, CWE-94)
 *  43. MissingSanitizerGatePass — HTML output reached without sanitizer call on dominating path (CWE-79, speculative)
 *
 * Removed from default pipeline (raw IR signals still available for circle-ir-ai):
 *  – MissingGuardDomPass  — false positives in framework-auth codebases (see pass file)
 *  – FeatureEnvyPass      — fires on legitimate delegation patterns (see pass file)
 */

import type { CircleIR, TypeInfo, AnalysisResponse, Vulnerability, Enriched, ProjectAnalysis, ProjectMeta, ProjectProfile, ProjectProfileSummary, ProjectShape, ProjectEnv, SastFinding, TaintFlowInfo, TaintPath, Taint, TaintSink, TaintSource } from './types/index.js';
import type { TaintConfig } from './types/config.js';
import {
  initParser,
  parse,
  disposeTree,
  type Tree,
  extractParseStatus,
  hasGrammar,
  extractMeta,
  extractTypes,
  extractCalls,
  extractImports,
  extractExports,
  buildCFG,
  buildDFG,
  extractRuntimeRegistrations,
  collectAllNodes,
  type SupportedLanguage,
  type Node,
  type NodeCache,
} from './core/index.js';
import { extractGoPartialTypes } from './core/extractors/types.js';
import { collectCFunctions } from './core/extractors/c-functions.js';
import { enrichTsDeclarations, extractTsExports } from './core/extractors/ts-declaration-detail.js';
import {
  analyzeTaint,
  getDefaultConfig,
  detectUnresolved,
  analyzeConstantPropagation,
  isFalsePositive,
} from './analysis/index.js';
import { emitFindingsInstrumentation } from './analysis/findings-instrumentation.js';
import {
  applyPerFileFindingCap,
  DEFAULT_PER_FILE_FINDING_CAP,
} from './analysis/per-file-finding-cap.js';
import { applyConfidenceFilter } from './analysis/confidence-filter.js';
import { applyLibraryApiSurfaceDowngrade } from './analysis/library-api-surface-downgrade.js';
import { coalesceNoteLevelFindings } from './analysis/note-coalescer.js';
import { storedMarkupFindings } from './analysis/python-stored-markup.js';
import { rawTemplateFlows, rawTemplateProbe, rawTemplates } from './analysis/python-raw-templates.js';
import { applyRequireEntryPath } from './analysis/require-entry-path.js';
import { applyConstantCallerGate, applySingleFileJavaMapConstantCallerGate } from './analysis/constant-caller-gate.js';
import { promoteCrossFilePathsToSinkFlows } from './analysis/promote-cross-file-flows.js';
import { addFlowCarrierSteps } from './analysis/carrier-steps.js';
import { tagBashOperatorSinks } from './analysis/bash-operator-value.js';
import { markCrossFileToolArgumentPaths, markToolArgumentFlows } from './analysis/tool-arguments.js';
import { dropNoSqlSinks, familiesOnSqlOnly } from './analysis/sql-only-project.js';
import { dropTestToProductionTaintPaths } from './analysis/test-to-production-taint-gate.js';
import { dropEscapesToProjectCallees } from './analysis/project-callee-escape-gate.js';
import { dropEscapesExplainedByTaintPaths } from './analysis/explained-escape-gate.js';
import { reportTemplateInjection, ruleSinkType } from './analysis/template-injection.js';
import { capSeverityForSource } from './analysis/rules.js';
import { applyProjectProfileTransform, type ProfileResolver } from './analysis/project-profile-transform.js';
import { registerBuiltinPlugins } from './languages/index.js';
import { logger } from './utils/logger.js';
import { CodeGraph, AnalysisPipeline, ProjectGraph } from './graph/index.js';
import { CrossFilePass } from './analysis/passes/cross-file-pass.js';

// HTML preprocessor
import { extractHtmlContent, extractScriptSrcs } from './analysis/html/html-extractor.js';
import { runHtmlAttributeSecurityChecks } from './analysis/html/html-attribute-security-pass.js';
import {
  collectVueHtmlBindings,
  buildVueTemplateProbes,
  mapVueProbeFlows,
  vueTemplateText,
} from './analysis/html/vue-template-xss-pass.js';
import { mergeHtmlResults } from './analysis/html/html-merge.js';
import { gateJsxUrlAttributeFlows, reactBlocksJavascriptUrls } from './analysis/jsx-url-attribute-gate.js';
import { gateVueRoutePathFlows } from './analysis/vue-route-sources.js';
import { lazyJsBindings } from './analysis/js-bindings.js';
import { jsOtherVariable } from './analysis/js-other-variable.js';
import { jsParamReach } from './analysis/js-param-reach.js';
import { goParameterReach } from './analysis/go-parameter-reach.js';
import { rustFlows } from './analysis/rust-held-values.js';
import { jsCheckedValues, jsCommandTakesAsProgram } from './analysis/js-checked-value.js';
import { boundQueryText, onlyBindsParameters } from './analysis/bound-query.js';
import { rawQueryText } from './analysis/raw-query-text.js';
import { jsFixedArguments, type JsFixedArgument } from './analysis/js-fixed-text.js';
import { jsLibraryCalls, jsShippedFileReads } from './analysis/js-library-calls.js';
import { jsInMemoryMapWrites } from './analysis/js-in-memory-map.js';
import { jsLookalikeCalls } from './analysis/js-lookalike-calls.js';
import { findJsResponseDataFlows, jsResponseDataSinkLines } from './analysis/js-response-data-flows.js';
import { dropJsShadowedNameFlows } from './analysis/js-shadowed-name-flows.js';
import { findFlaskAuthzFlows, pythonProjectOwnedModels } from './analysis/python-flask-authz.js';
import {
  dropFieldPickedMassAssignmentFlows, findJsMassAssignment, jsOrmEvidence, jsWholeBodyArgument, JS_MASS_ASSIGNMENT_SINK,
  type JsOrmEvidence,
} from './analysis/js-mass-assignment.js';
import {
  gateJsStoredContentFlows, gateJsStoredContentPaths, isJsStoredContentSource, jsParameterisedReadDefIds, jsStoredContentIndex,
  remoteResponseCallLines,
} from './analysis/js-stored-content.js';
import { addUntypedQueryFlows, findJsUntypedQueryFlows } from './analysis/js-untyped-query.js';
import { castReachIn } from './analysis/js-untyped-query-reach.js';
import { projectExpressHandlers } from './analysis/js-express-handlers.js';
import type { ScriptBlockResult } from './analysis/html/html-merge.js';

// Pass classes
import { jsLineValues } from './analysis/js-line-values.js';
import { jsSanitizerWrappers } from './analysis/js-sanitizer-wrapper.js';
import { TaintMatcherPass } from './analysis/passes/taint-matcher-pass.js';
import { ConstantPropagationPass } from './analysis/passes/constant-propagation-pass.js';
import { LanguageSourcesPass } from './analysis/passes/language-sources-pass.js';
import { SourceSemanticsPass } from './analysis/passes/source-semantics-pass.js';
import { LibraryProfileSourceGatePass } from './analysis/passes/library-profile-source-gate-pass.js';
import { MyBatisAnnotationSqlSinkPass } from './analysis/passes/mybatis-annotation-sql-sink-pass.js';
import {
  isImplicitlyAnchoredAllowlistRegex,
  SinkFilterPass,
  javaProjectOpensResponseStream,
  filterCleanVariableSinks,
  filterSanitizedSinks,
  filterJavaArgvWrapperFlowsWithoutShellCaller,
  synthesizeCrossFileArgvWrapperFlows,
} from './analysis/passes/sink-filter-pass.js';
import { SinkSemanticsPass } from './analysis/passes/sink-semantics-pass.js';
import { DeserializationSafetyGatePass } from './analysis/passes/deserialization-safety-gate-pass.js';
import { PromptInjectionSafetyGatePass } from './analysis/passes/prompt-injection-safety-gate-pass.js';
import { SpeculativePromptParamSourcePass, detectPromptConstructionFlows } from './analysis/passes/speculative-prompt-param-source-pass.js';
import { ParamSourceFlowGatePass } from './analysis/passes/param-source-flow-gate-pass.js';
import { ValueShapeFlowGatePass } from './analysis/passes/value-shape-flow-gate-pass.js';
import { CliMainReflectionSuppressPass } from './analysis/passes/cli-main-reflection-suppress-pass.js';
import { LibraryProfileSinkGatePass, LibraryProfileCwe22PathGatePass } from './analysis/passes/library-profile-sink-gate-pass.js';
import { LibraryProfileXssGatePass } from './analysis/passes/library-profile-xss-gate-pass.js';
import { TaintPropagationPass } from './analysis/passes/taint-propagation-pass.js';
import { InterproceduralPass } from './analysis/passes/interprocedural-pass.js';
import { DeadCodePass } from './analysis/passes/dead-code-pass.js';
import { MissingAwaitPass } from './analysis/passes/missing-await-pass.js';
import { NPlusOnePass } from './analysis/passes/n-plus-one-pass.js';
import { MissingPublicDocPass } from './analysis/passes/missing-public-doc-pass.js';
import { TodoInProdPass } from './analysis/passes/todo-in-prod-pass.js';
import { StringConcatLoopPass } from './analysis/passes/string-concat-loop-pass.js';
import { SyncIoAsyncPass } from './analysis/passes/sync-io-async-pass.js';
import { UncheckedReturnPass } from './analysis/passes/unchecked-return-pass.js';
import { NullDerefPass } from './analysis/passes/null-deref-pass.js';
import { ResourceLeakPass } from './analysis/passes/resource-leak-pass.js';
import { VariableShadowingPass } from './analysis/passes/variable-shadowing-pass.js';
import { LeakedGlobalPass } from './analysis/passes/leaked-global-pass.js';
import { UnusedVariablePass } from './analysis/passes/unused-variable-pass.js';
import { DependencyFanOutPass, type DependencyFanOutOptions } from './analysis/passes/dependency-fan-out-pass.js';
import { StaleDocRefPass } from './analysis/passes/stale-doc-ref-pass.js';
import { InfiniteLoopPass } from './analysis/passes/infinite-loop-pass.js';
import { DeepInheritancePass } from './analysis/passes/deep-inheritance-pass.js';
import { RedundantLoopPass } from './analysis/passes/redundant-loop-pass.js';
import { UnboundedCollectionPass, type UnboundedCollectionOptions } from './analysis/passes/unbounded-collection-pass.js';
import { SerialAwaitPass } from './analysis/passes/serial-await-pass.js';
import { ReactInlineJsxPass } from './analysis/passes/react-inline-jsx-pass.js';
import { SwallowedExceptionPass } from './analysis/passes/swallowed-exception-pass.js';
import { BroadCatchPass } from './analysis/passes/broad-catch-pass.js';
import { UnhandledExceptionPass } from './analysis/passes/unhandled-exception-pass.js';
import { DoubleClosePass } from './analysis/passes/double-close-pass.js';
import { UseAfterClosePass } from './analysis/passes/use-after-close-pass.js';
import { CleanupVerifyPass } from './analysis/passes/cleanup-verify-pass.js';
import { MissingOverridePass } from './analysis/passes/missing-override-pass.js';
import { UnusedInterfaceMethodPass } from './analysis/passes/unused-interface-method-pass.js';
import { BlockingMainThreadPass } from './analysis/passes/blocking-main-thread-pass.js';
import { ExcessiveAllocationPass } from './analysis/passes/excessive-allocation-pass.js';
import { MissingStreamPass } from './analysis/passes/missing-stream-pass.js';
import { GodClassPass } from './analysis/passes/god-class-pass.js';
import { NamingConventionPass, type NamingConventionOptions } from './analysis/passes/naming-convention-pass.js';
import { SecurityHeadersPass, type SecurityHeadersOptions, checkInheritedCorsHeaders } from './analysis/passes/security-headers-pass.js';
import { ScanSecretsPass } from './analysis/passes/scan-secrets-pass.js';
import { PythonReceiverTaintFormatPass } from './analysis/passes/python-receiver-taint-format-pass.js';
import { Spring4ShellPass } from './analysis/passes/spring4shell-pass.js';
import { scanProjectResources, scanProjectLoginRateLimit } from './analysis/project-resources.js';
import { scanProjectRecordOwner, RECORD_OWNER_PASS } from './analysis/project-record-owner.js';
import { addPastedMapperCalls, dropBoundMapperCalls } from './analysis/mybatis-binding.js';
import { dropPathsCheckedByProjectHelpers } from './analysis/java-path-check.js';
import { gateProjectFramingFindings, gateSpring4ShellByVersion, springVersionVerdict } from './analysis/project-noise-gates.js';
import { InsecureCookiePass } from './analysis/passes/insecure-cookie-pass.js';
import { WeakHashPass } from './analysis/passes/weak-hash-pass.js';
import { WeakCryptoPass } from './analysis/passes/weak-crypto-pass.js';
import { WeakRandomPass } from './analysis/passes/weak-random-pass.js';
import { PredictableSecretPass } from './analysis/passes/predictable-secret-pass.js';
import { HardcodedCredentialValuePass } from './analysis/passes/hardcoded-credential-value-pass.js';
import { TemplateEscapingOffPass, escapingOffFinding, templateBlocksEscapingOff } from './analysis/passes/template-escaping-off-pass.js';
import { DomUnescapedHtmlPass, dropFindingsWithFlow } from './analysis/passes/dom-unescaped-html-pass.js';
import { WeakPasswordHashPass } from './analysis/passes/weak-password-hash-pass.js';
import { WeakPasswordEncodingPass } from './analysis/passes/weak-password-encoding-pass.js';
import { InfoDisclosureStacktracePass } from './analysis/passes/info-disclosure-stacktrace-pass.js';
import { UnrestrictedFileUploadPass } from './analysis/passes/unrestricted-file-upload-pass.js';
import { UncontrolledResourceConsumptionPass } from './analysis/passes/uncontrolled-resource-consumption-pass.js';
import { IntegerOverflowPass } from './analysis/passes/integer-overflow-pass.js';
import { MissingSanitizerGatePass } from './analysis/passes/missing-sanitizer-gate-pass.js';
import { InsecureDeserializationConfigPass } from './analysis/passes/insecure-deserialization-config-pass.js';
import { UnsafeFormatterDeserializePass } from './analysis/passes/unsafe-formatter-deserialize-pass.js';
import { PlaintextPasswordStoragePass } from './analysis/passes/plaintext-password-storage-pass.js';
import { CleartextCredentialTransportPass } from './analysis/passes/cleartext-credential-transport-pass.js';
import { TlsVerifyDisabledPass } from './analysis/passes/tls-verify-disabled-pass.js';
import { ModuleSideEffectPass } from './analysis/passes/module-side-effect-pass.js';
import { CacheNoVaryPass } from './analysis/passes/cache-no-vary-pass.js';
import { JwtVerifyDisabledPass } from './analysis/passes/jwt-verify-disabled-pass.js';
import { JwtMissingExpiryPass } from './analysis/passes/jwt-missing-expiry-pass.js';
import { PlaintextPasswordEncoderPass } from './analysis/passes/plaintext-password-encoder-pass.js';
import { SensitiveDataInLogPass } from './analysis/passes/sensitive-data-in-log-pass.js';
import { RedosRegexLiteralPass } from './analysis/passes/redos-regex-literal-pass.js';
import { HardcodedSecretArgumentPass } from './analysis/passes/hardcoded-secret-argument-pass.js';
import { MissingAuthMiddlewarePass } from './analysis/passes/missing-auth-middleware-pass.js';
import { CsharpActionWithoutAuthPass } from './analysis/passes/csharp-action-without-auth-pass.js';
import { GoRouteWithoutAuthPass } from './analysis/passes/go-route-without-auth-pass.js';
import { ExpressRouteWithoutAuthPass } from './analysis/passes/express-route-without-auth-pass.js';
import { CsharpUnrestrictedFileUploadPass } from './analysis/passes/csharp-unrestricted-file-upload-pass.js';
import { ExpressCorsAllowListPass } from './analysis/passes/express-cors-allow-list-pass.js';
import { FastapiRouteWithoutAuthPass } from './analysis/passes/fastapi-route-without-auth-pass.js';
import { FlaskRouteWithoutAuthPass } from './analysis/passes/flask-route-without-auth-pass.js';
import { DjangoViewWithoutAuthPass } from './analysis/passes/django-view-without-auth-pass.js';
import { SpringHandlerWithoutAuthPass } from './analysis/passes/spring-handler-without-auth-pass.js';
import { NextjsRouteWithoutAuthPass } from './analysis/passes/nextjs-route-without-auth-pass.js';
import { FastapiCorsAllowListPass } from './analysis/passes/fastapi-cors-allow-list-pass.js';
import { SpringCrossOriginAllowListPass } from './analysis/passes/spring-cross-origin-allow-list-pass.js';
import { DjangoCorsAllowAllPass } from './analysis/passes/django-cors-allow-all-pass.js';
import { DevserverNestjsCorsAllowListPass } from './analysis/passes/devserver-nestjs-cors-allow-list-pass.js';
import { AspnetMinimalApiWithoutAuthPass } from './analysis/passes/aspnet-minimal-api-without-auth-pass.js';
import { HardcodedCredentialCsharpGoPass } from './analysis/passes/hardcoded-credential-csharp-go-pass.js';
import { FrontendRouteWithoutAuthPass } from './analysis/passes/frontend-route-without-auth-pass.js';
import { FlaskCorsAllowListPass } from './analysis/passes/flask-cors-allow-list-pass.js';
import { AspnetCorsAllowListPass } from './analysis/passes/aspnet-cors-allow-list-pass.js';
import { NextjsCorsAllowListPass } from './analysis/passes/nextjs-cors-allow-list-pass.js';
import { PrototypePollutionPass } from './analysis/passes/prototype-pollution-pass.js';
import { CsrfSameSiteNoneSessionPass } from './analysis/passes/csrf-samesite-none-session-pass.js';
import { isMinifiedBuild } from './analysis/passes/_source-text.js';
import { CsrfProtectionDisabledPass } from './analysis/passes/csrf-protection-disabled-pass.js';
import { pythonStarNames, type PythonStarNames } from './analysis/python-star-imports.js';
import { pythonFixedImports, type PythonFixedImports } from './analysis/python-project-constants.js';
import { XmlEntityExpansionPass } from './analysis/passes/xml-entity-expansion-pass.js';
import { MassAssignmentPass } from './analysis/passes/mass-assignment-pass.js';

// Project-level pass imports
import { ImportGraph } from './graph/import-graph.js';
import { CircularDependencyPass } from './analysis/passes/circular-dependency-pass.js';
import { OrphanModulePass } from './analysis/passes/orphan-module-pass.js';

// Metrics
import { MetricRunner } from './analysis/metrics/index.js';

// Helpers used by analyzeForAPI
import {
  buildPythonTaintedVars,
  buildPythonSanitizedVars,
  findPythonTrustBoundaryViolations,
} from './analysis/passes/language-sources-pass.js';

// Pass result types (used to read typed results from the pipeline map)
import {
  boundedMakeDefIds,
  preparedStatementWriteMetadataDefIds,
  scalarDerivedDefIds,
} from './analysis/scalar-derivation.js';
import { constTableLookupDefIds } from './analysis/const-table-lookup.js';
import { honoEnvDefIds } from './analysis/hono-env.js';
import { guardedValues } from './analysis/guarded-values.js';
import { javaHarmlessCalls } from './analysis/java-harmless-calls.js';
import { pythonHarmlessCalls } from './analysis/python-harmless-calls.js';
import { judgeRenderedViews, lowerPathsToUnreadViews } from './analysis/js-rendered-views.js';
import { dropGoHarmlessSinks, goHarmlessCalls } from './analysis/go-harmless-calls.js';
import { goHostEncoderRows } from './analysis/go-encoded-host.js';
import { goFixedRequestRows } from './analysis/go-request-address.js';
import { jsHtmlEncoderUncovered } from './analysis/js-html-encoder-context.js';
import { jsHostAllowlistSanitizers } from './analysis/js-host-allowlist.js';
import type { SinkFilterResult } from './analysis/passes/sink-filter-pass.js';
import type { InterproceduralPassResult } from './analysis/passes/interprocedural-pass.js';
import type { ConstantPropagatorResult } from './analysis/passes/constant-propagation-pass.js';
import { makeCommentOnlyLineTest } from './analysis/comment-lines.js';
import { analyzeCrossService, applySuperseded, crossServiceTreeFiles } from './analysis/cross-service/index.js';

export interface AnalyzerOptions {
  /**
   * Path to tree-sitter.wasm for parser initialization.
   */
  wasmPath?: string;

  /**
   * Pre-compiled WebAssembly.Module for tree-sitter.wasm.
   * For Cloudflare Workers where dynamic WASM compilation is blocked.
   */
  wasmModule?: WebAssembly.Module;

  /**
   * Paths to language-specific WASM files.
   */
  languagePaths?: Partial<Record<SupportedLanguage, string>>;

  /**
   * Pre-compiled WebAssembly.Module for language grammars.
   * For Cloudflare Workers where dynamic WASM compilation is blocked.
   */
  languageModules?: Partial<Record<SupportedLanguage, WebAssembly.Module>>;

  /**
   * Emit the extra type information the navigation API needs: Java `record`
   * declarations, which the default extraction omits entirely,
   * `TypeInfo.enclosing_type` for a nested type, whose nesting the default
   * extraction flattens, a varargs parameter's type, each call argument's
   * static type and position (`ArgumentInfo.type` / `.location`), and
   * explicit constructor invocations (`super(…)`, `this(…)`) as calls. See
   * `TypeExtractionOptions` and `CallExtractionOptions`.
   *
   * **Off by default, and the default output is unchanged.** `ir.types` is
   * read by the SAST passes and by the method-scoping gate, so adding a type
   * or changing one's identity changes their results; that belongs behind the
   * SAST corpora gates, not in a navigation change.
   */
  navigationTypes?: boolean;

  /**
   * TypeScript/JavaScript declaration detail in `ir.types` and `ir.exports`:
   * `export` and access modifiers, return types, class decorators and
   * decorator arguments (`DecoratorInfo`), and `ir.exports` limited to what a
   * file with ES exports marks `export`. Off by default: the default output
   * is unchanged, since the SAST passes read `ir.types`.
   */
  declarationDetail?: boolean;

  /**
   * Project resource files, `Map<path, text>` (for example `*.properties`).
   * Optional and additive: omitting it leaves every result unchanged.
   *
   * The weak-hash pass uses it to resolve a Java algorithm read with
   * `Properties.getProperty(key[, default])` from the resource the object was
   * `load(...)`ed from (`getResourceAsStream("<name>")`), instead of trusting the
   * default literal. A path matches a resource name when it equals it or ends
   * in `/<name>`; a name that matches more than one differing file is ignored.
   *
   * `analyzeProject` scans each `*.plist` entry for hardcoded credentials and
   * reports them in `ProjectAnalysis.resource_findings` (cognium-dev#1311).
   *
   * A view of a JavaScript template engine (`*.ejs`, `*.pug`, `*.hbs`, …)
   * decides whether a `res.render` into it is `xss` (cognium-dev#2006).
   */
  resources?: ReadonlyMap<string, string>;

  /**
   * Read the deployment files among `resources` too: Kubernetes manifests,
   * Helm values, private key files, JSON key sets, web server configurations
   * and Dockerfiles (`isDeploymentResourceFile`). Default: false.
   */
  deploymentFiles?: boolean;

  /** Opt into go-route-without-auth (CWE-306). Default: false. */
  goRouteWithoutAuth?: boolean;
  /** Opt into fastapi-route-without-auth (pass 142, CWE-306). Default: false. */
  fastapiRouteWithoutAuth?: boolean;

  /** Opt into flask-route-without-auth (pass 143, CWE-306). Default: false. */
  flaskRouteWithoutAuth?: boolean;

  /** Opt into django-view-without-auth (pass 144, CWE-306). Default: false. */
  djangoViewWithoutAuth?: boolean;
  /** Opt into spring-handler-without-auth (pass 145, CWE-306). Default: false. */
  springHandlerWithoutAuth?: boolean;
  /** Opt into nextjs-route-without-auth (pass 147, CWE-306). Default: false. */
  nextjsRouteWithoutAuth?: boolean;
  /** Opt into fastapi-cors-allow-list (pass 149, CWE-942). Default: false. */
  fastapiCorsAllowList?: boolean;

  /** Opt into spring-cross-origin-allow-list (pass 150, CWE-942). Default: false. */
  springCrossOriginAllowList?: boolean;
  /** Opt into django-cors-allow-all (pass 151, CWE-942). Default: false. */
  djangoCorsAllowAll?: boolean;
  /** Opt into devserver-nestjs-cors-allow-list (pass 157, CWE-942). Default: false. */
  devserverNestjsCorsAllowList?: boolean;
  /** Opt into aspnet-minimal-api-without-auth (pass 155, CWE-306). Default: false. */
  aspnetMinimalApiWithoutAuth?: boolean;
  /** Opt into hardcoded-credential-csharp-go (pass 154, CWE-798). Default: false. */
  hardcodedCredentialCsharpGo?: boolean;
  /** Opt into frontend-route-without-auth (pass 156, CWE-306). Default: false. */
  frontendRouteWithoutAuth?: boolean;

  /** Opt into flask-cors-allow-list (pass 148, CWE-942). Default: false. */
  flaskCorsAllowList?: boolean;

  /** Opt into aspnet-cors-allow-list (pass 152, CWE-942). Default: false. */
  aspnetCorsAllowList?: boolean;

  /** Opt into nextjs-cors-allow-list (pass 153, CWE-942). Default: false. */
  nextjsCorsAllowList?: boolean;

  /**
   * Opt into the C# action without authentication detector (csharp-action-without-auth,
   * CWE-306).
   * Default: false (off by default; default scan output is unchanged).
   */
  csharpActionWithoutAuth?: boolean;
  /**
   * Opt into the CWE-190 integer overflow detector (`integer-overflow`,
   * Go and Rust: unchecked request-controlled integer arithmetic before an
   * allocation, and unchecked narrowing integer conversions).
   * Default: false (off by default; default scan output is unchanged).
   */
  integerOverflow?: boolean;

  /**
   * Opt into the Express route-without-auth detector (`express-route-without-auth`,
   * CWE-306): a route with no authentication middleware on a router that guards
   * another route with one. Default: false (off by default; default scan output is unchanged).
   */
  expressRouteWithoutAuth?: boolean;
  /**
   * Opt into the C# unrestricted file upload detector (csharp-unrestricted-file-upload,
   * CWE-434): an uploaded file saved under the client-supplied file name with no
   * extension or content-type check.
   * Default: false (off by default; default scan output is unchanged).
   */
  csharpUnrestrictedFileUpload?: boolean;
  /**
   * Opt into the Express CORS allow-list detector (express-cors-allow-list,
   * CWE-942): a cors() call with no origin allow-list, origin: true, or origin: '*'.
   * Default: false (off by default; default scan output is unchanged).
   */
  expressCorsAllowList?: boolean;

  /**
   * Opt into the CWE-400 uncontrolled resource consumption detector
   * (`uncontrolled-resource-consumption`: missing/disabled upload and body
   * size limits, and request-sized allocations without an upper-bound guard).
   * Default: false (off by default; default scan output is unchanged).
   */
  uncontrolledResourceConsumption?: boolean;

  /**
   * Custom taint configuration.
   */
  taintConfig?: TaintConfig;

  /**
   * Per-pass configuration options.
   */
  passOptions?: PassOptions;

  /**
   * Passes to disable entirely. Use pass names (e.g., 'naming-convention').
   */
  disabledPasses?: string[];

  /**
   * Wall-time budget (ms) for the entire cross-file phase
   * (`CrossFilePass.run()` — direct flows, interprocedural, field-binding,
   * cross-instance aliasing). When exceeded, the remaining sub-phases are
   * skipped, any taint paths produced so far are kept, and the resulting
   * `ProjectAnalysis.cross_file_budget_exceeded` flag is set to `true`.
   *
   * `0` or omitted disables it (cognium-dev#1993; the default was `300_000`).
   * It is wall-clock, so where it cuts depends on how busy the host is and two
   * identical runs can differ. For a limit that cuts in the same place every
   * time, use `crossFileWorkBudget`. The work is synchronous: a caller that
   * must return by a deadline has to set this, or stop the process.
   *
   * Added in circle-ir 3.89.0 to mitigate #141 (langchain4j 30-min hang).
   */
  crossFileBudgetMs?: number;

  /**
   * Deterministic work limit for the cross-file phase, in file visits
   * (cognium-dev#1993). `0` or omitted disables it.
   *
   * The phase walks the project's files several times. Each walk is charged
   * one unit per file it starts, so the same project and options are cut at
   * the same file on every run and every host, given the files come in the
   * same order. The limit cuts whole walks short, so half the units do not
   * give half the paths. A project of N files needs at
   * most about 8 × N units, by language. When the limit is passed the phase
   * stops as with `crossFileBudgetMs`: paths found so far are kept and
   * `ProjectAnalysis.cross_file_budget_exceeded` is set, also when the part
   * left out had no path to add.
   *
   * The count is taken between files, so it cannot stop one file that never
   * finishes.
   */
  crossFileWorkBudget?: number;

  /**
   * Wall-clock budget (ms) for the PER-FILE phase of `analyzeProject`
   * (cognium-dev#366). `0` or omitted disables it — no behaviour change for
   * existing callers.
   *
   * `crossFileBudgetMs` bounds only step 2. On a large multi-module repo the
   * dominant cost is step 1: measured on `geoserver/geoserver`, 8029 Java
   * files take ~67s of per-file analysis versus ~28s of cross-file work, and
   * `apache/nifi` (5435 files) is ~59s versus ~14s. Both complete, but
   * unbounded — and because the work is synchronous, a consumer's
   * `Promise.race` timeout cannot interrupt it, so a repo that merely exceeds
   * the consumer's deadline is indistinguishable from a hang and has to be
   * killed from outside the process.
   *
   * The first file is always analysed. When the budget is spent, the
   * remaining files are skipped, everything analysed so far is kept (including
   * cross-file analysis over that subset), and
   * `ProjectAnalysis.per_file_budget_exceeded` is set. Callers that need
   * a complete result should raise the budget rather than treat truncation as
   * success — the flag exists so partial results are never mistaken for a
   * clean scan.
   */
  perFileBudgetMs?: number;

  /**
   * Wall-clock limit (ms) for analysing ONE file (cognium-dev#1007). `0` or
   * omitted disables it, so existing callers see no change.
   *
   * Checked after parsing and between pipeline passes; a single phase that is
   * already running is not interrupted (the work is synchronous). When the
   * limit is passed, `analyze()` throws an {@link AnalysisTimeoutError}.
   * `analyzeProject` catches it, skips that file and lists it in
   * `ProjectAnalysis.timed_out_files`, so a slow file is reported, never
   * mistaken for a clean one.
   */
  fileTimeoutMs?: number;

  /**
   * Deterministic work limit for analysing ONE file, in work units
   * (cognium-dev#1328). `0` or omitted disables it, so existing callers see
   * no change.
   *
   * `fileTimeoutMs` is wall-clock, so where it cuts a file depends on how busy
   * the host is, and two identical runs can differ. This limit counts work
   * instead: after each extraction phase, and before each pipeline pass, the
   * file is charged its size, which is its syntax node count plus, once the
   * data-flow graph is built, that graph's defs, uses and chains. The charges
   * depend only on the file and the options, so the same file is cut at the
   * same phase on every run and every host. When a charge passes the limit,
   * `analyze()` throws an {@link AnalysisWorkBudgetError}; `analyzeProject`
   * skips the file and lists it in `ProjectAnalysis.work_budget_files`.
   *
   * The count is taken between phases, so it cannot stop a phase that never
   * returns: keep a wall-clock bound (`fileTimeoutMs`, or a watchdog through
   * `onFileStart`) as the backstop.
   */
  fileWorkBudget?: number;

  /**
   * Called when `analyze()` starts a file and again when it ends (also when it
   * throws). A caller that needs a hard bound on a file's time, which
   * `fileTimeoutMs` cannot give for one synchronous step, can watch from
   * outside the analysing thread which file is in flight (cognium-dev S3).
   * Markup files call it again for each extracted script, with the same path.
   * Omitted: no effect.
   */
  onFileStart?: (filePath: string) => void;
  /** See {@link AnalyzerOptions.onFileStart}. */
  onFileEnd?: (filePath: string) => void;

  /**
   * `analyzeProject` only: produces each file's `CircleIR` in place of
   * `analyze(code, filePath, language, options)` (cognium-dev#1324). The
   * project loop still awaits files one at a time in input order, so a caller
   * that starts every file's work before `analyzeProject` runs (on worker
   * threads, say) and returns the pending result here gets a parallel per-file
   * phase with the same merge order. An `AnalysisTimeoutError` it throws is
   * recorded in `timed_out_files`; any other error is recorded in
   * `failed_files` and the project scan continues (cognium-dev#1351). Ignored
   * by `analyze()`. Omitted: `analyze()` is used.
   */
  analyzeFile?: (code: string, filePath: string, language: SupportedLanguage) => Promise<CircleIR>;

  /**
   * Size ceiling for the PER-FILE phase of `analyzeProject`, in source
   * characters summed across the files given (cognium-dev#424). `0` or
   * omitted disables it — no behaviour change for existing callers.
   *
   * This exists because `analyzeProject` retains every file's full `CircleIR`
   * plus a `CodeGraph` per file for the whole run, and `CrossFileResolver`
   * then resolves with all of them live at once. On NIST Juliet Java (40,855
   * files, ~216 MB of source) that peak aborts the process with a V8
   * `Ineffective mark-compacts near heap limit` even at a 12 GB heap: no
   * result, no partial findings, and a signal-kill that a caller cannot tell
   * from a crash in its own code.
   *
   * A ceiling does not lower that peak — only the streaming redesign of
   * `analyzeProject` / `CrossFileResolver` can, and that is a separate API
   * decision. What it does is convert the failure mode: the caller gets the
   * files analysed so far, cross-file analysis over that subset, and
   * `ProjectAnalysis.project_size_budget_exceeded`, instead of a core dump.
   *
   * Counted in `String.length` (UTF-16 code units), not bytes, so the check
   * stays synchronous and allocation-free. `process.memoryUsage()` is
   * deliberately NOT used — circle-ir must run in the browser.
   *
   * Note the ceiling is a blunt proxy, not a predictor: Juliet C# is *more*
   * files (46,597) and less source (~173 MB) than Juliet Java and completes
   * fine, because per-file IR size differs by language. Pick a value for the
   * environment's heap rather than expecting one number to separate them.
   */
  maxProjectSourceChars?: number;

  /**
   * File-count ceiling for the PER-FILE phase of `analyzeProject`
   * (cognium-dev#424). `0` or omitted disables it. Applied alongside
   * `maxProjectSourceChars`; whichever is reached first stops the loop and
   * sets `ProjectAnalysis.project_size_budget_exceeded`.
   */
  maxProjectFiles?: number;

  /**
   * Defensive per-file finding cap (#142).
   *
   * A single file producing more than this many findings is treated as a
   * structural failure of the analysis pipeline (cross-product blow-up,
   * mislabelled sink class, or pathological generated code) rather than a
   * legitimate detection burst. When the cap is exceeded, all individual
   * findings for that file are dropped and replaced by a single
   * `saturated-file` advisory carrying the suppressed count, so the signal
   * stays visible without flooding downstream consumers.
   *
   * - `0` disables the cap (unlimited; pre-3.92.0 behaviour).
   * - Omitting the field uses the default of `1000`, chosen well above the
   *   realistic per-file ceiling (~200 for jedis-shape library facades) and
   *   below the empirical structural-failure floor observed on langchain4j
   *   (~10K findings on a single file before the cross-file phase hang).
   *
   * The cap is applied after the pipeline runs but before the result is
   * returned, so per-pass instrumentation (#145 PR B) still observes the
   * uncapped findings stream for diagnostic purposes.
   *
   * Added in circle-ir 3.92.0 as a defensive tripwire; #143 (the proposed
   * (source, sink) coalescing schema) was closed as unjustified by
   * empirical capture data, leaving this as the standalone safeguard.
   */
  perFileFindingCap?: number;

  /**
   * Opt into emission of speculative (`confidence: 'medium' | 'low'`) findings.
   *
   * Default `false`: only `confidence: 'high'` (or unset, which is the
   * pre-3.94.0 default for every existing pass) findings reach the consumer.
   * Speculative findings emitted by dominator/heuristic passes such as the
   * forthcoming `missing-sanitizer-gate` (#153) are dropped silently.
   *
   * Set `true` when a downstream verifier is going to adjudicate the
   * speculative findings before user presentation; the engine then preserves
   * the full unfiltered finding stream and the caller is responsible for
   * filtering the `'medium'`/`'low'` entries.
   *
   * Filtering happens in `analyze()` after `emitFindingsInstrumentation` and
   * before `applyPerFileFindingCap`, so per-pass diagnostics still observe
   * the full uncapped, unfiltered stream.
   *
   * Added in circle-ir 3.94.0 as the pre-req infrastructure for #153.
   *
   * In `analyzeProject` it also adds the HTTP-route taint paths
   * (`cross-service-taint`) that rest on a weak match of a client call to a
   * route — a URL to another host, or a dynamic URL segment standing for a
   * literal one — at confidence 0.4; such a match never decides the call's
   * per-file flows.
   */
  includeSpeculative?: boolean;

  /**
   * Python: models whose records are owned by a user somewhere in the
   * project (an owner column, or another function that checks a record of
   * the model against the current user), from
   * `pythonProjectOwnedModels(files)`. The Flask IDOR rule (CWE-639, run only
   * with `includeSpeculative`) reports a write of a record loaded by its path
   * id only for such a model. Omitted: only the file's own evidence counts.
   * `analyzeProject` fills it in when `includeSpeculative` is set.
   */
  pythonOwnedModels?: readonly string[];

  /**
   * Opt into treating function parameters as untrusted sources within
   * functions that already contain a prompt-construction sink (CWE-1427).
   *
   * Default `false` — OFF the default analysis path. This is a deliberately
   * speculative, higher-FP heuristic for library / agent / SDK code whose
   * untrusted entry point is a bare parameter (e.g. `func Ask(user string,
   * client *LLM)`), where no in-file request source exists to seed taint.
   * Precision-sensitive benchmarks (OWASP / Juliet / SecuriBench) MUST run
   * with this unset so the 0%-FPR moat is never affected; a downstream
   * consumer (e.g. an agent-security scan) enables it explicitly.
   *
   * Scope is intentionally narrow: only parameters of functions that
   * contain a `prompt_injection` sink are seeded, so the FP surface is
   * bounded to prompt-relevant code rather than every function parameter.
   *
   * Added in circle-ir for cognium-dev #267.
   *
   * cognium-dev #292: the same flag is the opt-in for every flow whose only
   * source is a bare function parameter (`interprocedural_param`). Unset,
   * such flows are dropped from `taint.flows` for languages without an
   * entry-point-aware parameter model (everything except Java / C#), unless
   * the enclosing function is a recognised framework handler (route
   * decorator / attribute, Rust web-response return type). Set it to get
   * the pre-#292 flow list back, e.g. for library-API or agent-code scans
   * where the public parameter IS the attack surface. Sources are never
   * removed — only flows.
   */
  speculativeParamSources?: boolean;

  /**
   * Java: some file of the project calls `getOutputStream()`, so a
   * `PrintStream` in this file may be the servlet response handed in from
   * another file. A print to a `PrintStream` or a logger is then kept as an
   * xss sink, as it is in a file that calls `getOutputStream()` itself.
   * `analyzeProject` sets it from its files when the caller leaves it unset;
   * a caller that passes `analyzeFile` sets it itself, with
   * `javaProjectOpensResponseStream(files)`. Omitted: only the file's own
   * code decides.
   */
  javaOpensResponseStream?: boolean;

  /**
   * JS/TS: what each project module defines as an ORM model, a TypeORM
   * repository or a TypeORM data source (`jsOrmEvidence(files)`). The
   * mass-assignment rule reads it to decide what a name imported from
   * another project module is (`User` from `./user`, a `userRepository`).
   * `analyzeProject` sets it from its files when the caller leaves it unset;
   * a caller that passes `analyzeFile` sets it itself. Omitted: an imported
   * name is a model only when its module path names models (`./models`).
   */
  jsOrmEvidence?: JsOrmEvidence;

  /**
   * Python: the fixed path constants each XML-parsing file imports from other
   * project modules, and the files the project's code writes
   * (`await pythonFixedImports(files)`). The `xml-entity-expansion` rule reads
   * it to tell a file bundled with the application from an unknown path, or
   * from one another module saves an upload to. `analyzeProject` sets it from its files
   * when the caller leaves it unset; a caller that passes `analyzeFile` sets
   * it itself. Omitted: an imported name is unknown, and the parse is reported;
   * a write in another file is not seen.
   */
  pythonFixedImports?: PythonFixedImports;

  /**
   * Python: the files where a star import of another project module replaces
   * the framework's `url_for` or `reverse` (`pythonStarNames(files)`), so that
   * a redirect to what it returns need not stay on the site. `analyzeProject`
   * sets it from its files when the caller leaves it unset; a caller that
   * passes `analyzeFile` sets it itself. Omitted: a star import replaces
   * nothing.
   */
  pythonStarNames?: PythonStarNames;

  /**
   * Enable the Tier 1/2/3 entry-point classifier gate that suppresses
   * `interprocedural_param` taint sources on library-API methods that are
   * not reachable from a recognised HTTP / RPC / lifecycle entry point.
   *
   * Default `true`. The gate has been the unconditional behaviour for
   * Java since 3.88.0 (#128) and was extended to cover Netty wire-message
   * handlers in 3.93.0 (#154). 3.95.0 surfaces it as an option so callers
   * can disable it for debugging, recall-vs-precision tuning, or third-
   * party harness comparisons that need the un-gated source set.
   *
   * Language behaviour:
   *  - `language === 'java'`: gate fires; library-API methods drop their
   *    `interprocedural_param` sources.
   *  - All other languages: gate is a no-op (the classifier returns
   *    `TIER_UNKNOWN` for non-Java, which does not match the drop predicate).
   *
   * Set `false` to receive the pre-#128 source set on Java. Useful for:
   *  - Diagnosing why an expected interprocedural flow is missing.
   *  - Comparing against IRIS / CodeQL baselines that don't gate.
   *  - Recall-targeted runs in `circle-ir-ai`.
   *
   * Added in 3.95.0 (cognium-dev#137).
   */
  enableEntryPointGate?: boolean;

  /**
   * Project profile for the analysis, used by the post-pipeline profile
   * transform to gate severity changes on findings tagged
   * `library-api-surface:caller-responsibility` (Sprint 47). See
   * `docs/ARCHITECTURE.md` ADR-008 for the full decision tree.
   *
   * Three forms supported:
   *  - omitted (or `'unknown'`) → 3.105.0 behavior preserved (no
   *    profile-conditional transform applied).
   *  - single `ProjectProfile` string → applies to every file in the scan.
   *  - `Map<file, ProjectProfile>` → per-file profile (for monorepos with
   *    mixed library/application modules).
   *
   * Pillar I: circle-ir never reads the filesystem to detect the profile.
   * Detection is the caller's responsibility (cognium-dev CLI does it;
   * circle-ir-ai may provide a richer detector). When the caller cannot
   * resolve a file, supplying `'unknown'` is the safe default.
   *
   * Added in circle-ir 3.106.0 (#169).
   */
  projectProfile?: ProjectProfile | Map<string, ProjectProfile>;

  /**
   * Optional dependency-manifest context for the project.
   *
   * When supplied, the `deserialization-safety-gate` pass consults it to
   * drop or downgrade deserialization sinks whose surrounding library
   * configuration renders them non-exploitable. Currently supported
   * shapes (cognium-dev #258):
   *
   *  - `java.pomXml` — raw `pom.xml` string. The gate parses the
   *    `<fastjson.version>` property and any `com.alibaba:fastjson`
   *    `<dependency>` block; when the effective version is a
   *    `*_noneautotype` classifier, autotype is stripped from Fastjson
   *    and `JSON.parseObject` / `JSON.parse` sinks are dropped for that
   *    file. Other manifests (Gradle build.gradle, Python
   *    requirements.txt / pyproject, npm package.json, Cargo.toml) are
   *    accepted here in future scopes.
   *
   * Pillar I: circle-ir does not read the filesystem to obtain this
   * context. The caller (cognium-dev CLI or `analyzeProject`) reads the
   * manifest once and passes the raw string per file. Absent field →
   * gate no-ops silently and every sink emits at its default severity.
   */
  dependencyContext?: DependencyContext;
}

/**
 * Dependency-manifest context accepted by `AnalyzerOptions.dependencyContext`.
 * cognium-dev #258.
 */
export interface DependencyContext {
  /** Java project manifests. */
  java?: {
    /** Raw `pom.xml` content (Maven). Parsed by the gate on demand. */
    pomXml?: string;
    /**
     * Raw `build.gradle` (Groovy DSL) or `build.gradle.kts` (Kotlin DSL)
     * content. Parsed by the gate on demand. When both `pomXml` and
     * `buildGradle` are supplied, the gate consults `pomXml` first and
     * falls back to `buildGradle` if `pomXml` does not resolve the
     * dependency. Added by cognium-dev #261 (Gradle-first slice).
     */
    buildGradle?: string;
    /**
     * Raw `gradle/libs.versions.toml` content (Gradle version-catalog).
     * When present alongside `buildGradle`, the gate follows any
     * `libs.<alias>` reference in the build script through the
     * `[libraries]` and `[versions]` sections of the catalog to resolve
     * the effective declared version. Added by cognium-dev #261
     * (Gradle catalog slice).
     */
    libsVersionsToml?: string;
    /**
     * Raw Gradle dependency lockfile (`gradle.lockfile`): exact resolved
     * versions, direct and transitive. Read by SBOM collection only, where it
     * supersedes `buildGradle`.
     */
    gradleLockfile?: string;
    /**
     * Raw text output of `mvn dependency:list` or `mvn dependency:tree`: the
     * set Maven resolved, direct and transitive. Read by SBOM collection only,
     * where it supersedes `pomXml`.
     */
    mavenResolved?: string;
    /**
     * Raw Eclipse PDE / Tycho target-platform files (`*.target`), whose
     * `<location type="Maven">` entries carry third-party versions on an
     * Eclipse-based build. Read by SBOM collection (cognium-dev#1077).
     */
    targetPlatforms?: string[];
  };
  /**
   * Python project manifests (added cognium-dev #261 Python slice). Both
   * are consulted by the deserialization-safety gate; `requirementsTxt`
   * takes precedence and `pyprojectToml` is a fallback. Currently used
   * for PyYAML version detection (drops `yaml.load(...)` sinks under
   * pyyaml ≥ 6.0 unless the call explicitly passes an unsafe `Loader=`
   * keyword argument).
   */
  python?: {
    /** Raw `requirements.txt` content (pip). */
    requirementsTxt?: string;
    /** Raw `pyproject.toml` content (Poetry / PEP 621). */
    pyprojectToml?: string;
  };
  /**
   * JavaScript / TypeScript project manifest (added cognium-dev #261
   * npm slice, 3.181.0).
   *
   * **Plumbing shipped ahead of gate integration.** Currently no gate
   * consumes `packageJson`. Same assessment as the Rust slice: no
   * widely-known JS deserializer has a clean version-safety story
   * analogous to Fastjson `*_noneautotype` / PyYAML ≥ 6.0.
   * `node-serialize` is inherently unsafe regardless of version;
   * `serialize-javascript` variants don't ship a safe-fork
   * classifier. The field + `resolveDepFromPackageJson` helper are
   * shipped so future gate work doesn't need another round of
   * API-surface additions when a real JS FP-driving case appears.
   */
  js?: {
    /** Raw `package.json` content (npm / pnpm / yarn). */
    packageJson?: string;
    /**
     * Raw `package-lock.json` / `npm-shrinkwrap.json`. Read by SBOM
     * collection only, where it supersedes `packageJson` (DT4).
     */
    packageLock?: string;
    /**
     * Raw `pnpm-lock.yaml` (formats 5.x, 6.0, 9.0). Read by SBOM collection
     * only, where it supersedes `packageLock`, `yarnLock` and `packageJson`.
     */
    pnpmLock?: string;
    /**
     * Raw `pnpm-workspace.yaml`. Read by SBOM collection only, to resolve
     * `catalog:` / `catalog:<name>` specifiers in `packageJson` when no
     * lockfile is supplied.
     */
    pnpmWorkspace?: string;
    /**
     * Raw Yarn classic (v1) `yarn.lock`. Read by SBOM collection only, where
     * it supersedes `packageJson` (which still supplies the roots).
     */
    yarnLock?: string;
  };
  /**
   * Rust project manifest (added cognium-dev #261 Rust slice).
   *
   * **Plumbing shipped ahead of gate integration.** Currently no gate
   * consumes `cargoToml`: `serde_yaml` is deprecated (no safe successor
   * to gate on), `bincode` has no safe-mode feature, and no other Rust
   * deserialization sink in `DEFAULT_SINKS` has a clean version-safety
   * story. The field + `resolveDepFromCargoToml` helper are shipped so
   * future work can attach a gate without another round of API-surface
   * additions when a real Rust FP-driving case appears.
   */
  rust?: {
    /** Raw `Cargo.toml` content. */
    cargoToml?: string;
  };
}

/**
 * Per-pass configuration options.
 * Each key corresponds to a pass name with pass-specific settings.
 */
export interface PassOptions {
  /** Options for NamingConventionPass (#88). */
  namingConvention?: NamingConventionOptions;
  /** Options for DependencyFanOutPass (#72). */
  dependencyFanOut?: DependencyFanOutOptions;
  /** Options for UnboundedCollectionPass (#31). */
  unboundedCollection?: UnboundedCollectionOptions;
  /** Options for SecurityHeadersPass (#89). */
  securityHeaders?: SecurityHeadersOptions;
}

let initialized = false;

/**
 * Initialize the analyzer. Must be called before analyze().
 */
export async function initAnalyzer(options: AnalyzerOptions = {}): Promise<void> {
  if (initialized) return;

  // Register built-in language plugins
  registerBuiltinPlugins();

  await initParser({
    wasmPath: options.wasmPath,
    wasmModule: options.wasmModule,
    languagePaths: options.languagePaths,
    languageModules: options.languageModules,
  });

  // Lazy-init guard: two concurrent callers can both pass the check and
  // initialise, but initialisation is idempotent, so the cost is a
  // repeated call rather than corrupted state.
  // eslint-disable-next-line require-atomic-updates
  initialized = true;
}

/**
 * Build enriched metadata section from analysis results.
 */
/**
 * Escape a string for safe interpolation into a `new RegExp(...)` pattern.
 * cognium-dev#458 — Python starred parameter names (`*args`, `**kwargs`) reach
 * the tainted-var map with their stars, and `*` is a quantifier.
 */
/**
 * Java: the method names some type in the file declares more than once.
 * Calls to these names get argument types so inter-procedural taint can
 * choose the overload (see `CallExtractionOptions.overloadedMethodNames`).
 */
function javaOverloadedMethodNames(types: readonly TypeInfo[]): Set<string> {
  const out = new Set<string>();
  for (const t of types) {
    const seen = new Set<string>();
    for (const m of t.methods) {
      if (seen.has(m.name)) out.add(m.name);
      seen.add(m.name);
    }
  }
  return out;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Resources the spring4shell version gate reads: caller `resources` plus
 * `dependencyContext.java` manifests when those paths are not already present.
 * Does not mutate the caller's map.
 */
function resourcesWithJavaManifests(options: AnalyzerOptions): ReadonlyMap<string, string> | undefined {
  const pom = options.dependencyContext?.java?.pomXml;
  const gradle = options.dependencyContext?.java?.buildGradle;
  if (!pom && !gradle) return options.resources;
  const map = new Map(options.resources ?? []);
  const keys = [...map.keys()];
  if (pom && !keys.some(k => /(?:^|[\\/])pom\.xml$/i.test(k))) map.set('pom.xml', pom);
  if (gradle && !keys.some(k => /(?:^|[\\/])build\.gradle(?:\.kts)?$/i.test(k))) map.set('build.gradle', gradle);
  return map;
}

/** Keep the first finding for each `(rule_id, file, line)` (#1659). */
function dedupeFindingsByRuleFileLine(findings: SastFinding[]): SastFinding[] {
  const seen = new Set<string>();
  const out: SastFinding[] = [];
  for (const f of findings) {
    const key = `${f.rule_id}\0${f.file}\0${f.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

function buildEnriched(
  types: CircleIR['types'],
  _calls: CircleIR['calls'],
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks']
): Enriched {
  // Classify functions by role based on analysis
  const functions: Enriched['functions'] = [];

  for (const type of types) {
    for (const method of type.methods) {
      // Determine role based on annotations and naming
      let role: 'controller' | 'service' | 'repository' | 'utility' = 'utility';
      let trustBoundary: 'entry_point' | 'internal' | 'external' = 'internal';

      // Check for controller annotations
      if (method.annotations.some(a =>
        a.includes('RequestMapping') ||
        a.includes('GetMapping') ||
        a.includes('PostMapping') ||
        a.includes('RestController') ||
        a.includes('Controller')
      )) {
        role = 'controller';
        trustBoundary = 'entry_point';
      }
      // Check for repository/DAO patterns
      else if (type.name.toLowerCase().includes('repository') ||
               type.name.toLowerCase().includes('dao') ||
               method.annotations.some(a => a.includes('Repository'))) {
        role = 'repository';
      }
      // Check for service patterns
      else if (type.name.toLowerCase().includes('service') ||
               method.annotations.some(a => a.includes('Service'))) {
        role = 'service';
      }

      // Determine risk level
      const hasSources = sources.some(s => s.method === method.name);
      const hasSinks = sinks.some(s => s.method === method.name);
      let risk: 'critical' | 'high' | 'medium' | 'low' = 'low';
      if (hasSinks) risk = 'high';
      else if (hasSources) risk = 'medium';

      // Only include functions with meaningful roles
      if (role !== 'utility' || risk !== 'low') {
        functions.push({
          method_name: `${type.name}.${method.name}`,
          role,
          risk,
          trust_boundary: trustBoundary,
          summary: `${role} method in ${type.name}`,
        });
      }
    }
  }

  return {
    functions: functions.length > 0 ? functions : undefined,
  };
}

// ---------------------------------------------------------------------------
// Node type collection — shared by analyze() and analyzeForAPI()
// ---------------------------------------------------------------------------

function getNodeTypesForLanguage(language: SupportedLanguage): Set<string> {
  switch (language) {
    case 'rust':
      return new Set([
        'call_expression', 'macro_invocation', 'function_item', 'struct_item',
        'impl_item', 'enum_item', 'trait_item', 'mod_item', 'use_declaration',
        'let_declaration', 'field_expression', 'scoped_identifier',
        'attribute_item', 'static_item',
      ]);
    case 'python':
      return new Set([
        'call', 'function_definition', 'class_definition', 'import_statement',
        'import_from_statement', 'assignment', 'attribute', 'subscript',
        'decorated_definition', 'decorator',
      ]);
    case 'javascript':
    case 'typescript':
    case 'tsx':
      return new Set([
        'call_expression', 'new_expression', 'class_declaration', 'function_declaration',
        'arrow_function', 'method_definition', 'variable_declaration', 'lexical_declaration',
        'import_statement', 'export_statement', 'member_expression', 'assignment_expression',
        // JSX node types — tree-sitter-tsx grammar (.tsx/.jsx routing)
        'jsx_element', 'jsx_self_closing_element', 'jsx_opening_element',
        'jsx_attribute', 'jsx_expression',
        // buildCFG containers (3.172.0 T2-A) — the two below are legacy
        // tree-sitter-javascript node types for anonymous / expression
        // functions; declaring them here lets `collectAllNodes` populate
        // the cache in the same pass so `buildCFG` skips its per-type walk.
        'function', 'function_expression',
      ]);
    case 'bash':
      return new Set([
        'command', 'function_definition', 'variable_assignment', 'declaration_command',
        'if_statement', 'for_statement', 'c_style_for_statement', 'while_statement',
      ]);
    case 'c':
      return new Set(['function_definition', 'call_expression']);
    case 'html':
    case 'vue':
      return new Set([
        'element', 'script_element', 'style_element', 'attribute',
        'start_tag', 'self_closing_tag', 'text',
      ]);
    case 'go':
      return new Set([
        'call_expression', 'function_declaration', 'method_declaration',
        'package_clause', 'import_declaration', 'import_spec',
        'var_declaration', 'short_var_declaration', 'assignment_statement',
        'type_declaration', 'if_statement', 'for_statement',
        'return_statement', 'defer_statement', 'go_statement',
        'selector_expression', 'identifier',
      ]);
    case 'csharp':
      // Superset of the Java default (shared: class/method/constructor/field/
      // import) plus the C#-only `buildCSharpCFG` containers, so
      // `collectAllNodes` populates the cache in one pass and `buildCSharpCFG`
      // skips its per-type `findNodes` walk on every C# file.
      return new Set([
        'method_invocation', 'object_creation_expression', 'class_declaration',
        'method_declaration', 'constructor_declaration', 'field_declaration',
        'import_declaration', 'interface_declaration', 'enum_declaration',
        'package_declaration', 'local_variable_declaration',
        // buildCSharpCFG method-like containers
        'destructor_declaration', 'operator_declaration',
        'local_function_statement', 'accessor_declaration',
        // Read at tree-root scope by extractCSharpTypes (record/struct),
        // extractCSharpCalls and buildCSharpReceiverTypeMap (invocation,
        // assignment, cast, parameter, variable_declaration). Each one missing
        // here cost an extra full-tree walk per C# file (cognium-dev#1719).
        'record_declaration', 'struct_declaration', 'parameter',
        'variable_declaration', 'invocation_expression',
        'assignment_expression', 'cast_expression',
      ]);
    default:
      // Java default. `method_declaration` / `constructor_declaration` /
      // `import_declaration` are reused by `buildCFG` and `extractImports`
      // (3.172.0 T2-A/T2-C) so the cache is populated once.
      // `package_declaration` / `local_variable_declaration` added in
      // 3.173.0 (T2-D) — `buildResolutionContext` in extractors/calls.ts
      // queries both at tree-root scope; without cache membership each
      // query fell back to a full-tree `findNodes` walk per file.
      // `explicit_constructor_invocation` (`super(…)` / `this(…)`) is read by
      // `extractCalls` under `navigationTypes`; `method_reference` by
      // `extractCalls` always; `record_declaration` by `extractTypes` always.
      return new Set([
        'method_invocation', 'object_creation_expression', 'class_declaration',
        'method_declaration', 'constructor_declaration', 'field_declaration',
        'import_declaration', 'interface_declaration', 'enum_declaration',
        'package_declaration', 'local_variable_declaration',
        'explicit_constructor_invocation', 'method_reference', 'record_declaration',
      ]);
  }
}

// ---------------------------------------------------------------------------
// Project-profile resolver helper
// ---------------------------------------------------------------------------

/**
 * Build a `ProfileResolver` from the caller-supplied `projectProfile`
 * option. Three forms are supported (see `AnalyzerOptions.projectProfile`):
 *
 *  - `undefined` → every file resolves to `'unknown'` (no profile-conditional
 *    transform applied; preserves 3.105.0 behavior).
 *  - single `ProjectProfile` string → every file resolves to that profile.
 *  - `Map<file, ProjectProfile>` → per-file lookup; files missing from the
 *    map fall back to `'unknown'`.
 *
 * Added in circle-ir 3.106.0 (#169). See `docs/ARCHITECTURE.md` ADR-008.
 */
function makeProfileResolver(
  p: ProjectProfile | Map<string, ProjectProfile> | undefined,
): ProfileResolver {
  if (p === undefined) return () => 'unknown';
  if (typeof p === 'string') return () => p;
  return (file: string) => p.get(file) ?? 'unknown';
}

/**
 * Compute a per-scan rollup of resolved `ProjectProfile` values across a
 * set of per-file analyses. Returns `null` if none of the analyses carry
 * a `meta.projectProfile` field (i.e. the caller did not supply
 * `options.projectProfile`).
 *
 * Buckets:
 *  - `byShape` counts the leading `ProjectShape` segment (or `'unknown'`)
 *  - `byEnv`   counts the trailing `ProjectEnv` segment (or `'unknown'`)
 *  - `totalFiles` is the total number of analyzed files
 *
 * Added in circle-ir 3.150.1 (#235). See `docs/ARCHITECTURE.md` ADR-008.
 */
function computeProjectProfileSummary(
  fileAnalyses: Array<{ file: string; analysis: CircleIR }>,
): ProjectProfileSummary {
  const byShape: Record<ProjectShape | 'unknown', number> = {
    library: 0, application: 0, cli: 0, server: 0, plugin: 0, unknown: 0,
  };
  const byEnv: Record<ProjectEnv | 'unknown', number> = {
    production: 0, dev: 0, sample: 0, benchmark: 0, test: 0, unknown: 0,
  };
  for (const { analysis } of fileAnalyses) {
    const profile = analysis.meta.projectProfile ?? 'unknown';
    if (profile === 'unknown') {
      byShape.unknown += 1;
      byEnv.unknown += 1;
      continue;
    }
    const slash = profile.indexOf('/');
    const shape = profile.slice(0, slash) as ProjectShape;
    const env   = profile.slice(slash + 1) as ProjectEnv;
    byShape[shape] += 1;
    byEnv[env]     += 1;
  }
  return { byShape, byEnv, totalFiles: fileAnalyses.length };
}

// ---------------------------------------------------------------------------
// Main analysis function
// ---------------------------------------------------------------------------

/**
 * Analyze source code and produce Circle-IR output.
 */
/**
 * Longest single line in `code`, by a single O(n) scan (no split — a huge
 * array-spread would risk a stack overflow on a one-line bundle). cognium-dev#460.
 */
function longestLineLength(code: string): number {
  let max = 0, start = 0;
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10 /* \n */) {
      if (i - start > max) max = i - start;
      start = i + 1;
    }
  }
  if (code.length - start > max) max = code.length - start;
  return max;
}

// A single line longer than this is minified / generated, not hand-written
// source; taint analysis of it is both pathological (O(line²)) and valueless.
const MAX_ANALYZABLE_LINE_LENGTH = 10_000;

/**
 * Replace each line longer than {@link MAX_ANALYZABLE_LINE_LENGTH} with an
 * empty line, preserving the newline so later lines keep their numbers.
 * A file that is one enormous line becomes empty (#460). A hand-written
 * file with one oversized literal keeps every other line (#593).
 */
function neutralizeOverlongLines(code: string): { code: string; dropped: number } {
  if (longestLineLength(code) <= MAX_ANALYZABLE_LINE_LENGTH) {
    return { code, dropped: 0 };
  }
  let out = '';
  let start = 0;
  let dropped = 0;
  for (let i = 0; i <= code.length; i++) {
    if (i !== code.length && code.charCodeAt(i) !== 10) continue;
    if (i - start > MAX_ANALYZABLE_LINE_LENGTH) dropped++;
    else if (i > start) out += code.slice(start, i);
    if (i < code.length) out += '\n';
    start = i + 1;
  }
  return { code: out, dropped };
}

/** cognium-dev#1307 — surface omitted over-long / minified lines in `parse_status`. */
function parseStatusWithOmittedOverlongLines(
  status: ReturnType<typeof extractParseStatus>,
  omittedLineCount: number,
): ReturnType<typeof extractParseStatus> & { reason?: string } {
  if (omittedLineCount <= 0) {
    return status;
  }
  const omitted = `${omittedLineCount} line(s) exceeded ${MAX_ANALYZABLE_LINE_LENGTH} characters and were omitted before parse`;
  return {
    ...status,
    state: 'partial',
    reason: omitted,
    has_errors: true,
    success: false,
  };
}

type ExtractedParseStatus = ReturnType<typeof extractParseStatus>;

/**
 * #1728 — drop the parse errors that a rebuilt pre-ISO C definition
 * (`main() { ... }`, K&R parameters) accounts for. When no other error is
 * left, the file parsed completely.
 */
function withoutRecoveredCErrors<S extends ExtractedParseStatus & { reason?: string }>(
  status: S,
  root: Node,
  cache: NodeCache,
): S {
  if (!status.has_errors || status.reason !== undefined) return status;
  const recovered = collectCFunctions(root, cache).flatMap(fn => (fn.recoveredError ? [fn.recoveredError] : []));
  if (recovered.length === 0) return status;
  const key = (line: number, column: number, endLine: number, endColumn: number): string =>
    `${line}:${column}:${endLine}:${endColumn}`;
  const spans = new Set(recovered.map(n => key(
    n.startPosition.row + 1, n.startPosition.column, n.endPosition.row + 1, n.endPosition.column,
  )));
  const locations = status.error_locations.filter(l => !spans.has(key(l.line, l.column, l.end_line ?? l.line, l.end_column ?? l.column)));
  const errorCount = status.error_count - (status.error_locations.length - locations.length);
  if (errorCount > 0) return { ...status, error_count: errorCount, error_locations: locations };
  return { ...status, state: 'complete', success: true, has_errors: false, error_count: 0, error_locations: [] };
}

/** cognium-dev#1307 — script-block JS/TS errors surface on the markup file status. */
function mergeMarkupFileParseStatus(
  markupStatus: ExtractedParseStatus & { reason?: string },
  scriptIssues: Array<{ lineOffset: number; status: ExtractedParseStatus }>,
): ExtractedParseStatus & { reason?: string } {
  if (scriptIssues.length === 0) {
    return markupStatus;
  }

  const scriptReasons = scriptIssues.map(
    ({ lineOffset }) => `syntax error in <script> block at line ${lineOffset}`,
  );
  let reason = markupStatus.reason;
  for (const r of scriptReasons) {
    reason = reason ? `${reason}; ${r}` : r;
  }

  const MAX_LOCATIONS = 50;
  let error_count = markupStatus.error_count;
  const error_locations = [...markupStatus.error_locations];
  for (const { lineOffset, status } of scriptIssues) {
    error_count += status.error_count;
    for (const loc of status.error_locations) {
      if (error_locations.length >= MAX_LOCATIONS) break;
      const endLine = loc.end_line ?? loc.line;
      error_locations.push({
        line: lineOffset + loc.line - 1,
        column: loc.column,
        end_line: lineOffset + endLine - 1,
        end_column: loc.end_column,
      });
    }
  }
  error_locations.sort((a, b) => a.line - b.line || a.column - b.column);

  return {
    state: 'partial',
    success: false,
    has_errors: true,
    error_count,
    error_locations: error_locations.slice(0, MAX_LOCATIONS),
    reason,
  };
}

/**
 * Thrown by `analyze()` when `AnalyzerOptions.fileTimeoutMs` is set and the
 * file's analysis passes it (cognium-dev#1007).
 */
export class AnalysisTimeoutError extends Error {
  readonly file: string;
  readonly elapsedMs: number;
  readonly phase: string;
  constructor(file: string, elapsedMs: number, phase: string) {
    super(`analysis of ${file} timed out after ${elapsedMs}ms (at ${phase})`);
    this.name = 'AnalysisTimeoutError';
    this.file = file;
    this.elapsedMs = elapsedMs;
    this.phase = phase;
  }
}

/**
 * Thrown by `analyze()` when `AnalyzerOptions.fileWorkBudget` is set and the
 * file's analysis passes it (cognium-dev#1328). Every field is a pure function
 * of the file and the options, so the same file fails the same way on every
 * run.
 */
export class AnalysisWorkBudgetError extends Error {
  readonly file: string;
  /** Work charged so far, including the charge that passed the budget. */
  readonly work: number;
  readonly budget: number;
  /** The phase or pass whose charge passed the budget. */
  readonly phase: string;
  constructor(file: string, work: number, budget: number, phase: string) {
    super(`analysis of ${file} passed its work budget of ${budget} units (${work} at ${phase})`);
    this.name = 'AnalysisWorkBudgetError';
    this.file = file;
    this.work = work;
    this.budget = budget;
    this.phase = phase;
  }
}

/**
 * The per-file work meter behind `AnalyzerOptions.fileWorkBudget`. `size` is
 * what one phase costs: the file's syntax node count, plus the data-flow
 * graph's size once `addSize` has been told it.
 */
class WorkMeter {
  private work = 0;
  private size = 0;
  constructor(
    private readonly file: string,
    private readonly budget: number,
  ) {}

  addSize(units: number): void {
    this.size += units;
  }

  /** Charge one phase; throws once the total passes the budget. */
  charge(phase: string): void {
    if (this.budget <= 0) return;
    this.work += this.size;
    if (this.work > this.budget) throw new AnalysisWorkBudgetError(this.file, this.work, this.budget, phase);
  }
}

export async function analyze(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: AnalyzerOptions = {}
): Promise<CircleIR> {
  const ir = await analyzeKeepingTree(code, filePath, language, options);
  // Only a view the caller handed over is judged: one file alone never has it.
  if (options.resources !== undefined) judgeRenderedViews([{ file: filePath, analysis: ir }], [{ filePath, code }], options.resources, false);
  return ir;
}

/**
 * `analyze()`, handing the file's syntax tree to `keep` when the whole file
 * was parsed as written (no over-long line blanked). `keep` returns true to
 * take the tree over (the caller then disposes it); otherwise it is disposed
 * here as usual.
 */
async function analyzeKeepingTree(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: AnalyzerOptions,
  keep?: (tree: Tree) => boolean,
): Promise<CircleIR> {
  options.onFileStart?.(filePath);
  try {
    return await analyzeFile(code, filePath, language, options, keep);
  } finally {
    options.onFileEnd?.(filePath);
  }
}

async function analyzeFile(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: AnalyzerOptions,
  keep?: (tree: Tree) => boolean,
): Promise<CircleIR> {
  if (!initialized) {
    await initAnalyzer(options);
  }

  const fileTimeoutMs = options.fileTimeoutMs ?? 0;
  // Wall-clock via Date.now(): --file-timeout-ms and --cross-file-budget-ms are wall-clock, so a scan with either one set can change between identical runs when the host is busy. Reproducible or CI-gated scans should leave both at 0 (cognium CLI flag help), and use `fileWorkBudget` (#1328) for a per-file limit that is the same on every run.
  const fileDeadline = fileTimeoutMs > 0 ? Date.now() + fileTimeoutMs : 0;
  // #1328: the deterministic alternative, charged at the same checkpoints.
  const meter = new WorkMeter(filePath, options.fileWorkBudget ?? 0);

  // Markup preprocessor path (HTML + Vue SFC) — extract scripts and
  // delegate to the JS/TS analyzer. Vue SFCs are HTML-syntax-wrapped, so
  // the tree-sitter-html grammar parses `<template>` / `<script>` /
  // `<style>` blocks identically. (cognium-dev #184 sprint 1 of 2 —
  // adds .vue routing; template-attribute sinks like v-html land in
  // the follow-up sprint.)
  if (language === 'html' || language === 'vue') {
    return analyzeMarkupFile(code, filePath, options, language);
  }

  // JSX/TSX routing: tree-sitter-typescript does NOT parse JSX. Route
  // `.tsx`/`.jsx` files to the sibling `tree-sitter-tsx` grammar (loaded
  // from `tree-sitter-tsx.wasm`) which is a JSX-aware superset. We keep
  // `language` as 'javascript'/'typescript' so all downstream extractors
  // and passes treat the tree the same way; only the grammar used to
  // produce the tree differs. (cognium-dev #88.2)
  //
  // `'tsx'` is also a public `SupportedLanguage` value, so a caller doing its
  // own extension detection can legally pass it — and that used to bypass this
  // whole design. Every `languages: ['javascript', 'typescript']` scope (134
  // sinks, 27 sources) and every `language === 'typescript'` pass gate omits
  // `'tsx'`, so the file parsed cleanly and then reported almost nothing: on a
  // handler with an exec, an innerHTML write and a redirect, `'typescript'`
  // yields 4 flows and `'tsx'` yielded 0. It failed silently, which is the
  // worst shape for it to fail in. Normalising here makes the value harmless
  // instead of quietly destructive. The CLI already maps `.tsx` →
  // `'typescript'`, so scans through it were never affected.
  let parseGrammar: SupportedLanguage = language;
  if (language === 'tsx') {
    parseGrammar = 'tsx';
    language = 'typescript';
  }
  if (language === 'javascript' || language === 'typescript') {
    const lower = filePath.toLowerCase();
    if (lower.endsWith('.tsx') || lower.endsWith('.jsx')) {
      parseGrammar = 'tsx';
    }
  }

  // #593 — blank only the over-long lines, then analyse what remains. Doing
  // this before parse means a 73 KB one-line bundle (#460) never reaches the
  // DFG, and a sibling sink on the next line still does.
  const neutralized = neutralizeOverlongLines(code);
  // The tree of edited text is not the file's: nobody else may take it.
  if (neutralized.dropped > 0) keep = undefined;
  if (neutralized.dropped > 0) {
    logger.warn('Neutralized over-long lines before analysis', {
      filePath, language, droppedLines: neutralized.dropped,
    });
    code = neutralized.code;
  }

  logger.debug('Analyzing file', { filePath, language, parseGrammar, codeLength: code.length });

  // #254: opt-in sub-phase timing for the parse+graph bucket. Reuses the
  // same `__circleIrPassTiming` global as AnalysisPipeline (see
  // graph/analysis-pass.ts:127). Emits `[phase-timing] <phase> <ms>ms file=<path>`
  // to stderr. Browser-safe (no `process` access). Zero cost when disabled.
  const phaseTimingEnabled =
    (globalThis as { __circleIrPassTiming?: boolean }).__circleIrPassTiming === true;
  const phaseStart = (): number => (phaseTimingEnabled ? Date.now() : 0);
  const phaseEnd = (label: string, t0: number): void => {
    if (!phaseTimingEnabled) return;
    // eslint-disable-next-line no-console
    console.error(`[phase-timing] ${label} ${Date.now() - t0}ms file=${filePath}`);
  };

  // Parse the code. The Tree holds tree-sitter WASM memory; we MUST dispose
  // it before returning, otherwise the WASM heap grows unboundedly across
  // many analyze() calls in the same process (issue #16).
  // #1007: the per-file limit is also checked after each extraction phase
  // below. On Bash those phases (types, DFG, node collection, imports) are
  // about half the time, and before this the first check after parsing was
  // the first pipeline pass, so a file could overrun its limit by that much.
  const checkDeadline = (phase: string): void => {
    meter.charge(phase);
    if (fileDeadline > 0 && Date.now() > fileDeadline) {
      throw new AnalysisTimeoutError(filePath, Date.now() - (fileDeadline - fileTimeoutMs), phase);
    }
  };

  // #1307: C++ has no bundled grammar. C ships `tree-sitter-c.wasm` (#1656/#1728).
  if (!hasGrammar(parseGrammar)) {
    return unsupportedLanguageIR(code, filePath, language);
  }

  if (language === 'java') {
    const { detectJavaUnsupportedSyntax } = await import('./core/java-unsupported-syntax.js');
    const javaUnsupported = detectJavaUnsupportedSyntax(code);
    if (javaUnsupported) {
      return unsupportedSyntaxIR(code, filePath, language, javaUnsupported);
    }
  }

  const tParse = phaseStart();
  const tree = await parse(code, parseGrammar);
  phaseEnd('parse', tParse);
  let analysed = false;
  try {
  meter.addSize(tree.rootNode.descendantCount);
  meter.charge('parse');
  if (fileDeadline > 0 && Date.now() > fileDeadline) {
    throw new AnalysisTimeoutError(filePath, Date.now() - (fileDeadline - fileTimeoutMs), 'parse');
  }
  logger.trace('Parsed AST', { rootNodeType: tree.rootNode.type });

  // Issue #27: surface parse health to the caller. Tree-sitter happily
  // returns a Tree object for files it can't fully grok (it inserts
  // ERROR / MISSING nodes and recovers), so downstream silence is not a
  // signal that the file parsed cleanly. Compute the report once here and
  // attach it to the IR so consumers can distinguish "no findings" from
  // "no findings because the parser dropped half the file".
  const tParseStatus = phaseStart();
  let parseStatus = extractParseStatus(tree);
  parseStatus = parseStatusWithOmittedOverlongLines(parseStatus, neutralized.dropped);
  phaseEnd('extractParseStatus', tParseStatus);
  checkDeadline('extractParseStatus');
  if (parseStatus.has_errors) {
    logger.warn('Partial parse — IR may be incomplete', {
      filePath,
      language,
      errorCount: parseStatus.error_count,
      firstErrorLine: parseStatus.error_locations[0]?.line,
    });
  }

  // Collect all node types in a single traversal for better performance
  const tCollect = phaseStart();
  const nodeCache = collectAllNodes(tree.rootNode, getNodeTypesForLanguage(language));
  phaseEnd('collectAllNodes', tCollect);
  checkDeadline('collectAllNodes');

  // Extract all IR components
  const tMeta = phaseStart();
  const meta    = extractMeta(code, tree, filePath, language);
  // #235 (3.150.1) — surface the resolved ProjectProfile on per-file meta
  // when the caller supplied one, so downstream consumers can see the exact
  // profile the ADR-008 transform used. Absent when the caller did not pass
  // `options.projectProfile` (preserves 3.150.0 behavior).
  if (options.projectProfile !== undefined) {
    meta.projectProfile = makeProfileResolver(options.projectProfile)(filePath);
  }
  phaseEnd('extractMeta', tMeta);
  checkDeadline('extractMeta');

  // cognium-dev#460 — residual backstop. Over-long lines are already blanked
  // above; this still returns a minimal IR if one remains, so a minified
  // bundle cannot reach the super-linear DFG. A file whose only long line was
  // blanked is analysed normally (#593).
  if (longestLineLength(code) > MAX_ANALYZABLE_LINE_LENGTH) {
    logger.warn('Skipping analysis of a minified / single-line file', {
      filePath, language, codeLength: code.length,
    });
    return {
      meta, types: [], calls: [], cfg: { blocks: [], edges: [] },
      dfg: { defs: [], uses: [], chains: [] },
      taint: { sources: [], sinks: [], sanitizers: [] },
      imports: [], exports: [], unresolved: [], enriched: {},
      metrics: { file: filePath, metrics: [] },
      parse_status: parseStatusWithOmittedOverlongLines(parseStatus, neutralized.dropped),
    };
  }

  const tTypes = phaseStart();
  let types: ReturnType<typeof extractTypes>;
  if (parseGrammar === 'typescript') {
    const { hasExportTailProgramError } = await import('./core/ts-grammar-workarounds.js');
    const { extractTypeScriptTypesWithExportRecovery } = await import('./core/extractors/types.js');
    if (hasExportTailProgramError(tree.rootNode)) {
      types = await extractTypeScriptTypesWithExportRecovery(tree, nodeCache, code, 'typescript');
    } else {
      types = extractTypes(tree, nodeCache, language, { navigationTypes: options.navigationTypes });
    }
  } else {
    types = extractTypes(tree, nodeCache, language, { navigationTypes: options.navigationTypes });
  }
  const partialTypes = language === 'go' ? extractGoPartialTypes(tree, types, nodeCache) : [];
  // cognium-dev#1307 — keep the declarations a partial parse folded into an
  // ERROR node (JS / TS) or into an unclosed method body (Java).
  if (parseStatus.has_errors) {
    const { recoverPartialParseTypes } = await import('./core/partial-parse-recovery.js');
    types = await recoverPartialParseTypes(tree, code, language, parseGrammar, types, {
      navigationTypes: options.navigationTypes,
    });
  }
  phaseEnd('extractTypes', tTypes);
  checkDeadline('extractTypes');
  const tCalls = phaseStart();
  const calls   = extractCalls(tree, nodeCache, language, {
    navigationTypes: options.navigationTypes,
    overloadedMethodNames: language === 'java' ? javaOverloadedMethodNames(types) : undefined,
  });
  phaseEnd('extractCalls', tCalls);
  checkDeadline('extractCalls');
  // #1728: C emits its functions and direct calls only. No C taint rules,
  // CFG or DFG exist yet, so the pass pipeline (whose unscoped patterns would
  // match C calls by bare name) and the metrics do not run.
  if (language === 'c') {
    analysed = true;
    return {
      meta, types, calls,
      cfg: { blocks: [], edges: [] },
      dfg: { defs: [], uses: [] },
      taint: { sources: [], sinks: [], sanitizers: [], flows: [] },
      imports: [], exports: [], unresolved: [], enriched: {},
      metrics: { file: filePath, metrics: [] },
      parse_status: withoutRecoveredCErrors(parseStatus, tree.rootNode, nodeCache),
    };
  }
  const tImports = phaseStart();
  const imports = extractImports(tree, language, nodeCache);
  phaseEnd('extractImports', tImports);
  checkDeadline('extractImports');
  const tExports = phaseStart();
  if (options.declarationDetail && (language === 'typescript' || language === 'javascript')) enrichTsDeclarations(tree, types);
  const exports = (options.declarationDetail && (language === 'typescript' || language === 'javascript') ? extractTsExports(types) : null)
    ?? extractExports(types);
  phaseEnd('extractExports', tExports);
  checkDeadline('extractExports');
  const tCFG = phaseStart();
  const cfg     = buildCFG(tree, language, nodeCache);
  phaseEnd('buildCFG', tCFG);
  checkDeadline('buildCFG');
  const tDFG = phaseStart();
  const dfg     = buildDFG(tree, nodeCache, language);
  phaseEnd('buildDFG', tDFG);
  meter.addSize(dfg.defs.length + dfg.uses.length + (dfg.chains?.length ?? 0));
  checkDeadline('buildDFG');
  const tRuntime = phaseStart();
  const runtimeRegistrations = extractRuntimeRegistrations(tree, nodeCache, language, imports);
  phaseEnd('extractRuntimeRegistrations', tRuntime);
  checkDeadline('extractRuntimeRegistrations');

  // Build CodeGraph once — shared across all passes.
  // JS/TS: the syntax-tree facts the database-read and remote-response rules share.
  const storedContent = language === 'javascript' || language === 'typescript' ? jsStoredContentIndex(tree.rootNode, code) : undefined;

  // Taint is empty at construction time; sources/sinks/sanitizers are populated by passes.
  const tGraph = phaseStart();
  const graph = new CodeGraph({
    meta, types, calls, cfg, dfg,
    taint: { sources: [], sinks: [], sanitizers: [] },
    imports, exports, unresolved: [], enriched: {},
  });
  graph.taintBarrierDefIds = new Set([
    ...scalarDerivedDefIds(dfg.defs, code, language),
    ...boundedMakeDefIds(dfg.defs, code, language),
    ...preparedStatementWriteMetadataDefIds(dfg.defs, code, language),
    ...constTableLookupDefIds(dfg.defs, code, language),
    ...honoEnvDefIds(dfg.defs, dfg.uses, code, language),
    ...jsParameterisedReadDefIds(dfg.defs, storedContent, language),
  ]);
  phaseEnd('buildCodeGraph', tGraph);
  checkDeadline('buildCodeGraph');

  const config = options.taintConfig ?? getDefaultConfig();

  // Build the analysis pipeline with configurable pass options
  const disabledPasses = new Set(options.disabledPasses ?? []);
  const passOpts = options.passOptions ?? {};

  const pipeline = new AnalysisPipeline();

  // Core taint analysis passes (always enabled)
  const jsNames = language === 'javascript' || language === 'typescript' ? lazyJsBindings(tree.rootNode) : undefined;
  // cognium-dev#1901: an HTML encoder in a script, a style, an event handler,
  // an unquoted attribute or a decoder does not clean for xss.
  const jsHtmlEncoderCalls = jsNames && jsHtmlEncoderUncovered(tree.rootNode, code);
  pipeline.add(new TaintMatcherPass(
    jsNames && jsSanitizerWrappers(jsNames),
    language === 'go' ? goHostEncoderRows(tree.rootNode, code) : undefined,
    jsNames && jsLineValues(tree.rootNode),
    rawQueryText(tree.rootNode, language),
    jsHtmlEncoderCalls,
    goFixedRequestRows(tree.rootNode, code, language),
  ));
  pipeline.add(new ConstantPropagationPass(tree));
  pipeline.add(new LanguageSourcesPass(storedContent, jsNames && jsHostAllowlistSanitizers(tree.rootNode, code, jsNames)));
  // cognium-dev #138: tags sources with constant/spi/demoPath booleans;
  // consumed by findings.ts:sourceSemanticsAllowed (via
  // TaintPropagationPass) and by scan-secrets-pass demo-path downgrade.
  // Guarded on disabledPasses so users can opt out.
  if (!disabledPasses.has('source-semantics')) pipeline.add(new SourceSemanticsPass());
  // cognium-dev #236: under `library/*` project profile, drop
  // speculative `interprocedural_param` / `constructor_field` sources
  // before flow generation so `external_taint_escape` (CWE-668) and
  // other `interprocedural_param → *` flows are never emitted. Reads
  // `graph.ir.meta.projectProfile` (populated in 3.150.1 via #235).
  // No-op when profile is absent, `'unknown'`, or non-library shape.
  // cognium-dev #241 Java: scan MyBatis @Select/@Update/@Insert/@Delete
  // annotation bodies for `${varname}` interpolation and emit synthetic
  // `sql_injection` sinks on the call sites of the annotated Mapper
  // methods. Runs before SinkFilterPass so the four-stage FP-elimination
  // filter sees the added sinks. Java-only; no-op on other languages.
  if (!disabledPasses.has('mybatis-annotation-sql-sink'))
    pipeline.add(new MyBatisAnnotationSqlSinkPass());
  const jsLookalike = jsNames && jsLookalikeCalls(tree.rootNode, jsNames);
  const jsLibrary = jsNames && jsLibraryCalls(tree.rootNode, jsNames);
  pipeline.add(new SinkFilterPass(
    options.javaOpensResponseStream === true,
    jsNames && jsResponseDataSinkLines(tree.rootNode, code),
    jsNames && jsCheckedValues(jsNames),
    jsLookalike && jsLibrary && ((...call) => jsLookalike(...call) || jsLibrary(...call)),
    language === 'java' || language === 'python'
      ? guardedValues(tree.rootNode, language, isImplicitlyAnchoredAllowlistRegex) : undefined,
    options.pythonStarNames?.get(filePath),
    jsNames && jsCommandTakesAsProgram(jsNames),
    jsNames && jsShippedFileReads(jsNames),
    language === 'python' ? pythonHarmlessCalls(tree.rootNode, code, options.pythonStarNames?.get(filePath)) : language === 'go' ? goHarmlessCalls(tree.rootNode, code, calls)
      : language === 'java' ? javaHarmlessCalls(tree.rootNode) : undefined,
  ));
  // cognium-dev #139 Tier A: drops sinks whose SinkType label disagrees
  // with the curated <Class>#<method> registry (configs/sink-semantics.json).
  // Runs after SinkFilterPass so upstream FP suppressions have already fired,
  // and before TaintPropagationPass so flow generators never see dropped sinks.
  if (!disabledPasses.has('sink-semantics')) pipeline.add(new SinkSemanticsPass());
  // cognium-dev #258: drops `deserialization` sinks defused by library
  // configuration — Fastjson `*_noneautotype` build (from
  // AnalyzerOptions.dependencyContext.java.pomXml), Jackson polymorphism
  // not enabled in-file, SnakeYAML SafeConstructor in-file. Java-only.
  // Runs after SinkSemanticsPass so its curated drops fire first, and
  // before TaintPropagationPass so flow generators never see the
  // dropped sinks. Each sub-gate is defensive: on missing signal it
  // defaults to *do not drop* (the sink continues to fire).
  if (!disabledPasses.has('deserialization-safety-gate'))
    pipeline.add(new DeserializationSafetyGatePass(options.dependencyContext));
  // cognium-dev #267: drops `prompt_injection` (CWE-1427) sinks whose
  // untrusted content is placed safely — delimited or role-separated user
  // input, not mixed into the instruction channel. Removes the safe-mirror
  // FP on OWASP-LLM LLM01 probe pairs while keeping genuine flows
  // (untrusted concatenated into instructions / in a system role). Runs
  // before TaintPropagationPass so flow generators never see a dropped sink.
  if (!disabledPasses.has('prompt-injection-safety-gate'))
    pipeline.add(new PromptInjectionSafetyGatePass());
  // cognium-dev #267: OPT-IN, off-by-default. Seeds function parameters as
  // untrusted sources inside functions with a prompt_injection sink, for
  // library/agent code whose untrusted entry is a bare param. Gated by
  // `options.speculativeParamSources` (unset on the precision benchmarks).
  // Runs after the prompt gate (final sink set) and before flow generation.
  pipeline.add(new SpeculativePromptParamSourcePass(options.speculativeParamSources === true));
  // cognium-dev #162 Option B, narrowed by #1654: drops Java reflection
  // `code_injection` sinks whose taint comes from `main(String[])`'s
  // `args`, in files that declare `main` AND carry no web-framework
  // Tier-1 signal (annotation OR supertype OR method annotation).
  // Same trust-boundary reasoning as `javac` / `java -jar`: the user
  // IS the CLI. A demo `main` on a library class does not suppress a
  // `Class.forName` fed by a non-argv parameter. Runs after
  // SinkSemanticsPass so its curated drops fire first, and before
  // TaintPropagationPass so flow generators never see the dropped sinks.
  if (!disabledPasses.has('cli-main-reflection-suppress'))
    pipeline.add(new CliMainReflectionSuppressPass());
  // cognium-dev #232: under `library/*` project profile, drop the
  // entire `log_injection` (CWE-117) sink class before flow generation.
  // Rationale: CWE-117 requires a downstream log-viewer executing
  // content — an application-integration concern, not a library defect.
  // Empirically ~10% of H+C findings on Tier 2 library repos are
  // `log_injection` (cognium-ai#189 §1). Sink-side companion to #236
  // (source-side drop). Reads `graph.ir.meta.projectProfile` (#235).
  // No-op when profile is absent, `'unknown'`, or non-library shape.
  if (!disabledPasses.has('library-profile-sink-gate'))
    pipeline.add(new LibraryProfileSinkGatePass());
  // cognium-dev #244: under `library/*` project profile, drop `xss`
  // (CWE-79) sinks whose simple-name receiver class is on a curated
  // non-HTML-output denylist (`StringBuilder`, `PrintStream`,
  // `HttpSession`, `HttpRequest`, jedis wire-writers, JSON parsers,
  // Loggers, Zuul `RequestContext`, Sentinel `Context`). Runs after
  // #112 so the sink list is already free of `log_injection` sinks;
  // runs before `TaintPropagationPass` so flow generators never see
  // the dropped sinks. Empirically drops 507 H+C FPs across the 10-repo
  // Tier 2 cohort (cognium-ai#189 §3, 2026-07).
  if (!disabledPasses.has('library-profile-xss-gate'))
    pipeline.add(new LibraryProfileXssGatePass());
  // cognium-dev #236 / #288: under `library/*`, drop the speculative
  // `interprocedural_param` / `constructor_field` sources.
  //
  // Ordering is load-bearing in BOTH directions:
  //   - AFTER `SinkFilterPass`, because the authoritative source list is that
  //     pass's result. `graph.ir.taint.sources` is never populated (the graph
  //     is constructed with empty taint arrays), so the original registration
  //     ahead of `SinkFilterPass` filtered an empty array and did nothing.
  //   - BEFORE `TaintPropagationPass`, because that is where flows are
  //     generated from `SinkFilterResult.sources`. Gating any later leaves
  //     flows alive that cite a source type no longer present in `sources[]`.
  //     Placing it before `InterproceduralPass` is NOT sufficient — the flows
  //     already exist by then. (#288)
  // No-op when profile is absent, `'unknown'`, or non-library shape.
  if (!disabledPasses.has('library-profile-source-gate'))
    pipeline.add(new LibraryProfileSourceGatePass());

  pipeline.add(new TaintPropagationPass(jsNames && jsOtherVariable(jsNames), rustFlows(tree.rootNode, language)));
  pipeline.add(new InterproceduralPass({
    enableEntryPointGate: options.enableEntryPointGate ?? true,
    jsFixedArgument: jsNames && jsFixedArguments(jsNames),
    jsParamReach: jsNames && jsParamReach(jsNames),
    goParameterReach: goParameterReach(tree.rootNode, language),
  }));
  // cognium-dev #292: drop flows whose only source is a bare function
  // parameter (`interprocedural_param`) unless `speculativeParamSources` is
  // set — the default path honours the #267 opt-in contract for every sink
  // type, not only the prompt seeding. Java / C# and recognised framework
  // handlers are exempt (see the pass header). Runs post-InterproceduralPass
  // so it filters the authoritative flow list; sources are left intact.
  if (!disabledPasses.has('param-source-flow-gate'))
    pipeline.add(new ParamSourceFlowGatePass(
      options.speculativeParamSources === true,
      jsNames && jsFixedArguments(jsNames),
      jsNames && jsInMemoryMapWrites(tree.rootNode, jsNames),
    ));
  // Python log_injection: drop flows that reach the log call only as len(x),
  // json.dumps(x) or the keys of a **kwargs dict (value shape, not content).
  if (!disabledPasses.has('value-shape-flow-gate'))
    pipeline.add(new ValueShapeFlowGatePass());
  // cognium-dev #245 RC1 (belt-and-suspenders): under `library/*`
  // profile, drop CWE-22 (`path_traversal`) flows whose source shape
  // is `interprocedural_param` / `constructor_field` — the same
  // speculative shapes `LibraryProfileSourceGatePass` (#236) already
  // drops from `graph.ir.taint.sources`. Belt-and-suspenders because
  // 170/246 CWE-22 H+C findings on the Tier 2 10-repo cohort
  // (cognium-ai#189 §4) carried an `interprocedural_param` source
  // with empty `source.code`. Runs post-`InterproceduralPass` so it
  // filters the authoritative `taint.flows` list. No-op when profile
  // is absent, `'unknown'`, or non-library shape.
  if (!disabledPasses.has('library-profile-cwe22-path-gate'))
    pipeline.add(new LibraryProfileCwe22PathGatePass());

  // Secret scanner runs after LanguageSourcesPass so the legacy Bash
  // `hardcoded-credential` findings are already in the dedup buffer.
  if (!disabledPasses.has('scan-secrets'))          pipeline.add(new ScanSecretsPass());

  // cognium-dev #264 Python receiver-taint: emits format_string
  // (CWE-134) findings for Python `.format(...)` calls whose
  // receiver appears in the constant-propagation tainted set.
  // Direct-finding emission (not sink emission) — no downstream flow
  // generation needed since the tainted set implicitly encodes the
  // source-to-receiver trace. Python-only; no-op on other languages.
  if (!disabledPasses.has('python-receiver-taint-format'))
    pipeline.add(new PythonReceiverTaintFormatPass());

  // Optional passes — can be disabled via disabledPasses
  if (!disabledPasses.has('dead-code'))             pipeline.add(new DeadCodePass());
  if (!disabledPasses.has('missing-await'))         pipeline.add(new MissingAwaitPass());
  if (!disabledPasses.has('n-plus-one'))            pipeline.add(new NPlusOnePass());
  if (!disabledPasses.has('missing-public-doc'))    pipeline.add(new MissingPublicDocPass());
  if (!disabledPasses.has('todo-in-prod'))          pipeline.add(new TodoInProdPass());
  if (!disabledPasses.has('string-concat-loop'))    pipeline.add(new StringConcatLoopPass());
  if (!disabledPasses.has('sync-io-async'))         pipeline.add(new SyncIoAsyncPass());
  if (!disabledPasses.has('unchecked-return'))      pipeline.add(new UncheckedReturnPass());
  if (!disabledPasses.has('null-deref'))            pipeline.add(new NullDerefPass());
  if (!disabledPasses.has('resource-leak'))         pipeline.add(new ResourceLeakPass());
  if (!disabledPasses.has('variable-shadowing'))    pipeline.add(new VariableShadowingPass());
  if (!disabledPasses.has('leaked-global'))         pipeline.add(new LeakedGlobalPass());
  if (!disabledPasses.has('unused-variable'))       pipeline.add(new UnusedVariablePass());
  if (!disabledPasses.has('dependency-fan-out'))    pipeline.add(new DependencyFanOutPass(passOpts.dependencyFanOut));
  if (!disabledPasses.has('stale-doc-ref'))         pipeline.add(new StaleDocRefPass());
  if (!disabledPasses.has('infinite-loop'))         pipeline.add(new InfiniteLoopPass(tree.rootNode));
  if (!disabledPasses.has('deep-inheritance'))      pipeline.add(new DeepInheritancePass());
  if (!disabledPasses.has('redundant-loop-computation')) pipeline.add(new RedundantLoopPass());
  if (!disabledPasses.has('unbounded-collection'))  pipeline.add(new UnboundedCollectionPass(passOpts.unboundedCollection));
  if (!disabledPasses.has('serial-await'))          pipeline.add(new SerialAwaitPass());
  if (!disabledPasses.has('react-inline-jsx'))      pipeline.add(new ReactInlineJsxPass());
  if (!disabledPasses.has('swallowed-exception'))   pipeline.add(new SwallowedExceptionPass());
  if (!disabledPasses.has('broad-catch'))           pipeline.add(new BroadCatchPass());
  if (!disabledPasses.has('unhandled-exception'))   pipeline.add(new UnhandledExceptionPass());
  if (!disabledPasses.has('double-close'))          pipeline.add(new DoubleClosePass());
  if (!disabledPasses.has('use-after-close'))       pipeline.add(new UseAfterClosePass());
  if (!disabledPasses.has('cleanup-verify'))        pipeline.add(new CleanupVerifyPass());
  if (!disabledPasses.has('missing-override'))      pipeline.add(new MissingOverridePass());
  if (!disabledPasses.has('unused-interface-method')) pipeline.add(new UnusedInterfaceMethodPass());
  if (!disabledPasses.has('blocking-main-thread'))  pipeline.add(new BlockingMainThreadPass());
  if (!disabledPasses.has('excessive-allocation'))  pipeline.add(new ExcessiveAllocationPass());
  if (!disabledPasses.has('missing-stream'))        pipeline.add(new MissingStreamPass());
  if (!disabledPasses.has('god-class'))             pipeline.add(new GodClassPass());
  if (!disabledPasses.has('naming-convention'))     pipeline.add(new NamingConventionPass(passOpts.namingConvention));
  if (!disabledPasses.has('security-headers'))      pipeline.add(new SecurityHeadersPass(passOpts.securityHeaders));
  if (!disabledPasses.has('spring4shell'))          pipeline.add(new Spring4ShellPass());
  if (!disabledPasses.has('insecure-cookie'))       pipeline.add(new InsecureCookiePass());
  if (!disabledPasses.has('weak-hash'))             pipeline.add(new WeakHashPass());
  if (!disabledPasses.has('weak-crypto'))           pipeline.add(new WeakCryptoPass());
  // Before `weak-random`, which skips the lines reported here.
  if (!disabledPasses.has('predictable-secret'))    pipeline.add(new PredictableSecretPass());
  if (!disabledPasses.has('weak-random'))           pipeline.add(new WeakRandomPass());
  if (!disabledPasses.has('weak-password-hash'))    pipeline.add(new WeakPasswordHashPass());
  if (!disabledPasses.has('weak-password-encoding')) pipeline.add(new WeakPasswordEncodingPass());
  if (!disabledPasses.has('plaintext-password-storage')) pipeline.add(new PlaintextPasswordStoragePass());
  if (!disabledPasses.has('cleartext-credential-transport')) pipeline.add(new CleartextCredentialTransportPass());
  if (!disabledPasses.has('tls-verify-disabled'))   pipeline.add(new TlsVerifyDisabledPass());
  if (!disabledPasses.has('module-side-effect'))    pipeline.add(new ModuleSideEffectPass());
  if (!disabledPasses.has('cache-no-vary'))         pipeline.add(new CacheNoVaryPass());
  if (!disabledPasses.has('jwt-verify-disabled'))   pipeline.add(new JwtVerifyDisabledPass());
  if (!disabledPasses.has('jwt-missing-expiry'))    pipeline.add(new JwtMissingExpiryPass());
  if (!disabledPasses.has('plaintext-password-encoder')) pipeline.add(new PlaintextPasswordEncoderPass());
  if (!disabledPasses.has('sensitive-data-in-log')) pipeline.add(new SensitiveDataInLogPass());
  if (!disabledPasses.has('redos-regex-literal'))   pipeline.add(new RedosRegexLiteralPass());
  if (!disabledPasses.has('hardcoded-secret-argument')) pipeline.add(new HardcodedSecretArgumentPass());
  // After the other CWE-798 layers: it skips a line they already reported.
  if (!disabledPasses.has('hardcoded-credential-value')) pipeline.add(new HardcodedCredentialValuePass());
  if (!disabledPasses.has('dom-unescaped-html'))    pipeline.add(new DomUnescapedHtmlPass());
  if (!disabledPasses.has('template-escaping-off')) pipeline.add(new TemplateEscapingOffPass());
  if (!disabledPasses.has('missing-auth-middleware')) pipeline.add(new MissingAuthMiddlewarePass());
  if (options.csharpActionWithoutAuth === true && !disabledPasses.has('csharp-action-without-auth')) {
    pipeline.add(new CsharpActionWithoutAuthPass());
  }
  if (options.goRouteWithoutAuth === true && !disabledPasses.has('go-route-without-auth')) {
    pipeline.add(new GoRouteWithoutAuthPass());
  }
  if (options.expressRouteWithoutAuth === true && !disabledPasses.has('express-route-without-auth')) {
    pipeline.add(new ExpressRouteWithoutAuthPass());
  }
  if (options.csharpUnrestrictedFileUpload === true && !disabledPasses.has('csharp-unrestricted-file-upload')) {
    pipeline.add(new CsharpUnrestrictedFileUploadPass());
  }
  if (options.expressCorsAllowList === true && !disabledPasses.has('express-cors-allow-list')) {
    pipeline.add(new ExpressCorsAllowListPass());
  }
  if (options.fastapiRouteWithoutAuth === true && !disabledPasses.has('fastapi-route-without-auth')) {
    pipeline.add(new FastapiRouteWithoutAuthPass());
  }
  if (options.flaskRouteWithoutAuth === true && !disabledPasses.has('flask-route-without-auth')) {
    pipeline.add(new FlaskRouteWithoutAuthPass());
  }
  if (options.djangoViewWithoutAuth === true && !disabledPasses.has('django-view-without-auth')) {
    pipeline.add(new DjangoViewWithoutAuthPass());
  }
  if (options.springHandlerWithoutAuth === true && !disabledPasses.has('spring-handler-without-auth')) {
    pipeline.add(new SpringHandlerWithoutAuthPass());
  }
  if (options.nextjsRouteWithoutAuth === true && !disabledPasses.has('nextjs-route-without-auth')) {
    pipeline.add(new NextjsRouteWithoutAuthPass());
  }
  if (options.fastapiCorsAllowList === true && !disabledPasses.has('fastapi-cors-allow-list')) {
    pipeline.add(new FastapiCorsAllowListPass());
  }
  if (options.springCrossOriginAllowList === true && !disabledPasses.has('spring-cross-origin-allow-list')) {
    pipeline.add(new SpringCrossOriginAllowListPass());
  }
  if (options.djangoCorsAllowAll === true && !disabledPasses.has('django-cors-allow-all')) {
    pipeline.add(new DjangoCorsAllowAllPass());
  }
  if (options.devserverNestjsCorsAllowList === true && !disabledPasses.has('devserver-nestjs-cors-allow-list')) {
    pipeline.add(new DevserverNestjsCorsAllowListPass());
  }
  if (options.aspnetMinimalApiWithoutAuth === true && !disabledPasses.has('aspnet-minimal-api-without-auth')) {
    pipeline.add(new AspnetMinimalApiWithoutAuthPass());
  }
  if (options.hardcodedCredentialCsharpGo === true && !disabledPasses.has('hardcoded-credential-csharp-go')) {
    pipeline.add(new HardcodedCredentialCsharpGoPass());
  }
  if (options.frontendRouteWithoutAuth === true && !disabledPasses.has('frontend-route-without-auth')) {
    pipeline.add(new FrontendRouteWithoutAuthPass());
  }
  if (options.flaskCorsAllowList === true && !disabledPasses.has('flask-cors-allow-list')) {
    pipeline.add(new FlaskCorsAllowListPass());
  }
  if (options.aspnetCorsAllowList === true && !disabledPasses.has('aspnet-cors-allow-list')) {
    pipeline.add(new AspnetCorsAllowListPass());
  }
  if (options.nextjsCorsAllowList === true && !disabledPasses.has('nextjs-cors-allow-list')) {
    pipeline.add(new NextjsCorsAllowListPass());
  }
  if (!disabledPasses.has('prototype-pollution'))   pipeline.add(new PrototypePollutionPass());
  if (!disabledPasses.has('csrf-protection-disabled')) pipeline.add(new CsrfProtectionDisabledPass());
  if (!disabledPasses.has('csrf-samesite-none-session')) pipeline.add(new CsrfSameSiteNoneSessionPass());
  if (!disabledPasses.has('xml-entity-expansion'))  pipeline.add(new XmlEntityExpansionPass(tree, options.pythonFixedImports?.get(filePath)));
  if (!disabledPasses.has('mass-assignment'))       pipeline.add(new MassAssignmentPass());
  if (!disabledPasses.has('info-disclosure-stacktrace')) pipeline.add(new InfoDisclosureStacktracePass());
  if (!disabledPasses.has('unrestricted-file-upload')) pipeline.add(new UnrestrictedFileUploadPass());
  if (options.uncontrolledResourceConsumption === true && !disabledPasses.has('uncontrolled-resource-consumption')) {
    pipeline.add(new UncontrolledResourceConsumptionPass(tree));
  }
  if (options.integerOverflow === true && !disabledPasses.has('integer-overflow')) {
    pipeline.add(new IntegerOverflowPass(tree));
  }
  if (!disabledPasses.has('missing-sanitizer-gate')) pipeline.add(new MissingSanitizerGatePass());
  if (!disabledPasses.has('insecure-deserialization-config')) pipeline.add(new InsecureDeserializationConfigPass());
  if (!disabledPasses.has('unsafe-formatter-deserialize')) pipeline.add(new UnsafeFormatterDeserializePass());

  // Run the pipeline. Merge caller-supplied Java manifests into resources so
  // the spring4shell pass can read a pom / Gradle file the same way
  // analyzeProject does from `options.resources` (#1659).
  // A Python file has no use for them, and gets the caller's map, which the
  // OpenAPI handlers are read from once.
  const pipelineResources = language === 'python' ? options.resources : resourcesWithJavaManifests(options);
  const { results, findings } = pipeline.run(graph, code, language, config, pipelineResources, {
    deadline: fileDeadline,
    onExpired: (phase) => new AnalysisTimeoutError(filePath, Date.now() - (fileDeadline - fileTimeoutMs), phase),
    beforePass: (phase) => meter.charge(phase),
  });

  const sinkFilter = results.get('sink-filter')    as SinkFilterResult;
  const interProc  = results.get('interprocedural') as InterproceduralPassResult;

  const taint: CircleIR['taint'] = {
    sources:    sinkFilter.sources,
    sinks:      [...sinkFilter.sinks, ...interProc.additionalSinks],
    sanitizers: sinkFilter.sanitizers,
    flows:      interProc.additionalFlows,
    interprocedural: interProc.interprocedural,
  };
  // cognium-dev#387 — per-method return verdicts for `generateFindings`.
  if (language === 'java') {
    const constProp = results.get('constant-propagation') as ConstantPropagatorResult | undefined;
    const summaries = constProp?.methodReturnSummaries ?? [];
    if (summaries.length > 0) taint.method_returns = summaries;
  }

  // cognium-dev #267 (speculative, OFF by default): client-less
  // prompt-construction flows — a function that returns/assigns an
  // instruction-literal concatenated with one of its own parameters builds
  // a prompt from untrusted input even with no LLM-client call. Emitted
  // directly (no call sink for the flow generators to match), deduped
  // against existing flows. Gated by `speculativeParamSources` so the
  // precision benchmarks never see it.
  if (options.speculativeParamSources === true) {
    const existingFlowKeys = new Set(
      (taint.flows ?? []).map(f => `${f.source_line}|${f.sink_line}|${f.sink_type}`),
    );
    const constructionFlows = detectPromptConstructionFlows(code.split('\n'), types).filter(
      f => !existingFlowKeys.has(`${f.source_line}|${f.sink_line}|${f.sink_type}`),
    );
    if (constructionFlows.length > 0) {
      taint.flows = [...(taint.flows ?? []), ...constructionFlows];
    }
  }

  // cognium-dev#999 — drop taint sinks, sources and flows that sit on a line
  // holding only a comment (doc comments quoting `JSON.parse(req.body)` and
  // the like). Line-scanning passes match raw text; the syntax tree knows the
  // line is a comment.
  const isCommentOnlyLine = makeCommentOnlyLineTest(tree.rootNode, code);
  taint.sinks = taint.sinks.filter(s => !isCommentOnlyLine(s.line));
  taint.sources = taint.sources.filter(s => !isCommentOnlyLine(s.line));
  if (taint.flows) {
    taint.flows = taint.flows.filter(f => !isCommentOnlyLine(f.sink_line) && !isCommentOnlyLine(f.source_line));
  }

  // #1793: a sink call that reads only values proven to hold no request data
  // (a `const` with a literal value, or the only parameter of an inline
  // callback over a literal array) is clean, though it reads a same-named
  // binding of the source variable.
  if ((language === 'javascript' || language === 'typescript') && taint.flows && taint.flows.length > 0) {
    taint.flows = dropJsShadowedNameFlows(taint.flows, taint.sources, taint.sinks, tree.rootNode);
  }

  // `<a href={x}>` / `<iframe src={x}>` / `<script src={x}>` are sinks for
  // browser and URL input only, and not where the URL is checked.
  // Data an HTTP client hands back (`res.data`, `await r.json()`, React state
  // set from it) reaching an HTML or URL sink is stored XSS.
  if (language === 'javascript' || language === 'typescript') {
    const response = findJsResponseDataFlows(tree.rootNode, code, taint.sinks);
    if (response.length > 0) {
      const have = new Set((taint.flows ?? []).map(f => `${f.source_line}|${f.sink_line}|${f.sink_type}`));
      const added = response.filter(f => !have.has(`${f.source_line}|${f.sink_line}|${f.sink_type}`));
      if (added.length > 0) taint.flows = [...(taint.flows ?? []), ...added];
    }
    gateJsxUrlAttributeFlows(taint, types, code, { calls, reactBlocksJavascriptUrls: reactBlocksJavascriptUrls(options.dependencyContext) });
    // Vue Router `route.path` / `fullPath` reach HTML sinks only.
    gateVueRoutePathFlows(taint, code);
  }

  // A database read is followed into an HTML response only (stored XSS), a
  // remote API response into SQL, command, path and HTML sinks; both at a
  // lower confidence than request input.
  if (language === 'javascript' || language === 'typescript') gateJsStoredContentFlows(taint, types, code, filePath, storedContent);

  // Express query values used as strings without a type check (CWE-1287).
  if (language === 'javascript' || language === 'typescript') {
    addUntypedQueryFlows(taint, findJsUntypedQueryFlows(code, language, { includeSpeculative: options.includeSpeculative === true }));
  }

  // Flask: a record loaded by a path id and deleted or changed with no
  // ownership check (CWE-639, speculative: only with `includeSpeculative`);
  // `form.populate_obj(record)` (CWE-915).
  if (language === 'python') {
    const authz = findFlaskAuthzFlows(tree.rootNode, code, {
      idor: options.includeSpeculative === true,
      ...(options.pythonOwnedModels ? { ownedModels: options.pythonOwnedModels } : {}),
    });
    for (const sink of authz.sinks) {
      if (!taint.sinks.some(s => s.line === sink.line && s.type === sink.type)) taint.sinks.push(sink);
    }
    const have = new Set((taint.flows ?? []).map(f => `${f.sink_line}|${f.sink_type}`));
    const added = authz.flows.filter(f => !have.has(`${f.sink_line}|${f.sink_type}`));
    if (added.length > 0) taint.flows = [...(taint.flows ?? []), ...added];
  }

  // The whole request body written by an ORM (`Model.create(req.body)`,
  // `db.update(t).set(obj)`) is mass assignment; explicit fields are not.
  if (language === 'javascript' || language === 'typescript') {
    if (taint.flows) taint.flows = dropFieldPickedMassAssignmentFlows(taint.flows, calls);
    const mass = findJsMassAssignment(tree.rootNode, code, options.jsOrmEvidence ? { file: filePath, evidence: options.jsOrmEvidence } : undefined);
    for (const sink of mass.sinks) {
      if (!taint.sinks.some(s => s.line === sink.line && s.type === sink.type)) taint.sinks.push(sink);
    }
    const have = new Set((taint.flows ?? []).filter(f => f.sink_type === 'mass_assignment').map(f => f.sink_line));
    const added = mass.flows.filter(f => !have.has(f.sink_line));
    if (added.length > 0) taint.flows = [...(taint.flows ?? []), ...added];
  }

  // Bash: the tag that #1995 gives a flow is set on the sink, from the text of the command.
  if (language === 'bash') tagBashOperatorSinks({ types, calls }, taint.sinks, code);

  // 3.105.0 — propagate tags from `TaintSink.tags` onto every emitted
  // `TaintFlowInfo.tags` so downstream consumers (CLI, SARIF) can apply
  // policy-aware rendering. Matched by (sink_line, sink_type). Sinks
  // without tags are no-ops; existing flow.tags are preserved.
  if (taint.flows && taint.flows.length > 0 && taint.sinks.length > 0) {
    const sinkTagsByKey = new Map<string, string[]>();
    for (const s of taint.sinks) {
      if (!s.tags || s.tags.length === 0) continue;
      sinkTagsByKey.set(`${s.line}:${s.type}`, s.tags);
    }
    if (sinkTagsByKey.size > 0) {
      for (const f of taint.flows) {
        const tags = sinkTagsByKey.get(`${f.sink_line}:${f.sink_type}`);
        if (tags) f.tags = [...new Set([...(f.tags ?? []), ...tags])];
      }
    }
  }

  // Template-engine sinks ran through the code-injection rules above; report
  // them, and the flows into them, as `template_injection` (CWE-1336).
  reportTemplateInjection(taint);

  // A flow from the program's own arguments or environment is tagged; a
  // report rates it medium at most (#1995).
  markToolArgumentFlows({ meta, types, calls, imports, taint, dfg }, code.split('\n'));

  // Python, JS/TS, Go: each flow lists the assignments that carry the value
  // from its source to its sink (`TaintFlowInfo.steps`).
  addFlowCarrierSteps({ meta, types, calls, dfg, taint }, code.split('\n'));

  const unresolved = detectUnresolved(calls, types, dfg);
  const enriched   = buildEnriched(types, calls, taint.sources, taint.sinks);

  // Compute software metrics (CK suite, Halstead, composite scores)
  const metricValues = new MetricRunner().run(
    { meta, types, calls, cfg, dfg, taint, imports, exports, unresolved, enriched },
    code,
    language
  );

  logger.debug('Analysis complete', {
    filePath,
    finalSources: taint.sources.length,
    finalSinks:   taint.sinks.length,
    flows:        taint.flows?.length ?? 0,
    unresolvedItems: unresolved.length,
  });

  // #145 PR B — opt-in per-file findings instrumentation. No-op unless
  // toggled via setFindingsInstrumentation(true). Strictly read-only.
  // Runs before the confidence filter + per-file cap so diagnostics observe
  // the uncapped, unfiltered stream.
  emitFindingsInstrumentation(filePath, findings, taint);

  // #153 pre-req (3.94.0) — confidence-based suppression. By default, drop
  // speculative (`confidence: 'medium' | 'low'`) findings; with
  // `options.includeSpeculative === true`, preserve the full stream for
  // downstream adjudication. Existing passes (which do not set `confidence`)
  // are treated as `'high'` and pass through unchanged.
  // cognium-dev#999 — a security finding whose line is only a comment is a
  // text match inside documentation, not code. Line 1 is exempt: file-level
  // findings (`missing-x-frame-options`, header checks) anchor there, and a
  // file often opens with a doc comment.
  const codeFindings = findings.filter(
    f => f.category !== 'security' || f.line <= 1 || !isCommentOnlyLine(f.line),
  );
  const verifiedFindings = applyConfidenceFilter(codeFindings, options.includeSpeculative === true);

  // #161/#165/#168 (3.105.0) — central library-API-surface downgrade. Findings
  // carrying the `library-api-surface:caller-responsibility` tag (emitted by
  // SinkFilterPass Stages 9e/9f/9g) are downgraded to medium/warning. Non-tagged
  // findings pass through unchanged. The pre-downgrade severity is preserved
  // on each downgraded finding as `original_severity` so the profile transform
  // below can restore it under `application` profile.
  const downgradedFindings = applyLibraryApiSurfaceDowngrade(verifiedFindings);

  // #169 (3.106.0) — project-profile-conditional transform. Under `library`
  // profile, eligible tagged findings get CRIT-protected bucketing; under
  // `application` profile, tagged findings are restored to `original_severity`.
  // `unknown` (default) is a no-op. See `docs/ARCHITECTURE.md` ADR-008.
  const profiledFindings = applyProjectProfileTransform(
    downgradedFindings,
    makeProfileResolver(options.projectProfile),
  );

  // cognium-dev #143 — note-level coalescer. Folds groups of ≥ 2
  // `level === 'note'` findings at the same (file, line) into a single
  // record, exposing the co-located rule_ids via `labels[]`. Mixed-
  // level groups (any warning/error present) pass through un-coalesced
  // so higher-severity visibility is never diminished. Idempotent when
  // rerun. Runs before the per-file finding cap so the cap sees the
  // coalesced count (not the pre-fold advisory-noise cardinality).
  const coalescedFindings = coalesceNoteLevelFindings(profiledFindings);

  // cognium-dev #1659 — drop spring4shell when a pom / Gradle file pins a
  // fixed Spring, then keep one finding per (rule, file, line).
  const versionGatedFindings = !(options.disabledPasses ?? []).includes('spring4shell')
    && springVersionVerdict(pipelineResources) === 'fixed'
    ? coalescedFindings.filter(f => f.rule_id !== 'spring4shell')
    : coalescedFindings;
  const dedupedFindings = dropFindingsWithFlow(dedupeFindingsByRuleFileLine(versionGatedFindings), taint.flows ?? []);

  // Minified JavaScript is build output, mostly a library somebody else wrote.
  // Its short names collide, so matches by name are noise, and nobody can fix
  // a line of it. It yields no taint; only credentials in it are reported.
  // What a script does when it is loaded stays too: a dropper hides in such files.
  // It takes the name and the long rows: `rate-min.js` is code somebody wrote, and
  // a long row under another name may be data.
  const minified = (language === 'javascript' || language === 'typescript') && isMinifiedBuild(filePath, code);
  if (minified) {
    meta.minified = true;
    taint.sources = [];
    taint.sinks = [];
    taint.sanitizers = [];
    taint.flows = [];
  }
  const reportedFindings = minified
    ? dedupedFindings.filter(f => f.rule_id.startsWith('hardcoded-credential') || f.rule_id === 'module-side-effect')
    : dedupedFindings;

  // #142 defensive per-file finding cap. If a file produces more than
  // `cap` findings, drop the individual results and emit a single
  // `saturated-file` advisory in their place. Default cap = 1000;
  // `perFileFindingCap: 0` disables.
  const cappedFindings = applyPerFileFindingCap(
    filePath,
    reportedFindings,
    options.perFileFindingCap ?? DEFAULT_PER_FILE_FINDING_CAP,
  );

  // cognium-dev #913 S5 — per-file OWASP map helpers (getTheValue + map shuffle).
  if (language === 'java' && (taint.flows ?? []).some(f => f.source_type === 'plugin_param')) {
    applySingleFileJavaMapConstantCallerGate(filePath, {
      meta, types, calls, cfg, dfg, taint, imports, exports, unresolved, enriched,
    }, code.split('\n'));
  }

  analysed = true;
  return {
    meta, types, calls, cfg, dfg, taint, imports, exports, unresolved, enriched,
    findings: cappedFindings.length > 0 ? cappedFindings : undefined,
    metrics: { file: filePath, metrics: metricValues },
    runtime_registrations: runtimeRegistrations.length > 0 ? runtimeRegistrations : undefined,
    ...(partialTypes.length > 0 ? { partial_types: partialTypes } : {}),
    parse_status: parseStatus,
  };
  } finally {
    if (!(analysed && keep?.(tree))) disposeTree(tree);
  }
}

/**
 * Empty IR for a file whose language has no grammar (#1307), with
 * `parse_status.state: 'unsupported'` so callers can tell it apart from a
 * clean file with no findings.
 */
function unsupportedLanguageIR(code: string, filePath: string, language: SupportedLanguage): CircleIR {
  return unsupportedSyntaxIR(code, filePath, language, `no ${language} grammar is available`);
}

function unsupportedSyntaxIR(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  reason: string,
): CircleIR {
  return {
    meta: extractMeta(code, null, filePath, language),
    types: [],
    calls: [],
    cfg: { blocks: [], edges: [] },
    dfg: { defs: [], uses: [] },
    taint: { sources: [], sinks: [] },
    imports: [],
    exports: [],
    unresolved: [],
    enriched: {},
    parse_status: {
      state: 'unsupported',
      reason,
      success: false,
      has_errors: false,
      error_count: 0,
      error_locations: [],
    },
  };
}

// ---------------------------------------------------------------------------
// HTML preprocessor
/**
 * Cross-file paths into a JS/TS write of a whole function parameter (see
 * `findJsMassAssignment`) are mass assignment only when the caller passes the
 * whole request body for that parameter: the path must start at a request
 * body read, and the call must hand that body (or a local bound to it whole)
 * to the parameter the write persists. A caller passing `{ name: body.name }`,
 * a parse result or another request value is not reported.
 */
/**
 * For each JS/TS file whose analysis has a remote API response source: the
 * line of the call that returned the response, by line of each read of its
 * text (`remoteResponseCallLines`), read from a fresh parse of the file.
 */
async function jsRemoteResponseCallLines(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLines: ReadonlyMap<string, string[]>,
): Promise<Map<string, Map<number, { callLine: number; name: string }>>> {
  const out = new Map<string, Map<number, { callLine: number; name: string }>>();
  for (const { file, analysis } of fileAnalyses) {
    const language = analysis.meta.language;
    if (language !== 'javascript' && language !== 'typescript') continue;
    if (!analysis.taint.sources.some(s => s.type === 'network_input' && isJsStoredContentSource(s))) continue;
    const lines = sourceLines.get(file);
    if (!lines) continue;
    const code = lines.join('\n');
    const tree = await parse(code, /\.[jt]sx$/i.test(file) ? 'tsx' : language);
    try {
      out.set(file, remoteResponseCallLines(jsStoredContentIndex(tree.rootNode, code)));
    } finally {
      disposeTree(tree);
    }
  }
  return out;
}

async function keepWholeBodyMassAssignmentPaths(
  fileAnalyses: Array<{ file: string; analysis: CircleIR }>,
  paths: TaintPath[],
  sourceLines: Map<string, string[]>,
): Promise<TaintPath[]> {
  if (!paths.some(p => p.sink.type === 'mass_assignment')) return paths;
  const byFile = new Map(fileAnalyses.map(f => [f.file, f.analysis]));
  const trees = new Map<string, Awaited<ReturnType<typeof parse>> | null>();
  const treeOf = async (file: string, language: string): Promise<Awaited<ReturnType<typeof parse>> | null> => {
    if (trees.has(file)) return trees.get(file) ?? null;
    const lines = sourceLines.get(file);
    const grammar: SupportedLanguage = /\.[jt]sx$/i.test(file) ? 'tsx' : language === 'typescript' ? 'typescript' : 'javascript';
    const tree = lines ? await parse(lines.join('\n'), grammar) : null;
    trees.set(file, tree);
    return tree;
  };
  try {
    const kept: TaintPath[] = [];
    for (const p of paths) {
      if (p.sink.type !== 'mass_assignment') { kept.push(p); continue; }
      const sinkIr = byFile.get(p.sink.file);
      const sink = sinkIr?.taint.sinks.find(s =>
        s.line === p.sink.line && s.type === 'mass_assignment' && s.location.startsWith(JS_MASS_ASSIGNMENT_SINK));
      if (!sinkIr || !sink) { kept.push(p); continue; }
      const callerIr = byFile.get(p.source.file);
      const lang = callerIr?.meta.language;
      if (p.source.type !== 'http_body' || !callerIr || (lang !== 'javascript' && lang !== 'typescript')) continue;
      const method = sinkIr.types.flatMap(t => t.methods)
        .filter(m => m.start_line <= sink.line && sink.line <= m.end_line)
        .sort((a, b) => b.start_line - a.start_line)[0];
      const param = sink.location.slice(sink.location.lastIndexOf(': ') + 2);
      const index = method ? method.parameters.findIndex(x => x.name === param) : -1;
      if (!method || index < 0) continue;
      const callerHops = p.hops.filter(h => h.file === p.source.file);
      const callLine = callerHops.length > 0 ? callerHops[callerHops.length - 1]!.line : p.source.line;
      const tree = await treeOf(p.source.file, lang);
      const whole = tree ? jsWholeBodyArgument(tree.rootNode, callLine, method.name, index) : null;
      if (!whole || whole.bag.startPosition.row + 1 !== p.source.line) continue;
      // The locals the body passed through on its way to the call (`const record: Account = payload`).
      const callAt = p.hops.findIndex(h => h.file === p.source.file && h.line === callLine);
      const callHop = callAt >= 0 ? p.hops[callAt]! : undefined;
      if (callHop) {
        const lines = sourceLines.get(p.source.file) ?? [];
        const have = new Set(p.hops.filter(h => h.file === p.source.file).map(h => h.line));
        const added = whole.steps
          .filter(st => !have.has(st.line) && st.line > p.source.line && st.line < callLine)
          .map(st => ({ file: p.source.file, method: callHop.method, line: st.line, code: (lines[st.line - 1] ?? '').trim(), variable: st.name }));
        if (added.length > 0) p.hops = [...p.hops.slice(0, callAt), ...added, ...p.hops.slice(callAt)];
      }
      kept.push(p);
    }
    return kept;
  } finally {
    for (const t of trees.values()) disposeTree(t);
  }
}

/**
 * JS/TS (#1893): without the cross-file paths into a query with an array of
 * bound values whose text the call decides by fixed texts alone, as in
 * `repo.list(COLUMNS[req.query.sort] || 'name', req.query.id)`.
 */
async function dropFixedQueryPaths(projectGraph: ProjectGraph, paths: TaintPath[], sourceLines: Map<string, string[]>): Promise<TaintPath[]> {
  const trees = new Map<string, { tree: Tree; isFixed: JsFixedArgument }>();
  try {
    const kept: TaintPath[] = [];
    for (const p of paths) {
      const drop = p.sink.type === 'sql_injection' && await givesFixedQuery(p);
      if (!drop) kept.push(p);
    }
    return kept;
  } finally {
    for (const { tree } of trees.values()) disposeTree(tree);
  }

  async function givesFixedQuery(p: TaintPath): Promise<boolean> {
    const graph = projectGraph.getGraph(p.sink.file);
    const code = sourceLines.get(p.sink.file)?.join('\n');
    const call = p.hops.filter(h => h.file !== p.sink.file).pop();
    const lines = call && sourceLines.get(call.file);
    if (!graph || code === undefined || !lines) return false;
    const sinks = graph.ir.taint.sinks.filter(s => s.type === p.sink.type && s.line === p.sink.line && boundQueryText(graph, s) !== undefined);
    const method = graph.ir.types.flatMap(t => t.methods)
      .filter(m => m.start_line <= p.sink.line && p.sink.line <= m.end_line)
      .sort((a, b) => b.start_line - a.start_line)[0];
    if (sinks.length === 0 || !method) return false;
    let caller = trees.get(call.file);
    if (!caller) {
      const language = projectGraph.getIR(call.file)?.meta.language;
      if (language !== 'javascript' && language !== 'typescript') return false;
      const tree = await parse(lines.join('\n'), /\.[jt]sx$/i.test(call.file) ? 'tsx' : language);
      caller = { tree, isFixed: jsFixedArguments(lazyJsBindings(tree.rootNode)) };
      trees.set(call.file, caller);
    }
    const { isFixed } = caller;
    return sinks.every(s => onlyBindsParameters(graph, code, method, s, index => isFixed(method.name, call.line - 1, index)));
  }
}

// ---------------------------------------------------------------------------

/**
 * Analyze an HTML-grammar markup file (`.html`, `.htm`, `.xhtml`, `.vue`)
 * by extracting script blocks and event handlers, delegating JS analysis
 * to the standard pipeline, and running attribute-level security checks.
 *
 * Vue SFCs reuse this path because `<template>` / `<script>` / `<style>`
 * blocks parse identically under tree-sitter-html (cognium-dev #184).
 */
async function analyzeMarkupFile(
  code: string,
  filePath: string,
  options: AnalyzerOptions,
  language: SupportedLanguage,
): Promise<CircleIR> {
  logger.debug('Analyzing markup file', { filePath, language, codeLength: code.length });

  // Parse with the HTML grammar (Vue SFCs are HTML-syntax-wrapped).
  const tree = await parse(code, 'html');
  try {
  const meta = extractMeta(code, tree, filePath, language);

  const htmlParseStatus = extractParseStatus(tree);
  if (htmlParseStatus.has_errors) {
    logger.warn('Partial parse — IR may be incomplete', {
      filePath,
      language,
      errorCount: htmlParseStatus.error_count,
      firstErrorLine: htmlParseStatus.error_locations[0]?.line,
    });
  }

  // Extract script blocks and event handlers
  const { scriptBlocks, eventHandlers } = extractHtmlContent(tree.rootNode);

  logger.debug('HTML extraction', {
    filePath,
    inlineScripts: scriptBlocks.filter(b => b.kind === 'inline').length,
    externalScripts: scriptBlocks.filter(b => b.kind === 'external-src').length,
    eventHandlers: eventHandlers.length,
  });

  // Analyze each inline script block via standard JS pipeline
  const scriptResults: ScriptBlockResult[] = [];
  const analyzedBlocks: Array<{ code: string; lang: SupportedLanguage; lineOffset: number; ir: CircleIR }> = [];
  const scriptParseIssues: Array<{ lineOffset: number; status: ExtractedParseStatus }> = [];

  for (const block of scriptBlocks) {
    if (block.kind !== 'inline' || !block.code.trim()) continue;

    // Determine script language from type/lang attribute
    const scriptLang: SupportedLanguage =
      block.scriptType === 'ts' || block.scriptType === 'typescript' ||
      block.scriptType === 'text/typescript'
        ? 'typescript'
        : 'javascript';

    let scriptTree: Tree | null = null;
    try {
      scriptTree = await parse(block.code, scriptLang);
      const scriptParseStatus = extractParseStatus(scriptTree);
      if (scriptParseStatus.has_errors) {
        scriptParseIssues.push({ lineOffset: block.lineOffset, status: scriptParseStatus });
      }
      const ir = await analyze(block.code, filePath, scriptLang, options);
      scriptResults.push({ ir, lineOffset: block.lineOffset });
      analyzedBlocks.push({ code: block.code, lang: scriptLang, lineOffset: block.lineOffset, ir });
    } catch (e) {
      logger.warn('Failed to analyze script block', {
        filePath,
        lineOffset: block.lineOffset,
        error: e instanceof Error ? e.message : String(e),
      });
    } finally {
      disposeTree(scriptTree);
    }
  }

  // Analyze inline event handlers (wrap in synthetic function)
  for (const handler of eventHandlers) {
    const wrappedCode = `function __${handler.eventName}_handler() { ${handler.code} }`;
    try {
      const ir = await analyze(wrappedCode, filePath, 'javascript', options);
      scriptResults.push({ ir, lineOffset: handler.line });
    } catch (e) {
      logger.warn('Failed to analyze event handler', {
        filePath,
        eventName: handler.eventName,
        line: handler.line,
        error: e instanceof Error ? e.message : String(e),
      });
    }
  }

  // Run attribute-level security checks
  const attributeFindings = runHtmlAttributeSecurityChecks(tree.rootNode, filePath);
  if (language === 'html' && !options.disabledPasses?.includes('template-escaping-off')) {
    attributeFindings.push(...templateBlocksEscapingOff(code, filePath).map(at => escapingOffFinding(filePath, at)));
  }

  // Vue-only: a `<template>` binding that writes raw HTML (`v-html`,
  // `:innerHTML`, …) is a DOM sink for its expression. Each script block is
  // re-analysed as a probe in which those bindings are sinks, and the flows
  // that reach them are reported at the template line.
  const templateFlows: TaintFlowInfo[] = [];
  const templateSinks: TaintSink[] = [];
  const templateSources: TaintSource[] = [];
  if (language === 'vue') {
    const bindings = collectVueHtmlBindings(tree.rootNode);
    for (const block of bindings.length > 0 ? analyzedBlocks : []) {
      let scriptTree: Awaited<ReturnType<typeof parse>> | null = null;
      try {
        scriptTree = await parse(block.code, block.lang);
        for (const probe of buildVueTemplateProbes(block.code, scriptTree.rootNode, bindings)) {
          const probeIr = await analyze(probe.code, filePath, block.lang, options);
          const mapped = mapVueProbeFlows(probeIr, probe, block.lineOffset, block.ir);
          templateFlows.push(...mapped.flows);
          templateSinks.push(...mapped.sinks.filter(s => !templateSinks.some(t => t.line === s.line)));
          templateSources.push(...mapped.sources);
        }
      } catch (e) {
        logger.warn('Failed to analyze Vue template bindings', {
          filePath,
          lineOffset: block.lineOffset,
          error: e instanceof Error ? e.message : String(e),
        });
      } finally {
        disposeTree(scriptTree);
      }
    }
  }

  // Merge everything
  const result = mergeHtmlResults(meta, scriptResults, attributeFindings);
  result.parse_status = mergeMarkupFileParseStatus(htmlParseStatus, scriptParseIssues);
  // Script IR is merged with HTML line offsets; metrics run on that combined
  // graph so inline `<script>` functions emit `cyclomatic_complexity`.
  const metricValues = new MetricRunner().run(result, code, language);
  result.metrics = { file: filePath, metrics: metricValues };
  // A `<script setup>` binding the template reads is used, not unused.
  if (language === 'vue' && result.findings) {
    const template = vueTemplateText(tree.rootNode, code);
    result.findings = result.findings.filter(f => {
      const name = f.rule_id === 'unused-variable' ? f.evidence?.variable : undefined;
      if (typeof name !== 'string' || !/^[A-Za-z_$][\w$]*$/.test(name)) return true;
      return !new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(template);
    });
    if (result.findings.length === 0) result.findings = undefined;
  }
  if (templateFlows.length > 0) {
    result.taint.flows = [...(result.taint.flows ?? []), ...templateFlows];
    result.taint.sinks.push(...templateSinks);
    for (const src of templateSources) {
      if (!result.taint.sources.some(s => s.line === src.line && s.type === src.type)) result.taint.sources.push(src);
    }
  }

  logger.debug('HTML analysis complete', {
    filePath,
    scriptBlocks: scriptResults.length,
    attributeFindings: attributeFindings.length,
    totalFindings: result.findings?.length ?? 0,
  });

  return result;
  } finally {
    disposeTree(tree);
  }
}

// ---------------------------------------------------------------------------
// Simplified API response format
// ---------------------------------------------------------------------------

/**
 * Analyze code and return a simplified API response format.
 */
export async function analyzeForAPI(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: AnalyzerOptions = {}
): Promise<AnalysisResponse> {
  const startTime = performance.now();

  if (!initialized) {
    await initAnalyzer(options);
  }

  const parseStart = performance.now();
  const tree = await parse(code, language);
  const parseTime = performance.now() - parseStart;

  try {
  const analysisStart = performance.now();

  const nodeCache = collectAllNodes(tree.rootNode, getNodeTypesForLanguage(language));

  const types = extractTypes(tree, nodeCache, language);
  const calls = extractCalls(tree, nodeCache, language);

  // Run constant propagation
  const constPropResult = analyzeConstantPropagation(tree, code);

  const config = options.taintConfig ?? getDefaultConfig();
  // #1728: no C taint rules exist yet; unscoped patterns would match C calls by bare name.
  const taint: Taint = language === 'c'
    ? { sources: [], sinks: [], sanitizers: [] }
    : analyzeTaint(calls, types, config, undefined, language, code, undefined,
      language === 'javascript' || language === 'typescript' ? jsSanitizerWrappers(lazyJsBindings(tree.rootNode)) : undefined,
      rawQueryText(tree.rootNode, language));

  // Filter sinks in dead code
  let filteredSinks = taint.sinks.filter(sink => !constPropResult.unreachableLines.has(sink.line));
  if ((language === 'javascript' || language === 'typescript') && isMinifiedBuild(filePath, code)) {
    taint.sources = [];
    filteredSinks = [];
  }

  // Filter sinks whose arguments are proven clean (string literals, constants, etc.)
  filteredSinks = filterCleanVariableSinks(
    filteredSinks,
    calls,
    constPropResult.tainted,
    constPropResult.symbols,
    undefined,
    constPropResult.sanitizedVars,
    constPropResult.synchronizedLines
  );

  // Filter sinks wrapped by sanitizers on the same line
  filteredSinks = filterSanitizedSinks(filteredSinks, taint.sanitizers ?? [], calls, taint.sources, language,
    language === 'javascript' || language === 'typescript' ? jsLineValues(tree.rootNode) : undefined);

  // Python: reduce XPath false-positives using forward taint propagation +
  // apostrophe-guard sanitizer detection.
  let pythonTaintedVars: Map<string, number> = new Map();
  if (language === 'python') {
    pythonTaintedVars = buildPythonTaintedVars(code);
    const pythonSanitizedVars = buildPythonSanitizedVars(code, pythonTaintedVars);
    const sourceLines = code.split('\n');
    filteredSinks = filteredSinks.filter(sink => {
      if (sink.type !== 'xpath_injection') return true;
      const sinkLineText = sourceLines[sink.line - 1] ?? '';
      // cognium-dev#458 — a tainted-var key can be a Python starred parameter
      // (`*args`, `**kwargs`, `**httplib_request_kw`), and `*` is a regex
      // quantifier, so an unescaped `new RegExp(\`\\b${v}\\b\`)` throws
      // "Nothing to repeat" and (via analyzeForAPI) fails the whole project
      // closed. Escape every interpolated key before compiling. A starred key
      // never matches a `\b`-anchored sink line, so this only fixes the crash;
      // it changes no finding.
      const taintedVarOnLine = [...pythonTaintedVars.keys()].find(v =>
        new RegExp(`\\b${escapeRegExp(v)}\\b`).test(sinkLineText)
      );
      if (!taintedVarOnLine) return false;
      if (pythonSanitizedVars.has(taintedVarOnLine)) return false;
      const escVar = escapeRegExp(taintedVarOnLine);
      if (new RegExp(`\\.xpath\\s*\\([^)]*\\b\\w+\\s*=\\s*\\b${escVar}\\b`).test(sinkLineText)) return false;
      return true;
    });
  }

  // Generate vulnerabilities from source-sink pairs
  const vulnerabilities = findVulnerabilities(taint.sources, filteredSinks, calls, constPropResult);

  // Python: detect trust boundary violations (flask.session[key] = taintedVal)
  if (language === 'python') {
    const trustViolations = findPythonTrustBoundaryViolations(code, pythonTaintedVars);
    for (const v of trustViolations) {
      const alreadyReported = vulnerabilities.some(
        existing => existing.sink.line === v.sinkLine && existing.type === 'trust_boundary'
      );
      if (!alreadyReported) {
        vulnerabilities.push({
          type: 'trust_boundary',
          cwe: 'CWE-501',
          severity: 'medium',
          source: { line: v.sourceLine, type: 'http_param' },
          sink: { line: v.sinkLine, type: 'trust_boundary' },
          confidence: 0.85,
        });
      }
    }
  }

  const analysisTime = performance.now() - analysisStart;
  const totalTime = performance.now() - startTime;

  return {
    success: true,
    analysis: {
      sources: taint.sources,
      sinks: filteredSinks,
      vulnerabilities,
    },
    meta: {
      parseTimeMs: Math.round(parseTime),
      analysisTimeMs: Math.round(analysisTime),
      totalTimeMs: Math.round(totalTime),
    },
  };
  } finally {
    disposeTree(tree);
  }
}

// ---------------------------------------------------------------------------
// Vulnerability matching (used by analyzeForAPI)
// ---------------------------------------------------------------------------

/**
 * Find potential vulnerabilities by matching sources to sinks.
 */
function findVulnerabilities(
  sources: CircleIR['taint']['sources'],
  sinks: CircleIR['taint']['sinks'],
  calls?: CircleIR['calls'],
  constPropResult?: { tainted: Set<string>; symbols: Map<string, { type: string; value: unknown }> }
): Vulnerability[] {
  const vulnerabilities: Vulnerability[] = [];

  const sourceToSinkMapping: Record<string, string[]> = {
    http_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'xpath_injection', 'ldap_injection', 'ssrf'],
    http_body: ['sql_injection', 'command_injection', 'deserialization', 'xxe', 'xss', 'code_injection'],
    http_header: ['sql_injection', 'xss', 'ssrf'],
    http_cookie: ['sql_injection', 'xss'],
    http_path: ['path_traversal', 'sql_injection', 'ssrf', 'command_injection'],
    http_query: ['sql_injection', 'command_injection', 'xss', 'ssrf'],
    io_input: ['command_injection', 'path_traversal', 'deserialization', 'xxe', 'code_injection', 'xss'],
    env_input: ['command_injection', 'path_traversal'],
    db_input: ['xss', 'sql_injection'],
    file_input: ['deserialization', 'xxe', 'path_traversal', 'command_injection', 'code_injection', 'xss'],
    network_input: ['sql_injection', 'command_injection', 'xss', 'ssrf'],
    config_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'ssrf'],
    interprocedural_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'xpath_injection', 'ldap_injection', 'ssrf', 'code_injection'],
    plugin_param: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'code_injection'],
    constructor_field: ['sql_injection', 'command_injection', 'path_traversal', 'xss', 'xpath_injection', 'ldap_injection', 'ssrf', 'code_injection', 'deserialization', 'xxe'],
  };

  for (const source of sources) {
    const potentialSinks = sourceToSinkMapping[source.type] ?? [];

    for (const sink of sinks) {
      if (potentialSinks.includes(ruleSinkType(sink.type))) {
        // Check if we have constant propagation data to verify actual taint flow
        if (calls && constPropResult) {
          const sinkCall = calls.find(c => c.location.line === sink.line);
          if (sinkCall) {
            if (sink.type === 'sql_injection' && sinkCall.arguments.length > 0) {
              const queryArg = sinkCall.arguments[0];
              if (queryArg.variable) {
                const isConstant = constPropResult.symbols.has(queryArg.variable) &&
                  constPropResult.symbols.get(queryArg.variable)?.type === 'string';
                const isTainted = constPropResult.tainted.has(queryArg.variable);
                if (isConstant && !isTainted) {
                  continue;
                }
              }
              if (queryArg.expression) {
                const hasConcatenation = queryArg.expression.includes('+');
                if (!hasConcatenation) {
                  const anyArgTainted = sinkCall.arguments.some(arg =>
                    arg.variable && constPropResult.tainted.has(arg.variable)
                  );
                  if (!anyArgTainted || !queryArg.expression?.includes('+')) {
                    const queryValue = constPropResult.symbols.get(queryArg.variable || '')?.value;
                    if (typeof queryValue === 'string' &&
                        (queryValue.includes('?') || queryValue.includes('$') || queryValue.includes(':'))) {
                      continue;
                    }
                  }
                }
              }
            }
          }
        }

        const confidence = calculateVulnConfidence(source, sink);

        vulnerabilities.push({
          type: sink.type,
          cwe: sink.cwe,
          severity: capSeverityForSource(
            sink.confidence > 0.9 ? 'critical' : 'high',
            source.type,
            ruleSinkType(sink.type),
          ),
          source: {
            line: source.line,
            type: source.type,
          },
          sink: {
            line: sink.line,
            type: sink.type,
          },
          confidence,
        });
      }
    }
  }

  // Deduplicate vulnerabilities
  const vulnMap = new Map<string, typeof vulnerabilities[0]>();
  for (const vuln of vulnerabilities) {
    const key = `${vuln.source.line}:${vuln.sink.line}:${vuln.type}`;
    const existing = vulnMap.get(key);
    if (!existing || vuln.confidence > existing.confidence) {
      vulnMap.set(key, vuln);
    }
  }
  const dedupedVulns = Array.from(vulnMap.values());
  dedupedVulns.sort((a, b) => b.confidence - a.confidence);

  return dedupedVulns;
}

function calculateVulnConfidence(
  source: CircleIR['taint']['sources'][0],
  sink: CircleIR['taint']['sinks'][0]
): number {
  let confidence = 0.5;
  const lineDiff = Math.abs(source.line - sink.line);
  if (lineDiff < 10) {
    confidence += 0.3;
  } else if (lineDiff < 50) {
    confidence += 0.15;
  }
  if (source.severity === 'high') {
    confidence += 0.1;
  }
  confidence = confidence * sink.confidence;
  return Math.min(confidence, 1.0);
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

/**
 * Check if the analyzer is initialized.
 */
export function isAnalyzerInitialized(): boolean {
  return initialized;
}

/**
 * Reset the analyzer (mainly for testing).
 */
export function resetAnalyzer(): void {
  initialized = false;
}

// ---------------------------------------------------------------------------
// Project-level analysis (multi-file)
// ---------------------------------------------------------------------------

/**
 * Analyze a set of files as a project, finding cross-file taint flows.
 *
 * Runs single-file `analyze()` on each file in order, then uses
 * `ProjectGraph` + `CrossFileResolver` to surface flows that cross file
 * boundaries.  The per-file `CircleIR` outputs are preserved unchanged in
 * `ProjectAnalysis.files`.
 *
 * `findings` is always empty — it requires LLM enrichment which is out of
 * scope for this library (see CLAUDE.md and SPEC.md section 11).
 */
export async function analyzeProject(
  files: Array<{ code: string; filePath: string; language: SupportedLanguage }>,
  options: AnalyzerOptions = {},
): Promise<ProjectAnalysis> {
  // Trees the per-file phase hands to the HTTP-route phase; whatever is left is disposed here.
  const keptTrees = new Map<string, Tree>();
  try {
    return await analyzeProjectKeepingTrees(files, options, keptTrees);
  } finally {
    for (const t of keptTrees.values()) disposeTree(t);
  }
}

async function analyzeProjectKeepingTrees(
  files: Array<{ code: string; filePath: string; language: SupportedLanguage }>,
  options: AnalyzerOptions,
  keptTrees: Map<string, Tree>,
): Promise<ProjectAnalysis> {
  const fileAnalyses: Array<{ file: string; analysis: CircleIR }> = [];
  const timedOutFiles: Array<{ file: string; elapsed_ms: number; phase: string }> = [];
  const failedFiles: Array<{ file: string; message: string }> = [];
  const workBudgetFiles: Array<{ file: string; work: number; budget: number; phase: string }> = [];
  const projectGraph = new ProjectGraph();
  const sourceLinesByFile = new Map<string, string[]>();
  // Page → its <script src> values, so a script only a page loads is in use.
  const scriptSrcsByPage = new Map<string, string[]>();

  // 1. Per-file analysis
  //    #366 — optional wall-clock bound. The check is between files, which is
  //    the only interruption point available without threads: `analyze()` is
  //    synchronous once entered. That is sufficient here because no single
  //    file is the problem — on nifi's 5435 files not one exceeded 3s; the
  //    cost is the aggregate.
  const perFileBudgetMs = options.perFileBudgetMs ?? 0;
  const perFileStart = Date.now();
  let perFileBudgetExceeded = false;
  // #424 — size ceiling. Both default to 0 (off), so an existing caller sees
  // no change. Checked BEFORE `analyze()` so the file that would cross the
  // ceiling is never added, keeping the retained set within the budget.
  const maxProjectSourceChars = options.maxProjectSourceChars ?? 0;
  const maxProjectFiles = options.maxProjectFiles ?? 0;
  let projectSourceChars = 0;
  let projectSizeBudgetExceeded = false;
  // A servlet can wrap the response in a `PrintStream` and pass it to a helper
  // in another file, so whether a Java print to a `PrintStream` is xss is
  // decided for the whole project, not per file (sink filter Stage 15e).
  const fileOptions: AnalyzerOptions = {
    ...options,
    ...(options.javaOpensResponseStream === undefined && javaProjectOpensResponseStream(files) ? { javaOpensResponseStream: true } : {}),
    // JS/TS: what each project module defines as an ORM model, repository or data source.
    ...(options.jsOrmEvidence === undefined ? { jsOrmEvidence: jsOrmEvidence(files) } : {}),
    // Python: constants of other modules that build the path of a parsed XML file (#1758).
    ...(options.pythonFixedImports === undefined && !options.analyzeFile && !(options.disabledPasses ?? []).includes('xml-entity-expansion')
      ? { pythonFixedImports: await pythonFixedImports(files) }
      : {}),
    // Python: a `url_for` of the project that a star import brings in (#1812).
    ...(options.pythonStarNames === undefined && !options.analyzeFile ? { pythonStarNames: pythonStarNames(files) } : {}),
    // The Flask IDOR rule needs to know which models are owned, which another
    // module (`models.py`) usually declares.
    ...(options.includeSpeculative === true && options.pythonOwnedModels === undefined
      ? { pythonOwnedModels: pythonProjectOwnedModels(files) }
      : {}),
  };
  // The HTTP-route phase (2.3.6) reads the trees of the backend and client
  // files again: keep them from this loop instead of parsing twice. Only an
  // in-process analysis has them, and they are disposed after that phase.
  const treeFiles = !options.analyzeFile && !(options.disabledPasses ?? []).includes('cross-service-taint')
    ? crossServiceTreeFiles(files) : new Set<string>();
  let startedFiles = 0;
  for (const { code, filePath, language } of files) {
    if (maxProjectFiles > 0 && fileAnalyses.length >= maxProjectFiles) {
      projectSizeBudgetExceeded = true;
      logger.warn('analyzeProject: file-count ceiling reached, skipping remaining files', {
        analysed: fileAnalyses.length,
        total: files.length,
        maxProjectFiles,
      });
      break;
    }
    if (maxProjectSourceChars > 0 && projectSourceChars + code.length > maxProjectSourceChars) {
      projectSizeBudgetExceeded = true;
      logger.warn('analyzeProject: source-size ceiling reached, skipping remaining files', {
        analysed: fileAnalyses.length,
        total: files.length,
        sourceChars: projectSourceChars,
        maxProjectSourceChars,
      });
      break;
    }
    // The first file always runs: the work before this loop may already have
    // spent a small budget, and a scan of no files tells the caller nothing.
    if (perFileBudgetMs > 0 && startedFiles > 0 && Date.now() - perFileStart > perFileBudgetMs) {
      perFileBudgetExceeded = true;
      logger.warn('analyzeProject: per-file budget exceeded, skipping remaining files', {
        analysed: fileAnalyses.length,
        total: files.length,
        budgetMs: perFileBudgetMs,
      });
      break;
    }
    startedFiles++;
    let ir: CircleIR;
    const keep = treeFiles.has(filePath)
      ? (tree: Tree): boolean => { keptTrees.set(filePath, tree); return true; }
      : undefined;
    try {
      ir = options.analyzeFile
        ? await options.analyzeFile(code, filePath, language)
        : await analyzeKeepingTree(code, filePath, language, fileOptions, keep);
    } catch (err) {
      if (err instanceof AnalysisTimeoutError) {
        timedOutFiles.push({ file: filePath, elapsed_ms: err.elapsedMs, phase: err.phase });
        logger.warn('analyzeProject: file analysis timed out, skipping it', {
          file: filePath, elapsedMs: err.elapsedMs, phase: err.phase,
        });
        continue;
      }
      if (err instanceof AnalysisWorkBudgetError) {
        workBudgetFiles.push({ file: filePath, work: err.work, budget: err.budget, phase: err.phase });
        logger.warn('analyzeProject: file passed its work budget, skipping it', {
          file: filePath, work: err.work, budget: err.budget, phase: err.phase,
        });
        continue;
      }
      const message = err instanceof Error ? err.message : String(err);
      failedFiles.push({ file: filePath, message });
      logger.warn('analyzeProject: file analysis failed, skipping it', {
        file: filePath, message,
      });
      continue;
    }
    fileAnalyses.push({ file: filePath, analysis: ir });
    projectGraph.addFile(filePath, new CodeGraph(ir));
    sourceLinesByFile.set(filePath, code.split('\n'));
    projectSourceChars += code.length;
    if (language === 'html' || language === 'vue') {
      const srcs = extractScriptSrcs(code);
      if (srcs.length > 0) scriptSrcsByPage.set(filePath, srcs);
    }
  }

  // 1.4 — Python: a request value that a view hands to a template that prints it
  //     raw (`{{ query|safe }}`). Only a view that names such a template is
  //     analysed again, with the value in place of the call.
  const rawPages = rawTemplates(files);
  if (rawPages.length > 0) {
    const codeOf = new Map(files.map(f => [f.filePath, f.code]));
    for (const { file, analysis } of fileAnalyses) {
      if (analysis.meta.language !== 'python') continue;
      const probe = rawTemplateProbe(codeOf.get(file) ?? '', file, rawPages);
      if (!probe) continue;
      const ir = await analyze(probe.code, file, 'python', fileOptions);
      const known = analysis.taint.flows ?? [];
      const flows = rawTemplateFlows(ir.taint.flows ?? [], probe.rows, known);
      if (flows.length === 0) continue;
      const has = (line: number): boolean => analysis.taint.sinks.some(s => s.type === 'xss' && s.line === line);
      analysis.taint.sinks = [...analysis.taint.sinks, ...ir.taint.sinks.filter(s => s.type === 'xss' && flows.some(f => f.sink_line === s.line) && !has(s.line))];
      analysis.taint.flows = [...known, ...flows];
    }
  }

  // 1.45 — Django: a column that a template prints raw and a view fills from
  //     the request.
  for (const [file, findings] of storedMarkupFindings(files)) {
    const analysis = fileAnalyses.find(f => f.file === file)?.analysis;
    if (analysis) analysis.findings = [...(analysis.findings ?? []), ...findings];
  }

  // 1.5 (#637) — a C# call that resolves to a method in another project file
  //     is not an `external_taint_escape`; drop it before the cross-file phase
  //     so the callee-reach check decides what is reported. Java and TypeScript
  //     do the same for a call through an injected receiver, and JS/TS for a
  //     call through an import to a function another module exports. The
  //     resolver reads TypeScript injected receivers and a JS/TS module's
  //     default export from source text, so it gets the lines first.
  projectGraph.resolver.setSourceLines(sourceLinesByFile);
  dropEscapesToProjectCallees(fileAnalyses, projectGraph);

  // 1.51 — Java: a path a helper of another file confines to its directory, and
  //     a mapper call whose SQL binds every value, are no sinks. Before the
  //     cross-file phase, so no path is followed to them.
  dropPathsCheckedByProjectHelpers(fileAnalyses, sourceLinesByFile);
  dropBoundMapperCalls(fileAnalyses, options.resources);
  addPastedMapperCalls(fileAnalyses, options.resources, sourceLinesByFile);

  // 1.515 — Go: the package of a template, the maker of an error and the callers
  //     of a formatting helper stand in other files.
  dropGoHarmlessSinks(fileAnalyses, sourceLinesByFile);

  // 1.516 — JS/TS: a value `res.render` hands to a view that escapes it is no
  //     xss; one whose view is not among the files counts for less (#2006).
  const unreadViews = judgeRenderedViews(fileAnalyses, files, options.resources, true);

  // 1.52 — JS/TS, Python: a project whose only database is asked in SQL has no
  //     query objects to inject an operator into.
  if (fileAnalyses.some(f => f.analysis.taint.sinks.some(k => k.type === 'nosql_injection'))) {
    dropNoSqlSinks(fileAnalyses, familiesOnSqlOnly(files));
  }

  // 1.55 — JS/TS: an Express handler another project file registers
  //     (`router.get('/u', users.list)`) is checked for untyped query values,
  //     and a query value a handler casts to string is followed into the
  //     project files it is passed to, to a string check there (shape 1b).
  {
    const projectHandlers = projectExpressHandlers(fileAnalyses, sourceLinesByFile);
    const irs = new Map(fileAnalyses.map(f => [f.file, f.analysis] as const));
    for (const fa of fileAnalyses) {
      const language = fa.analysis.meta.language;
      if (language !== 'javascript' && language !== 'typescript') continue;
      const lines = sourceLinesByFile.get(fa.file);
      if (!lines) continue;
      const names = projectHandlers.get(fa.file);
      const code = lines.join('\n');
      if (!names && !(code.includes('.query') && code.includes('string'))) continue;
      addUntypedQueryFlows(fa.analysis.taint, findJsUntypedQueryFlows(code, language, {
        includeSpeculative: options.includeSpeculative === true,
        ...(names ? { registeredHandlers: names } : {}),
        castReach: castReachIn(fa.file, irs, sourceLinesByFile, projectGraph.resolver),
      }));
    }
  }

  // 2. Cross-file analysis
  //    No limit unless the caller sets one: a default wall-clock limit made
  //    the same scan give different findings on a busy host (#1993).
  const crossFileResult = new CrossFilePass().run(
    projectGraph,
    sourceLinesByFile,
    { budgetMs: options.crossFileBudgetMs, workBudget: options.crossFileWorkBudget },
  );

  // 2.3.5 (#1187) — JS/TS test-only sources must not taint production sinks.
  crossFileResult.taintPaths = dropTestToProductionTaintPaths(crossFileResult.taintPaths, sourceLinesByFile);
  crossFileResult.taintPaths = await keepWholeBodyMassAssignmentPaths(fileAnalyses, crossFileResult.taintPaths, sourceLinesByFile);

  crossFileResult.taintPaths = await dropFixedQueryPaths(projectGraph, crossFileResult.taintPaths, sourceLinesByFile);

  let crossServiceSkipped: Array<{ file: string; reason: string }> = [];
  // 2.3.6 — HTTP routes between a backend and a front end in this project:
  //   request data a route returns, or stores and later returns, followed into
  //   the front end's HTML sinks and into Thymeleaf templates. A per-file flow
  //   whose source is the response of a call to a project route is decided by
  //   that route instead (cross-service/index.ts).
  if (!(options.disabledPasses ?? []).includes('cross-service-taint')) {
    // Only files the per-file phase analysed, so its size and time ceilings hold here too.
    const analysed = new Set(fileAnalyses.map(f => f.file));
    const crossService = await analyzeCrossService({
      files: files.filter(f => analysed.has(f.filePath)),
      analyses: fileAnalyses,
      trees: keptTrees,
      includeSpeculative: options.includeSpeculative === true,
    });
    crossFileResult.taintPaths = applySuperseded(fileAnalyses, crossFileResult.taintPaths, crossService.superseded);
    crossFileResult.taintPaths.push(...crossService.taintPaths);
    crossServiceSkipped = crossService.skipped;
    if (crossService.stats.matchedCalls > 0 || crossService.taintPaths.length > 0) {
      logger.debug('analyzeProject: cross-service routes', { ...crossService.stats });
    }
  }
  for (const t of keptTrees.values()) disposeTree(t);
  keptTrees.clear();

  // 2.4 (#684) — per-file flows on sink files for cross-file paths (gate parity).
  // 2.3.6 — a database read or a remote API response reaches only the sinks
  //         it is followed into in one file (js-stored-content.ts).
  crossFileResult.taintPaths = gateJsStoredContentPaths(
    crossFileResult.taintPaths, fileAnalyses, sourceLinesByFile, await jsRemoteResponseCallLines(fileAnalyses, sourceLinesByFile),
  );

  lowerPathsToUnreadViews(crossFileResult.taintPaths, unreadViews);
  promoteCrossFilePathsToSinkFlows(fileAnalyses, crossFileResult.taintPaths);
  markCrossFileToolArgumentPaths(fileAnalyses, crossFileResult.taintPaths, sourceLinesByFile);

  synthesizeCrossFileArgvWrapperFlows(
    fileAnalyses,
    projectGraph,
    sourceLinesByFile,
    crossFileResult.taintPaths,
  );

  filterJavaArgvWrapperFlowsWithoutShellCaller(fileAnalyses, projectGraph, sourceLinesByFile);

  // 2.5 Cross-file security-header inheritance (CORS via virtual methods)
  const disabledPasses = options.disabledPasses ?? [];
  if (!disabledPasses.includes('security-headers')) {
    const inheritedFindings = checkInheritedCorsHeaders(
      fileAnalyses, projectGraph.typeHierarchy, sourceLinesByFile,
    );
    for (const finding of inheritedFindings) {
      const fa = fileAnalyses.find(f => f.file === finding.file);
      if (fa) {
        fa.analysis.findings = [...(fa.analysis.findings ?? []), finding];
      }
    }
  }

  // 2.6 (RealVuln study fix 3) — project-level precision gates: framing
  //     headers are a project fact (one finding, or none when a global
  //     defence exists), and Spring4Shell needs a vulnerable Spring version.
  if (!disabledPasses.includes('security-headers')) {
    gateProjectFramingFindings(fileAnalyses, sourceLinesByFile, options.resources);
  }
  if (!disabledPasses.includes('spring4shell')) {
    gateSpring4ShellByVersion(fileAnalyses, options.resources, sourceLinesByFile);
  }

  // 3. Import-graph analysis (circular deps + orphan modules)
  const importGraph = new ImportGraph(projectGraph, scriptSrcsByPage);
  const circularFindings = disabledPasses.includes('circular-dependency')
    ? []
    : new CircularDependencyPass().run(projectGraph, importGraph);
  const orphanFindings = disabledPasses.includes('orphan-module')
    ? []
    : new OrphanModulePass().run(projectGraph, importGraph);

  // Attach project-level findings to the appropriate per-file CircleIR.findings
  for (const finding of [...circularFindings, ...orphanFindings]) {
    const fa = fileAnalyses.find(f => f.file === finding.file);
    if (fa) {
      fa.analysis.findings = [...(fa.analysis.findings ?? []), finding];
    }
  }

  // 3.5 (3.153.0, #234) — require-entry-path gate. After every pass has
  // deposited its findings into per-file `analysis.findings`, walk the
  // full project method graph and drop H+C security findings that have
  // no reachable path from a classified Tier-1 entry point. Findings
  // that ARE reachable get annotated with `entryPath[]`. Runs BEFORE
  // ProjectMeta assembly so downstream consumers see the gated stream.
  // No-op when the caller disabled the rule via `disabledPasses`.
  // The taint paths it drops are only collected here: 3.7 needs the full list.
  const entryPathDroppedPaths = new Set<TaintPath>();
  const entryPathDropped = applyRequireEntryPath(fileAnalyses, {
    projectProfile: options.projectProfile,
    disabledPasses: options.disabledPasses,
    crossFileTaintPaths: crossFileResult.taintPaths,
    droppedTaintPaths: entryPathDroppedPaths,
    sourceLinesByFile,
    resources: options.resources,
  });

  // 3.6 (#636 / #614) — constant-caller gate. Drops a C#/Java parameter-seeded sink flow
  // when every in-project caller passes a constant at that parameter.
  applyConstantCallerGate(fileAnalyses, projectGraph, sourceLinesByFile);

  // 3.7 — an `external_taint_escape` at a call that a resolved path from the
  //       same source follows into another file, to a real sink, is the same
  //       defect told twice: drop the escape (explained-escape-gate.ts).
  crossFileResult.taintPaths = dropEscapesExplainedByTaintPaths(fileAnalyses, crossFileResult.taintPaths);

  // 3.8 (#1752) — remove the taint paths 3.5 dropped. After 3.7, so a dropped
  //       path still explains its escape and the escape does not come back.
  if (entryPathDroppedPaths.size > 0) {
    crossFileResult.taintPaths = crossFileResult.taintPaths.filter(p => !entryPathDroppedPaths.has(p));
  }

  // 4. Assemble ProjectMeta
  const filePaths = files.map(f => f.filePath);
  const totalLoc  = fileAnalyses.reduce((sum, f) => sum + (f.analysis.meta.loc ?? 0), 0);
  const meta: ProjectMeta = {
    name:         deriveProjectName(filePaths),
    root:         deriveProjectRoot(filePaths),
    language:     files[0]?.language ?? 'java',
    total_files:  files.length,
    total_loc:    totalLoc,
    analyzed_at:  new Date().toISOString(),
  };
  // #235 (3.150.1) — attach a per-scan ProjectProfile rollup so consumers
  // (cognium-ai#189 Tier 2 audit; cognium-ai#130 detector; downstream
  // ledgers) can verify what fraction of the repo was classified as
  // `library/*` before treating tagged findings as caller-driven FPs.
  // Only emitted when the caller supplied `options.projectProfile`; a
  // no-op absence preserves 3.150.0 output shape.
  if (options.projectProfile !== undefined) {
    meta.projectProfileSummary = computeProjectProfileSummary(fileAnalyses);
  }

  const projectAnalysis: ProjectAnalysis = {
    meta,
    files: fileAnalyses,
    type_hierarchy:  crossFileResult.typeHierarchy,
    cross_file_calls: crossFileResult.crossFileCalls,
    taint_paths:     crossFileResult.taintPaths,
    findings: [],
  };
  if (crossFileResult.budgetExceeded) {
    projectAnalysis.cross_file_budget_exceeded = true;
  }
  if (perFileBudgetExceeded) {
    projectAnalysis.per_file_budget_exceeded = true;
  }
  if (timedOutFiles.length > 0) {
    projectAnalysis.timed_out_files = timedOutFiles;
  }
  if (failedFiles.length > 0) {
    projectAnalysis.failed_files = failedFiles;
  }
  if (workBudgetFiles.length > 0) {
    projectAnalysis.work_budget_files = workBudgetFiles;
  }
  if (projectSizeBudgetExceeded) {
    projectAnalysis.project_size_budget_exceeded = true;
  }
  if (crossServiceSkipped.length > 0) {
    projectAnalysis.cross_service_skipped = crossServiceSkipped;
  }
  if (entryPathDropped > 0) {
    projectAnalysis.entry_path_dropped = entryPathDropped;
  }
  // #1311: property lists are not source files; scan them for credentials here.
  // RealVuln study fix 2: application config files (`*.properties`, `*.yml`,
  // compose files, `.env`) are scanned for hardcoded credentials / keys and
  // insecure session, cookie, actuator and debug settings (config-secrets.ts).
  if (options.resources !== undefined && !disabledPasses.includes('scan-secrets')) {
    const resourceFindings = scanProjectResources(options.resources, { deploymentFiles: options.deploymentFiles });
    if (resourceFindings.length > 0) projectAnalysis.resource_findings = resourceFindings;
  }
  // RealVuln Phase 2: login / password-reset / OTP endpoints in a project with no
  // rate limiting or lockout anywhere (CWE-307, project-login-rate-limit.ts).
  if (!disabledPasses.includes('login-rate-limit')) {
    const loginFindings = scanProjectLoginRateLimit(
      new Map(files.map(f => [f.filePath, f.code] as [string, string])),
      options.resources,
      deriveProjectRoot(files.map(f => f.filePath)),
    );
    if (loginFindings.length > 0) projectAnalysis.resource_findings = [...(projectAnalysis.resource_findings ?? []), ...loginFindings];
  }
  // A record loaded by an id from the request with no owner check, in a project
  // that ties the same records to the signed-in user elsewhere (CWE-639,
  // speculative: only with `includeSpeculative`; project-record-owner.ts).
  if (options.includeSpeculative === true && !disabledPasses.includes(RECORD_OWNER_PASS)) {
    try {
      const ownerFindings = scanProjectRecordOwner(files);
      if (ownerFindings.length > 0) projectAnalysis.resource_findings = [...(projectAnalysis.resource_findings ?? []), ...ownerFindings];
    } catch (err) {
      // A speculative rule must not cost the project its other results.
      logger.warn('missing-owner-check failed; its findings are left out', { error: err instanceof Error ? err.message : String(err) });
    }
  }
  return projectAnalysis;
}

/** Derive a project name from the common root directory of the file paths. */
function deriveProjectName(paths: string[]): string {
  if (paths.length === 0) return 'unknown';
  const root = deriveProjectRoot(paths);
  return root.split('/').filter(Boolean).pop() ?? 'unknown';
}

/** Derive the common ancestor directory from a list of file paths. */
function deriveProjectRoot(paths: string[]): string {
  if (paths.length === 0) return '/';
  const segments = paths[0].split('/');
  let common = segments.slice(0, -1); // strip filename
  for (const p of paths.slice(1)) {
    const segs = p.split('/');
    common = common.filter((seg, i) => segs[i] === seg);
  }
  return common.join('/') || '/';
}

// Re-export isFalsePositive for consumers that use it directly
export { isFalsePositive };
