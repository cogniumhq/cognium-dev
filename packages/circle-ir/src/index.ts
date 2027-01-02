/**
 * Circle-IR TypeScript Library
 *
 * A universal library for static analysis and taint tracking.
 */

// Main analyzer
export {
  initAnalyzer,
  analyze,
  analyzeForAPI,
  analyzeProject,
  isAnalyzerInitialized,
  AnalysisTimeoutError,
  AnalysisWorkBudgetError,
  resetAnalyzer,
  type AnalyzerOptions,
} from './analyzer.js';
export { javaProjectOpensResponseStream } from './analysis/passes/sink-filter-pass.js';
export { pythonStarNames, type PythonStarNames } from './analysis/python-star-imports.js';
export { pythonFixedImports, type PythonFixedImports } from './analysis/python-project-constants.js';
export { jsOrmEvidence, type JsOrmEvidence, type JsOrmModuleFacts } from './analysis/js-mass-assignment.js';
export { pythonProjectOwnedModels } from './analysis/python-flask-authz.js';
export {
  isProjectResourceFile,
  isDeploymentResourceFile,
  isDotResourceName,
  scanProjectResources,
  scanProjectLoginRateLimit,
  projectHasLoginDefence,
  LOGIN_RATE_LIMIT_RULE_ID,
  applyProjectNoiseGates,
  INTERNAL_MARKER_TYPES,
  MAX_RESOURCE_BYTES,
  type ProjectNoiseGateOptions,
  type ProjectResourceOptions,
} from './analysis/project-resources.js';
export { VIEW_NOT_READ_TAG } from './analysis/js-rendered-views.js';
export { isScannableConfigResource } from './analysis/config-secrets.js';
export {
  findRouteHandlers,
  findAuthConfigLines,
  buildRouteAuditBatches,
  isRouteSourceFile,
  isRouteConfigFile,
  isRouteAuditSkippedPath,
  MAX_ROUTE_FILE_LINES,
  MAX_HANDLER_BODY_LINES,
  type RouteHandlerFact,
  type RouteFileFacts,
  type RouteAuditBatch,
} from './analysis/route-handlers.js';
export {
  ENVIRONMENT_INPUT_NOTE, ENVIRONMENT_INPUT_TAG, OPERATOR_INPUT_TAG, TOOL_ARGUMENTS_NOTE, TOOL_ARGUMENTS_TAG, operatorInputSeverity,
} from './analysis/tool-arguments.js';
export { REACT_BLOCKS_JAVASCRIPT_URL_TAG, REACT_BLOCKS_JAVASCRIPT_URL_NOTE } from './analysis/jsx-url-attribute-gate.js';

// SBOM generation (deterministic — CycloneDX 1.5 / SPDX 2.3 from manifests)
export {
  parseNpmDependencies,
  parseNpmLockDependencies,
  parsePnpmLockDependencies,
  parseYarnLockDependencies,
  pnpmLockImporters,
  parsePnpmLockImporterDependencies,
  parsePypiDependencies,
  parsePyprojectDependencies,
  parseMavenDependencies,
  mavenPomProperties,
  mavenParentRef,
  mavenArtifactId,
  parseTychoTargetDependencies,
  parseGradleDependencies,
  parseGradleLockfile,
  parseMavenResolvedDependencies,
  parseMavenModuleDependencies,
  parseGradleProjectDependencies,
  parseCargoDependencies,
  parseCargoLockDependencies,
  parsePoetryLockDependencies,
  parseGoDependencies,
  collectDependencies,
  licenseFromPackageJson,
  applyLicenses,
  toCycloneDx,
  toSpdx,
} from './analysis/sbom.js';
export type {
  Dependency,
  Ecosystem,
  DependencyScope,
  SbomMetadata,
  LicenseMap,
  PnpmImporterDependencies,
  MavenModuleDependencies,
  GradleProjectDependencies,
  ManifestWarning,
} from './analysis/sbom.js';

// Section-aware Maven POM model and offline resolver
export {
  parseMavenModel,
  resolveMavenProperties,
  interpolateMavenValue,
  resolveMavenModelOffline,
} from './analysis/maven-model.js';
export type {
  MavenCoords,
  MavenParent,
  MavenExclusion,
  MavenDependency,
  MavenDependencyManagement,
  MavenProfile,
  MavenModel,
  MavenVersionSource,
  MavenUnresolvedReason,
  ResolvedMavenDependency,
  ResolveMavenOfflineOptions,
  ResolvedMavenModel,
} from './analysis/maven-model.js';

// Known-vulnerability matching against caller-supplied OSV records (deterministic)
export { compareMavenVersions, canonicalMavenVersion } from './analysis/maven-version.js';
export { compareSemver, parseSemver } from './analysis/semver-version.js';
export type { ParsedSemver } from './analysis/semver-version.js';
export { comparePep440, parsePep440, normalizePypiName } from './analysis/pep440-version.js';
export type { ParsedPep440 } from './analysis/pep440-version.js';
export { MavenDeclaredIndex } from './analysis/maven-declared.js';
export type { DeclaredVersion, DeclaredOrigin, PomFile } from './analysis/maven-declared.js';
export {
  parseOsvRecord,
  buildAdvisoryIndex,
  matchAdvisories,
  rangeIntervals,
  isConcreteVersion,
  diffAdvisoryMatches,
  diffDependencySets,
  ADVISORY_ECOSYSTEMS,
} from './analysis/advisories.js';
export type {
  OsvRecord,
  OsvAffected,
  OsvRange,
  OsvEvent,
  AdvisoryGroup,
  AdvisoryIndex,
  AdvisoryRef,
  AdvisoryMatch,
  AffectedInterval,
  DeltaMatch,
  AdvisoryDelta,
  DependencyDelta,
  AdvisoryEcosystem,
} from './analysis/advisories.js';

// Per-pass option types (exported so consumers can type passOptions without importing from deep paths)
export type { NamingConventionOptions } from './analysis/passes/naming-convention-pass.js';
export type { DependencyFanOutOptions } from './analysis/passes/dependency-fan-out-pass.js';
export type { UnboundedCollectionOptions } from './analysis/passes/unbounded-collection-pass.js';
export type { PassOptions } from './analyzer.js';

// Types
export type {
  // Core IR types
  CircleIR,
  Meta,
  TypeInfo,
  MethodInfo,
  ParameterInfo,
  FieldInfo,
  DecoratorInfo,
  CallInfo,
  ArgumentInfo,
  CallResolution,
  CFG,
  CFGBlock,
  CFGEdge,
  DFG,
  DFGDef,
  DFGUse,
  DFGChain,
  Taint,
  TaintSource,
  TaintSink,
  TaintSanitizer,
  MethodReturnSummary,
  ImportInfo,
  ExportInfo,
  UnresolvedItem,
  Enriched,
  EnrichedFunction,
  ResolvedCall,
  Finding,
  TaintHop,
  Vulnerability,
  AnalysisResponse,

  // Utility types
  SourceType,
  SinkType,
  Severity,

  // Project profile types (3.106.0, #169; summary added 3.150.1, #235)
  ProjectShape,
  ProjectEnv,
  ProjectProfile,
  ProjectProfileSummary,

  // SAST taxonomy types (Phase 1+)
  PassCategory,
  SarifLevel,
  SastFinding,
  FindingStep,
  MetricCategory,
  MetricValue,
  FileMetrics,

  // Project-level types
  ProjectAnalysis,
  ProjectMeta,
  FileAnalysis,
  TypeHierarchy,
  ClassHierarchyInfo,
  InterfaceHierarchyInfo,
  CrossFileCall,
  ArgMapping,
  TaintPath,
} from './types/index.js';

// Runtime values, not just types. `SourceType` / `SinkType` above are
// `export type`, so re-exporting the unions alone gives consumers nothing to
// import at runtime — which is exactly what happened in 3.197.0, where the
// release note claimed `SOURCE_TYPES` was available and the built module did
// not carry it. A consumer switching on `TaintSource.type` / `TaintSink.type`
// can build an exhaustive map from these instead of hand-copying the list, so
// an unmatched value fails a test on their side rather than falling through
// to a default branch. Locked by tests/public-entry-exports.test.ts.
export { SOURCE_TYPES, SINK_TYPES } from './types/index.js';

// Pass registry (docs/PASSES.md as code)
export { PASS_REGISTRY, shippedPasses, getPassInfo, type PassRegistryEntry } from './analysis/pass-registry.js';

// Modelled-CWE export (#393) — which weakness classes the taint engine covers,
// derived from the live sink registries.
export {
  getModelledCwes,
  isModelledCwe,
  RELATED_CWE,
  type ModelledCwes,
} from './analysis/modelled-cwes.js';

export {
  getEmittedCwes,
  assertEmittedCwesCwe5Policy,
  CWE_5_QUALITY_EXEMPT,
  CWE_5_DEPRECATED_EMIT_BAN,
  type EmittedCwes,
} from './analysis/emitted-cwes.js';

export {
  CWE_SARIF_TAXONOMY_GUID,
  CWE_SARIF_TAXONOMY_VERSION,
  buildCweSarifTaxonomy,
  cweSupportedTaxonomyRef,
  cweResultTaxa,
  cweNumericId,
  applyCweTaxonomyToSarifRun,
  applyCweTaxaToSarifResult,
  applyCweTaxonomyToSarifRunResults,
  applyCweTaxonomyToSarifLog,
  type SarifCweTaxonomyComponent,
  type SarifLogWithRuns,
  type SarifReportingDescriptorReference,
  type SarifResultCweTaxaCarrier,
  type SarifRunWithResults,
  type SarifSupportedTaxonomyRef,
  type SarifTaxonomyTaxon,
} from './analysis/sarif-cwe-taxonomy.js';

// Config types
export type {
  SourceConfig,
  SinkConfig,
  TaintConfig,
  SourcePattern,
  SinkPattern,
  SanitizerPattern,
} from './types/config.js';

// Core utilities (for advanced usage)
export {
  initParser,
  parse,
  walkTree,
  findNodes,
  findAncestor,
  getNodeText,
  collectAllNodes,
  type SupportedLanguage,
  type SyntaxNode,
  type Node,
  type NodeCache,
  type Tree,
} from './core/index.js';

// Core extractors
export {
  extractMeta,
  extractTypes,
  extractCalls,
  extractImports,
  extractExports,
  buildCFG,
  buildDFG,
} from './core/index.js';

// Analysis utilities
export {
  getDefaultConfig,
  createTaintConfig,
  analyzeTaint,
  attachSourceLineCode,
  detectUnresolved,
  propagateTaint,
  generateFindings,
  isNonExecutableSourceLine,
  setFindingsInstrumentation,
  isFindingsInstrumentationEnabled,
  analyzeConstantPropagation,
  ConstantPropagator,
  isKnown,
  createUnknown,
  getNodeLine,
  DEFAULT_SOURCES,
  DEFAULT_SINKS,
  DEFAULT_SANITIZERS,
  type ConstantValue,
  type ConstantPropagatorResult,
  type TaintPropagationResult,
  type TaintedVariable,
  type TaintFlow,
} from './analysis/index.js';

// Rule definitions
export {
  getRuleInfo,
  ruleTitle,
  RULE_DEFINITIONS,
  type RuleInfo,
} from './analysis/rules.js';

// Graph utilities
export { DominatorGraph } from './graph/dominator-graph.js';
export { ExceptionFlowGraph, type TryCatchInfo } from './graph/exception-flow-graph.js';

// Resolution utilities
export {
  TypeHierarchyResolver,
  createWithJdkTypes,
  SymbolTable,
  buildSymbolTable,
  CrossFileResolver,
  buildCrossFileResolver,
} from './resolution/index.js';

// Navigation queries — callers and callees, each answer carrying its tier and
// each non-answer its reason. Additive: nothing in the resolution path above
// changes, because the SAST passes and the taint corpora depend on it exactly.
export {
  buildNavigationIndex,
  NavigationIndex,
  buildTsCallGraph,
  TS_CALL_EDGES_SCHEME,
  COMPUTED_MODULE_LOAD,
  DEFAULT_ENTRY_TABLES,
  buildJavaGraph,
  JAVA_GRAPH_SCHEME,
  DEFAULT_JAVA_ENTRY_TABLES,
  registrationFileKind,
  scanRegistrations,
  buildPythonGraph,
  PYTHON_GRAPH_SCHEME,
  buildGoGraph,
  GO_GRAPH_SCHEME,
} from './navigation/index.js';
export type {
  NavigationFile,
  BuildOptions as NavigationBuildOptions,
  NavigationAnswer,
  AnswerEntry,
  UnresolvedEntry,
  UnresolvedReason,
  CallSite,
  Tier,
  Query as NavigationQuery,
  QueryKind,
  QueryOptions as NavigationQueryOptions,
  Scope as NavigationScope,
  Timing as NavigationTiming,
  TsSourceFile,
  TsCallGraphOptions,
  TsCallGraph,
  CallEdge,
  CallEdgeSite,
  UnresolvedCall,
  TsPackageManifest,
  TsEntry,
  UnresolvedRegistration,
  ReferenceEdge,
  FieldUseEdge,
  OpenField,
  ImportEdge,
  LoadEdge,
  EntryKind,
  EntryCertainty,
  EntryTables,
  ScriptTable,
  ToolFileRow,
  ExpoTable,
  PlatformFilesTable,
  JavaSourceFile,
  JavaGraphOptions,
  JavaGraph,
  JavaEntryTables,
  RegistrationFile,
  RegistrationFileKind,
  Registration,
  RegistrationScan,
  PythonSourceFile,
  PythonGraphOptions,
  PythonGraph,
  GoSourceFile,
  GoGraphOptions,
  GoGraph,
  IndexedCallSite,
  IndexedTarget,
} from './navigation/index.js';

// Graph facts over stable ids (experimental): the reach core and dead code.
export { REACH_SCHEME, reach, blastRadius, impactedTests, ReachGraph, DEAD_CODE_SCHEME, deadCode, REMOVAL_REACH_SCHEME, removalReach, entryIndexDigest, partialFileDetails, DEPENDENCY_CALLS_SCHEME, dependencyCalls, MAVEN_PACKAGE_FALLBACK, UnknownArtifact, jarPackages, mavenArtifact, mavenPackages, zipEntryNames } from './graph-facts/index.js';
export type {
  DependencyCallsOptions,
  DependencyCall,
  DependencyCallTest,
  DependencyCallsResult,
  DependencyUnattributedSite,
  MavenPackages,
  MavenPackageSource,
  ReachInput,
  ReachOptions,
  ReachResult,
  ReachFact,
  ReachPath,
  PathStep,
  CouldReachSite,
  DeadCodeVerdict,
  DeadCodeFact,
  DeadCodeOptions,
  DeadCodeResult,
  RemovedDeclaration,
  MoveCandidateRef,
  RemovalReachOptions,
  RemovalReachResult,
  PartialFile,
} from './graph-facts/index.js';

// Stable code ids (ids@0.1, experimental and opt-in): declaration ids from
// qualified name + signature, body ids from a normalized body hash, node ids
// scoped to one body. TypeScript/JavaScript only; analyze() does not call it.
export {
  STABLE_ID_SCHEME,
  deriveStableIds,
  deriveTypeScriptIds,
  stableIdsSupport,
  moduleNameFor,
  assignNodeIds,
  nodeIdBytes,
  nodeIdBytesOfPrinted,
  printedNodeId,
  STABLE_FILE_KIND,
  fileId,
  fileIdBytes,
  diffStableIds,
  deriveJavaIds,
  eraseJavaType,
  derivePythonIds,
  pythonModuleName,
  deriveGoIds,
  goPackageDir,
  detectMoves,
  bodySimilarity,
} from './stable-ids/index.js';
export type {
  StableIdScheme,
  StableDecl,
  StableDeclKind,
  StableIdFlag,
  StableIdFile,
  StableIdOptions,
  StableNodeIds,
  StableNodeKind,
  ParseErrorSite,
  NodeIdSource,
  StableIdDiff,
  MoveRelation,
  MoveEvidence,
  CandidateEvidence,
  StableIdMove,
  MoveCandidate,
  MoveOptions,
  MoveDetection,
} from './stable-ids/index.js';

// Function fingerprints (fp@0, experimental and opt-in): a name-free labelled
// program dependence graph per function, an order-free exact hash and
// Weisfeiler-Lehman feature bags for similarity. Java, TypeScript and
// JavaScript; analyze() does not call it.
export {
  FINGERPRINT_SCHEME,
  deriveFunctionFingerprints,
  fingerprintTree,
  fingerprintSupport,
  wlSimilarity,
} from './fingerprint/index.js';
export type {
  FingerprintScheme,
  FingerprintFile,
  FingerprintOptions,
  FunctionFingerprint,
  WlFeatures,
} from './fingerprint/index.js';

// `facts@1`: the fact relations as columns in
// canonical order (sets, no nulls) keyed by `ids@0.1`, and their Arrow IPC wire form.
// Opt-in through `buildJavaGraph(files, { emitFacts: 'arrow' })`; needs the
// optional dependency `apache-arrow`, loaded on first use.
export {
  FACTS_SCHEME,
  FACTS_ID_WIDTH,
  FACTS_CHUNK_ROWS,
  FACTS_RELATION_NAMES,
  FACTS_RELATIONS,
  sortColumns as factsSortColumns,
  rowComparator as factsRowComparator,
  canonicalRows as factsCanonicalRows,
  canonicalSet as factsCanonicalSet,
  canonicalTable as factsCanonicalTable,
  tableFromRows as factsTableFromRows,
  tableRows as factsTableRows,
  keyCollisions as factsKeyCollisions,
  compareCodePoints,
  idBytes,
  javaGraphFacts,
  javaGraphFactSet,
  factsToArrow,
} from './facts/index.js';

// `facts@2`: the successor schema (stable file keys, site lines relative to
// their declaration, decl_pos, ref, registration, parse_error). The default of
// `buildJavaGraph(files, { emitFacts: 'arrow' })`;
// `factsScheme: 'facts@1'` still writes facts@1. Also `javaGraphFact2Set` /
// `tsGraphFact2Set` and `facts2ToArrow`.
export {
  FACTS2_SCHEME,
  FACTS2_RELATION_NAMES,
  FACTS2_RELATIONS,
  FACTS2_STORE_ONLY,
  FACTS_REGISTRATION_REASONS,
  fileKey as factsFileKey,
  javaGraphFact2Set,
  tsGraphFact2Set,
  facts2ToArrow,
} from './facts/index.js';
// Graph-store T6 walked by the producer over `facts@2`: blast radius, reach
// from declared entries and impacted tests, as a store's rules must answer them.
export { T6Graph, t6RowsFromArrow } from './facts/index.js';
export type { T6Rows, T6Tier, T6EdgeCounts } from './facts/index.js';
export type {
  Facts2Scheme,
  Facts2Relation,
  Facts2RelationName,
  Fact2Rows,
  Fact2Set,
  Facts2Graph,
  Facts2Input,
  Facts2Arrow,
  Facts2Manifest,
} from './facts/index.js';
export type {
  FactsScheme,
  FactsColumnType,
  FactsColumn,
  FactsRelation,
  FactsRelationName,
  FactValue,
  FactRow,
  FactRows,
  FactTable,
  FactColumnData,
  FactSet,
  JavaImportRow,
  JavaFactsInput,
  FactsArrow,
  FactsArrowOptions,
  FactsManifest,
  FactsManifestRelation,
} from './facts/index.js';

// Remedy-class tables: reader and digest for caller-supplied
// `safe-construct-table@0.1` inputs (the library ships no table).
export {
  SAFE_CONSTRUCT_TABLE_FORMAT,
  loadSafeConstructTable,
  sha256Bytes,
  sha256Digest,
  remedyClassOf,
  TableRefused,
  htmlContextAt,
  markupBefore,
  javaStringLiterals,
} from './remedy-class/index.js';
export type {
  ArgPosition,
  ArgIs,
  StepRole,
  MatchStep,
  TableCall,
  TableTemplate,
  TableSink,
  TableSource,
  ConstructClass,
  ConstructRow,
  SafeConstructTable,
  TableProblem,
  TableProblemCode,
  LoadTableResult,
  TypeMatch,
  StepObservation,
  MatchedRow,
  RemedyMatch,
  RemedyReason,
  RemedySinkObservation,
  RemedyClassResult,
  RemedyClassOptions,
  OutputContext,
} from './remedy-class/index.js';

// Path sets: every source-to-sink path of one CWE, keyed across versions of a
// tree, and the difference between two versions.
export {
  PATH_KEY_SCHEME,
  pathSetOf,
  pathSetDiff,
  diffPathSets,
  pinFacts,
  pathKey,
  declAt,
  changeOf,
  normalizeCwe,
  lineDominates,
  deriveBranchFacts,
  sideOf,
  deriveTemplateFacts,
  templateEngineOf,
  expressionNames,
  handedNames,
  findingDiff,
  diffLines,
  splitLines,
} from './path-set/index.js';
export type {
  FindingDiff,
  FindingDiffSide,
  NewFinding,
  MatchedBy,
  LineDiff,
  PathSetInput,
  PathSetOptions,
  DeclKeyScheme,
  DeclRef,
  PathHop,
  PathEnd,
  PathSource,
  PathSink,
  PathGuard,
  PathUnresolved,
  UnresolvedSite,
  PathState,
  PathEntry,
  BranchFact,
  BranchCall,
  BranchRange,
  BranchSide,
  TemplateFact,
  TemplateEngine,
  TemplateUse,
  PathSet,
  PathChange,
  PathDiffEntry,
  PinFacts,
  PathSetDiff,
} from './path-set/index.js';

// Language plugins
export {
  getLanguageRegistry,
  registerLanguage,
  getLanguagePlugin,
  getLanguageForFile,
  detectLanguage,
  isLanguageSupported,
  registerBuiltinPlugins,
  JavaPlugin,
  JavaScriptPlugin,
  PythonPlugin,
  RustPlugin,
  HtmlPlugin,
  BaseLanguagePlugin,
} from './languages/index.js';

export type {
  LanguagePlugin,
  LanguageRegistry,
  LanguageNodeTypes,
  ExtractionContext,
  FrameworkInfo,
  TaintSourcePattern,
  TaintSinkPattern,
} from './languages/index.js';

// Logger (dependency injection)
export {
  logger,
  setLogger,
  configureLogger,
  setLogLevel,
  getLogLevel,
  type LogLevel,
  type LoggerConfig,
  type LoggerInstance,
} from './utils/logger.js';
