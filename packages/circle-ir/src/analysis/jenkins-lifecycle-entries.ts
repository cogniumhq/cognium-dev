/**
 * Methods of a Jenkins plugin that Jenkins itself calls (cognium-dev#1757):
 * `Step.start`, `StepExecution.start`, `run` of the synchronous step
 * executions, and `perform` of a build step. Nothing in the plugin calls
 * them, so `require-entry-path` counted every flow inside them as
 * unreachable.
 *
 * This is kept apart from the supertype table in `entry-point-detection.ts`
 * for two reasons:
 *
 * - A Tier-1 method there also seeds its parameters as speculative taint
 *   sources. Jenkins passes these methods its own objects (`StepContext`,
 *   `Run`, `TaskListener`), which are not user input. They are reachable, and
 *   that is all this module says.
 * - That table matches a supertype by simple name. `Step`, `Builder` and
 *   `Recorder` are ordinary names, so here the supertype must resolve to the
 *   Jenkins type itself, through the file's imports and package.
 *
 * Supertypes are followed through the classes in the scan. Not resolved: a
 * base class that is outside the scan and not in the table, a project
 * interface that extends a Jenkins one (the IR does not record what an
 * interface extends), and a nested type named through a class that inherits
 * it.
 */

import type { CircleIR, ImportInfo, MethodInfo, TypeInfo } from '../types/index.js';

const STEP_START = ['start(StepContext)'];
const EXECUTION_START = ['start()'];
const EXECUTION_RUN = ['run()'];

/** The overloads of `BuildStep` / `BuildStepCompatibilityLayer`, then those of `SimpleBuildStep`. */
const PERFORM = [
  'perform(AbstractBuild,Launcher,BuildListener)',
  'perform(Build,Launcher,BuildListener)',
  'perform(Run,FilePath,Launcher,TaskListener)',
  'perform(Run,FilePath,EnvVars,Launcher,TaskListener)',
  'perform(Run,EnvVars,TaskListener)',
];

const STEPS = 'org.jenkinsci.plugins.workflow.steps';

/**
 * Jenkins type → the signatures Jenkins calls on a class that derives from
 * it. The abstract classes are listed one by one because their own
 * supertypes are not in the scan. `start()` of the synchronous executions is
 * `final` and calls `run()`, so only `run()` is listed for them.
 */
const JENKINS_LIFECYCLE: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [`${STEPS}.Step`, new Set(STEP_START)],
  [`${STEPS}.AbstractStepImpl`, new Set(STEP_START)],
  [`${STEPS}.StepExecution`, new Set(EXECUTION_START)],
  [`${STEPS}.AbstractStepExecutionImpl`, new Set(EXECUTION_START)],
  [`${STEPS}.GeneralNonBlockingStepExecution`, new Set(EXECUTION_START)],
  [`${STEPS}.SynchronousStepExecution`, new Set(EXECUTION_RUN)],
  [`${STEPS}.SynchronousNonBlockingStepExecution`, new Set(EXECUTION_RUN)],
  [`${STEPS}.AbstractSynchronousStepExecution`, new Set(EXECUTION_RUN)],
  [`${STEPS}.AbstractSynchronousNonBlockingStepExecution`, new Set(EXECUTION_RUN)],
  ['hudson.tasks.BuildStep', new Set(PERFORM)],
  ['hudson.tasks.Builder', new Set(PERFORM)],
  ['hudson.tasks.Publisher', new Set(PERFORM)],
  ['hudson.tasks.Recorder', new Set(PERFORM)],
  ['hudson.tasks.Notifier', new Set(PERFORM)],
  ['jenkins.tasks.SimpleBuildStep', new Set(PERFORM)],
]);

const LIFECYCLE_NAMES: ReadonlySet<string> = new Set(['start', 'run', 'perform']);

export interface JenkinsLifecycleMethod {
  file: string;
  type: TypeInfo;
  method: MethodInfo;
}

interface TypeDecl {
  type: TypeInfo;
  /** Qualified name of the enclosing type, or `null` at top level. */
  outer: string | null;
  imports: ReadonlyArray<ImportInfo>;
}

/** Every Java method in the scan that Jenkins calls through one of its own types. */
export function findJenkinsLifecycleMethods(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): JenkinsLifecycleMethod[] {
  const javaFiles = fileAnalyses.filter(fa => (fa.analysis.meta.language ?? '').toLowerCase() === 'java');
  const declsByName = new Map<string, TypeDecl[]>();
  const candidates: Array<{ file: string; decl: TypeDecl; methods: MethodInfo[] }> = [];

  for (const { file, analysis } of javaFiles) {
    const types = analysis.types ?? [];
    for (const type of types) {
      const outer = enclosingName(type, types);
      const decl: TypeDecl = { type, outer, imports: analysis.imports ?? [] };
      const name = join(outer ?? type.package, type.name);
      const same = declsByName.get(name);
      if (same) same.push(decl);
      else declsByName.set(name, [decl]);
      const methods = (type.methods ?? []).filter(m => LIFECYCLE_NAMES.has(m.name));
      if (methods.length > 0) candidates.push({ file, decl, methods });
    }
  }

  const found: JenkinsLifecycleMethod[] = [];
  for (const { file, decl, methods } of candidates) {
    const signatures = inheritedLifecycle(decl, declsByName);
    if (signatures.size === 0) continue;
    for (const method of methods) {
      if (signatures.has(signatureOf(method))) found.push({ file, type: decl.type, method });
    }
  }
  return found;
}

/** The lifecycle signatures of every Jenkins type `start` derives from. */
function inheritedLifecycle(
  start: TypeDecl,
  declsByName: ReadonlyMap<string, ReadonlyArray<TypeDecl>>,
): ReadonlySet<string> {
  const signatures = new Set<string>();
  // A Set visits the members added while it is iterated.
  const pending = new Set<TypeDecl>([start]);
  for (const decl of pending) {
    for (const ref of [decl.type.extends, ...(decl.type.implements ?? [])]) {
      const name = ref ? resolveTypeRef(ref, decl, declsByName) : null;
      if (!name) continue;
      const lifecycle = JENKINS_LIFECYCLE.get(name);
      if (lifecycle) for (const s of lifecycle) signatures.add(s);
      else for (const parent of declsByName.get(name) ?? []) pending.add(parent);
    }
  }
  return signatures;
}

/**
 * The qualified name of a supertype as `decl` writes it, when it is a listed
 * Jenkins type or a type in the scan. Follows Java's order: a type of an
 * enclosing class, a single-type import, the same package, a wildcard import.
 */
function resolveTypeRef(
  ref: string,
  decl: TypeDecl,
  declsByName: ReadonlyMap<string, ReadonlyArray<TypeDecl>>,
): string | null {
  const known = (name: string): string | null =>
    JENKINS_LIFECYCLE.has(name) || declsByName.has(name) ? name : null;
  const written = stripTypeArguments(ref);
  const qualified = known(written);
  if (written.includes('.') && qualified) return qualified;

  // `Outer.Nested`: the first name is the one in scope.
  const dot = written.indexOf('.');
  const head = dot < 0 ? written : written.slice(0, dot);
  const rest = dot < 0 ? '' : written.slice(dot);

  const pkg = decl.type.package;
  for (let scope = decl.outer; scope && scope !== pkg; scope = parentName(scope)) {
    const nested = known(`${scope}.${head}${rest}`);
    if (nested) return nested;
  }
  const single = decl.imports.find(i => !i.is_wildcard && i.imported_name === head);
  if (single) return known(join(single.from_package, head) + rest);
  const samePackage = known(join(pkg, head) + rest);
  if (samePackage) return samePackage;
  for (const imp of decl.imports) {
    if (!imp.is_wildcard) continue;
    const imported = known(join(imp.from_package, head) + rest);
    if (imported) return imported;
  }
  return null;
}

/** Qualified name of the innermost type of the file that contains `type`, or `null` at top level. */
function enclosingName(type: TypeInfo, types: ReadonlyArray<TypeInfo>): string | null {
  const outers = types
    .filter(t => t.start_line <= type.start_line && t.end_line >= type.end_line)
    .filter(t => t.start_line < type.start_line || t.end_line > type.end_line)
    .sort((a, b) => (b.end_line - b.start_line) - (a.end_line - a.start_line));
  if (outers.length === 0) return null;
  return join(type.package, outers.map(t => t.name).join('.'));
}

/** `perform(final Run<?, ?> r, hudson.EnvVars e, …)` → `perform(Run,EnvVars,…)`. */
function signatureOf(method: MethodInfo): string {
  const types = (method.parameters ?? []).map(p => {
    const written = stripTypeArguments(p.type ?? '');
    return written.slice(written.lastIndexOf('.') + 1);
  });
  return `${method.name}(${types.join(',')})`;
}

/** `Foo<A>` → `Foo`. */
function stripTypeArguments(ref: string): string {
  const cut = ref.indexOf('<');
  return (cut < 0 ? ref : ref.slice(0, cut)).trim();
}

function join(prefix: string | null, name: string): string {
  return prefix ? `${prefix}.${name}` : name;
}

function parentName(name: string): string | null {
  const dot = name.lastIndexOf('.');
  return dot < 0 ? null : name.slice(0, dot);
}
