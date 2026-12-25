/**
 * require-entry-path: methods Jenkins calls on a plugin's steps and builders
 * (cognium-dev#1757).
 *
 * Each scan has a `main()` elsewhere, so Java has an entry point and the
 * gate's "no entry point at all" guard cannot hide a drop.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { classifyEntryPointTier, shouldGateInterproceduralParam } from '../../src/analysis/entry-point-detection.js';

const STEPS = 'org.jenkinsci.plugins.workflow.steps';

const MAIN = `
package acme;
public class App {
  public static void main(String[] args) { System.out.println("up"); }
}
`;

const SINK = 'Runtime.getRuntime().exec("sh -c " + System.getenv("TARGET"));';

const STEP_START = `public StepExecution start(StepContext context) throws Exception { ${SINK} return null; }`;
const EXECUTION_START = `@Override public boolean start() throws Exception { ${SINK} return false; }`;
const EXECUTION_RUN = `@Override protected Void run() throws Exception { ${SINK} return null; }`;
const PERFORM = `@Override public boolean perform(AbstractBuild<?, ?> build, Launcher launcher, BuildListener listener) throws IOException { ${SINK} return true; }`;
const PERFORM_RUN = `@Override public void perform(@NonNull final Run<?, ?> run, @NonNull hudson.FilePath ws, @NonNull EnvVars env, @NonNull Launcher launcher, @NonNull TaskListener listener) throws IOException { ${SINK} }`;

const java = (body: string, imports: string[] = [], pkg = 'acme') =>
  `package ${pkg};\n${imports.map(i => `import ${i};`).join('\n')}\n${body}\n`;

/** The command injection flows left in `files[0]` by a default project scan. */
async function flows(files: string[], extra: string[] = [MAIN]) {
  const result = await analyzeProject(
    [...files, ...extra].map((code, i) => ({ filePath: `src/main/java/F${i}.java`, code, language: 'java' as const })),
  );
  return (result.files[0].analysis.taint.flows ?? []).filter(f => f.sink_type === 'command_injection');
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('require-entry-path: a method Jenkins calls is an entry point', () => {
  const cases: Array<[type: string, clause: string, method: string]> = [
    [`${STEPS}.Step`, 'extends Step', STEP_START],
    [`${STEPS}.AbstractStepImpl`, 'extends AbstractStepImpl', STEP_START],
    [`${STEPS}.StepExecution`, 'extends StepExecution', EXECUTION_START],
    [`${STEPS}.AbstractStepExecutionImpl`, 'extends AbstractStepExecutionImpl', EXECUTION_START],
    [`${STEPS}.GeneralNonBlockingStepExecution`, 'extends GeneralNonBlockingStepExecution', EXECUTION_START],
    [`${STEPS}.SynchronousStepExecution`, 'extends SynchronousStepExecution<Void>', EXECUTION_RUN],
    [`${STEPS}.SynchronousNonBlockingStepExecution`, 'extends SynchronousNonBlockingStepExecution<Void>', EXECUTION_RUN],
    [`${STEPS}.AbstractSynchronousStepExecution`, 'extends AbstractSynchronousStepExecution<Void>', EXECUTION_RUN],
    [`${STEPS}.AbstractSynchronousNonBlockingStepExecution`, 'extends AbstractSynchronousNonBlockingStepExecution<Void>', EXECUTION_RUN],
    ['hudson.tasks.BuildStep', 'implements BuildStep', PERFORM],
    ['hudson.tasks.Builder', 'extends Builder', PERFORM],
    ['hudson.tasks.Publisher', 'extends Publisher', PERFORM],
    ['hudson.tasks.Recorder', 'extends Recorder', PERFORM],
    ['hudson.tasks.Notifier', 'extends Notifier', PERFORM],
    ['jenkins.tasks.SimpleBuildStep', 'implements SimpleBuildStep', PERFORM_RUN],
  ];

  it.each(cases)('%s', async (type, clause, method) => {
    expect(await flows([java(`public class Target ${clause} { ${method} }`, [type])])).not.toHaveLength(0);
    // The same class and method with the supertype from another library.
    const other = type.replace(/^.*\./, 'com.example.');
    expect(await flows([java(`public class Target ${clause} { ${method} }`, [other])])).toHaveLength(0);
    // The same method on a class with no supertype.
    expect(await flows([java(`public class Target { ${method} }`, [type])])).toHaveLength(0);
  });

  it('keeps the flow from a data-bound constructor into the execution it creates', async () => {
    const code = java(`
public class ReadStep extends Step {
  private final String path;
  @DataBoundConstructor
  public ReadStep(String path) { this.path = path; }
  @Override
  public StepExecution start(StepContext context) { return new Execution(path, context); }

  static class Execution extends SynchronousNonBlockingStepExecution<String> {
    private final String path;
    Execution(String path, StepContext context) { super(context); this.path = path; }
    @Override
    protected String run() throws Exception { return firstLine(new File(path)); }
    private String firstLine(File file) throws Exception {
      return new BufferedReader(new FileReader(file)).readLine();
    }
  }
}`, ['java.io.*', `${STEPS}.*`, 'org.kohsuke.stapler.DataBoundConstructor']);
    const result = await analyzeProject([{ filePath: 'ReadStep.java', code, language: 'java' }]);
    const kept = (result.files[0].analysis.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal');
    expect(kept.some(f => f.source_type === 'http_param')).toBe(true);
  });
});

describe('require-entry-path: the supertype must be the Jenkins type', () => {
  const target = (clause: string, method = PERFORM) => `public class Target ${clause} { ${method} }`;

  it('resolves a wildcard import, a qualified name and the same package', async () => {
    expect(await flows([java(target('extends Builder'), ['hudson.tasks.*'])])).not.toHaveLength(0);
    expect(await flows([java(target('extends hudson.tasks.Builder'))])).not.toHaveLength(0);
    // Some step plugins are written in the package of the step API itself.
    expect(await flows([java(target('extends Step', STEP_START), [], STEPS)])).not.toHaveLength(0);
  });

  it('does not match a class named Step with no Jenkins import', async () => {
    const step = java('public abstract class Step { public abstract StepExecution start(StepContext c) throws Exception; }');
    expect(await flows([java(target('extends Step', STEP_START)), step])).toHaveLength(0);
    expect(await flows([java(target('extends Step', STEP_START))])).toHaveLength(0);
    // Another Jenkins import in the file is not evidence about `Step`.
    expect(await flows([java(target('extends Step', STEP_START), ['hudson.model.Run']), step])).toHaveLength(0);
  });

  it('prefers a project type over a wildcard import, but not one nested elsewhere', async () => {
    const imports = ['hudson.tasks.*'];
    const own = java('public class Builder { }');
    expect(await flows([java(target('extends Builder'), imports), own])).toHaveLength(0);
    // `acme.Query.Builder` is not in scope in Target.
    const nested = java('public class Query {\n  public static class Builder {\n  }\n}');
    expect(await flows([java(target('extends Builder'), imports), nested])).not.toHaveLength(0);
  });

  it('reads a nested supertype from the enclosing class before the import', async () => {
    const code = (base: string) => java(`
public class Outer {
  static class ${base} {
  }
  static class Target extends Builder {
    ${PERFORM}
  }
}`, ['hudson.tasks.*']);
    expect(await flows([code('Builder')])).toHaveLength(0);
    expect(await flows([code('Other')])).not.toHaveLength(0);
  });

  it('does not match an overload Jenkins does not call', async () => {
    const overload = `public void perform(String a, String b, String c) throws IOException { ${SINK} }`;
    expect(await flows([java(target('extends Builder', overload), ['hudson.tasks.Builder'])])).toHaveLength(0);
    const run = `public Void run(String arg) throws Exception { ${SINK} return null; }`;
    expect(await flows([
      java(target('extends SynchronousStepExecution<Void>', run), [`${STEPS}.SynchronousStepExecution`]),
    ])).toHaveLength(0);
  });
});

describe('require-entry-path: a Jenkins type reached through a project class', () => {
  const step = `public class MyStep extends BaseStep { ${STEP_START} }`;
  const base = java('public abstract class BaseStep extends Step { }', [`${STEPS}.Step`], 'acme.base');

  it('keeps the flow behind one and two project base classes', async () => {
    expect(await flows([java(step, ['acme.base.BaseStep']), base])).not.toHaveLength(0);
    const mid = java('public abstract class MidStep extends BaseStep { }', ['acme.base.*']);
    expect(await flows([java(step.replace('BaseStep', 'MidStep')), mid, base])).not.toHaveLength(0);
  });

  it('keeps the flow behind a nested project base class', async () => {
    const nested = java('public class Steps {\n  public abstract static class BaseStep extends Step {\n  }\n}', [`${STEPS}.Step`]);
    expect(await flows([java(step, ['acme.Steps.BaseStep']), nested])).not.toHaveLength(0);
    expect(await flows([java(step.replace('BaseStep', 'Steps.BaseStep')), nested])).not.toHaveLength(0);
  });

  it('drops the flow when the base class of that name is another one, or is not in the scan', async () => {
    const other = java('public abstract class BaseStep { }', [], 'acme.other');
    expect(await flows([java(step, ['acme.other.BaseStep']), base, other])).toHaveLength(0);
    expect(await flows([java(step, ['acme.base.BaseStep'])])).toHaveLength(0);
  });

  it('ends on a class that derives from itself', async () => {
    const loop = java('public class BaseStep extends MyStep { }');
    expect(await flows([java(step), loop])).toHaveLength(0);
  });
});

describe('require-entry-path: what a Jenkins method does not change', () => {
  it('drops nothing in a scan whose only entry point is a Jenkins method', async () => {
    const helper = java(`public class Helper { void go() throws Exception { ${SINK} } }`);
    const builder = java(`public class Target extends Builder { ${PERFORM} }`, ['hudson.tasks.Builder']);
    expect(await flows([helper, builder], [])).not.toHaveLength(0);
    // With another entry point the gate applies, as before.
    expect(await flows([helper, builder])).toHaveLength(0);
  });

  it('does not make the parameters Jenkins passes a source', async () => {
    const code = java(`
public class Target extends Builder implements SimpleBuildStep {
  public void perform(Run<?, ?> run, FilePath ws, EnvVars env, Launcher launcher, TaskListener listener) throws IOException {
    listener.getLogger().println(run);
  }
}`, ['hudson.tasks.Builder', 'jenkins.tasks.SimpleBuildStep']);
    // A Tier-1 method seeds its parameters as `interprocedural_param` sources.
    const ir = await analyze(code, 'Target.java', 'java');
    const type = ir.types.find(t => t.name === 'Target')!;
    const perform = type.methods.find(m => m.name === 'perform')!;
    expect(classifyEntryPointTier(perform, type, { language: 'java' })).toBe('TIER_3_LIBRARY_API');
    expect(shouldGateInterproceduralParam('interprocedural_param', perform, type, { language: 'java' })).toBe(true);
  });
});
