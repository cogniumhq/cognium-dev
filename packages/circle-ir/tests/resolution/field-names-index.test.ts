/**
 * `typeHasField` answers from an index. It used to walk the types of every
 * file of the project for each question, which made up most of the time of a
 * scan of a large project.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { buildCrossFileResolver } from '../../src/resolution/cross-file.js';
import type { CircleIR } from '../../src/types/index.js';

const STEP = `package demo;
import javax.inject.Inject;
public class Step {
  @Inject
  public String path;
}
`;
const OTHER = 'package demo;\npublic class Other {\n  String name;\n}\n';
const caller = (reads: number) => `package demo;
public class Runner {
  void run(Step step) throws Exception {
${Array.from({ length: reads }, (_, i) => `    String v${i} = step.path;`).join('\n')}
    Runtime.getRuntime().exec(v0);
  }
}
`;

/** `ir` with every read of its `types` counted. */
function counted(ir: CircleIR): { ir: CircleIR; reads: () => number } {
  let n = 0;
  const { types } = ir;
  return { ir: Object.defineProperty({ ...ir }, 'types', { get: () => { n++; return types; } }), reads: () => n };
}

describe('field names by type', () => {
  let step: CircleIR;
  let other: CircleIR;
  beforeAll(async () => {
    await initAnalyzer();
    step = await analyze(STEP, 'Step.java', 'java');
    other = await analyze(OTHER, 'Other.java', 'java');
  });

  async function run(reads: number) {
    const other_ = counted(other);
    const files = [
      { path: 'Other.java', ir: other_.ir },
      { path: 'Step.java', ir: step },
      { path: 'Runner.java', ir: await analyze(caller(reads), 'Runner.java', 'java') },
    ];
    const resolver = buildCrossFileResolver(files);
    const before = other_.reads();
    const paths = resolver.findFieldBindingTaintPaths();
    return { paths, visits: other_.reads() - before };
  }

  it('finds the value read from a field of a class in another file', async () => {
    const { paths } = await run(1);
    expect(paths.map(p => p.sink.type)).toEqual(['command_injection']);
  });

  it('a file is not visited again for every field read', async () => {
    const few = await run(2);
    const many = await run(60);
    expect(many.paths).toHaveLength(few.paths.length);
    expect(many.visits).toBe(few.visits);
  });

  it('a file added after a question is known to the next one', async () => {
    const resolver = buildCrossFileResolver([
      { path: 'Other.java', ir: other },
      { path: 'Runner.java', ir: await analyze(caller(1), 'Runner.java', 'java') },
      { path: 'Bound.java', ir: await analyze(STEP.replaceAll('Step', 'Bound'), 'Bound.java', 'java') },
    ]);
    expect(resolver.findFieldBindingTaintPaths()).toHaveLength(0);
    resolver.addFile('Step.java', step);
    expect(resolver.findFieldBindingTaintPaths()).toHaveLength(1);
    resolver.clear();
    expect(resolver.findFieldBindingTaintPaths()).toHaveLength(0);
  });
});
