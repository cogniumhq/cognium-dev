import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { generateFindings } from '../../src/analysis/findings.js';

/**
 * cognium-dev#1678 — library Class.forName(tag) must be exploitable (confidence > 0.7)
 * even when the same file declares a demo main(String[] args).
 */
describe('#1678 yamlbeans-shaped Class.forName confidence', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('findTagClass reports exploitable code_injection', async () => {
    const code = `
public class TagLoader {
    public static void main(String[] args) throws Exception {
        System.out.println("demo");
    }

    public Class<?> findTagClass(String tag, ClassLoader loader) throws Exception {
        return Class.forName(tag, true, loader);
    }
}
`;
    const ir = await analyze(code, 'TagLoader.java', 'java');
    const findings = generateFindings(
      ir.taint.sources,
      ir.taint.sinks,
      ir.dfg,
      'TagLoader.java',
      ir.taint.flows,
    );
    const ci = findings.filter((f) => f.type === 'code_injection');
    expect(ci.length).toBeGreaterThan(0);
    expect(ci[0]!.confidence).toBeGreaterThan(0.7);
    expect(ci[0]!.exploitable).toBe(true);
  });
});