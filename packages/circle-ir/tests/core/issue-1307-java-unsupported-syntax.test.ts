/**
 * cognium-dev#1307 — Java 25 constructs the bundled grammar cannot model.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

describe('Java unsupported syntax (#1307 S-java25)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports import module as unsupported', async () => {
    const code = `import module java.base;

public class Demo {
  public void run() {}
}`;
    const ir = await analyze(code, 'Demo.java', 'java');
    expect(ir.parse_status?.state).toBe('unsupported');
    expect(ir.parse_status?.reason).toContain('import module');
    expect(ir.types).toEqual([]);
  });

  it('reports flexible constructor body as unsupported', async () => {
    const code = `public class Demo {
  Demo(int x) {
    if (x < 0) throw new IllegalArgumentException();
    super();
  }
}`;
    const ir = await analyze(code, 'Demo.java', 'java');
    expect(ir.parse_status?.state).toBe('unsupported');
    expect(ir.parse_status?.reason).toContain('flexible constructor');
    expect(ir.types).toEqual([]);
  });

  it('does not flag a constructor that calls super first', async () => {
    const code = `public class Demo {
  Demo(int x) {
    super();
  }
}`;
    const ir = await analyze(code, 'Demo.java', 'java');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.types.length).toBeGreaterThan(0);
  });
});