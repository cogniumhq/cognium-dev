/**
 * cognium-dev#1637 / #1138 — source-aware severity cap for environment input.
 *
 * Environment variables and system properties (`env_input`) are set by
 * whoever deploys the program. A flow from them stays reported, with its
 * confidence and `exploitable` flag unchanged, but its severity is capped:
 * at `high` into command/code injection, at `medium` into any other sink.
 * Where the taint layer can tell that no other input is behind the flow, it
 * tags it, and the finding is `medium` for every sink (#1995).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeForAPI, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';
import {
  calculateSeverity,
  capSeverityForSource,
  sourceSeverityCap,
} from '../../src/analysis/rules.js';

const strong = { pathExists: true, confidence: 0.95 };

describe('calculateSeverity — env_input cap', () => {
  it('env_input → command_injection is high, not critical', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'command_injection', ...strong })).toBe('high');
  });

  it('env_input → code_injection is high, not critical', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'code_injection', ...strong })).toBe('high');
  });

  it('env_input → xss is medium', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'xss', ...strong })).toBe('medium');
  });

  it('env_input → sql_injection is medium', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'sql_injection', ...strong })).toBe('medium');
  });

  it('env_input → path_traversal is medium', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'path_traversal', ...strong })).toBe('medium');
  });

  it('env_input → ssrf / open_redirect stay medium (#1138)', () => {
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'ssrf', ...strong })).toBe('medium');
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'open_redirect', ...strong })).toBe('medium');
  });

  it('the cap never raises a lower computed severity', () => {
    // No path, not a critical/high sink → low without the cap; stays low.
    expect(calculateSeverity({ sourceType: 'env_input', sinkType: 'log_injection', pathExists: false })).toBe('low');
    expect(capSeverityForSource('low', 'env_input', 'command_injection')).toBe('low');
    expect(capSeverityForSource('medium', 'env_input', 'command_injection')).toBe('medium');
  });

  it('other source types are not capped', () => {
    expect(sourceSeverityCap('http_param', 'xss')).toBeUndefined();
    expect(calculateSeverity({ sourceType: 'http_param', sinkType: 'xss', ...strong })).toBe('high');
    expect(calculateSeverity({ sourceType: 'http_param', sinkType: 'command_injection', ...strong })).toBe('critical');
    expect(calculateSeverity({ sourceType: 'http_param', sinkType: 'sql_injection', ...strong })).toBe('critical');
    expect(calculateSeverity({ sourceType: 'io_input', sinkType: 'command_injection', ...strong })).toBe('critical');
  });
});

const JAVA_ENV_EXEC = `
public class Runner {
  public void run() throws Exception {
    String cmd = System.getenv("TOOL_CMD");
    Runtime.getRuntime().exec(cmd);
  }
}
`;

describe('env_input severity cap — end to end', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('analyze + generateFindings: System.getenv into Runtime.exec is medium (#1995)', async () => {
    const r = await analyze(JAVA_ENV_EXEC, 'Runner.java', 'java');
    const findings = generateFindings(
      r.taint.sources,
      r.taint.sinks,
      r.dfg,
      'Runner.java',
      JAVA_ENV_EXEC,
      'java',
      r.taint.sanitizers ?? [],
      r.types ?? [],
      r.taint.flows ?? [],
    );
    const cmdi = findings.filter((f) => f.type === 'command_injection' && f.source.type === 'env_input');
    expect(cmdi.length).toBeGreaterThan(0);
    for (const f of cmdi) expect(f.severity).toBe('medium');
  });

  it('analyzeForAPI: System.getenv into Runtime.exec is high, not critical', async () => {
    const res = await analyzeForAPI(JAVA_ENV_EXEC, 'Runner.java', 'java');
    const cmdi = res.analysis.vulnerabilities.filter(
      (v) => v.type === 'command_injection' && v.source.type === 'env_input',
    );
    expect(cmdi.length).toBeGreaterThan(0);
    for (const v of cmdi) expect(v.severity).toBe('high');
  });
});
