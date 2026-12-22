/**
 * Resolved calls are cached per call site. Two calls of the same method name
 * on one line (`a.run(x) + b.run(y)`) are different call sites: the second
 * must not reuse the first one's target.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';

const controller = (body: string) => ({
  filePath: 'src/main/java/demo/Controller.java',
  language: 'java' as const,
  code: [
    'package demo;',
    '',
    'import org.springframework.web.bind.annotation.*;',
    '',
    '@RestController',
    'public class Controller {',
    '  private final Runner runner;',
    '  private final Formatter formatter;',
    '',
    '  public Controller(Runner runner, Formatter formatter) {',
    '    this.runner = runner;',
    '    this.formatter = formatter;',
    '  }',
    '',
    '  @GetMapping("/x")',
    '  public String x(@RequestParam String q) throws Exception {',
    `    ${body}`,
    '  }',
    '}',
  ].join('\n'),
});

const runner = {
  filePath: 'src/main/java/demo/Runner.java',
  language: 'java' as const,
  code: [
    'package demo;',
    '',
    'public class Runner {',
    '  public String run(String cmd) throws Exception {',
    '    Runtime.getRuntime().exec(cmd);',
    '    return "";',
    '  }',
    '}',
  ].join('\n'),
};

const formatter = {
  filePath: 'src/main/java/demo/Formatter.java',
  language: 'java' as const,
  code: [
    'package demo;',
    '',
    'public class Formatter {',
    '  public String run(String v) {',
    '    return v.trim();',
    '  }',
    '}',
  ].join('\n'),
};

type Project = Awaited<ReturnType<typeof analyzeProject>>;
const cmdPaths = (r: Project) => (r.taint_paths ?? []).filter(p => p.sink.type === 'command_injection');

beforeAll(async () => { await initAnalyzer(); });

describe('resolved-call cache is keyed by call site', () => {
  it('negative: a constant to one class and the request value to another, on one line', async () => {
    const r = await analyzeProject([controller('return runner.run("uptime") + formatter.run(q);'), runner, formatter]);
    expect(cmdPaths(r)).toEqual([]);
  });

  it('negative: the same with the calls in the other order', async () => {
    const r = await analyzeProject([controller('return formatter.run(q) + runner.run("uptime");'), runner, formatter]);
    expect(cmdPaths(r)).toEqual([]);
  });

  it('the request value to the class with the sink is still found', async () => {
    const r = await analyzeProject([controller('return formatter.run("uptime") + runner.run(q);'), runner, formatter]);
    expect(cmdPaths(r).map(p => `${p.source.line}->${p.sink.file}:${p.sink.line}`))
      .toEqual(['16->src/main/java/demo/Runner.java:5']);
  });
});

describe('per-file reachability is computed once', () => {
  it('each source variable and line is walked once per scan, whatever the number of walks', async () => {
    const { CrossFileResolver } = await import('../../src/resolution/cross-file.js');
    const proto = CrossFileResolver.prototype as unknown as Record<string, (...args: unknown[]) => unknown>;
    const seen = new Map<string, number>();
    const original = proto.computeTaintReachable;
    proto.computeTaintReachable = function (this: unknown, ...args: unknown[]) {
      const [, variable, line, file] = args as [unknown, string, number, string];
      const key = `${file}:${variable}@${line}`;
      seen.set(key, (seen.get(key) ?? 0) + 1);
      return original.apply(this, args);
    };
    try {
      const r = await analyzeProject([controller('return formatter.run(q) + runner.run(q) + runner.run(q.trim());'), runner, formatter]);
      expect(cmdPaths(r).length).toBeGreaterThan(0);
    } finally {
      proto.computeTaintReachable = original;
    }
    expect(seen.size).toBeGreaterThan(0);
    expect([...seen.values()].every(n => n === 1)).toBe(true);
  });
});
