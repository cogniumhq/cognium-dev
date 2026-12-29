/**
 * cognium-dev#1752 — `require-entry-path` applies to the project's
 * `taint_paths` as it does to the per-file flows: a path whose sink no
 * classified entry point reaches is left out, with the same exemptions.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { applyRequireEntryPath, buildProjectMethodGraph } from '../../src/analysis/require-entry-path.js';
import type { CircleIR, TaintPath } from '../../src/types/index.js';

type Files = Parameters<typeof analyzeProject>[0];
type Project = Awaited<ReturnType<typeof analyzeProject>>;

const OFF = { disabledPasses: ['require-entry-path'] };
const java = (filePath: string, ...lines: string[]): Files[number] => ({ filePath, language: 'java', code: lines.join('\n') });
const js = (filePath: string, ...lines: string[]): Files[number] => ({ filePath, language: 'javascript', code: lines.join('\n') });

const pathsTo = (r: Project, type: string) => r.taint_paths.filter(p => p.sink.type === type);
const flowsTo = (r: Project, type: string) =>
  r.files.flatMap(f => f.analysis.taint.flows ?? []).filter(f => f.sink_type === type);

const launcher = java('Launcher.java',
  'public class Launcher {',
  '  public static void main(String[] args) {',
  '    System.out.println("ready");',
  '  }',
  '}',
);

const pinger = java('Pinger.java',
  'public class Pinger {',
  '  public void ping(String host) throws Exception {',
  '    Runtime.getRuntime().exec("ping " + host);',
  '  }',
  '}',
);

/** Nothing calls `poll`, and it is no entry point itself. */
const unreachedCaller = java('Poller.java',
  'import javax.servlet.http.HttpServletRequest;',
  'public class Poller {',
  '  public void poll(HttpServletRequest request) throws Exception {',
  '    String host = request.getParameter("host");',
  '    new Pinger().ping(host);',
  '  }',
  '}',
);

const servletCaller = java('PollServlet.java',
  'import javax.servlet.http.*;',
  'public class PollServlet extends HttpServlet {',
  '  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {',
  '    String host = request.getParameter("host");',
  '    new Pinger().ping(host);',
  '  }',
  '}',
);

describe('require-entry-path gates taint_paths (#1752)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  describe('one Java file: `main` and an unreached method with source and sink', () => {
    const file = java('Tool.java',
      'import javax.servlet.http.HttpServletRequest;',
      'public class Tool {',
      '  public static void main(String[] args) {',
      '    System.out.println("ready");',
      '  }',
      '  public void unused(HttpServletRequest request) throws Exception {',
      '    String cmd = request.getParameter("cmd");',
      '    Runtime.getRuntime().exec(cmd);',
      '  }',
      '}',
    );

    it('gate on: no flow, no path, one drop counted', async () => {
      const r = await analyzeProject([file]);
      expect(flowsTo(r, 'command_injection')).toEqual([]);
      expect(r.taint_paths).toEqual([]);
      expect(r.entry_path_dropped).toBe(1);
    });

    it('gate off: the flow and the path are reported', async () => {
      const r = await analyzeProject([file], OFF);
      expect(flowsTo(r, 'command_injection')).toHaveLength(1);
      expect(pathsTo(r, 'command_injection')).toHaveLength(1);
      expect(r.entry_path_dropped).toBeUndefined();
    });
  });

  describe('Java: source in one file, sink in a second, `main` in a third', () => {
    it('gate on: an unreached source method gives no path, counted once with its flow', async () => {
      const r = await analyzeProject([unreachedCaller, pinger, launcher]);
      expect(flowsTo(r, 'command_injection')).toEqual([]);
      expect(pathsTo(r, 'command_injection')).toEqual([]);
      // Every drop is a flow's: the path shares its sink with one.
      const off = await analyzeProject([unreachedCaller, pinger, launcher], OFF);
      expect(r.entry_path_dropped).toBe(flowsTo(off, 'command_injection').length);
    });

    it('gate off: the path is reported', async () => {
      const r = await analyzeProject([unreachedCaller, pinger, launcher], OFF);
      expect(pathsTo(r, 'command_injection')).toHaveLength(1);
      expect(pathsTo(r, 'command_injection')[0]).toMatchObject({
        source: { file: 'Poller.java', line: 4 }, sink: { file: 'Pinger.java', line: 3 },
      });
    });

    it('a servlet `doGet` as the source keeps the path and the flow', async () => {
      const r = await analyzeProject([servletCaller, pinger, launcher]);
      expect(pathsTo(r, 'command_injection')).toHaveLength(1);
      expect(flowsTo(r, 'command_injection').some(f => f.source_file === 'PollServlet.java')).toBe(true);
    });

    describe.each([
      ['an interface', 'interface Probe {', '  void ping(String host) throws Exception;', 'class ShellProbe implements Probe'],
      ['an abstract class', 'abstract class Probe {', '  abstract void ping(String host) throws Exception;', 'class ShellProbe extends Probe'],
    ])('the sink behind %s', (_label, open, declaration, impl) => {
      const probe = java('Probe.java', `public ${open}`, declaration, '}');
      const shellProbe = java('ShellProbe.java',
        `public ${impl} {`,
        '  public void ping(String host) throws Exception {',
        '    Runtime.getRuntime().exec("ping " + host);',
        '  }',
        '}',
      );
      const caller = (annotation: string) => java('ProbeController.java',
        'import org.springframework.web.bind.annotation.*;',
        'import javax.servlet.http.HttpServletRequest;',
        'public class ProbeController {',
        '  private final Probe probe;',
        '  public ProbeController(Probe probe) { this.probe = probe; }',
        `  ${annotation}`,
        '  public void check(HttpServletRequest request) throws Exception {',
        '    String host = request.getParameter("host");',
        '    probe.ping(host);',
        '  }',
        '}',
      );

      it('a routed caller reaches the implementation: path and flow stay', async () => {
        const r = await analyzeProject([caller('@GetMapping("/check")'), probe, shellProbe, launcher]);
        expect(pathsTo(r, 'command_injection')).toHaveLength(1);
        expect(flowsTo(r, 'command_injection').some(f => f.source_file === 'ProbeController.java')).toBe(true);
      });

      it('an unreached caller does not', async () => {
        const files = [caller(''), probe, shellProbe, launcher];
        expect(pathsTo(await analyzeProject(files, OFF), 'command_injection')).toHaveLength(1);
        const r = await analyzeProject(files);
        expect(pathsTo(r, 'command_injection')).toEqual([]);
        expect(flowsTo(r, 'command_injection')).toEqual([]);
      });
    });

    it('a project with no entry point keeps the path', async () => {
      const r = await analyzeProject([unreachedCaller, pinger]);
      expect(pathsTo(r, 'command_injection')).toHaveLength(1);
      expect(r.entry_path_dropped).toBeUndefined();
    });

    it('a library profile keeps the path', async () => {
      const r = await analyzeProject([unreachedCaller, pinger, launcher], { projectProfile: 'library/production' });
      const off = await analyzeProject(
        [unreachedCaller, pinger, launcher], { projectProfile: 'library/production', ...OFF },
      );
      expect(r.taint_paths).toEqual(off.taint_paths);
      expect(r.taint_paths.length).toBeGreaterThan(0);
    });
  });

  it('a path to a medium sink in an unreached method stays', async () => {
    const r = await analyzeProject([
      java('Jumper.java',
        'public class Jumper {',
        '  public void jump(javax.servlet.http.HttpServletResponse response, String next) throws Exception {',
        '    response.sendRedirect(next);',
        '  }',
        '}',
      ),
      java('Finish.java',
        'import javax.servlet.http.*;',
        'public class Finish {',
        '  public void done(HttpServletRequest request, HttpServletResponse response) throws Exception {',
        '    String next = request.getParameter("next");',
        '    new Jumper().jump(response, next);',
        '  }',
        '}',
      ),
      launcher,
    ]);
    expect(pathsTo(r, 'open_redirect')).toHaveLength(1);
  });

  describe('JavaScript: a path is decided at its source', () => {
    const convert = js('convert.js',
      "const { exec } = require('child_process');",
      'function convert(name) {',
      "  exec('convert ' + name);",
      '}',
      'module.exports = { convert };',
    );
    const routes = js('routes.js',
      "const express = require('express');",
      "const { convert } = require('./convert');",
      'const router = express.Router();',
      'function handle(req, res) {',
      '  const name = req.query.name;',
      '  convert(name);',
      "  res.send('ok');",
      '}',
      "router.get('/convert', handle);",
      'module.exports = router;',
    );

    it('a source in a routed handler of another file keeps the path', async () => {
      const r = await analyzeProject([routes, convert]);
      expect(pathsTo(r, 'command_injection')).toHaveLength(1);
      expect(flowsTo(r, 'command_injection').length).toBeGreaterThan(0);
    });

    it('a source in a function no route leads to gives no path', async () => {
      const files = [
        js('idle.js',
          "const { convert } = require('./convert');",
          'function idle(req) {',
          '  const name = req.query.name;',
          '  convert(name);',
          '}',
          // No export: an exported reader that no file imports is kept (#1982).
        ),
        convert,
        js('server.js',
          "const express = require('express');",
          'const app = express();',
          'function health(req, res) {',
          "  res.send('ok');",
          '}',
          "app.get('/health', health);",
        ),
      ];
      expect(pathsTo(await analyzeProject(files, OFF), 'command_injection')).toHaveLength(1);
      expect(pathsTo(await analyzeProject(files), 'command_injection')).toEqual([]);
    });
  });

  it('Python: a handler defined inside `def init(app):` keeps its flow and its path', async () => {
    // The sink lies in `init`, which nothing calls, and in the routed handler (#1753).
    const r = await analyzeProject([{
      filePath: 'views.py', language: 'python', code: [
        'import subprocess',
        'from flask import request',
        '',
        'def init(app):',
        '',
        "    @app.route('/resize', methods=['POST'])",
        '    def resize():',
        "        size = request.form.get('size')",
        "        subprocess.run('resize ' + size, shell=True)",
        "        return 'ok'",
      ].join('\n'),
    }]);
    expect(flowsTo(r, 'command_injection')).toHaveLength(1);
    expect(pathsTo(r, 'command_injection')).toHaveLength(1);
    expect(r.entry_path_dropped).toBeUndefined();
  });

  it('an escape explained by a gated path does not come back', async () => {
    const files: Files = [
      {
        filePath: 'main.go', language: 'go', code: [
          'package main', '',
          'import "net/http"', '',
          'func health(w http.ResponseWriter, r *http.Request) {',
          '\tw.WriteHeader(204)',
          '}', '',
          'func unused(r *http.Request) {',
          '\thost := r.URL.Query().Get("host")',
          '\tping(host)',
          '}',
        ].join('\n'),
      },
      {
        filePath: 'ping.go', language: 'go', code: [
          'package main', '',
          'import "os/exec"', '',
          'func ping(host string) {',
          '\texec.Command("sh", "-c", "ping "+host).Run()',
          '}',
        ].join('\n'),
      },
    ];
    // On its own the call is an escape, and the path is what explains it.
    const alone = await analyze(files[0].code, 'main.go', 'go');
    expect(alone.taint.sinks.map(s => s.type)).toContain('external_taint_escape');
    const off = await analyzeProject(files, OFF);
    expect(pathsTo(off, 'command_injection')).toHaveLength(1);

    const r = await analyzeProject(files);
    expect(r.taint_paths).toEqual([]);
    expect(flowsTo(r, 'external_taint_escape')).toEqual([]);
    expect(r.files.flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'external_taint_escape')).toEqual([]);
  });
});

describe('applyRequireEntryPath: droppedTaintPaths', () => {
  const method = (name: string, start: number, end: number, params: string[] = []) => ({
    name, return_type: 'void', annotations: [], start_line: start, end_line: end,
    modifiers: name === 'main' ? ['public', 'static'] : ['public'],
    parameters: params.map(type => ({ name: 'p', type, annotations: [], line: start })),
  });
  const ir = (file: string, language: string, methods: ReturnType<typeof method>[], extra: object = {}) => ({
    file,
    analysis: {
      meta: { file, language, loc: 50, hash: 'h' },
      types: [{
        name: file.replace(/\W.*$/, ''), kind: 'class', package: null, extends: null, implements: [],
        annotations: [], methods, fields: [], start_line: 1, end_line: 50,
      }],
      calls: [], imports: [], exports: [],
      taint: { sources: [], sinks: [], sanitizers: [], flows: [] },
      ...extra,
    } as unknown as CircleIR,
  });
  const path = (source: [string, number], sink: [string, number]): TaintPath => ({
    id: `${source.join(':')}-${sink.join(':')}`,
    source: { file: source[0], line: source[1], type: 'http_param', code: '' },
    sink: { file: sink[0], line: sink[1], type: 'command_injection', cwe: 'CWE-78', code: '' },
    hops: [], sanitizers_in_path: [], path_exists: true, confidence: 0.9,
  });

  it('counts a gated path that has no dropped flow at its sink', () => {
    const files = [ir('Tool.java', 'java', [method('main', 2, 4, ['String[]']), method('unused', 6, 9)])];
    const p = path(['Tool.java', 7], ['Tool.java', 8]);
    const dropped = new Set<TaintPath>();
    expect(applyRequireEntryPath(files, { crossFileTaintPaths: [p], droppedTaintPaths: dropped })).toBe(1);
    expect([...dropped]).toEqual([p]);
    // Without a collector nothing is removed, so nothing is counted.
    expect(applyRequireEntryPath(files, { crossFileTaintPaths: [p] })).toBe(0);
  });

  it('collects nothing when the pass is disabled or the project has no method', () => {
    const files = [ir('Tool.java', 'java', [method('main', 2, 4, ['String[]']), method('unused', 6, 9)])];
    const p = path(['Tool.java', 7], ['Tool.java', 8]);
    const dropped = new Set<TaintPath>();
    applyRequireEntryPath(files, { crossFileTaintPaths: [p], droppedTaintPaths: dropped, ...OFF });
    applyRequireEntryPath([ir('Tool.java', 'java', [])], { crossFileTaintPaths: [p], droppedTaintPaths: dropped });
    expect(dropped.size).toBe(0);
  });

  it('JS: of two paths that differ only in their source file, each is decided at its own source', () => {
    const files = [
      ir('idle.js', 'javascript', [method('idle', 2, 6)]),
      ir('routes.js', 'javascript', [method('handle', 2, 6)], {
        runtime_registrations: [{
          kind: 'http_route', framework: 'express', path: '/x',
          registrar: { method: 'get', receiver: 'router', line: 8, column: 0 },
          handler: { name: 'handle', line: 8, column: 16 },
        }],
      }),
      ir('sink.js', 'javascript', [method('run', 2, 4)]),
    ];
    const idle = path(['idle.js', 3], ['sink.js', 3]);
    const routed = path(['routes.js', 3], ['sink.js', 3]);
    const dropped = new Set<TaintPath>();
    applyRequireEntryPath(files, { crossFileTaintPaths: [idle, routed], droppedTaintPaths: dropped });
    expect([...dropped]).toEqual([idle]);
  });
});

describe('calls that dispatch to an override', () => {
  interface Shape { kind?: string; extends?: string; implements?: string[]; declares?: boolean }
  const FLOW = {
    source_line: 2, source_type: 'http_param', sink_line: 3, sink_type: 'sql_injection',
    path: [], confidence: 0.9, sanitized: false,
  };
  /** A type in its own file; `find` spans lines 2-4 and holds a flow. */
  const type = (name: string, shape: Shape = {}) => ({
    file: `${name}.java`,
    analysis: {
      meta: { file: `${name}.java`, language: 'java', loc: 9, hash: 'h' },
      types: [{
        name, kind: shape.kind ?? 'class', package: null, annotations: [], fields: [], start_line: 1, end_line: 9,
        extends: shape.extends ?? null, implements: shape.implements ?? [],
        methods: shape.declares === false ? [] : [{
          name: 'find', return_type: 'void', annotations: [], modifiers: ['public'], parameters: [], start_line: 2, end_line: 4,
        }],
      }],
      calls: [], imports: [], exports: [],
      taint: { sources: [], sinks: [], sanitizers: [], flows: shape.declares === false ? [] : [FLOW] },
    } as unknown as CircleIR,
  });
  /** A class whose `run` calls `find` on a receiver of the given type. */
  const caller = (name: string, receiverType: string, annotation?: string) => ({
    file: `${name}.java`,
    analysis: {
      meta: { file: `${name}.java`, language: 'java', loc: 9, hash: 'h' },
      types: [{
        name, kind: 'class', package: null, annotations: [], fields: [], start_line: 1, end_line: 9, extends: null, implements: [],
        methods: [{
          name: 'run', return_type: 'void', annotations: annotation ? [annotation] : [], modifiers: ['public'],
          parameters: [], start_line: 2, end_line: 4,
        }],
      }],
      calls: [{ method_name: 'find', receiver: 'store', receiver_type: receiverType, in_method: 'run', arguments: [], location: { line: 3, column: 4 } }],
      imports: [], exports: [],
      taint: { sources: [], sinks: [], sanitizers: [], flows: [] },
    } as unknown as CircleIR,
  });
  const route = (receiverType: string) => caller('Route', receiverType, 'GetMapping("/find")');
  /** The types whose `find` flow the gate keeps. */
  const reached = (files: Array<{ file: string; analysis: CircleIR }>): string[] => {
    applyRequireEntryPath(files);
    return files.filter(f => (f.analysis.taint.flows ?? []).length > 0).map(f => f.file.replace('.java', ''));
  };

  it('links a generic interface through an abstract class to the concrete class', () => {
    expect(reached([
      route('Store<Item>'),
      type('Store', { kind: 'interface' }),
      type('BaseStore', { implements: ['Store<T>'], declares: false }),
      type('JpaStore', { extends: 'BaseStore<Item>' }),
      type('Unrelated'),
    ])).toEqual(['Store', 'JpaStore']);
  });

  it('a receiver of one implementation reaches neither its sibling nor the declaration', () => {
    expect(reached([
      route('JpaStore'),
      type('Store', { kind: 'interface' }),
      type('JpaStore', { implements: ['Store'] }),
      type('MemoryStore', { implements: ['Store'] }),
    ])).toEqual(['JpaStore']);
  });

  it('an entry point on the declaration does not make its overrides reached', () => {
    const declaration = type('Store', { kind: 'interface' });
    declaration.analysis.types[0].methods[0].annotations = ['GetMapping("/find")'];
    expect(reached([declaration, type('JpaStore', { implements: ['Store'] })])).toEqual(['Store']);
  });

  it.each([
    ['only inherits the method', type('BaseStore', { implements: ['Store'], declares: false })],
    ['is not in the project', type('Other', { declares: false })],
  ])('a receiver type that %s falls back to the method name', (_label, extra) => {
    expect(reached([
      route('BaseStore'),
      extra,
      type('Store', { kind: 'interface' }),
      type('JpaStore', { extends: 'BaseStore' }),
    ])).toEqual(['Store', 'JpaStore']);
  });

  it('`entryPath` goes from the caller to the override', () => {
    const jpa = type('JpaStore', { implements: ['Store'] });
    jpa.analysis.findings = [{
      id: 'f', pass: 'p', category: 'security', rule_id: 'sql_injection', cwe: 'CWE-89', severity: 'high', level: 'error',
      message: 'm', file: 'JpaStore.java', line: 3,
    }];
    applyRequireEntryPath([route('Store'), type('Store', { kind: 'interface' }), jpa]);
    expect(jpa.analysis.findings?.[0].entryPath?.map(h => `${h.method}:${h.line}`)).toEqual(['Route.run:3', 'JpaStore.find:3']);
  });

  it('stores one edge per call however many overrides it may run', () => {
    const edges = (overrides: number, callers: number, receiverType: string): number => {
      const { callersOf } = buildProjectMethodGraph([
        type('Store', { kind: 'interface' }),
        ...Array.from({ length: overrides }, (_, i) => type(`Store${i}`, { implements: ['Store'] })),
        ...Array.from({ length: callers }, (_, i) => caller(`Caller${i}`, receiverType)),
      ]);
      return [...callersOf.values()].reduce((sum, target) => sum + target.calls.length, 0);
    };
    for (const receiverType of ['Store', 'Unknown']) {
      expect(edges(5, 40, receiverType)).toBe(40);
      expect(edges(50, 40, receiverType)).toBe(40);
      expect(edges(50, 80, receiverType)).toBe(80);
    }
  });
});
