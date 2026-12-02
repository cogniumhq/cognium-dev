/**
 * A default-value branch does not kill taint (Python, Go).
 *
 *     dest = request.args.get("to")        dest := r.URL.Query().Get("to")
 *     if not dest:                         if dest == "" {
 *         dest = "/home"                       dest = "/home"
 *     return redirect(dest)                }
 *                                          http.Redirect(w, r, dest, http.StatusFound)
 *
 * The literal only replaces an empty value; any other value passes the `if`
 * unchanged, so after it the variable holds either one. The literal-overwrite
 * guard counted the literal as a kill, and the Go data-flow graph let the arm's
 * def replace the one that reached the `if`, so neither the same-file flow nor
 * a cross-file flow into a helper was reported. A literal that follows an
 * allowlist or validator test, an unconditional overwrite, and a literal in
 * every arm still clean the value.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { defaultValueBranchKeepsTaint } from '../../src/analysis/branch-arms.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const flows = (r: Result, type: string) => (r.taint.flows ?? []).filter(f => f.sink_type === type);

beforeAll(async () => {
  await initAnalyzer();
});

describe('Python: a default-value branch keeps the taint', () => {
  const view = (body: string[], sink = '    return redirect(dest)') => [
    'from flask import Flask, request, redirect',
    'import os',
    '',
    'ALLOWED = {"/home", "/about"}',
    'app = Flask(__name__)',
    '',
    '@app.route("/back")',
    'def back():',
    '    dest = request.args.get("to")',
    ...body,
    sink,
  ].join('\n');
  const run = (body: string[], sink?: string) => analyze(view(body, sink), 'app.py', 'python');
  const sinkLine = (body: string[]) => 10 + body.length;

  const keeps: Array<[string, string[]]> = [
    ['if not dest:', ['    if not dest:', '        dest = "/home"']],
    ['one line', ['    if not dest: dest = "/home"']],
    ['is None or == ""', ['    if dest is None or dest == "":', '        dest = "/home"']],
    ['== literal', ['    if dest == "home":', '        dest = "/home"']],
    ['len() == 0', ['    if (len(dest) == 0):', '        dest = "/home"  # empty']],
    ['nested in another if', ['    if request.method == "GET":', '        if not dest:', '            dest = "/home"']],
    ['else arm derives from the value', ['    if not dest:', '        dest = "/home"', '    else:', '        dest = dest.strip()']],
  ];
  for (const [name, body] of keeps) {
    it(`open redirect survives: ${name}`, async () => {
      const r = await run(body);
      expect(flows(r, 'open_redirect').map(f => [f.source_line, f.sink_line])).toContainEqual([9, sinkLine(body)]);
    });
  }

  it('command injection survives the same branch', async () => {
    const body = ['    if not dest:', '        dest = "localhost"'];
    const r = await run(body, '    os.system("ping -c 1 " + dest)');
    expect(flows(r, 'command_injection').map(f => [f.source_line, f.sink_line])).toContainEqual([9, sinkLine(body)]);
  });

  const clean: Array<[string, string[]]> = [
    ['unconditional overwrite', ['    dest = "/home"']],
    ['a literal in both arms', ['    if not dest:', '        dest = "/home"', '    else:', '        dest = "/about"']],
    ['a literal in both arms, one line each', ['    if not dest: dest = "/home"', '    else: dest = "/about"']],
    ['allowlist fallback', ['    if dest not in ALLOWED:', '        dest = "/home"']],
    ['allowlist fallback, one line', ['    if dest not in ALLOWED: dest = "/home"']],
    ['validator fallback', ['    if not is_safe_url(dest):', '        dest = "/home"']],
    ['!= literal', ['    if dest != "/about":', '        dest = "/home"']],
    ['default test or validator', ['    if not dest or dest not in ALLOWED:', '        dest = "/home"']],
  ];
  for (const [name, body] of clean) {
    it(`no flow: ${name}`, async () => {
      expect(flows(await run(body), 'open_redirect')).toHaveLength(0);
    });
  }

  it('no flow: the sink sits inside the literal arm', async () => {
    const r = await run(['    if not dest:', '        dest = "/home"', '        return redirect(dest)'], '    return "ok"');
    expect(flows(r, 'open_redirect')).toHaveLength(0);
  });
});

describe('Go: a default-value branch keeps the taint', () => {
  const handler = (body: string[], sink = '\thttp.Redirect(w, r, dest, http.StatusFound)') => [
    'package main',
    '',
    'import (',
    '\t"net/http"',
    '\t"strings"',
    ')',
    '',
    'var allowed = map[string]bool{"/home": true}',
    '',
    'func back(w http.ResponseWriter, r *http.Request) {',
    '\tdest := r.URL.Query().Get("to")',
    ...body,
    sink,
    '}',
    '',
    'var _ = strings.HasPrefix',
  ].join('\n');
  const run = (body: string[], sink?: string) => analyze(handler(body, sink), 'main.go', 'go');
  const sinkLine = (body: string[]) => 12 + body.length;

  const keeps: Array<[string, string[]]> = [
    ['== ""', ['\tif dest == "" {', '\t\tdest = "/home"', '\t}']],
    ['len() == 0', ['\tif len(dest) == 0 {', '\t\tdest = "/home"', '\t}']],
    ['== "" || == "/"', ['\tif dest == "" || dest == "/" {', '\t\tdest = "/home"', '\t}']],
    ['else if chain without a final else', ['\tif dest == "" {', '\t\tdest = "/home"', '\t} else if dest == "-" {', '\t\tdest = "/about"', '\t}']],
  ];
  for (const [name, body] of keeps) {
    it(`open redirect survives: ${name}`, async () => {
      const r = await run(body);
      expect(flows(r, 'open_redirect').map(f => [f.source_line, f.sink_line])).toContainEqual([11, sinkLine(body)]);
    });
  }

  it('a value derived after the branch still carries the taint', async () => {
    const body = ['\tif dest == "" {', '\t\tdest = "/home"', '\t}', '\tnext := dest + "?from=back"'];
    const r = await run(body, '\thttp.Redirect(w, r, next, http.StatusFound)');
    expect(flows(r, 'open_redirect').map(f => f.source_line)).toContain(11);
  });

  const clean: Array<[string, string[]]> = [
    ['unconditional overwrite', ['\tdest = "/home"']],
    ['a literal in both arms', ['\tif dest == "" {', '\t\tdest = "/home"', '\t} else {', '\t\tdest = "/about"', '\t}']],
    ['allowlist map fallback', ['\tif !allowed[dest] {', '\t\tdest = "/home"', '\t}']],
    ['prefix validator fallback', ['\tif !strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "//") {', '\t\tdest = "/"', '\t}']],
    ['!= literal', ['\tif dest != "/about" {', '\t\tdest = "/home"', '\t}']],
  ];
  for (const [name, body] of clean) {
    it(`no flow: ${name}`, async () => {
      expect(flows(await run(body), 'open_redirect')).toHaveLength(0);
    });
  }

  it('the data-flow graph: both defs reach the use after an if without else', async () => {
    const r = await run(['\tif dest == "" {', '\t\tdest = "/home"', '\t}']);
    const defs = r.dfg.defs.filter(d => d.variable === 'dest').map(d => d.id);
    const reaching = r.dfg.uses.filter(u => u.variable === 'dest' && u.line === 15).map(u => u.def_id);
    expect(new Set(reaching)).toEqual(new Set(defs));
  });

  it('the data-flow graph: an if/else that assigns in both arms replaces the earlier def', async () => {
    const r = await run(['\tif dest == "" {', '\t\tdest = "/home"', '\t} else {', '\t\tdest = strings.TrimSpace(dest)', '\t}']);
    const source = r.dfg.defs.find(d => d.variable === 'dest' && d.line === 11)!;
    const reaching = r.dfg.uses.filter(u => u.variable === 'dest' && u.line === 17).map(u => u.def_id);
    expect(reaching).toHaveLength(2);
    expect(reaching).not.toContain(source.id);
  });

  it('the data-flow graph: the else arm reads the def from before the if', async () => {
    const r = await run(['\tif dest == "" {', '\t\tdest = "/home"', '\t} else {', '\t\tdest = strings.TrimSpace(dest)', '\t}']);
    const source = r.dfg.defs.find(d => d.variable === 'dest' && d.line === 11)!;
    const inThen = r.dfg.defs.find(d => d.variable === 'dest' && d.line === 13)!;
    const inElse = r.dfg.uses.filter(u => u.variable === 'dest' && u.line === 15).map(u => u.def_id);
    expect(inElse).toContain(source.id);
    expect(inElse).not.toContain(inThen.id);
  });
});

describe('Go: a default-value branch before a helper in another file', () => {
  const project = (body: string[]) => analyzeProject([
    {
      filePath: 'main.go',
      language: 'go' as const,
      code: [
        'package main',
        '',
        'import "net/http"',
        '',
        'var allowed = map[string]bool{"/home": true}',
        '',
        'func back(w http.ResponseWriter, r *http.Request) {',
        '\tdest := r.URL.Query().Get("to")',
        ...body,
        '\tsendTo(w, r, dest)',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'send.go',
      language: 'go' as const,
      code: [
        'package main',
        '',
        'import "net/http"',
        '',
        'func sendTo(w http.ResponseWriter, r *http.Request, dest string) {',
        '\thttp.Redirect(w, r, dest, http.StatusFound)',
        '}',
      ].join('\n'),
    },
  ]);
  const crossFile = (r: Awaited<ReturnType<typeof analyzeProject>>) =>
    (r.taint_paths ?? []).filter(p => p.sink?.type === 'open_redirect' && p.source?.file === 'main.go' && p.sink?.file === 'send.go');

  it('the handler value reaches the helper sink', async () => {
    const r = await project(['\tif dest == "" {', '\t\tdest = "/home"', '\t}']);
    expect(crossFile(r).map(p => [p.source.line, p.sink.line])).toContainEqual([8, 6]);
  });

  it('no path: allowlist fallback', async () => {
    expect(crossFile(await project(['\tif !allowed[dest] {', '\t\tdest = "/home"', '\t}']))).toHaveLength(0);
  });

  it('no path: unconditional overwrite', async () => {
    expect(crossFile(await project(['\tdest = "/home"']))).toHaveLength(0);
  });

  it('no path: a literal in both arms', async () => {
    expect(crossFile(await project(['\tif dest == "" {', '\t\tdest = "/home"', '\t} else {', '\t\tdest = "/about"', '\t}']))).toHaveLength(0);
  });
});

describe('defaultValueBranchKeepsTaint', () => {
  const at = (code: string[], idx: number, language: string, src = 1, sink = code.length) =>
    defaultValueBranchKeepsTaint(code, idx, 'v', src, sink, language);

  it('only Python and Go', () => {
    const js = ['let v = q;', 'if (!v) {', '  v = "/";', '}', 'go(v);'];
    expect(at(js, 2, 'javascript')).toBe(false);
    expect(at(js, 2, 'java')).toBe(false);
  });

  it('a source inside the if does not count as passing it', () => {
    const py = ['if not v:', '    v = q()', '    v = "/"', 'go(v)'];
    expect(at(py, 2, 'python', 2, 4)).toBe(false);
  });

  it('a condition with an init statement is not a default test (Go)', () => {
    const go = ['v := q()', 'if w := v; w == "" {', '\tv = "/"', '}', 'use(v)'];
    expect(at(go, 2, 'go')).toBe(false);
  });

  it('unbalanced or unrelated conditions are not default tests', () => {
    expect(at(['v = q()', 'if (not v:', '    v = "/"', 'go(v)'], 2, 'python')).toBe(false);
    expect(at(['v = q()', 'if not w:', '    v = "/"', 'go(v)'], 2, 'python')).toBe(false);
    expect(at(['v = q()', 'if not v and ok:', '    v = "/"', 'go(v)'], 2, 'python')).toBe(false);
  });

  it('a backtick literal comparison is a default test (Go)', () => {
    expect(at(['v := q()', 'if v == `` {', '\tv = "/"', '}', 'use(v)'], 2, 'go')).toBe(true);
  });
});
