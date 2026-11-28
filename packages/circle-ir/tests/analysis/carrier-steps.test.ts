/**
 * Traces list the assignments that carry the value from the source to the
 * call that hands it on (cross-file paths) or to the sink (per-file flows):
 * `payload = request.get_json()` → `data = self.schema.load(payload)` →
 * `long_url = data.pop('long_url')` → `is_reachable(long_url)`. The source
 * stays the request read; a binding that does not carry the value, or does not
 * reach the call, is not listed; a line is listed once; at most eight steps,
 * the ones nearest the call.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, analyze, initAnalyzer } from '../../src/analyzer.js';
import { MAX_CARRIER_STEPS } from '../../src/analysis/carrier-steps.js';
import type { SupportedLanguage, TaintPath } from '../../src/types/index.js';

type Project = Awaited<ReturnType<typeof analyzeProject>>;

const file = (filePath: string, language: SupportedLanguage, lines: string[]) => ({ filePath, language, code: lines.join('\n') });
const lineOf = (lines: string[], text: string): number => {
  const i = lines.findIndex(l => l.includes(text));
  if (i < 0) throw new Error(`no line with ${text}`);
  return i + 1;
};
const onePath = (r: Project, type: string): TaintPath => {
  const found = (r.taint_paths ?? []).filter(p => p.sink.type === type);
  expect(found).toHaveLength(1);
  return found[0]!;
};
const flowsOf = (r: Project, filePath: string, type: string) =>
  r.files.find(f => f.file === filePath)!.analysis.taint.flows!.filter(f => f.sink_type === type);
const stepLines = (steps: Array<{ line: number }> | undefined): number[] => (steps ?? []).map(s => s.line);

beforeAll(async () => {
  await initAnalyzer();
});

// Flask class-based view (flask.views.MethodView) with a marshmallow schema;
// the URL is checked with requests in another module.
const VIEWS = [
  'from flask import request',
  'from flask.views import MethodView',
  'from marshmallow import Schema, fields',
  '',
  'from checks import is_reachable',
  '',
  '',
  'class LinkSchema(Schema):',
  '    long_url = fields.Str(required=True)',
  '    title = fields.Str()',
  '',
  '',
  'class LinkAPI(MethodView):',
  '    schema = LinkSchema()',
  '',
  '    def post(self):',
  '        payload = request.get_json()',
  '        data = self.schema.load(payload)',
  '        owner = "anonymous"',
  '        created = 0',
  '        tags = []',
  "        label = data.get('title', '')",
  '        count = len(tags)',
  "        long_url = data.pop('long_url')",
  '        if not is_reachable(long_url):',
  '            return {"error": "unreachable"}, 400',
  '        return {"ok": True, "owner": owner, "label": label, "count": count}, 201',
];
const CHECKS = [
  'import requests',
  '',
  '',
  'def is_reachable(url):',
  '    resp = requests.get(url, timeout=5)',
  '    return resp.status_code < 400',
];

describe('Python: cross-file paths list the caller-side assignments', () => {
  it('request read → schema load → pop → call → requests.get', async () => {
    const r = await analyzeProject([file('app/views.py', 'python', VIEWS), file('app/checks.py', 'python', CHECKS)]);
    const p = onePath(r, 'ssrf');
    const [a, b, c, d] = ['request.get_json()', 'self.schema.load', "data.pop('long_url')", 'is_reachable(long_url)'].map(t => lineOf(VIEWS, t));
    expect(p.source).toMatchObject({ file: 'app/views.py', line: a });
    expect(p.hops.map(h => `${h.file}:${h.line}`)).toEqual([
      `app/views.py:${a}`, `app/views.py:${b}`, `app/views.py:${c}`, `app/views.py:${d}`, 'app/checks.py:5',
    ]);
    expect(p.hops[1]).toMatchObject({ variable: 'data', note: '`data` holds the tainted value', method: 'post' });
    expect(p.hops[2]).toMatchObject({ variable: 'long_url', code: "        long_url = data.pop('long_url')" });
  });

  it('the finding on the sink file carries the same steps, ending with the call', async () => {
    const r = await analyzeProject([file('app/views.py', 'python', VIEWS), file('app/checks.py', 'python', CHECKS)]);
    const [f] = flowsOf(r, 'app/checks.py', 'ssrf');
    const [a, b, c, d] = ['request.get_json()', 'self.schema.load', "data.pop('long_url')", 'is_reachable(long_url)'].map(t => lineOf(VIEWS, t));
    expect(f).toMatchObject({ source_file: 'app/views.py', source_line: a, sink_line: 5 });
    expect(f!.steps).toEqual([
      { file: 'app/views.py', line: b, note: '`data` holds the tainted value' },
      { file: 'app/views.py', line: c, note: '`long_url` holds the tainted value' },
      { file: 'app/views.py', line: d, note: 'Passed to `is_reachable`' },
    ]);
  });

  it('negative: assignments that do not carry the value to the call are not steps', async () => {
    const r = await analyzeProject([file('app/views.py', 'python', VIEWS), file('app/checks.py', 'python', CHECKS)]);
    const p = onePath(r, 'ssrf');
    const lines = p.hops.map(h => h.line);
    // `label = data.get('title', '')` holds the value but is not passed on; the others never hold it.
    for (const t of ["label = data.get('title', '')", 'owner = "anonymous"', 'count = len(tags)', 'tags = []']) {
      expect(lines).not.toContain(lineOf(VIEWS, t));
    }
    expect(new Set(lines).size).toBe(lines.length);
  });

  it('per-file flow: the assignments between the request read and the sink', async () => {
    const code = [
      'import requests',
      'from flask import Flask, request',
      '',
      'app = Flask(__name__)',
      '',
      '@app.route("/fetch", methods=["POST"])',
      'def fetch():',
      '    payload = request.get_json()',
      '    data = payload["link"]',
      '    note = payload.get("note", "")',
      '    url = data.strip()',
      '    resp = requests.get(url, timeout=5)',
      '    return {"status": resp.status_code, "note": note}',
    ];
    const ir = await analyze(code.join('\n'), 'app.py', 'python');
    const f = ir.taint.flows!.find(x => x.sink_type === 'ssrf');
    expect(f).toMatchObject({ source_line: 8, sink_line: 12 });
    expect(f!.steps).toEqual([
      { file: 'app.py', line: 9, note: '`data` holds the tainted value' },
      { file: 'app.py', line: 11, note: '`url` holds the tainted value' },
    ]);
  });

  it('negative: a tuple assignment that binds two carried names is one step, listed once', async () => {
    const views = [
      'from flask import request',
      'from flask.views import MethodView',
      'from probes import probe',
      '',
      'class ProbeAPI(MethodView):',
      '    def post(self):',
      '        data = request.get_json()',
      '        host, port = data["host"], data["port"]',
      '        probe(host, port)',
      '        return "", 204',
    ];
    const probes = [
      'import subprocess',
      '',
      '',
      'def probe(host, port):',
      '    subprocess.run(f"nc -z {host} {port}", shell=True)',
    ];
    const r = await analyzeProject([file('app/views.py', 'python', views), file('app/probes.py', 'python', probes)]);
    const p = onePath(r, 'command_injection');
    expect(p.hops.map(h => h.line)).toEqual([7, 8, 9, 5]);
    expect(p.hops[1]).toMatchObject({ variable: 'host, port', note: '`host`, `port` hold the tainted value' });
    const [f] = flowsOf(r, 'app/probes.py', 'command_injection');
    expect(stepLines(f!.steps)).toEqual([8, 9]);
  });

  it(`at most ${MAX_CARRIER_STEPS} steps, the ones nearest the call`, async () => {
    const chain = Array.from({ length: 12 }, (_, i) => `        v${i + 1} = v${i}.strip()`);
    const views = [
      'from flask import request',
      'from flask.views import MethodView',
      'from checks import is_reachable',
      '',
      'class LinkAPI(MethodView):',
      '    def post(self):',
      '        v0 = request.get_json()',
      ...chain,
      '        is_reachable(v12)',
      '        return "", 204',
    ];
    const r = await analyzeProject([file('app/views.py', 'python', views), file('app/checks.py', 'python', CHECKS)]);
    const p = onePath(r, 'ssrf');
    const call = lineOf(views, 'is_reachable(v12)');
    expect(p.source.line).toBe(7);
    expect(p.hops.map(h => h.line)).toEqual([7, ...Array.from({ length: MAX_CARRIER_STEPS }, (_, i) => call - MAX_CARRIER_STEPS + i), call, 5]);
  });
});

describe('JS/TS: cross-file paths and per-file flows list the carrying assignments', () => {
  // Express route (req.query) calling a helper module that runs a command (child_process.execSync).
  const APP = [
    "const express = require('express');",
    "const { ping } = require('./ping');",
    '',
    'const app = express();',
    '',
    "app.get('/ping', (req, res) => {",
    '  const query = req.query;',
    "  const label = query.label || 'none';",
    '  const host = query.host;',
    '  const target = host.trim();',
    '  let count = 1;',
    '  count = count + 1;',
    '  const result = ping(target, count);',
    '  res.json({ ok: result, label });',
    '});',
  ];
  const PING = [
    "const { execSync } = require('child_process');",
    '',
    'function ping(host, count) {',
    "  return execSync('ping -c ' + count + ' ' + host).toString();",
    '}',
    '',
    'module.exports = { ping };',
  ];

  it('request read → host → trim → call → execSync; label and count are not steps', async () => {
    const r = await analyzeProject([file('app.js', 'javascript', APP), file('ping.js', 'javascript', PING)]);
    const p = onePath(r, 'command_injection');
    expect(p.source).toMatchObject({ file: 'app.js', line: 7 });
    expect(p.hops.map(h => `${h.file}:${h.line}`)).toEqual(['app.js:7', 'app.js:9', 'app.js:10', 'app.js:13', 'ping.js:4']);
    expect(p.hops.slice(1, 3).map(h => h.note)).toEqual(['`host` holds the tainted value', '`target` holds the tainted value']);
    const [f] = flowsOf(r, 'ping.js', 'command_injection');
    expect(stepLines(f!.steps)).toEqual([9, 10, 13]);
    expect(f!.steps![2]!.note).toBe('Passed to `ping`');
  });

  it('TypeScript per-file flow: destructured body field → template → exec', async () => {
    const code = [
      "import express from 'express';",
      "import { exec } from 'child_process';",
      '',
      'const app = express();',
      'app.use(express.json());',
      '',
      "app.post('/archive', (req, res) => {",
      '  const { name } = req.body;',
      "  const stamp = Date.now();",
      '  const file = `${name}.tar.gz`;',
      "  exec('tar czf ' + file + ' data/', () => res.send('ok'));",
      '});',
    ];
    const ir = await analyze(code.join('\n'), 'src/archive.ts', 'typescript');
    const f = ir.taint.flows!.find(x => x.sink_type === 'command_injection');
    expect(f).toMatchObject({ source_line: 8, sink_line: 11 });
    expect(f!.steps).toEqual([{ file: 'src/archive.ts', line: 10, note: '`file` holds the tainted value' }]);
  });

  it('negative: a source used on the sink line has no steps', async () => {
    const code = [
      "const { exec } = require('child_process');",
      "const express = require('express');",
      'const app = express();',
      "app.get('/x', (req, res) => {",
      "  const unused = 'x';",
      "  exec('ls ' + req.query.dir);",
      '});',
    ];
    const ir = await analyze(code.join('\n'), 'x.js', 'javascript');
    const f = ir.taint.flows!.find(x => x.sink_type === 'command_injection');
    expect(f).toBeDefined();
    expect(f!.steps).toBeUndefined();
  });
});

describe('Go: cross-file paths list the carrying assignments', () => {
  // net/http handler: r.URL.Query().Get, strings.TrimSpace, http.Redirect in a helper file.
  const MAIN = [
    'package main',
    '',
    'import (',
    '\t"net/http"',
    '\t"strings"',
    ')',
    '',
    'func back(w http.ResponseWriter, r *http.Request) {',
    '\tnext := r.URL.Query().Get("next")',
    '\tlabel := "home"',
    '\ttrimmed := strings.TrimSpace(next)',
    '\tcode := http.StatusFound',
    '\tif label == "" {',
    '\t\tcode = http.StatusSeeOther',
    '\t}',
    '\ttarget := trimmed',
    '\tredirectTo(w, r, target, code)',
    '}',
    '',
    'func main() {',
    '\thttp.HandleFunc("/back", back)',
    '\thttp.ListenAndServe(":8080", nil)',
    '}',
  ];
  const REDIRECT = [
    'package main',
    '',
    'import "net/http"',
    '',
    'func redirectTo(w http.ResponseWriter, r *http.Request, target string, code int) {',
    '\thttp.Redirect(w, r, target, code)',
    '}',
  ];

  it('query read → TrimSpace → target → call → http.Redirect; label and code are not steps', async () => {
    const r = await analyzeProject([file('main.go', 'go', MAIN), file('redirect.go', 'go', REDIRECT)]);
    const p = onePath(r, 'open_redirect');
    expect(p.source).toMatchObject({ file: 'main.go', line: 9 });
    expect(p.hops.map(h => `${h.file}:${h.line}`)).toEqual(['main.go:9', 'main.go:11', 'main.go:16', 'main.go:17', 'redirect.go:6']);
    const [f] = flowsOf(r, 'redirect.go', 'open_redirect');
    expect(f!.steps).toEqual([
      { file: 'main.go', line: 11, note: '`trimmed` holds the tainted value' },
      { file: 'main.go', line: 16, note: '`target` holds the tainted value' },
      { file: 'main.go', line: 17, note: 'Passed to `redirectTo`' },
    ]);
  });

  it('negative: a literal default in an if arm is not a step', async () => {
    const main = [
      'package main',
      '',
      'import "net/http"',
      '',
      'func back(w http.ResponseWriter, r *http.Request) {',
      '\tdest := r.URL.Query().Get("to")',
      '\tif dest == "" {',
      '\t\tdest = "/home"',
      '\t}',
      '\tsendTo(w, r, dest)',
      '}',
    ];
    const send = [
      'package main',
      '',
      'import "net/http"',
      '',
      'func sendTo(w http.ResponseWriter, r *http.Request, dest string) {',
      '\thttp.Redirect(w, r, dest, http.StatusFound)',
      '}',
    ];
    const r = await analyzeProject([file('main.go', 'go', main), file('send.go', 'go', send)]);
    const p = onePath(r, 'open_redirect');
    expect(p.hops.map(h => h.line)).toEqual([6, 10, 6]);
    expect(stepLines(flowsOf(r, 'send.go', 'open_redirect')[0]!.steps)).toEqual([10]);
  });

  it('per-file flow in one function', async () => {
    const code = [
      'package main',
      '',
      'import (',
      '\t"net/http"',
      '\t"strings"',
      ')',
      '',
      'func back(w http.ResponseWriter, r *http.Request) {',
      '\tnext := r.URL.Query().Get("next")',
      '\tstatus := http.StatusFound',
      '\ttarget := strings.TrimSpace(next)',
      '\thttp.Redirect(w, r, target, status)',
      '}',
    ];
    const ir = await analyze(code.join('\n'), 'main.go', 'go');
    const f = ir.taint.flows!.find(x => x.sink_type === 'open_redirect');
    expect(f).toMatchObject({ source_line: 9, sink_line: 12 });
    expect(f!.steps).toEqual([{ file: 'main.go', line: 11, note: '`target` holds the tainted value' }]);
  });
});
