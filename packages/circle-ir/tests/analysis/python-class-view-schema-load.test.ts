/**
 * Flask class-based views; taint through marshmallow `load` and dict reads.
 *
 *     class LinkAPI(MethodView):
 *         def post(self):
 *             payload = request.get_json()
 *             data = self.schema.load(payload)   # validates types, does not sanitise
 *             url = data.pop('target_url')
 *             if not url_is_reachable(url):      # helper in another module: requests.get(url)
 *
 * was not reported. In one file, aliases of a local that two handlers both
 * name (`data`) were anchored to the other handler's source; across files the
 * caller's derived locals were not followed. The HTTP-verb methods of a
 * `MethodView` / flask-apispec `MethodResource` / flask-restful or flask-restx
 * `Resource` subclass are now handlers whose parameters after `self` are URL
 * values, Python aliases are derived per function, and `dict.pop` / `get` /
 * `[...]` / `setdefault` carry the value.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { isPythonClassViewMethod, pythonClassViewTypes } from '../../src/analysis/python-class-views.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const run = (lines: string[], file = 'views.py'): Promise<Result> => analyze(lines.join('\n'), file, 'python');
const flows = (r: Result, type: string) =>
  (r.taint.flows ?? []).filter(f => f.sink_type === type).map(f => [f.source_line, f.sink_line]);

beforeAll(async () => {
  await initAnalyzer();
});

describe('MethodView handlers: each verb method cites its own source', () => {
  const code = [
    'import os',
    'import requests',
    'import subprocess',
    'from flask import request',
    'from flask.views import MethodView',
    'from marshmallow import Schema, fields',
    '',
    'class LinkSchema(Schema):',
    '    target_url = fields.Str(required=True)',
    '',
    'class LinkAPI(MethodView):',
    '    schema = LinkSchema()',
    '',
    '    def post(self):',
    '        payload = request.get_json()',
    '        data = self.schema.load(payload)',
    '        url = data.pop("target_url")',
    '        return requests.get(url, timeout=5).text',
    '',
    '    def put(self):',
    '        data = self.schema.loads(request.data)',
    '        return requests.get(data["target_url"], timeout=5).text',
    '',
    '    def patch(self):',
    '        data = request.get_json()',
    '        host = data.get("host")',
    '        subprocess.call("ping -c 1 " + host, shell=True)',
    '',
    '    def delete(self):',
    '        data = request.get_json()',
    '        name = data.setdefault("name", "x")',
    '        os.system("rm " + name)',
    '',
    '    def options(self):',
    '        data = {"target_url": "https://status.example.com"}',
    '        return requests.get(data["target_url"], timeout=5).text',
  ];

  it('schema.load then dict.pop: SSRF from the handler input', async () => {
    expect(flows(await run(code), 'ssrf')).toContainEqual([15, 18]);
  });

  it('schema.loads then a subscript read', async () => {
    expect(flows(await run(code), 'ssrf')).toContainEqual([21, 22]);
  });

  it('dict.get and dict.setdefault, each anchored in its own method', async () => {
    const r = await run(code);
    expect(flows(r, 'command_injection')).toEqual(expect.arrayContaining([[25, 27], [30, 32]]));
    expect(flows(r, 'command_injection').some(([src]) => src === 21)).toBe(false);
  });

  it('no flow: another method reuses the name for a constant dict', async () => {
    expect(flows(await run(code), 'ssrf').some(([, sink]) => sink === 36)).toBe(false);
  });
});

describe('class-based views: URL parameters are request input', () => {
  const view = (base: string, imports: string[]) => [
    'import os',
    ...imports,
    '',
    'DOCS = "/srv/docs"',
    '',
    `class DocAPI(${base}):`,
    '    def get(self, slug):',
    '        return open(os.path.join(DOCS, slug)).read()',
    '',
    '    def post(self):',
    '        return open(os.path.join(DOCS, self.default_name)).read()',
    '',
    '    def render(self, slug):',
    '        return open(os.path.join(DOCS, slug)).read()',
    '',
    'class Helper:',
    '    def get(self, slug):',
    '        return open(os.path.join(DOCS, slug)).read()',
  ];
  const sinkLines = async (lines: string[]) => flows(await run(lines), 'path_traversal').map(([, s]) => s);

  it('MethodView: the verb method parameter is a source', async () => {
    expect(await sinkLines(view('MethodView', ['from flask.views import MethodView']))).toEqual([8]);
  });

  it('flask-restful Resource', async () => {
    expect(await sinkLines(view('Resource', ['from flask_restful import Resource']))).toEqual([8]);
  });

  it('flask-restx Resource, qualified', async () => {
    expect(await sinkLines(view('flask_restx.Resource', ['import flask_restx']))).toEqual([8]);
  });

  it('flask-smorest: a MethodView subclass of a project base view', async () => {
    const lines = view('BaseView', ['from flask.views import MethodView', 'from flask_smorest import Blueprint', '', 'class BaseView(MethodView):', '    pass']);
    expect(await sinkLines(lines)).toEqual([12]);
  });

  it('no flow: `Resource` from an unrelated library, a non-verb method, `self`, a plain class', async () => {
    expect(await sinkLines(view('Resource', ['from somelib import Resource']))).toEqual([]);
  });

  it('pythonClassViewTypes / isPythonClassViewMethod', async () => {
    const lines = view('MethodView', ['from flask.views import MethodView']);
    const r = await run(lines);
    const views = pythonClassViewTypes(r.types, lines.join('\n'));
    expect([...views].map(t => t.name)).toEqual(['DocAPI']);
    const doc = r.types.find(t => t.name === 'DocAPI')!;
    expect(doc.methods.filter(m => isPythonClassViewMethod(m, views)).map(m => m.name)).toEqual(['get', 'post']);
  });
});

describe('MethodView handler → helper in another module', () => {
  const views = (check: string) => ({
    filePath: 'shortener/views.py',
    language: 'python' as const,
    code: [
      'from flask import request, jsonify',
      'from flask.views import MethodView',
      'from marshmallow import Schema, fields',
      '',
      'from .checks import url_is_reachable',
      '',
      'class LinkSchema(Schema):',
      '    target_url = fields.Url(required=True)',
      '',
      'class LinkAPI(MethodView):',
      '    schema = LinkSchema()',
      '',
      '    def post(self):',
      '        payload = request.get_json()',
      '        data = self.schema.load(payload)',
      '        url = data.pop("target_url")',
      `        if not ${check}:`,
      '            return jsonify(error="unreachable"), 400',
      '        return jsonify(url=url), 201',
    ].join('\n'),
  });
  const checks = {
    filePath: 'shortener/checks.py',
    language: 'python' as const,
    code: [
      'import requests',
      '',
      'HEALTH_URL = "https://status.example.com/health"',
      '',
      'def url_is_reachable(url):',
      '    try:',
      '        return requests.get(url, timeout=5).ok',
      '    except requests.RequestException:',
      '        return False',
      '',
      'def service_is_up(url):',
      '    return requests.get(HEALTH_URL, timeout=5).ok',
    ].join('\n'),
  };
  const ssrf = (r: Awaited<ReturnType<typeof analyzeProject>>) =>
    (r.taint_paths ?? []).filter(p => p.sink.type === 'ssrf').map(p => `${p.source.file}:${p.source.line} -> ${p.sink.file}:${p.sink.line}`);

  it('SSRF from the handler input to the helper\'s requests.get', async () => {
    const r = await analyzeProject([views('url_is_reachable(url)'), checks, { filePath: 'shortener/__init__.py', language: 'python', code: '' }]);
    expect(ssrf(r)).toEqual(['shortener/views.py:14 -> shortener/checks.py:7']);
  });

  it('no path: the helper does not pass its parameter to the request', async () => {
    const r = await analyzeProject([
      { ...views('service_is_up(url)'), code: views('service_is_up(url)').code.replace('from .checks import url_is_reachable', 'from .checks import service_is_up') },
      checks,
    ]);
    expect(ssrf(r)).toEqual([]);
  });
});
