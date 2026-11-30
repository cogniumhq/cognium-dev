/**
 * flask-apispec `use_kwargs` binds request values to view parameters, as
 * webargs' `use_kwargs` does.
 *
 * `from flask_apispec import use_kwargs` gave no sources: only a `webargs`
 * import was recognised, a `**kwargs` parameter was skipped, and the `<slug>`
 * placeholders of a route decorator on the same view were dropped once the
 * view counted as a webargs view. Now:
 *   - the dict form `@use_kwargs({'q': fields.Str()})` binds the named
 *     parameters, defaults included; a numeric, boolean, UUID or date field
 *     does not (the parser converts it);
 *   - the schema form `@use_kwargs(Schema)` / `@use_kwargs(schema)` with
 *     `def f(**kwargs)` binds `kwargs`, so `kwargs['x']` / `kwargs.get('x')`
 *     carry the value;
 *   - route placeholders and, in a class-based view, the URL parameters are
 *     sources too;
 *   - `location=` / `locations=(...)` sets the source type.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { isPythonWebParamSource } from '../../src/analysis/python-web-params.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const run = (lines: string[]): Promise<Result> => analyze(lines.join('\n'), 'views.py', 'python');
const flowsOf = (r: Result, type: string) => (r.taint.flows ?? []).filter(f => f.sink_type === type);
const hasFlow = (r: Result, type: string, from: number, to: number) =>
  flowsOf(r, type).some(f => f.source_line === from && f.sink_line === to);
const paramSources = (r: Result) => r.taint.sources.filter(s => isPythonWebParamSource(s));

beforeAll(async () => {
  await initAnalyzer();
});

describe('flask-apispec use_kwargs: dict form', () => {
  const view = [
    'import os',
    'from flask import Blueprint',
    'from flask_apispec import use_kwargs, marshal_with',
    'from marshmallow import fields',
    'from flask_jwt_extended import jwt_required',
    '',
    'blueprint = Blueprint("docs", __name__)',
    '',
    '@blueprint.route("/docs/<slug>/render", methods=("POST",))',
    '@jwt_required',
    '@use_kwargs({"filename": fields.Str(), "page": fields.Int()})',
    '@marshal_with(None)',
    'def render(slug, filename="body.md", page=1, limit=10):',
    '    os.system("render " + filename)',
    '    os.system("render --limit " + str(limit))',
    '    return open(os.path.join("/srv/docs", slug, filename)).read()',
  ];

  it('stacked with route, auth and marshal decorators: the bound and route parameters are sources', async () => {
    const r = await run(view);
    const byVar = new Map(paramSources(r).map(s => [s.variable, s]));
    expect(byVar.get('filename')).toMatchObject({ type: 'http_body', in_method: 'render', line: 13 });
    expect(byVar.get('slug')).toMatchObject({ type: 'http_param', in_method: 'render', line: 13 });
    expect(hasFlow(r, 'command_injection', 13, 14)).toBe(true);
    expect(hasFlow(r, 'path_traversal', 13, 16)).toBe(true);
    // The flow cites the framework source, not the bare parameter.
    expect(flowsOf(r, 'command_injection').find(f => f.sink_line === 14)?.source_type).toBe('http_body');
  });

  it('a numeric field and a parameter the dict does not name are not sources', async () => {
    const r = await run(view);
    const vars = paramSources(r).map(s => s.variable);
    expect(vars).not.toContain('page');
    expect(vars).not.toContain('limit');
    expect(hasFlow(r, 'command_injection', 13, 15)).toBe(false);
  });

  it('a shell-quoted value is not command injection', async () => {
    const r = await run([
      'import os, shlex',
      'from flask import Flask',
      'from flask_apispec import use_kwargs',
      'from marshmallow import fields',
      'app = Flask(__name__)',
      '',
      '@app.route("/ping")',
      '@use_kwargs({"host": fields.Str()}, location="query")',
      'def ping(host):',
      '    os.system("ping -c 1 " + shlex.quote(host))',
    ]);
    expect(paramSources(r).find(s => s.variable === 'host')?.type).toBe('http_param');
    expect(flowsOf(r, 'command_injection')).toHaveLength(0);
  });

  it('older `locations=(...)` sets the source type', async () => {
    const r = await run([
      'import os',
      'from flask_apispec import use_kwargs',
      'from webargs import fields',
      '',
      '@use_kwargs({"name": fields.Str()}, locations=("headers",))',
      'def greet(name):',
      '    os.system("echo " + name)',
    ]);
    expect(paramSources(r).find(s => s.variable === 'name')?.type).toBe('http_header');
    expect(hasFlow(r, 'command_injection', 6, 7)).toBe(true);
  });

  it('`import flask_apispec` with a qualified decorator', async () => {
    const r = await run([
      'import os',
      'import flask_apispec',
      'from marshmallow import fields',
      '',
      '@flask_apispec.use_kwargs({"name": fields.Str()})',
      'def greet(name):',
      '    os.system("echo " + name)',
    ]);
    expect(hasFlow(r, 'command_injection', 6, 7)).toBe(true);
  });

  it('a `use_kwargs` decorator from neither library is not a source', async () => {
    const r = await run([
      'import os',
      'from .decorators import use_kwargs',
      '',
      '@use_kwargs({"name": str})',
      'def greet(name):',
      '    os.system("echo " + name)',
    ]);
    expect(paramSources(r)).toHaveLength(0);
    expect(flowsOf(r, 'command_injection')).toHaveLength(0);
  });
});

describe('flask-apispec use_kwargs: schema form with **kwargs', () => {
  const view = [
    'import subprocess',
    'from flask import Flask',
    'from flask_apispec import use_kwargs',
    'from marshmallow import Schema, fields',
    '',
    'app = Flask(__name__)',
    '',
    'class JobSchema(Schema):',
    '    host = fields.Str(required=True)',
    '    name = fields.Str()',
    '',
    'job_schema = JobSchema()',
    '',
    '@app.route("/jobs", methods=["POST"])',
    '@use_kwargs(JobSchema)',
    'def create_job(**kwargs):',
    '    subprocess.call("ping -c 1 " + kwargs["host"], shell=True)',
    '',
    '@app.route("/jobs2", methods=["POST"])',
    '@use_kwargs(job_schema)',
    'def create_job2(**kwargs):',
    '    name = kwargs.get("name")',
    '    subprocess.call("echo " + name, shell=True)',
    '',
    'def not_a_view(**kwargs):',
    '    subprocess.call("echo " + kwargs["x"], shell=True)',
  ];

  it('`kwargs[...]` and `kwargs.get(...)` carry the parsed values', async () => {
    const r = await run(view);
    expect(paramSources(r).filter(s => s.variable === 'kwargs').map(s => s.in_method).sort())
      .toEqual(['create_job', 'create_job2']);
    expect(hasFlow(r, 'command_injection', 16, 17)).toBe(true);
    expect(hasFlow(r, 'command_injection', 21, 23)).toBe(true);
  });

  it('`**kwargs` of a function without `use_kwargs` is not a source', async () => {
    const r = await run(view);
    expect(flowsOf(r, 'command_injection').some(f => f.sink_line === 26)).toBe(false);
  });

  it('`use_args` does not bind `**kwargs`', async () => {
    const r = await run([
      'import subprocess',
      'from flask_apispec import use_kwargs',
      'from webargs.flaskparser import use_args',
      'from marshmallow import fields',
      '',
      '@use_args({"host": fields.Str()})',
      'def run_job(args, **kwargs):',
      '    subprocess.call("ping " + kwargs["host"], shell=True)',
    ]);
    expect(paramSources(r).map(s => s.variable)).not.toContain('kwargs');
  });
});

describe('flask-apispec MethodResource', () => {
  it('URL parameters and bound values of a verb method are sources; `self` is not', async () => {
    const r = await run([
      'import os',
      'from flask_apispec import MethodResource, use_kwargs',
      'from marshmallow import fields',
      '',
      'class PetResource(MethodResource):',
      '    @use_kwargs({"species": fields.Str()}, location="query")',
      '    def get(self, pet_id, species, verbose=False):',
      '        os.system("lookup " + pet_id + " " + species)',
      '        return open(self.base + "/pets").read()',
    ]);
    const byVar = new Map(paramSources(r).map(s => [s.variable, s]));
    expect(byVar.get('pet_id')).toMatchObject({ type: 'http_param', in_method: 'get' });
    expect(byVar.get('species')).toMatchObject({ type: 'http_param', in_method: 'get' });
    expect(byVar.has('self')).toBe(false);
    expect(byVar.has('verbose')).toBe(false);
    expect(hasFlow(r, 'command_injection', 7, 8)).toBe(true);
    expect(flowsOf(r, 'path_traversal')).toHaveLength(0);
  });
});
