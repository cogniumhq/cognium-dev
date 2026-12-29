/**
 * Arguments of the Python functions an OpenAPI file names in `operationId`
 * (Connexion) as taint sources.
 */

import { describe, it, expect, beforeAll, vi } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { isPythonWebParamSource } from '../../src/analysis/python-web-params.js';

beforeAll(async () => {
  await initAnalyzer();
});

const scan = async (spec: string[], code: string[], more: Record<string, string> = {}, specPath = 'specs/api.yml') => {
  const files = { 'shop/api/items.py': [...code, ''].join('\n'), ...more };
  const r = await analyzeProject(
    Object.entries(files).map(([filePath, text]) => ({ filePath, code: text, language: 'python' as const })),
    { resources: new Map([[specPath, [...spec, ''].join('\n')]]) },
  );
  return {
    args: r.files.flatMap(f => f.analysis.taint.sources.filter(s => isPythonWebParamSource(s)).map(s => `${s.type} ${s.in_method}.${s.variable}`)),
    flows: r.files.flatMap(f => (f.analysis.taint.flows ?? []).map(x => `${x.sink_type} ${x.source_line}>${x.sink_line}`)),
    paths: r.taint_paths.map(p => `${p.sink.type} ${p.source.file}>${p.sink.file}`),
  };
};

describe('arguments of a handler an OpenAPI file names', () => {
  it('path, query and referenced parameters, and the body', async () => {
    const r = await scan([
      'openapi: 3.0.1',
      'paths:',
      '  /items/{name}:',
      '    parameters:',
      '      - $ref: "#/components/parameters/Name"',
      '    get:',
      '      operationId: api.items.get_item',
      '      parameters:',
      '        - {name: hostName, in: query, schema: {type: string}}',
      '    post:',
      '      operationId: api.items.add_item',
      '      requestBody:',
      '        content: {application/json: {schema: {type: object}}}',
      'components:',
      '  parameters:',
      '    Name: {name: name, in: path, required: true, schema: {type: string}}',
    ], [
      'import os',
      'def get_item(name, host_name=None):',
      '    os.system("host " + host_name)',
      '    return open("/srv/items/" + name).read()',
      'def add_item(name, body):',
      '    os.system("add " + body["title"])',
      'def other(name):',
      '    return name',
    ]);
    expect(r.args).toEqual(['http_param get_item.name', 'http_param get_item.host_name', 'http_param add_item.name', 'http_param add_item.body']);
    expect(r.flows).toContain('command_injection 2>3');
    expect(r.flows).toContain('path_traversal 2>4');
    expect(r.flows).toContain('command_injection 5>6');
  });

  it('a controller, a named body, form fields, files and **kwargs', async () => {
    const r = await scan([
      'openapi: "3.0.0"',
      'x-openapi-router-controller: api.items',
      'paths:',
      '  /a:',
      '    post:',
      '      operationId: add',
      '      requestBody:',
      '        x-body-name: payload',
      '        content: {application/json: {schema: {type: object}}}',
      '  /b:',
      '    post:',
      '      operationId: upload',
      '      requestBody:',
      '        content:',
      '          multipart/form-data:',
      '            schema: {type: object, properties: {doc: {type: string, format: binary}, title: {type: string}}}',
      '  /c:',
      '    get:',
      '      operationId: find',
      '      parameters: [{name: q, in: query, schema: {type: string}}]',
    ], [
      'def add(payload): pass',
      'def upload(doc, title): pass',
      'def find(**filters): pass',
    ]);
    expect(r.args).toEqual(['http_param add.payload', 'file_input upload.doc', 'http_param upload.title', 'http_param find.filters']);
  });

  it('a body named in its schema, beside or behind a reference', async () => {
    const r = await scan([
      'openapi: 3.0.0',
      'x-openapi-router-controller: api.items',
      'paths:',
      '  /a:',
      '    post:',
      '      operationId: add',
      '      requestBody:',
      '        content: {application/json: {schema: {x-body-name: item, $ref: "#/components/schemas/Item"}}}',
      '  /b:',
      '    post:',
      '      operationId: change',
      '      requestBody:',
      '        content: {application/json: {schema: {$ref: "#/components/schemas/Change"}}}',
      '  /c:',
      '    post:',
      '      operationId: drop',
      '      requestBody:',
      '        x-body-name: first',
      '        content: {application/json: {schema: {x-body-name: second, type: object}}}',
      'components:',
      '  schemas:',
      '    Item: {type: object}',
      '    Change: {type: object, x-body-name: change_set}',
    ], [
      'def add(item, body): pass',
      'def change(change_set): pass',
      'def drop(first, second): pass',
    ]);
    expect(r.args).toEqual(['http_param add.item', 'http_param change.change_set', 'http_param drop.first']);
  });

  it('Swagger 2 in JSON, and a method of a class', async () => {
    const r = await scan([JSON.stringify({
      swagger: '2.0',
      paths: { '/x': { get: { operationId: 'api.items.Items.search', parameters: [{ name: 'q', in: 'query', type: 'string' }, { name: 'n', in: 'query', type: 'integer' }] } } },
    })], ['class Items:', '    @staticmethod', '    def search(q, n): pass'], {}, 'openapi.json');
    expect(r.args).toEqual(['http_param search.q']);
  });

  it('a value handed to a helper in another file, beside a decorated route', async () => {
    const r = await scan([
      'openapi: 3.0.1',
      'paths:',
      '  /x:',
      '    get:',
      '      operationId: api.items.get_item',
      '      parameters: [{name: host, in: query, schema: {type: string}}]',
    ], ['from api import tools', 'def get_item(host):', '    return tools.run("host " + host)'], {
      'shop/api/tools.py': 'import os\n\ndef run(cmd):\n    return os.popen(cmd).read()\n',
      'shop/web.py': 'from flask import Flask\napp = Flask(__name__)\n@app.route("/up")\ndef up():\n    return "ok"\n',
    });
    expect(r.paths).toEqual(['command_injection shop/api/items.py>shop/api/tools.py']);
  });
});

describe('`select(Model)` of a query builder', () => {
  const spec = ['openapi: 3.0.1', 'paths:', '  /x:', '    get:', '      operationId: api.items.get_item', '      parameters: [{name: q, in: query, schema: {type: string}}]'];

  it('is no XPath query', async () => {
    const r = await scan(spec, [
      'from flask import request',
      'from sqlalchemy import select',
      'def get_item(q, session=None):',
      '    return session.scalar(select(Item).filter_by(name=q))',
      'def by_request(session):',
      '    q = request.args.get("q")',
      '    return session.scalar(select(Item).filter_by(name=q))',
    ]);
    expect(r.flows.filter(f => f.startsWith('xpath'))).toEqual([]);
  });

  it('`select` of the elementpath library is one', async () => {
    const r = await scan(spec, [
      'from flask import request',
      'import elementpath',
      'def by_request():',
      '    q = request.args.get("q")',
      '    return elementpath.select(ROOT, "/a[@id=\'" + q + "\']")',
    ]);
    expect(r.flows).toContain('xpath_injection 4>5');
  });
});

describe('what is not such a source', () => {
  const spec = [
    'openapi: 3.0.1',
    'paths:',
    '  /x:',
    '    get:',
    '      operationId: api.items.get_item',
    '      parameters:',
    '        - {name: id, in: query, schema: {type: integer}}',
    '        - {name: ids, in: query, schema: {type: array, items: {type: integer}}}',
    '        - {name: sort, in: query, schema: {type: string, enum: [up, down]}}',
    '        - {name: token, in: header, schema: {type: string}}',
  ];
  const code = ['import os', 'def get_item(id, ids, sort, token, user):', '    os.system(f"x {id} {ids} {sort} {user}")'];

  it('a converted value, one of a fixed list, a header, and what the framework adds', async () => {
    const r = await scan(spec, code);
    expect(r.args).toEqual([]);
    expect(r.flows).toEqual([]);
  });

  it.each([
    ['^[0-9a-f]{8}-[0-9a-fA-F_]{4,}$', false],
    ['^[a-z]+$|^\\d+$', false],
    ['[a-z]+', true],
    ['^[a-z]+$|x', true],
    ['^[A-z]+$', true],
    ['^[^a]+$', true],
    ['^[a-z .]+$', true],
    ['^(?!x).*$', true],
  ])('text of a pattern %s: a source is %s', async (pattern, isSource) => {
    const r = await scan([...spec.slice(0, 6), `        - {name: q, in: query, schema: {type: string, pattern: '${pattern}'}}`], ['def get_item(q): pass']);
    expect(r.args).toEqual(isSource ? ['http_param get_item.q'] : []);
  });

  it.each([['[integer, "null"]', false], ['[string, "null"]', true], ['["null"]', true]])('a type list %s: a source is %s', async (type, isSource) => {
    const r = await scan([...spec.slice(0, 6), `        - {name: q, in: query, schema: {type: ${type}}}`], ['def get_item(q): pass']);
    expect(r.args).toEqual(isSource ? ['http_param get_item.q'] : []);
  });

  it.each([
    ['allOf: [{$ref: "#/x-id"}, {description: a}]', false],
    ['anyOf: [{type: integer}, {type: string, enum: [a]}]', false],
    ['oneOf: [{type: integer}, {type: string}]', true],
    ['anyOf: []', true],
    ['format: uuid, type: string', true],
  ])('a schema put together from parts, %s: a source is %s', async (schema, isSource) => {
    const r = await scan([...spec.slice(0, 6), `        - {name: q, in: query, schema: {${schema}}}`, 'x-id: {type: integer}'], ['def get_item(q): pass']);
    expect(r.args).toEqual(isSource ? ['http_param get_item.q'] : []);
  });

  it('a function of the same name in another module', async () => {
    const r = await scan([...spec.slice(0, 6), '        - {name: q, in: query, schema: {type: string}}'], ['x = 1'], {
      'shop/items.py': 'def get_item(q): pass\n',
      'shop/api/items2.py': 'def get_item(q): pass\n',
    });
    expect(r.args).toEqual([]);
  });

  it('YAML that is not an API description, or cannot be read', async () => {
    const q = ['        - {name: q, in: query, schema: {type: string}}'];
    expect((await scan([...spec.slice(1, 6), ...q], ['def get_item(q): pass'])).args).toEqual([]);
    expect((await scan([...spec.slice(0, 6), ...q, 'x: *missing'], ['def get_item(q): pass'])).args).toEqual([]);
  });
});

describe('reading the resources', () => {
  const API = "openapi: 3.0.1\npaths: {/x: {get: {operationId: api.items.get_item, parameters: [{name: q, in: query, schema: {type: string}}]}}}\n";
  const files = Array.from({ length: 6 }, (_, i) => ({ filePath: `api/m${i}.py`, code: 'def get_item(q): pass\n', language: 'python' as const }));
  const sources = async (resources: Map<string, string>) =>
    (await analyzeProject([{ ...files[0], filePath: 'api/items.py' }], { resources })).files[0].analysis.taint.sources.filter(isPythonWebParamSource).length;

  it.each([['', {}], [' with the pom.xml given apart', { dependencyContext: { java: { pomXml: '<project/>' } } }]])('once for all files%s', async (_, options) => {
    const resources = new Map([['a.yml', 'a: 1\n'], ['api.yml', API]]);
    const search = vi.spyOn(String.prototype, 'includes');
    try {
      await analyzeProject(files, { resources, ...options });
      expect(search.mock.calls.filter(([text]) => text === 'operationId')).toHaveLength(2);
    } finally {
      search.mockRestore();
    }
  });

  it('again when the caller changes the map', async () => {
    const resources = new Map([['api.yml', 'a: 1\n']]);
    expect(await sources(resources)).toBe(0);
    resources.set('api.yml', API);
    expect(await sources(resources)).toBe(1);
    resources.clear();
    expect(await sources(resources)).toBe(0);
  });
});
