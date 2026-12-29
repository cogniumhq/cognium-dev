/**
 * Arguments of Graphene resolvers and mutations as taint sources.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { isPythonWebParamSource } from '../../src/analysis/python-web-params.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const run = (lines: string[]): Promise<Result> => analyze(lines.join('\n'), 'schema.py', 'python');
const hasFlow = (r: Result, sinkType: string, from: number, to: number) =>
  (r.taint.flows ?? []).some(f => f.sink_type === sinkType && f.source_line === from && f.sink_line === to);
const args = (r: Result) =>
  r.taint.sources.filter(s => isPythonWebParamSource(s)).map(s => `${s.in_method}.${s.variable}`);

beforeAll(async () => {
  await initAnalyzer();
});

describe('Graphene resolver arguments are taint sources', () => {
  it('a named argument of a resolver reaches a shell command, a file and SQL', async () => {
    const r = await run([
      'import os',
      'import graphene',
      '',
      'class Query(graphene.ObjectType):',
      '    host_info = graphene.String(host=graphene.String(required=True))',
      '    report = graphene.Field(graphene.String, name=graphene.Argument(graphene.String))',
      '    rows = graphene.String(args={"like": graphene.String()})',
      '',
      '    def resolve_host_info(root, info, host):',
      '        return os.popen("ping -c 1 " + host).read()',
      '',
      '    @staticmethod',
      '    def resolve_report(parent, info, name=None):',
      '        return open("/srv/reports/" + name).read()',
      '',
      '    def resolve_rows(self, info, like):',
      '        cursor = connection.cursor()',
      '        cursor.execute("SELECT * FROM t WHERE a = \'%s\'" % like)',
      '        return cursor.fetchall()',
    ]);
    expect(hasFlow(r, 'command_injection', 9, 10)).toBe(true);
    expect(hasFlow(r, 'path_traversal', 13, 14)).toBe(true);
    expect(hasFlow(r, 'sql_injection', 16, 18)).toBe(true);
    expect(args(r)).toEqual(['resolve_host_info.host', 'resolve_report.name', 'resolve_rows.like']);
  });

  it('mutate, a class-method mutate and a Relay payload method, with **kwargs', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'from graphene import relay',
      '',
      'class Ping(graphene.Mutation):',
      '    class Arguments:',
      '        host = graphene.String()',
      '    ok = graphene.Boolean()',
      '    def mutate(root, info, host):',
      '        os.system("ping " + host)',
      '',
      'class Trace(graphene.Mutation):',
      '    class Arguments:',
      '        host = graphene.String()',
      '    ok = graphene.Boolean()',
      '    @classmethod',
      '    def mutate(cls, root, info, **kwargs):',
      '        os.system("trace " + kwargs.get("host"))',
      '',
      'class Dig(relay.ClientIDMutation):',
      '    class Input:',
      '        host = graphene.String()',
      '    @classmethod',
      '    def mutate_and_get_payload(cls, root, info, **input):',
      '        os.system("dig " + input["host"])',
    ]);
    expect(hasFlow(r, 'command_injection', 9, 10)).toBe(true);
    expect(hasFlow(r, 'command_injection', 17, 18)).toBe(true);
    expect(hasFlow(r, 'command_injection', 24, 25)).toBe(true);
  });

  it('a field of an input object', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'class HostInput(graphene.InputObjectType):',
      '    name = graphene.String(required=True)',
      'class Ping(graphene.Mutation):',
      '    class Arguments:',
      '        host_data = HostInput(required=True)',
      '    def mutate(root, info, host_data=None):',
      '        os.system("ping " + host_data.name)',
    ]);
    expect(hasFlow(r, 'command_injection', 8, 9)).toBe(true);
  });

  it('a function a field names with resolver=', async () => {
    const r = await run([
      'import os',
      'from graphene import ObjectType, String, Int',
      'def run_ping(root, info, host, count):',
      '    os.system("ping -c " + str(count) + " " + host)',
      'def unrelated(root, info, host):',
      '    return host',
      'class Query(ObjectType):',
      '    ping = String(host=String(), count=Int(), resolver=run_ping)',
    ]);
    expect(hasFlow(r, 'command_injection', 3, 4)).toBe(true);
    expect(args(r)).toEqual(['run_ping.host']);
  });

  it('a resolver= function whose field has a namesake in another class', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'def run_ping(root, info, host):',
      '    os.system("ping " + host)',
      'class Query(graphene.ObjectType):',
      '    ping = graphene.String(host=graphene.String(), resolver=run_ping)',
      'class Status(graphene.ObjectType):',
      '    ping = graphene.String()',
    ]);
    expect(hasFlow(r, 'command_injection', 3, 4)).toBe(true);
  });

  it('a function two fields share is quiet only when both declare a number', async () => {
    const both = (type: string) => run([
      'import os',
      'import graphene',
      'def run_ping(root, info, host):',
      '    os.system(f"ping {host}")',
      'class Query(graphene.ObjectType):',
      `    ping = graphene.String(host=graphene.${type}(), resolver=run_ping)`,
      '    trace = graphene.String(host=graphene.Int(), resolver=run_ping)',
    ]);
    expect(args(await both('String'))).toEqual(['run_ping.host']);
    expect(args(await both('Int'))).toEqual([]);
  });

  it('an argument declared elsewhere, above one that is a number', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'HOST = graphene.String(required=True)',
      'class Ping(graphene.Mutation):',
      '    class Arguments:',
      '        host = HOST',
      '        count = graphene.Int()',
      '    def mutate(root, info, host, count):',
      '        os.system("ping " + host)',
    ]);
    expect(args(r)).toEqual(['mutate.host']);
  });

  it('the declaration counts, not an annotation that says otherwise', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'class Query(graphene.ObjectType):',
      '    ping = graphene.String(host=graphene.ID())',
      '    def resolve_ping(root, info, host: int):',
      '        os.system(f"ping {host}")',
    ]);
    expect(hasFlow(r, 'command_injection', 5, 6)).toBe(true);
  });

  it.each([
    ['numbers only', 'graphene.String(n=graphene.Int(), all=graphene.Boolean(), description="x")', []],
    ['a text among them', 'graphene.String(n=graphene.Int(), host=graphene.String())', ['resolve_ping.kw']],
    ['none declared', 'graphene.String()', ['resolve_ping.kw']],
    ['some declared elsewhere', 'graphene.String(n=graphene.Int(), **COMMON)', ['resolve_ping.kw']],
    ['some in a dict elsewhere', 'graphene.String(args={"n": graphene.Int(), **COMMON})', ['resolve_ping.kw']],
    ['numbers with comments between', 'graphene.String(\n        # the count\n        n=graphene.Int(),  # and (all\n        all=graphene.Boolean()  # of them\n    )', []],
    ['a text below a comment line', 'graphene.String(n=graphene.Int(),\n        # the host\n        # to ping\n        host=graphene.String())', ['resolve_ping.kw']],
    ['a text after a comment in args', 'graphene.String(args={\n        "n": graphene.Int(),  # the count\n        "host": graphene.String()})', ['resolve_ping.kw']],
    ['more after a comment', 'graphene.String(n=graphene.Int(),  # the count\n        **COMMON)', ['resolve_ping.kw']],
    ['a text after a comment', 'graphene.String(\n        n=graphene.Int(),  # the count\n        host=graphene.String())', ['resolve_ping.kw']],
    ['a connection, which adds its own', 'relay.ConnectionField(Hosts, n=graphene.Int())', ['resolve_ping.kw']],
  ])('**kwargs of a resolver: %s', async (_, field, expected) => {
    const r = await run([
      'import os',
      'import graphene',
      'from graphene import relay',
      'class Query(graphene.ObjectType):',
      `    ping = ${field}`,
      '    def resolve_ping(root, info, **kw):',
      '        os.system(f"ping {kw[\'n\']}")',
    ]);
    expect(args(r)).toEqual(expected);
  });

  it.each([
    ['numbers only', 'class Arguments:', []],
    ['with more in a base class', 'class Arguments(HostArguments):', ['mutate.kw']],
    ['with a comment first', 'class Arguments:\n    # what to ping', []],
    ['with two on one line', 'class Arguments:\n        host = graphene.String(); m = graphene.Int()', ['mutate.kw']],
    ['with two in one assignment', 'class Arguments:\n        host, user = graphene.String(), graphene.String()', ['mutate.kw']],
  ])('**kwargs of a mutation: %s', async (_, head, expected) => {
    const r = await run([
      'import os',
      'import graphene',
      'class Ping(graphene.Mutation):',
      `    ${head}`,
      '        n = graphene.Int()',
      '    def mutate(root, info, **kw):',
      '        os.system(f"ping {kw}")',
    ]);
    expect(args(r)).toEqual(expected);
  });

  it('a number after a comment is quiet, a text is not', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'class Query(graphene.ObjectType):',
      '    ping = graphene.String(',
      '        host=graphene.String(),  # the host',
      '        n=graphene.Int())',
      '    def resolve_ping(root, info, host, n):',
      '        os.system(f"ping {host} {n}")',
    ]);
    expect(args(r)).toEqual(['resolve_ping.host']);
  });

  it('an argument handed to a helper in another file', async () => {
    const r = await analyzeProject([
      { filePath: 'app/helpers.py', language: 'python', code: 'import os\n\ndef run_cmd(cmd):\n    return os.popen(cmd).read()\n' },
      {
        filePath: 'app/schema.py',
        language: 'python',
        code: [
          'import graphene',
          'from app import helpers',
          'class Query(graphene.ObjectType):',
          '    info_of = graphene.String(host=graphene.String())',
          '    def resolve_info_of(self, info, host):',
          '        return helpers.run_cmd("host " + host)',
          '',
        ].join('\n'),
      },
    ]);
    expect(r.taint_paths.some(p => p.source.file === 'app/schema.py' && p.sink.file === 'app/helpers.py')).toBe(true);
  });
});

describe('a Graphene resolver is an entry point', () => {
  const helpers = 'import os\n\ndef run_cmd(cmd):\n    return os.popen(cmd).read()\n';
  // A route makes the project one whose unreachable code is left out.
  const route = ['from flask import Flask', 'app = Flask(__name__)', '@app.route("/up")', 'def up():', '    return "ok"', ''].join('\n');
  const project = (schema: string[]) => analyzeProject([
    { filePath: 'app/helpers.py', language: 'python', code: helpers },
    { filePath: 'app/web.py', language: 'python', code: route },
    { filePath: 'app/schema.py', language: 'python', code: ['import graphene', 'from app import helpers', ...schema, ''].join('\n') },
  ]);

  it.each([
    ['a resolver', ['class Query(graphene.ObjectType):', '    def resolve_a(self, info, host):', '        return helpers.run_cmd("host " + host)']],
    ['a mutation', ['class Ping(graphene.Mutation):', '    def mutate(self, info, host):', '        return helpers.run_cmd("host " + host)']],
    ['a function given as resolver=', ['def run(root, info, host):', '    return helpers.run_cmd("host " + host)', 'class Query(graphene.ObjectType):', '    a = graphene.String(host=graphene.String(), resolver=run)']],
  ])('beside a Flask route: %s', async (_name, schema) => {
    const r = await project(schema);
    expect(r.taint_paths.map(p => `${p.source.file} ${p.sink.file} ${p.sink.type}`)).toEqual(['app/schema.py app/helpers.py command_injection']);
  });
});

describe('what a Graphene resolver receives that is not a source', () => {
  it('the parent, info, and arguments of a type that is not text', async () => {
    const r = await run([
      'import os',
      'import graphene',
      'class Color(graphene.Enum):',
      '    RED = 1',
      'class Query(graphene.ObjectType):',
      '    a = graphene.String(n=graphene.Int(required=True), ids=graphene.List(graphene.NonNull(graphene.Int)))',
      '    b = graphene.String(args={"when": graphene.Argument(graphene.Date), "color": Color()})',
      '    c = graphene.String()',
      '    def resolve_a(parent, info, n, ids):',
      '        os.system(f"echo {parent} {n} {ids}")',
      '    def resolve_b(parent, info, when, color):',
      '        os.system(f"echo {when} {color}")',
      '    def resolve_c(parent, _info, n: int = 1):',
      '        os.system(f"echo {parent} {n}")',
      'class Drop(graphene.Mutation):',
      '    class Arguments:',
      '        pid = graphene.Int(required=True)',
      '        others = graphene.List(',
      '            graphene.NonNull(graphene.Int),',
      '        )',
      '    def mutate(root, info, pid, others):',
      '        os.system(f"kill {pid} {others}")',
    ]);
    expect(args(r)).toEqual([]);
    expect((r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection')).toEqual([]);
  });

  it('a method of a plain class that declares no such field', async () => {
    const plain = (field: string[]) => run([
      'import os', 'import graphene', 'class Dns:', ...field,
      '    def resolve_host(self, info, host):', '        return os.popen("dig " + host).read()',
    ]);
    expect(args(await plain([]))).toEqual([]);
    // A mixin declares its fields without a base.
    expect(args(await plain(['    host = graphene.String(host=graphene.String())']))).toEqual(['resolve_host.host']);
  });

  it('an enumeration made by a call', async () => {
    for (const make of ['graphene.Enum("Color", [("RED", "r")])', 'graphene.Enum.from_enum(Plain)']) {
      const r = await run([
        'import os', 'import graphene', `Color = ${make}`, 'class Query(graphene.ObjectType):',
        '    paint = graphene.String(color=Color())',
        '    def resolve_paint(self, info, color):', '        return os.popen("paint " + color).read()',
      ]);
      expect((r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection')).toEqual([]);
    }
  });

  it('methods of the same name in a file that does not use Graphene', async () => {
    const r = await run([
      'import os',
      'class Resolver:',
      '    def resolve_host(self, ctx, host):',
      '        os.system("ping " + host)',
    ]);
    expect(args(r)).toEqual([]);
  });
});
