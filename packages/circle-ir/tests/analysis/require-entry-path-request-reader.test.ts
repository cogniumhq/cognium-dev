/**
 * require-entry-path: a function that reads an HTTP request is an entry point
 * when its registration is not in the scan (cognium-dev#1982).
 *
 * Each scan has a classified entry point in another file, so the gate's "no
 * entry point at all" guard cannot hide a drop.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { findRequestReaders } from '../../src/analysis/request-reader-entries.js';
import type { SupportedLanguage } from '../../src/core/parser.js';
import type { CircleIR } from '../../src/types/index.js';

const TS_APP = `import express from 'express'
const app = express()
function index (req, res) { res.json({}) }
app.get('/x', index)
`;
const GO_APP = `package main

import "net/http"

func index(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
`;

async function scan(files: Array<[path: string, code: string]>, language: SupportedLanguage) {
  const result = await analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language })));
  return {
    dropped: result.entry_path_dropped ?? 0,
    sinks: result.files.flatMap(f => (f.analysis.taint.flows ?? []).map(x => `${f.file}:${x.sink_type}:${x.sink_line}`)),
  };
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('require-entry-path: JS/TS functions that read a request', () => {
  const handler = (head: string, tail: string) => `import { type Request, type Response } from 'express'
import * as db from './db'
${head}
    db.orders.find({ $where: \`this.orderId === '\${req.params.id}'\` }).then((o: any) => res.json(o))
${tail}
`;

  it.each([
    ['a factory that returns the handler', 'export function track () {\n  return (req: Request, res: Response) => {', '  }\n}', 5],
    ['a factory of a handler with a return type', 'export const track = () => async (req: Request, res: Response): Promise<void> => {', '}', 4],
    ['an object literal method', 'export const track = {\n  run (req: Request, res: Response) {', '  }\n}', 5],
    ['a function given to a wrapper', 'export const track = asyncHandler(async function (req: Request, res: Response) {', '})', 4],
    ['a function declaration', 'export function track (req: Request, res: Response) {', '}', 4],
  ])('keeps the flow in %s', async (_name, head, tail, line) => {
    const { sinks, dropped } = await scan([['routes/track.ts', handler(head, tail)], ['app.ts', TS_APP]], 'typescript');
    expect(sinks).toContain(`routes/track.ts:nosql_injection:${line}`);
    expect(dropped).toBe(0);
  });

  it('keeps the flow of a read on a later line of a call', async () => {
    const { sinks } = await scan([
      ['routes/review.ts', `import { type Request, type Response } from 'express'
import * as db from '../data/mongodb'
export function updateReview () {
  return (req: Request, res: Response) => {
    db.reviewsCollection.update(
      { _id: req.body.id },
      { $set: { message: 'x' } }
    ).then((result: unknown) => { res.json(result) })
  }
}
`],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toContain('routes/review.ts:nosql_injection:5');
  });

  it('keeps the flow of a destructured parameter', async () => {
    const { sinks } = await scan([
      ['routes/key.ts', `import path from 'path'
import { type Request, type Response } from 'express'
export function keyFile () {
  return ({ params, query }: Request, res: Response) => {
    const file = params.file
    res.sendFile(path.resolve('keys/' + file))
  }
}
`],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toContain('routes/key.ts:path_traversal:6');
  });

  it('keeps the flow in a helper the handler calls', async () => {
    const { sinks } = await scan([
      ['routes/track.js', `const db = require('./db');
function run(id) {
  db.query("SELECT * FROM t WHERE id = '" + id + "'");
}
exports.track = function track(req, res) {
  run(req.query.id);
};
`],
      ['app.js', TS_APP.replace("import express from 'express'", "const express = require('express')")],
    ], 'javascript');
    expect(sinks).toContain('routes/track.js:sql_injection:3');
  });

  const track = (importer: [string, string]) => scan([
    ['routes/track.ts', handler('export function track (req: Request, res: Response) {', '}')],
    importer,
    ['app.ts', TS_APP],
  ], 'typescript');

  it.each([
    ['a test', 'routes/track.test.ts', "import { track } from './track'\ntrack({} as any, {} as any)\n"],
    ['an `export *` file', 'routes/index.ts', "export * from './track'\n"],
    ['a type-only import', 'routes/other.ts', "import type { track } from './track'\nexport type T = typeof track\n"],
  ])('keeps the flow when only %s imports the file', async (_name, path, code) => {
    expect((await track([path, code])).sinks).toContain('routes/track.ts:nosql_injection:4');
  });

  it.each([
    ['without an extension', './routes/track'],
    ['with the compiled extension', './routes/track.js'],
  ])('leaves the decision to the route rules when a scanned file imports it %s', async (_name, spec) => {
    const { sinks, dropped } = await track(['setup.ts', `import { track } from '${spec}'\nexport const later = track\n`]);
    expect(sinks).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  const reader = (code: string) => scan([['jobs/poll.js', code], ['app.ts', TS_APP.replace("import express from 'express'", "const express = require('express')")]], 'javascript');

  it.each([
    ['the awaited body of the request', 'exports.run = async (request) => {\n  const dir = (await request.json()).dir;\n  exec("ls " + dir);\n};', 'command_injection:4'],
    ['an address from the request in a call', 'exports.run = async (req, res) => {\n  const page = await fetch(req.query.url);\n  res.send(page.status);\n};', 'ssrf:3'],
    ['a request bag of a parameter', 'exports.run = async (ctx) => {\n  const { dir } = ctx.request.query;\n  exec("ls " + dir);\n};', 'command_injection:4'],
    ['a handler inside a class method', 'class Jobs {\n  run(req, res) {\n    exec("ls " + req.query.dir);\n  }\n}\nmodule.exports = Jobs;', 'command_injection:4'],
  ])('keeps the flow of %s', async (_name, body, sink) => {
    const code = `const { exec } = require('child_process');\n${body}\n`;
    expect((await reader(code)).sinks).toContain(`jobs/poll.js:${sink}`);
  });

  it.each([
    ['the answer to a call', 'exports.poll = async () => {\n  const answer = await fetch(process.env.API);\n  const dir = answer.headers.get("x-dir");\n  exec("ls " + dir);\n};'],
    ['the argument of a `then` callback', 'exports.poll = () => fetch(process.env.API).then(r => {\n  const dir = r.headers.get("x-dir");\n  exec("ls " + dir);\n});'],
    ['a response parameter', 'exports.poll = (response) => {\n  const dir = response.headers.get("x-dir");\n  exec("ls " + dir);\n};'],
    ['the answer to a call with a url from a parameter', 'exports.poll = async (opts) => {\n  const dir = (await fetch(opts.url)).headers.get("x-dir");\n  exec("ls " + dir);\n};'],
    ['a `then` callback after such a call', 'exports.poll = async (opts) => {\n  const answer = await fetch(opts.url).then(r => r.json());\n  exec("ls " + answer.dir);\n};'],
    ['a parameter named after a response', 'exports.poll = (apiResponse) => {\n  const dir = apiResponse.headers.get("x-dir");\n  exec("ls " + dir);\n};'],
    ['a local object named req', 'exports.poll = () => {\n  const req = { query: process.env.API };\n  exec("ls " + req.query);\n};'],
  ])('still drops a flow from %s', async (_name, body) => {
    expect((await reader(`const { exec } = require('child_process');\n${body}\n`)).sinks).toEqual([]);
  });

  it.each(['// nothing to export here', 'const s = "exports";', 'export type T = string'])('still drops the flow when the file only has `%s`', async (line) => {
    const { sinks } = await scan([
      ['routes/track.ts', handler('function track (req: Request, res: Response) {', `}\n${line}`)],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toEqual([]);
  });

  it('keeps the flow when the server loads its routes by file name', async () => {
    const { sinks } = await scan([
      ['routes/track.ts', handler('export function track (req: Request, res: Response) {', '}')],
      ['server.ts', `${TS_APP}for (const f of fs.readdirSync('routes')) require('./routes/' + f).register(app)
app.listen(3000)
`],
    ], 'typescript');
    expect(sinks).toContain('routes/track.ts:nosql_injection:4');
  });

  it('still drops the flow in a test file', async () => {
    const { sinks } = await scan([
      ['routes/track.spec.ts', handler('export function track (req: Request, res: Response) {', '}')],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toEqual([]);
  });

  it('still drops the flow in a file that exports nothing', async () => {
    const { sinks, dropped } = await scan([
      ['routes/track.ts', handler('function track (req: Request, res: Response) {', '}')],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  it('still drops a flow in a function that reads no request and has no caller', async () => {
    const { sinks, dropped } = await scan([
      ['tools/clean.ts', `import { execSync } from 'child_process'
export function clean () {
  execSync('rm -rf ' + process.env.TARGET)
}
`],
      ['app.ts', TS_APP],
    ], 'typescript');
    expect(sinks).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });
});

describe('require-entry-path: Go functions with a request context', () => {
  const go = (imp: string, sig: string, read: string) => `package main

import (
	"database/sql"
	"fmt"
	"${imp}"
)

var db *sql.DB

func handler(${sig}) {
	id := ${read}
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
}
`;

  it.each([
    ['gin', 'github.com/gin-gonic/gin', 'c *gin.Context', 'c.Param("id")'],
    ['echo', 'github.com/labstack/echo/v4', 'c echo.Context', 'c.Param("id")'],
    ['fiber', 'github.com/gofiber/fiber/v2', 'c *fiber.Ctx', 'c.Params("id")'],
  ])('keeps the flow in a %s handler', async (_name, imp, sig, read) => {
    const { sinks, dropped } = await scan([['user.go', go(imp, sig, read)], ['main.go', GO_APP]], 'go');
    expect(sinks).toContain('user.go:sql_injection:13');
    expect(dropped).toBe(0);
  });

  it('keeps the flow in a function that returns a gin handler', async () => {
    const code = go('github.com/gin-gonic/gin', '', 'c.Param("id")')
      .replace('func handler() {', 'func handler() gin.HandlerFunc {\n\treturn func(c *gin.Context) {')
      .replace('id))\n}', 'id))\n\t}\n}');
    const { sinks, dropped } = await scan([['user.go', code], ['main.go', GO_APP]], 'go');
    expect(sinks).toContain('user.go:sql_injection:14');
    expect(dropped).toBe(0);
  });

  it('still drops a flow in a function without a request context and without a caller', async () => {
    const { sinks, dropped } = await scan([
      ['user.go', go('os', 'c context.Context', 'os.Getenv("ID")')],
      ['main.go', GO_APP],
    ], 'go');
    expect(sinks).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  it('does not switch the gate on for a scan without a classified entry point', async () => {
    const { dropped } = await scan([
      ['user.go', go('github.com/gin-gonic/gin', 'c *gin.Context', 'c.Param("id")')],
      ['tool.go', go('os', '', 'os.Getenv("ID")').replace('func handler', 'func tool')],
    ], 'go');
    expect(dropped).toBe(0);
  });
});

describe('require-entry-path: Go handlers the types of their file do not show (#2097)', () => {
  const RUNNER = `package main

import (
	"fmt"
	"os/exec"
)

func runPing(host string) ([]byte, error) {
	command := fmt.Sprintf("ping -c 1 %s", host)
	return exec.Command("sh", "-c", command).CombinedOutput()
}
`;
  const file = (body: string, imports = '"net/http"') => `package main\n\nimport (\n\t${imports}\n)\n\n${body}\n`;
  const HEALTH = 'func (a *App) health(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(204)\n}';
  const PING = `func (a *App) ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := runPing(host)
	w.Write(out)
}`;
  const CONTEXT = `func (a *App) ping(ctx context.Context, r *http.Request) any {
	host := r.URL.Query().Get("host")
	out, _ := runPing(host)
	return out
}`;
  const paths = async (files: Array<[string, string]>) => {
    const result = await analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language: 'go' as const })));
    return {
      dropped: result.entry_path_dropped ?? 0,
      paths: result.taint_paths.map(p => `${p.source.file} -> ${p.sink.file}:${p.sink.type}`),
      files: result.files,
    };
  };
  const FOUND = 'ping.go -> runner.go:command_injection';

  it.each<[string, Array<[string, string]>]>([
    ['the receiver type is in another file', [['app.go', file(`type App struct{}\n\n${HEALTH}`)], ['ping.go', file(PING)]]],
    ['the receiver type is in the same file', [['app.go', file(HEALTH)], ['ping.go', file(`type App struct{}\n\n${PING}`)]]],
    ['the receiver type is a map', [['app.go', file(GO_APP.split('\n\n').at(-1)!)], ['ping.go', file(`type App map[string]string\n\n${PING.replace('*App', 'App')}`)]]],
    ['the handler takes a context and the request', [
      ['app.go', file(GO_APP.split('\n\n').at(-1)!)], ['ping.go', file(`type App struct{}\n\n${CONTEXT}`, '"context"\n\t"net/http"')]]],
    ['both', [['app.go', file(`type App struct{}\n\n${HEALTH}`)], ['ping.go', file(CONTEXT, '"context"\n\t"net/http"')]]],
  ])('keeps the path: %s', async (_name, files) => {
    const { paths: found, dropped } = await paths([...files, ['runner.go', RUNNER]]);
    expect(found).toContain(FOUND);
    expect(dropped).toBe(0);
  });

  it.each([
    ['takes no request', 'func (a *App) ping() {\n\trunPing(os.Getenv("HOST"))\n}', '"os"'],
    ['takes the request alone', 'func (a *App) ping(r *http.Request) {\n\thost := r.URL.Query().Get("host")\n\trunPing(host)\n}', '"net/http"'],
    ['takes a context and the request and does not read it', 'func (a *App) ping(ctx context.Context, r *http.Request) {\n\trunPing(os.Getenv("HOST"))\n}', '"context"\n\t"net/http"\n\t"os"'],
  ])('still drops the path in a method without a caller that %s', async (_name, body, imports) => {
    const { paths: found, dropped } = await paths([
      ['app.go', file(`type App struct{}\n\n${HEALTH}`)], ['ping.go', file(body, imports)], ['runner.go', RUNNER],
    ]);
    expect(found).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  it('does not switch the gate on for a scan whose only entry points are such methods', async () => {
    const { dropped } = await paths([
      ['app.go', 'package main\n\ntype App struct{}\n'],
      ['health.go', file(HEALTH)],
      ['tool.go', file('func tool() {\n\trunPing(os.Getenv("HOST"))\n}', '"os"')],
      ['runner.go', RUNNER],
    ]);
    expect(dropped).toBe(0);
  });

  it('lists the methods in `partial_types` and leaves `types` alone', async () => {
    const { files } = await paths([['app.go', file(`type App struct{}\n\n${HEALTH}`)], ['ping.go', file(`${PING}\n\nfunc (s *Set[T]) Len() int { return 0 }`)]]);
    const ir = (name: string) => files.find(f => f.file === name)!.analysis;
    expect(ir('app.go').partial_types).toBeUndefined();
    expect(ir('app.go').types.map(t => [t.name, t.methods.map(m => m.name)])).toEqual([['App', ['health']]]);
    expect(ir('ping.go').types).toEqual([]);
    expect(ir('ping.go').partial_types?.map(t => [t.name, t.package, t.start_line, t.end_line, t.methods.map(m => m.name)]))
      .toEqual([['App', 'main', 7, 11, ['ping']], ['Set', 'main', 13, 13, ['Len']]]);
  });
});

describe('findRequestReaders', () => {
  it('reads a file with many functions and reads on a row once', () => {
    const rows = Array.from({ length: 10 }, (_, row) => Array.from({ length: 100 }, (_, i) => {
      const n = row * 100 + i;
      return `export async function f${n}(u${n}) { const a${n} = await fetch(u${n}); return a${n}.headers.get("x"); }`;
    }).join(' '));
    rows.push('export function last(req) { return req.query.q; }');
    const at = (n: number) => Math.floor(n / 100) + 1;
    const all = Array.from({ length: 1000 }, (_, n) => n);
    const analysis = {
      meta: { language: 'javascript' },
      imports: [],
      types: [{
        name: '<module>',
        methods: [
          ...all.map(n => ({ name: `f${n}`, start_line: at(n), end_line: at(n), parameters: [{ name: `u${n}` }] })),
          { name: 'last', start_line: 11, end_line: 11, parameters: [{ name: 'req' }] },
        ],
      }],
      taint: {
        sources: [
          ...all.map(n => ({ type: 'http_header', line: at(n), location: `a${n}.headers.get() in f${n}` })),
          { type: 'http_param', line: 11, location: 'req.query.q in last' },
        ],
      },
    } as unknown as CircleIR;
    const start = process.cpuUsage();
    const found = findRequestReaders([{ file: 'dense.js', analysis }], new Map([['dense.js', rows]]));
    const { user, system } = process.cpuUsage(start);
    expect(found.map(f => f.method.name)).toEqual(['last']);
    // Under 0.1 s; over 30 s when each function reads the row again for each source.
    expect((user + system) / 1e6).toBeLessThan(10);
  });
});
