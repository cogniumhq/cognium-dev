/**
 * require-entry-path: a function that reads an HTTP request is an entry point
 * when its registration is not in the scan (cognium-dev#1982).
 *
 * Each scan has a classified entry point in another file, so the gate's "no
 * entry point at all" guard cannot hide a drop.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/core/parser.js';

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
    ['a function declaration', 'export function track (req: Request, res: Response) {', '}', 4],
  ])('keeps the flow in %s', async (_name, head, tail, line) => {
    const { sinks, dropped } = await scan([['routes/track.ts', handler(head, tail)], ['app.ts', TS_APP]], 'typescript');
    expect(sinks).toContain(`routes/track.ts:nosql_injection:${line}`);
    expect(dropped).toBe(0);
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
