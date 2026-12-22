/**
 * Node.js promise-based File System API (`fs/promises`) as CWE-22 sinks.
 *
 * The callback / sync `fs` methods were already path sinks; the same calls
 * made through the promise API were silent unless the receiver happened to
 * be named `fs`. Covers the three documented ways to reach that API:
 * named imports from `fs/promises` (or `node:fs/promises`), a namespace /
 * `require` binding of the module, and `fs.promises` /
 * `import { promises as fs } from 'fs'`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const run = (lines: string[], file = 'server.js'): Promise<Result> =>
  analyze(lines.join('\n'), file, file.endsWith('.ts') ? 'typescript' : 'javascript');

const pathFlows = (r: Result) => (r.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal');
const sinkLines = (r: Result) => r.taint.sinks.filter(s => s.type === 'path_traversal').map(s => s.line);
const flowTo = (r: Result, sinkLine: number) => pathFlows(r).some(f => f.sink_line === sinkLine);

beforeAll(async () => {
  await initAnalyzer();
});

describe('fs/promises path traversal sinks', () => {
  it('named imports from node:fs/promises: every modelled method is a sink', async () => {
    const r = await run([
      "import express from 'express';",
      "import path from 'node:path';",
      "import { readFile, writeFile, appendFile, open, readdir, unlink, rm, mkdir, copyFile, rename } from 'node:fs/promises';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', req.query.name);",
      "  const data = await readFile(target, 'utf8');",
      "  await writeFile(target, 'x');",
      "  await appendFile(target, 'x');",
      "  const handle = await open(target, 'r');",
      '  await readdir(target);',
      '  await unlink(target);',
      '  await rm(target, { recursive: true });',
      '  await mkdir(target);',
      "  await copyFile('/srv/template.txt', target);",
      "  await copyFile(target, '/srv/backup.txt');",
      "  await rename(target, '/srv/old.txt');",
      "  await rename('/srv/new.txt', target);",
      '  await handle.close();',
      '  res.send(data);',
      '});',
    ]);
    for (let line = 8; line <= 19; line++) expect(flowTo(r, line), `line ${line}`).toBe(true);
  });

  it("named import with an alias from 'fs/promises'", async () => {
    const r = await run([
      "const express = require('express');",
      "const path = require('path');",
      "import { readFile as load } from 'fs/promises';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', req.query.name);",
      "  res.send(await load(target, 'utf8'));",
      '});',
    ]);
    expect(flowTo(r, 8)).toBe(true);
  });

  it("namespace import: import * as fsp from 'fs/promises'", async () => {
    const r = await run([
      "import express from 'express';",
      "import path from 'path';",
      "import * as fsp from 'fs/promises';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', req.query.name);",
      "  const data = await fsp.readFile(target, 'utf8');",
      "  await fsp.copyFile('/srv/template.txt', target);",
      '  res.send(data);',
      '});',
    ]);
    expect(flowTo(r, 8)).toBe(true);
    expect(flowTo(r, 9)).toBe(true);
  });

  it("CommonJS: const fsp = require('fs/promises') in a plain http handler", async () => {
    const r = await run([
      "const http = require('http');",
      "const path = require('path');",
      "const fsp = require('fs/promises');",
      '',
      'http.createServer(async (req, res) => {',
      "  const name = new URL(req.url, 'http://localhost').searchParams.get('name');",
      "  const target = path.join('/srv/files', name);",
      '  await fsp.unlink(target);',
      '  res.end();',
      '}).listen(8080);',
    ]);
    expect(flowTo(r, 8)).toBe(true);
  });

  it('fs.promises.<method>(...) on the fs module', async () => {
    const r = await run([
      "const express = require('express');",
      "const path = require('path');",
      "const fs = require('fs');",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', req.query.name);",
      "  await fs.promises.mkdir(target, { recursive: true });",
      "  res.send(await fs.promises.readFile(target, 'utf8'));",
      '});',
    ]);
    expect(flowTo(r, 8)).toBe(true);
    expect(flowTo(r, 9)).toBe(true);
  });

  it("import { promises as fs } from 'fs'", async () => {
    const r = await run([
      "import express from 'express';",
      "import path from 'path';",
      "import { promises as files } from 'fs';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', req.query.name);",
      "  await files.rm(target);",
      "  res.send(await files.readFile(target, 'utf8'));",
      '});',
    ], 'server.ts');
    expect(flowTo(r, 8)).toBe(true);
    expect(flowTo(r, 9)).toBe(true);
  });

  // -------------------------------------------------------------------
  // Controls
  // -------------------------------------------------------------------

  it('control: path.basename() on the input clears the flow, as for fs.readFileSync', async () => {
    const r = await run([
      "import express from 'express';",
      "import path from 'path';",
      "import fs from 'fs';",
      "import { readFile } from 'fs/promises';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  const target = path.join('/srv/files', path.basename(req.query.name));",
      "  const a = fs.readFileSync(target, 'utf8');",
      "  const b = await readFile(target, 'utf8');",
      '  res.send(a + b);',
      '});',
    ]);
    expect(sinkLines(r)).toContain(10);
    expect(pathFlows(r)).toHaveLength(0);
  });

  it('control: a literal path does not fire', async () => {
    const r = await run([
      "import express from 'express';",
      "import * as fsp from 'node:fs/promises';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      "  res.send(await fsp.readFile('/srv/files/readme.txt', 'utf8'));",
      '});',
    ]);
    expect(pathFlows(r)).toHaveLength(0);
  });

  it('control: same-named methods on an unrelated binding are not fs/promises sinks', async () => {
    const r = await run([
      "import express from 'express';",
      "import * as store from './store.js';",
      "import { open } from './dialog.js';",
      '',
      'const app = express();',
      "app.get('/files', async (req, res) => {",
      '  await store.rm(req.query.name);',
      '  await open(req.query.name);',
      '  res.end();',
      '});',
    ]);
    expect(sinkLines(r)).not.toContain(7);
    expect(sinkLines(r)).not.toContain(8);
  });
});
