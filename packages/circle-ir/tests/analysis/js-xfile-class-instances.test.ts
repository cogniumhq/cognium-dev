/**
 * JS/TS cross-file taint through an instance of a project class: a module-level
 * `const svc = new Svc()` (or one created in the handler), or an instance a
 * module exports (`export default new Svc()`, `module.exports = new Svc()`),
 * with `Svc` imported from another file. The call `svc.readStatement(q)`
 * resolves to that class's method, so the request value reaches the file read
 * inside it. A library class, or a same-named method of a class the caller
 * does not use, is not credited.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';

type File = [path: string, code: string];

const lang = (p: string) => (p.endsWith('.ts') ? 'typescript' : 'javascript') as 'typescript' | 'javascript';

async function project(files: File[]) {
  return analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language: lang(filePath) })));
}

/** `source file:line -> sink file:line` of every path_traversal cross-file path. */
async function pathPaths(files: File[]): Promise<string[]> {
  const r = await project(files);
  return (r.taint_paths ?? [])
    .filter(p => p.sink.type === 'path_traversal')
    .map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`);
}

const STATEMENTS = `import path from 'node:path';
import { readFile } from 'fs/promises';

const DIR = 'statements';

export default class Statements {
  async readStatement(name: string): Promise<Buffer> {
    name = decodeURIComponent(name);
    name = path.normalize(name);
    const p = path.join(process.cwd(), DIR, name);
    return await readFile(p);
  }
}
`;

const route = (imports: string, setup: string, inHandler = ''): string => `import { Router } from 'express';
${imports}

const router = Router();
${setup}

router.get('/statement', async (req, res) => {${inHandler}
  const data = await svc.readStatement(req.query.name);
  res.json({ size: data.length });
});

export default router;
`;

/** A class with a same-named method that does read the file it is given. */
const ARCHIVE = "import * as fs from 'fs';\nexport class Archive {\n  readStatement(name: string) {\n    return fs.readFileSync(name);\n  }\n}\n";

describe('JS/TS cross-file taint through class instances', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a module-level instance of a default-exported class imported with a `.js` specifier', async () => {
    const files: File[] = [
      ['src/routes/statements.ts', route("import Svc from '../services/Statements.js';", 'const svc = new Svc();')],
      ['src/services/Statements.ts', STATEMENTS],
    ];
    expect(await pathPaths(files)).toEqual(['src/routes/statements.ts:8->src/services/Statements.ts:11']);
    // The resolved call is project code, not an escape.
    const r = await project(files);
    expect((r.taint_paths ?? []).filter(p => p.sink.type === 'external_taint_escape')).toEqual([]);
    const call = r.cross_file_calls.find(c => c.from.line === 8);
    expect(call?.to.method).toBe('Statements.readStatement');
    expect(call?.resolved).toBe(true);
  });

  it('an instance created in the handler, and a named class import', async () => {
    expect(await pathPaths([
      ['src/routes/statements.ts', route("import Svc from '../services/Statements.js';", '', '\n  const svc = new Svc();')],
      ['src/services/Statements.ts', STATEMENTS],
    ])).toEqual(['src/routes/statements.ts:9->src/services/Statements.ts:11']);
    expect(await pathPaths([
      ['src/routes/statements.ts', route("import { Statements } from '../services/Statements';", 'const svc = new Statements();')],
      ['src/services/Statements.ts', STATEMENTS.replace('export default class', 'export class')],
    ])).toEqual(['src/routes/statements.ts:8->src/services/Statements.ts:11']);
  });

  it('an instance the module exports (`export default new Svc()`, `export const svc = new Svc()`)', async () => {
    const cls = STATEMENTS.replace('export default class', 'class');
    expect(await pathPaths([
      ['src/routes/statements.ts', route("import svc from '../services/statements';", '')],
      ['src/services/statements.ts', `${cls}export default new Statements();\n`],
    ])).toEqual(['src/routes/statements.ts:8->src/services/statements.ts:11']);
    expect(await pathPaths([
      ['src/routes/statements.ts', route("import { svc } from '../services/statements';", '')],
      ['src/services/statements.ts', `${cls}export const svc = new Statements();\n`],
    ])).toEqual(['src/routes/statements.ts:8->src/services/statements.ts:11']);
  });

  it('an exported instance whose name holds `$` (a RegExp metacharacter)', async () => {
    const cls = STATEMENTS.replace('export default class', 'class');
    const dollarRoute = route("import { $svc } from '../services/statements';", '').replace('svc.readStatement', '$svc.readStatement');
    // A same-named method of another class: a name-only guess would pick it.
    expect(await pathPaths([
      ['src/routes/statements.ts', dollarRoute],
      ['src/services/archive.ts', ARCHIVE],
      ['src/services/statements.ts', `${cls}export const $svc = new Statements();\n`],
    ])).toEqual(['src/routes/statements.ts:8->src/services/statements.ts:11']);
  });

  it('CommonJS: a required class instantiated at module level, and a required instance', async () => {
    const cjsRoute = (setup: string): string => `const express = require('express');
${setup}
const router = express.Router();
router.get('/statement', async (req, res) => {
  const data = await svc.readStatement(req.query.name);
  res.json({ size: data.length });
});
module.exports = router;
`;
    const cls = `const path = require('path');
const { readFile } = require('node:fs/promises');
class Statements {
  async readStatement(name) {
    const p = path.join(__dirname, 'statements', name);
    return readFile(p);
  }
}
`;
    expect(await pathPaths([
      ['src/routes/statements.js', cjsRoute("const Statements = require('../services/statements');\nconst svc = new Statements();")],
      ['src/services/statements.js', `${cls}module.exports = Statements;\n`],
    ])).toEqual(['src/routes/statements.js:6->src/services/statements.js:6']);
    expect(await pathPaths([
      ['src/routes/statements.js', cjsRoute("const svc = require('../services/statements');")],
      ['src/services/statements.js', `${cls}module.exports = new Statements();\n`],
    ])).toEqual(['src/routes/statements.js:5->src/services/statements.js:6']);
  });

  describe('negatives', () => {
    const files = (service: string, extra: File[] = []): File[] => [
      ['src/routes/statements.ts', route("import Svc from '../services/Statements.js';", 'const svc = new Svc();')],
      ['src/services/Statements.ts', service],
      ...extra,
    ];

    it('the method confines the path (containment check, basename)', async () => {
      expect(await pathPaths(files(`import path from 'node:path';
import { readFile } from 'fs/promises';
const BASE = path.resolve(process.cwd(), 'statements');
export default class Statements {
  async readStatement(name: string): Promise<Buffer> {
    const resolved = path.resolve(BASE, name);
    if (!resolved.startsWith(BASE + path.sep)) throw new Error('bad path');
    return readFile(resolved);
  }
}
`))).toEqual([]);
      expect(await pathPaths(files(`import path from 'node:path';
import { readFile } from 'fs/promises';
export default class Statements {
  async readStatement(name: string): Promise<Buffer> {
    const p = path.join(process.cwd(), 'statements', path.basename(name));
    return readFile(p);
  }
}
`))).toEqual([]);
    });

    it('the method reads a fixed file', async () => {
      expect(await pathPaths(files(`import { readFile } from 'fs/promises';
export default class Statements {
  async readStatement(name: string): Promise<Buffer> {
    return readFile('statements/index.pdf');
  }
}
`))).toEqual([]);
    });

    it('a same-named method of a class the route does not instantiate', async () => {
      expect(await pathPaths(files(
        'export default class Statements {\n  async readStatement(name: string): Promise<number> {\n    return name.length;\n  }\n}\n',
        [['src/services/Archive.ts', ARCHIVE]],
      ))).toEqual([]);
    });

    it('an instance of a library class', async () => {
      expect(await pathPaths([
        ['src/routes/statements.ts', route("import { StatementsClient } from '@acme/statements-sdk';", 'const svc = new StatementsClient();')],
        ['src/services/Archive.ts', ARCHIVE],
      ])).toEqual([]);
    });
  });
});
