/**
 * Express query values used as strings without a type check (CWE-1287).
 * `?x[]=a&x[]=b` makes `req.query.x` an array and `?x[k]=v` an object, so an
 * `as string` cast and a string-check helper both answer for the wrong shape.
 * Reported as a low-severity flow from the `req.query` read, in Express
 * handlers only. The cast shape is opt-in (`includeSpeculative`).
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

/** `source->sink` of the CWE-1287 flows of a file. */
async function untyped(code: string, file = 'src/app.ts', includeSpeculative = false): Promise<string[]> {
  const ir = await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript', { includeSpeculative });
  return ir.taint.flows.filter(f => f.sink_type === 'improper_type_validation').map(f => `${f.source_line}->${f.sink_line}`).sort();
}

/** `untyped` with the opt-in cast shape on. */
const speculative = (code: string, file = 'src/app.ts'): Promise<string[]> => untyped(code, file, true);

const app = (handler: string): string => `import express, { Request, Response } from 'express';
import path from 'path';
const app = express();
const BAD = ['..', '/', '\\\\'];
function isSafe(name: string): boolean {
  return !BAD.some(b => name.includes(b));
}
${handler}
function search(q: string) { return [q]; }
`;

describe('Express query values used as strings without a type check', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a value cast `as string`, then passed on: opt-in, at a lower confidence', async () => {
    const cast = app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string || '';
  const items = search(f.toLowerCase());
  res.json(items);
});`);
    expect(await speculative(cast)).toEqual(['9->10']);
    expect(await untyped(cast)).toEqual([]);
    const ir = await analyze(cast, 'src/app.ts', 'typescript', { includeSpeculative: true });
    const castFlow = ir.taint.flows.find(f => f.sink_type === 'improper_type_validation')!;
    expect(castFlow.confidence).toBeLessThan(0.6);
    expect(castFlow.tags).toContain('speculative');
    expect(await speculative(app(`app.get('/search', (req: Request, res: Response) => {
  res.json(search(req.query.q as string));
});`))).toEqual(['9->9']);
  });

  it('a value a string-check helper decides on: the flow ends at the helper\'s check', async () => {
    expect(await untyped(app(`app.get('/file', (req: Request, res: Response) => {
  const { name } = req.query;
  if (!isSafe(name)) return res.status(400).send('bad');
  res.sendFile(path.join(__dirname, 'files', String(name)));
});`))).toEqual(['9->6']);
    expect(await untyped(app(`app.get('/file', (req: Request, res: Response) => {
  const name = req.query.name;
  if (!isSafe(name as string)) return res.status(400).send('bad');
  res.send(search(name as string));
});`))).toEqual(['9->6']);
    // A regex test and a startsWith in the helper, in a JavaScript file.
    expect(await untyped(`const express = require('express');
const app = express();
function allowed(p) {
  return /^[a-z]+$/.test(p) && !p.startsWith('.');
}
app.get('/go', (req, res) => {
  if (allowed(req.query.page)) res.render(req.query.page);
  else res.status(404).end();
});
`, 'src/app.js')).toEqual(['7->4']);
  });

  it('class-property handlers registered from a routes file, with an underscore request parameter', async () => {
    const code = `import { Request, Response, RequestHandler } from 'express';
import { userService } from '../services/userService';

interface QueryShape {
  name?: string;
}

export class UserController {
  public getUsers: RequestHandler = async (_req: Request, res: Response) => {
    const filterText: string = _req.query.filter as string || '';
    const result = await userService.findAll({ filter: filterText });
    res.json(result);
  };

  public greet = async (_req: Request<{}, {}, {}, QueryShape>, res: Response) => {
    const name = _req.query.name || "World";
    if (!isSafe(name)) {
      return res.status(400).send('bad name');
    }
    res.json({ message: \`Hello \${name}\` });
  };
}

const blocked = ['<', '>', '..'];

function isSafe(name: string): boolean {
  return !blocked.some((b) => name.includes(b));
}
`;
    const routes = `import { Router } from 'express';
import { userController } from '../controllers/UserController';
export const userRouter = Router();
userRouter.get('/users', userController.getUsers);
userRouter.get('/greet', userController.greet);
`;
    const project = async (includeSpeculative: boolean, files: Array<[string, string]>): Promise<string[]> => {
      const r = await analyzeProject(files.map(([filePath, src]) => ({ filePath, code: src, language: 'typescript' as const })), { includeSpeculative });
      return r.files.flatMap(f => f.analysis.taint.flows.filter(x => x.sink_type === 'improper_type_validation')
        .map(x => `${f.file}:${x.source_line}->${x.sink_line}`)).sort();
    };
    const controller = code + 'export const userController = new UserController();\n';
    const files: Array<[string, string]> = [['src/controllers/UserController.ts', controller], ['src/routes/users.ts', routes]];
    // The string-check helper on by default; the cast with the option, on a typed Express request.
    expect(await project(false, files)).toEqual(['src/controllers/UserController.ts:16->27']);
    expect(await project(true, files)).toEqual(['src/controllers/UserController.ts:10->11', 'src/controllers/UserController.ts:16->27']);
    // Not registered anywhere: the helper shape is not reported.
    expect(await project(false, [['src/controllers/UserController.ts', controller]])).toEqual([]);
    expect(await untyped(code, 'src/controllers/UserController.ts')).toEqual([]);
  });

  it('a cast read that a string-check helper decides on is reported once, by the helper shape', async () => {
    const controller = `import { Request, Response } from 'express';
function isSafe(name: string) { return !name.includes('..'); }
export class FilesController {
  file = async (req: Request, res: Response) => {
    if (!isSafe(req.query.name as string)) return res.status(400).end();
    res.json({ name: req.query.name });
  };
}
export const filesController = new FilesController();
`;
    const routes = "import { Router } from 'express';\nimport { filesController } from './files';\nexport const r = Router();\nr.get('/f', filesController.file);\n";
    for (const includeSpeculative of [false, true]) {
      const res = await analyzeProject([
        { filePath: 'src/files.ts', code: controller, language: 'typescript' },
        { filePath: 'src/routes.ts', code: routes, language: 'typescript' },
      ], { includeSpeculative });
      const ir = res.files.find(f => f.file === 'src/files.ts')!.analysis;
      expect(ir.taint.flows.filter(f => f.sink_type === 'improper_type_validation').map(f => `${f.source_line}->${f.sink_line}`)).toEqual(['5->2']);
      expect(ir.taint.sinks.filter(sk => sk.type === 'improper_type_validation').map(sk => sk.line)).toEqual([2]);
    }
  });

  it('registered through router.route(), a wrapper call, a named handler and app.use', async () => {
    const handlers = (register: string): string => `const express = require('express');
const router = express.Router();
function allowed(p) {
  return !p.includes('..');
}
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
function show(req, res) {
  if (!allowed(req.query.page)) return res.status(400).end();
  res.render(req.query.page);
}
${register}
module.exports = router;
`;
    for (const register of ["router.route('/p').get(show);", "router.get('/p', asyncHandler(show));", 'router.use(show);']) {
      expect(await untyped(handlers(register), 'src/routes.js')).toEqual(['8->4']);
    }
    expect(await untyped(handlers('module.exports.show = show;'), 'src/routes.js')).toEqual([]);
  });

  describe('a handler that is its module, registered in another file', () => {
    const body = `{
  if (!allowed(req.query.page)) return res.status(400).end();
  res.render(req.query.page);
}`;
    const project = async (load: string, exported: string): Promise<string[]> => {
      const r = await analyzeProject([
        { filePath: 'app.js', code: `const express = require('express');\n${load}\nconst app = express();\napp.get('/p', show);\n`, language: 'javascript' },
        { filePath: 'routes/show.js', code: `function allowed(p) {\n  return !p.includes('..');\n}\n${exported}\n`, language: 'javascript' },
      ]);
      return r.files.flatMap(f => f.analysis.taint.flows.filter(x => x.sink_type === 'improper_type_validation')
        .map(x => `${f.file}:${x.source_line}->${x.sink_line}`));
    };
    const REQUIRE = "const show = require('./routes/show');";

    it.each([
      ['module.exports = page', REQUIRE, `function page(req, res) ${body}\nmodule.exports = page;`],
      ['module.exports = wrap(page)', REQUIRE, `function page(req, res) ${body}\nmodule.exports = asyncHandler(page);`],
      ['module.exports = an arrow function', REQUIRE, `module.exports = async (req, res) => ${body};`],
      ['module.exports = a function without a name', REQUIRE, `module.exports = function (req, res) ${body};`],
      ['export default page', "import show from './routes/show';", `function page(req, res) ${body}\nexport default page;`],
      ['export default an arrow function', "import show from './routes/show';", `export default async (req, res) => ${body};`],
    ])('%s', async (_name, load, exported) => {
      expect(await project(load, exported)).toEqual(['routes/show.js:5->2']);
    });

    it('not a function the module does not export', async () => {
      expect(await project(REQUIRE, `function page(req, res) ${body}\nmodule.exports = allowed;`)).toEqual([]);
    });
  });

  it('any name for the request parameter', async () => {
    expect(await speculative(app(`app.get('/search', async (r: Request, res: Response) => {
  const q = r.query.q as string;
  res.json(search(q.trim()));
});`))).toEqual(['9->10']);
    expect(await untyped(app(`app.get('/file', (request, response) => {
  if (!isSafe(request.query.name)) return response.status(400).end();
  response.send(search(request.query.name));
});`))).toEqual(['9->6']);
  });

  describe('negatives', () => {
    it('a typeof or Array.isArray check of the value', async () => {
      expect(await speculative(app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string;
  if (typeof f !== 'string') return res.status(400).end();
  res.json(search(f));
});`))).toEqual([]);
      expect(await speculative(app(`app.get('/file', (req: Request, res: Response) => {
  const name = req.query.name;
  if (Array.isArray(name)) return res.status(400).end();
  if (!isSafe(name as string)) return res.status(400).send('bad');
  res.send(search(name as string));
});`))).toEqual([]);
    });

    it('String() conversion and a schema parse', async () => {
      expect(await speculative(app(`app.get('/file', (req: Request, res: Response) => {
  const name = String(req.query.name || '');
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await speculative(`import express from 'express';
import { z } from 'zod';
const app = express();
const Query = z.object({ name: z.string() });
function isSafe(name: string) { return !name.includes('..'); }
app.get('/file', (req, res) => {
  const q = Query.parse(req.query);
  if (!isSafe(q.name)) return res.status(400).send('bad');
  res.send(q.name);
});
`)).toEqual([]);
    });

    it('route parameters and a typeof check under another parameter name', async () => {
      expect(await speculative(app(`app.get('/file/:name', (_req: Request, res: Response) => {
  const name = _req.params.name as string;
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await speculative(app(`app.get('/search', (_req: Request, res: Response) => {
  const f = _req.query.filter as string;
  if (typeof _req.query.filter !== 'string') return res.status(400).end();
  res.json(search(f));
});`))).toEqual([]);
    });

    it('route parameters, a cast that is never used, a helper without string checks', async () => {
      expect(await speculative(app(`app.get('/file/:name', (req: Request, res: Response) => {
  const name = req.params.name as string;
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await speculative(app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string;
  res.json({ ok: true });
});`))).toEqual([]);
      // Converted before use: a number, a string, or interpolated into one.
      expect(await speculative(app(`app.get('/list', (req: Request, res: Response) => {
  const page = req.query.page as string;
  const n = parseInt(page, 10);
  res.json(search(String(page)));
  res.send(\`page \${page}\`);
});`))).toEqual([]);
      expect(await speculative(`import express from 'express';
const app = express();
function present(v: unknown) { return v !== undefined && v !== ''; }
app.get('/search', (req, res) => {
  const q = req.query.q;
  if (!present(q)) return res.status(400).end();
  res.json({ q });
});
`)).toEqual([]);
    });
    it('a cast value only logged, or checked by a schema parse after the cast', async () => {
      expect(await speculative(app(`app.get('/search', (req: Request, res: Response) => {
  const q = req.query.q as string;
  logger.info(q);
  console.log('query', q);
  res.json({ ok: true });
});`))).toEqual([]);
      expect(await speculative(`import express from 'express';
import { z } from 'zod';
const app = express();
app.get('/search', (req, res) => {
  const q = req.query.q as string;
  const term = z.string().max(50).parse(q);
  res.json({ term: term.trim() });
});
app.get('/inline', (req, res) => {
  const term = z.string().parse(req.query.q as string);
  res.json({ term });
});
`)).toEqual([]);
    });

    it('two-parameter functions that are not Express handlers: a router guard, a reducer', async () => {
      // Vue Router: a navigation guard's `to.query` is the route's parsed query, not an Express request.
      expect(await speculative(`import { createRouter, createWebHistory } from 'vue-router';
const router = createRouter({ history: createWebHistory(), routes: [] });
function isSafe(path: string) { return !path.includes('//'); }
router.beforeEach((to, from) => {
  const target = to.query.redirect as string;
  if (!isSafe(target)) return false;
  navigate(target.trim());
});
function navigate(p: string) { return p; }
`, 'src/router.ts')).toEqual([]);
      // A reducer: `(state, action)` with a `query` field in its state.
      expect(await speculative(`function allowed(p: string) { return !p.startsWith('.'); }
export function pagesReducer(state, action) {
  const page = state.query.page as string;
  if (!allowed(page)) return state;
  return { ...state, page: load(page.trim()) };
}
function load(p: string) { return p; }
`, 'src/store.ts')).toEqual([]);
    });

    it('a request-shaped function that no Express application or router registers', async () => {
      expect(await untyped(`function isSafe(name) { return !name.includes('..'); }
export function readName(req, res) {
  if (!isSafe(req.query.name)) return res.status(400).end();
  res.send(req.query.name);
}
`, 'src/helpers.js')).toEqual([]);
    });
  });
});
