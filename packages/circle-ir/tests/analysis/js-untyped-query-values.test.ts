/**
 * Express query values used as strings without a type check (CWE-1287).
 * `?x[]=a&x[]=b` makes `req.query.x` an array and `?x[k]=v` an object, so an
 * `as string` cast and a string-check helper both answer for the wrong shape.
 * Reported as a low-severity flow from the `req.query` read.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

/** `source->sink` of the CWE-1287 flows of a file. */
async function untyped(code: string, file = 'src/app.ts'): Promise<string[]> {
  const ir = await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript');
  return ir.taint.flows.filter(f => f.sink_type === 'improper_type_validation').map(f => `${f.source_line}->${f.sink_line}`).sort();
}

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

  it('a value cast `as string`, then passed on', async () => {
    expect(await untyped(app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string || '';
  const items = search(f.toLowerCase());
  res.json(items);
});`))).toEqual(['9->10']);
    expect(await untyped(app(`app.get('/search', (req: Request, res: Response) => {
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

  it('class-property handlers with an underscore request parameter, and a helper below the class', async () => {
    const code = `import { Request, Response, RequestHandler } from 'express';
import { userService } from '../services/userService';

interface QueryShape {
  name?: string;
}

export class UserController {
  public getUsers: RequestHandler = async (_req: Request, res: Response) => {
    const filterQuery: string = _req.query.filter as string || '';
    const result = await userService.findAll({ filter: filterQuery });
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
    expect(await untyped(code, 'src/controllers/UserController.ts')).toEqual(['10->11', '16->27']);
  });

  it('any name for the request parameter', async () => {
    expect(await untyped(app(`app.get('/search', async (r: Request, res: Response) => {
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
      expect(await untyped(app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string;
  if (typeof f !== 'string') return res.status(400).end();
  res.json(search(f));
});`))).toEqual([]);
      expect(await untyped(app(`app.get('/file', (req: Request, res: Response) => {
  const name = req.query.name;
  if (Array.isArray(name)) return res.status(400).end();
  if (!isSafe(name as string)) return res.status(400).send('bad');
  res.send(search(name as string));
});`))).toEqual([]);
    });

    it('String() conversion and a schema parse', async () => {
      expect(await untyped(app(`app.get('/file', (req: Request, res: Response) => {
  const name = String(req.query.name || '');
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await untyped(`import express from 'express';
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
      expect(await untyped(app(`app.get('/file/:name', (_req: Request, res: Response) => {
  const name = _req.params.name as string;
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await untyped(app(`app.get('/search', (_req: Request, res: Response) => {
  const f = _req.query.filter as string;
  if (typeof _req.query.filter !== 'string') return res.status(400).end();
  res.json(search(f));
});`))).toEqual([]);
    });

    it('route parameters, a cast that is never used, a helper without string checks', async () => {
      expect(await untyped(app(`app.get('/file/:name', (req: Request, res: Response) => {
  const name = req.params.name as string;
  if (!isSafe(name)) return res.status(400).send('bad');
  res.send(search(name));
});`))).toEqual([]);
      expect(await untyped(app(`app.get('/search', (req: Request, res: Response) => {
  const f = req.query.filter as string;
  res.json({ ok: true });
});`))).toEqual([]);
      // Converted before use: a number, a string, or interpolated into one.
      expect(await untyped(app(`app.get('/list', (req: Request, res: Response) => {
  const page = req.query.page as string;
  const n = parseInt(page, 10);
  res.json(search(String(page)));
  res.send(\`page \${page}\`);
});`))).toEqual([]);
      expect(await untyped(`import express from 'express';
const app = express();
function present(v: unknown) { return v !== undefined && v !== ''; }
app.get('/search', (req, res) => {
  const q = req.query.q;
  if (!present(q)) return res.status(400).end();
  res.json({ q });
});
`)).toEqual([]);
    });
  });
});
