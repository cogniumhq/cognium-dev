/**
 * cognium-dev#1782: `const { body } = req` (and `query`, `params`, `headers`,
 * `cookies`, renames, nested patterns, defaults and several names in one
 * pattern) gave no source in JS/TS, so every sink the bag reached was missed.
 * `const body = req.body` and `const { name } = req.body` reported.
 *
 * The destructuring declaration finder now reads each top-level key of a
 * pattern on the request object itself (`req`, `request`, `ctx`) as
 * `<object>.<key>` and matches it to the same request patterns, so a
 * destructured bag is the same source as the member read.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const HEAD = `const express = require('express');
const { exec } = require('child_process');
const mysql = require('mysql');
const escapeHtml = require('escape-html');
const db = mysql.createConnection({});
const app = express();
`;

const express = (body: string, params = 'req, res'): string =>
  `${HEAD}app.post('/r', (${params}) => {\n${body}\n});\n`;

const flowsOf = async (code: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(code, lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).map((f) => `${f.sink_type}:${f.source_type}`).sort();
};

const sourcesOf = async (code: string) => {
  const ir = await analyze(code, 'r.js', 'javascript');
  return ir.taint.sources;
};

beforeAll(async () => {
  await initAnalyzer();
});

/** [label, destructured body, the same handler with a member read, sink type]. */
const REPORTS: Array<[string, string, string, string]> = [
  ['body', '  const { body } = req;\n  res.send(body.name);', '  const body = req.body;\n  res.send(body.name);', 'xss'],
  ['query into SQL', "  const { query } = req;\n  db.query('SELECT * FROM t WHERE id = ' + query.id);", "  const query = req.query;\n  db.query('SELECT * FROM t WHERE id = ' + query.id);", 'sql_injection'],
  ['query into a command', "  const { query } = req;\n  exec('ls ' + query.dir);", "  const query = req.query;\n  exec('ls ' + query.dir);", 'command_injection'],
  ['params', "  const { params } = req;\n  exec('cat ' + params.f);", "  const params = req.params;\n  exec('cat ' + params.f);", 'command_injection'],
  ['headers', '  const { headers } = req;\n  res.send(headers.referer);', '  const headers = req.headers;\n  res.send(headers.referer);', 'xss'],
  ['cookies', '  const { cookies } = req;\n  res.send(cookies.sid);', '  const cookies = req.cookies;\n  res.send(cookies.sid);', 'xss'],
  ['two bags, the first used', '  const { body, params } = req;\n  res.send(body.name);', '  const body = req.body;\n  res.send(body.name);', 'xss'],
  ['a rename', '  const { body: b } = req;\n  res.send(b.name);', '  const b = req.body;\n  res.send(b.name);', 'xss'],
  ['a quoted key', "  const { 'body': b } = req;\n  res.send(b.name);", '  const b = req.body;\n  res.send(b.name);', 'xss'],
  ['a nested pattern', '  const { body: { name } } = req;\n  res.send(name);', '  const { name } = req.body;\n  res.send(name);', 'xss'],
  ['a nested rename', '  const { query: { id: qid } } = req;\n  res.send(qid);', '  const qid = req.query.id;\n  res.send(qid);', 'xss'],
  ['a default', '  const { body = {} } = req;\n  res.send(body.name);', '  const body = req.body;\n  res.send(body.name);', 'xss'],
  ['a destructured bag destructured again', '  const { body } = req;\n  const { name } = body;\n  res.send(name);', '  const body = req.body;\n  const { name } = body;\n  res.send(name);', 'xss'],
  ['a multi-line pattern', '  const {\n    app: a,\n    body,\n  } = req;\n  res.send(body.name);', '  const body = req.body;\n  res.send(body.name);', 'xss'],
  ['a let declaration', '  let { body } = req;\n  res.send(body.name);', '  let body = req.body;\n  res.send(body.name);', 'xss'],
];

describe('#1782: a request bag destructured from the request object is a source', () => {
  for (const [label, destructured, member, sink] of REPORTS) {
    it(`reports ${label} like the member read`, async () => {
      const got = await flowsOf(express(destructured));
      const want = await flowsOf(express(member));
      expect(want.some((f) => f.startsWith(`${sink}:`))).toBe(true);
      expect(got).toEqual(want);
    });
  }

  it('reports a bag destructured beside a plain member read', async () => {
    const got = await flowsOf(express('  const q = req.query.q;\n  const { body } = req;\n  res.send(body.name);'));
    expect(got).toContain('xss:http_body');
  });

  it('reports a member read destructured again (`const body = req.body; const { name } = body`)', async () => {
    expect(await flowsOf(express('  const body = req.body;\n  const { name } = body;\n  res.send(name);'))).toContain('xss:http_body');
    expect(await flowsOf(express("  const data = req.query;\n  const { q } = data;\n  res.send('<p>' + q + '</p>');"))).toContain('xss:http_param');
  });

  it('reports the second of two bags in one pattern', async () => {
    // Both names get a source on the same line; the flow is credited to the
    // first source of that line, as for two member reads on one line.
    const got = await flowsOf(express("  const { body, params } = req;\n  exec('cat ' + params.f);"));
    expect(got.some((f) => f.startsWith('command_injection:'))).toBe(true);
  });

  it('gives the bag the source type and confidence of the member read', async () => {
    const got = (await sourcesOf(express('  const { body, query: q } = req;\n  res.send(body.a + q.b);')))
      .filter((s) => s.variable === 'body' || s.variable === 'q');
    const want = (await sourcesOf(express('  const body = req.body;\n  const q = req.query;\n  res.send(body.a + q.b);')))
      .filter((s) => s.variable === 'body' || s.variable === 'q');
    const shape = (xs: typeof got) => xs.map((s) => [s.variable, s.type, s.confidence, s.severity]).sort();
    expect(shape(got)).toEqual(shape(want));
    expect(shape(got)).toEqual([['body', 'http_body', 1, 'high'], ['q', 'http_param', 1, 'high']]);
  });

  it('reports `request` (Fastify) destructuring', async () => {
    const code = `const fastify = require('fastify')();
const { exec } = require('child_process');
fastify.get('/r', async (request, reply) => {
  const { query } = request;
  exec('ls ' + query.dir);
});
`;
    expect(await flowsOf(code)).toContain('command_injection:http_param');
  });

  it('reports `ctx` (Koa) destructuring', async () => {
    const code = `const Router = require('koa-router');
const { exec } = require('child_process');
const router = new Router();
router.get('/r', async (ctx) => {
  const { query } = ctx;
  exec('ls ' + query.dir);
});
`;
    expect(await flowsOf(code)).toContain('command_injection:http_param');
  });

  it('reports a TypeScript handler with typed parameters', async () => {
    const code = `import express, { Request, Response } from 'express';
import { exec } from 'child_process';
const app = express();
app.post('/r', (req: Request, res: Response) => {
  const { body } = req;
  exec('ls ' + body.dir);
});
`;
    expect(await flowsOf(code, 'typescript')).toContain('command_injection:http_body');
  });

  it('reports destructuring in the handler parameter (already reported before #1782)', async () => {
    expect(await flowsOf(express('  res.send(body.name);', '{ body }, res'))).toContain('xss:http_body');
    expect(await flowsOf(express("  exec('ls ' + qs.dir);", '{ query: qs }, res'))).toContain('command_injection:http_param');
  });
});

describe('#1782: what must stay clean', () => {
  const clean: Array<[string, string]> = [
    ['request keys that are not input', '  const { app, log } = req;\n  res.send(app.locals.title + log);'],
    ['a rest entry', '  const { ...rest } = req;\n  res.send(rest.app);'],
    ['a config object', '  const { body } = config;\n  res.send(body.name);'],
    ['the document', '  const { body } = document;\n  res.send(body.innerHTML);'],
    ['an SQL builder', "  const { query } = pool;\n  query('SELECT 1');\n  res.send('ok');"],
    ['Koa response body', '  const { body } = ctx;\n  res.send(body);'],
    ['a local object destructured', "  const opts = { body: 'x' };\n  const { body } = opts;\n  res.send(body);"],
    ['an escaped value', '  const { query } = req;\n  res.send(escapeHtml(query.q));'],
    ['a parsed number', "  const { body } = req;\n  const id = parseInt(body.id, 10);\n  db.query('SELECT * FROM t WHERE id = ' + id);"],
    ['a parameterized query', "  const { query } = req;\n  db.query('SELECT * FROM t WHERE id = ?', [query.id]);"],
  ];
  for (const [label, body] of clean) {
    it(`does not report ${label}`, async () => {
      expect(await flowsOf(express(body))).toEqual([]);
    });
  }

  it('does not report the body of a fetch response', async () => {
    const code = `${HEAD}app.get('/r', async (req, res) => {
  const response = await fetch('https://api.example.com/items');
  const { body } = response;
  res.send(body);
});
`;
    expect(await flowsOf(code)).toEqual([]);
  });

  it('does not report a value checked against an allowlist', async () => {
    const guarded = (decl: string) =>
      express(`${decl}\n  if (!/^[a-z]+$/.test(dir)) return res.sendStatus(400);\n  exec('ls ' + dir);`);
    expect(await flowsOf(guarded('  const { query } = req;\n  const dir = query.dir;'))).toEqual([]);
    expect(await flowsOf(guarded('  const { query: { dir } } = req;'))).toEqual([]);
  });

  it('a value whose check the member read does not honour is judged the same way', async () => {
    const checked = (decl: string) =>
      express(`${decl}\n  if (!/^\\d+$/.test(query.id)) return res.sendStatus(400);\n  db.query('SELECT * FROM t WHERE id = ' + query.id);`);
    expect(await flowsOf(checked('  const { query } = req;'))).toEqual(await flowsOf(checked('  const query = req.query;')));
  });
});
