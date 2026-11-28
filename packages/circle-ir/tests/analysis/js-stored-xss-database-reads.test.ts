/**
 * JS/TS stored XSS: a row read back from a database (sqlite3, better-sqlite3,
 * pg, mysql2, knex) interpolated into an HTML response is CWE-79, with the
 * read as the source and a lower confidence than request input. Only an HTML
 * response counts: markup in the string, or an HTML content type.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

const lang = (p: string) => (p.endsWith('.ts') ? 'typescript' : 'javascript') as 'typescript' | 'javascript';

/** `source->sink (source type)` of the xss flows of a file. */
async function xss(code: string, file = 'src/app.js'): Promise<string[]> {
  const ir = await analyze(code, file, lang(file));
  return ir.taint.flows.filter(f => f.sink_type === 'xss').map(f => `${f.source_line}->${f.sink_line}`).sort();
}

async function flowsOf(code: string, file = 'src/app.js') {
  const ir = await analyze(code, file, lang(file));
  return ir.taint.flows;
}

const sqlite = (body: string): string => `const express = require('express');
const sqlite3 = require('sqlite3');
const db = new sqlite3.Database('app.db');
const app = express();
app.get('/posts', async (req, res) => {
${body}
});
`;

describe('JS/TS stored XSS from database reads', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a sqlite row interpolated into markup, the read line as the source', async () => {
    const code = sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  const html = `<h1>${row.title}</h1>`;\n  res.send(html);");
    expect(await xss(code)).toEqual(['6->8']);
    const flow = (await flowsOf(code)).find(f => f.sink_type === 'xss')!;
    expect(flow.source_type).toBe('db_input');
    expect(flow.confidence).toBeLessThanOrEqual(0.6);
  });

  it('rows mapped into a list, and the sqlite3 callback form', async () => {
    expect(await xss(sqlite("  const rows = await db.all('SELECT name FROM users');\n  res.send('<ul>' + rows.map(r => `<li>${r.name}</li>`).join('') + '</ul>');")))
      .toEqual(['6->7']);
    expect(await xss(sqlite("  db.get('SELECT bio FROM users WHERE id = ?', [1], (err, row) => {\n    res.send(`<p>${row.bio}</p>`);\n  });")))
      .toEqual(['6->7']);
  });

  it('pg rows, mysql2 rows, better-sqlite3 and knex reads', async () => {
    const ts = (imports: string, body: string): string => `import express from 'express';
${imports}
const app = express();
app.get('/p', async (req, res) => {
${body}
});
`;
    expect(await xss(ts("import { Pool } from 'pg';\nconst pool = new Pool();",
      "  const { rows } = await pool.query('SELECT title FROM posts');\n  res.send(`<article>${rows[0].title}</article>`);"), 'src/a.ts')).toEqual(['6->7']);
    expect(await xss(ts("import { Pool } from 'pg';\nconst pool = new Pool();",
      "  const result = await pool.query('SELECT title FROM posts');\n  res.type('html');\n  res.send(result.rows[0].title);"), 'src/a.ts')).toEqual(['6->8']);
    expect(await xss(ts("import mysql from 'mysql2/promise';\nconst conn = await mysql.createConnection({});",
      "  const [rows] = await conn.execute('SELECT bio FROM users');\n  res.send('<p>' + rows[0].bio + '</p>');"), 'src/a.ts')).toEqual(['6->7']);
    expect(await xss(ts("import Database from 'better-sqlite3';\nconst db = new Database('app.db');",
      "  const row = db.prepare('SELECT bio FROM users WHERE id = ?').get(1);\n  res.setHeader('Content-Type', 'text/html; charset=utf-8');\n  res.end(row.bio);"), 'src/a.ts')).toEqual(['6->8']);
    expect(await xss(ts("import knexFactory from 'knex';\nconst knex = knexFactory({ client: 'pg' });",
      "  const user = await knex('users').where({ id: 1 }).first();\n  res.send(`<div>${user.bio}</div>`);"), 'src/a.ts')).toEqual(['6->7']);
  });

  it('a row read in one handler does not reach a sibling handler\'s response', async () => {
    const code = `const express = require('express');
const sqlite3 = require('sqlite3');
const db = new sqlite3.Database('app.db');
const app = express();
app.get('/a', async (req, res) => {
  const rows = await db.all('SELECT name FROM t');
  res.send(\`<ul>\${rows.map(r => r.name).join('')}</ul>\`);
});
app.get('/b', async (req, res) => {
  const rows = await db.all('SELECT name FROM t');
  res.send('<p>' + rows[0].name + '</p>');
});
`;
    expect(await xss(code)).toEqual(['10->11', '6->7']);
  });

  it('a row handed to a view helper in another file', async () => {
    const r = await analyzeProject([
      { filePath: 'src/routes.js', language: 'javascript', code: "const express = require('express');\nconst db = require('./db');\nconst views = require('./views');\nconst router = express.Router();\nrouter.get('/u', async (req, res) => {\n  const row = await db.get('SELECT name FROM users WHERE id = 1');\n  views.renderUser(res, row);\n});\nmodule.exports = router;\n" },
      { filePath: 'src/views.js', language: 'javascript', code: 'exports.renderUser = (res, user) => {\n  res.send(`<h1>${user.name}</h1>`);\n};\n' },
      { filePath: 'src/db.js', language: 'javascript', code: "const sqlite3 = require('sqlite3');\nmodule.exports = new sqlite3.Database('app.db');\n" },
    ]);
    expect((r.taint_paths ?? []).map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}:${p.sink.type}`))
      .toEqual(['src/routes.js:6->src/views.js:2:xss']);
  });

  it('a db() accessor imported from a module, on a Router instance after an auth check', async () => {
    const lib = `import sqlite3 from 'sqlite3';
import { open, Database } from 'sqlite';
let handle: Database | undefined;
export async function initDb(file: string): Promise<void> {
  handle = await open({ filename: file, driver: sqlite3.Database });
}
export function db(): Database {
  if (!handle) throw new Error('database not opened');
  return handle;
}
`;
    const route = `import express from 'express';
import { db } from '../lib/db.js';

export const profileRouter = express.Router();

profileRouter.get('/profile', async (req, res) => {
  if (!res.locals.user) return res.status(401).send('Unauthorized');
  const userId = res.locals.user.id;
  const row = await db().get('SELECT * FROM users WHERE id = ?', userId);
  const html = \`
    <section class="profile">
      <h2>Hello \${row.full_name}</h2>
      <p>\${row.address}</p>
    </section>\`;
  res.status(200).send(html);
});

profileRouter.get('/orders', async (req, res) => {
  const rows = await db().all('SELECT item FROM orders WHERE user_id = ?', res.locals.user.id);
  res.send('<ul>' + rows.map((r: { item: string }) => \`<li>\${r.item}</li>\`).join('') + '</ul>');
});
`;
    const r = await analyzeProject([
      { filePath: 'src/lib/db.ts', language: 'typescript', code: lib },
      { filePath: 'src/routes/profile.ts', language: 'typescript', code: route },
    ]);
    const flows = r.files.find(f => f.file === 'src/routes/profile.ts')!.analysis.taint.flows
      .filter(f => f.sink_type === 'xss').map(f => `${f.source_line}->${f.sink_line}:${f.source_type}`).sort();
    expect(flows).toEqual(['19->20:db_input', '9->15:db_input']);
  });

  describe('an imported database accessor, a braced auth check and a markup template over several lines', () => {
    const lib = (form: 'arrow' | 'function'): string => `import sqlite3 from "sqlite3";
import { open, type Database } from "sqlite";
let handle: Database;
export async function initDb() {
  handle = await open({ filename: "app.db", driver: sqlite3.Database });
}
${form === 'arrow' ? 'export const conn = () => handle;' : 'export function conn() {\n  return handle;\n}'}
`;
    /** The route: `fields` are the template's two interpolations, `send` the response line. */
    const route = (opts: { sql?: string; fields?: [string, string]; send?: string; imports?: string } = {}): string => {
      const [a, b] = opts.fields ?? ['row.display_name', 'row.bio'];
      return `import express from "express";
import { conn } from "../lib/store.js";
${opts.imports ?? ''}
export const statementRouter = express.Router();
statementRouter.get('/statement', async (req, res) => {
  if (!res.locals.account) {
    return res.status(401).send('Unauthorized');
  }
  const member_id = req.query.member_id;
  const row = await conn().get(\`${opts.sql ?? 'SELECT * FROM members WHERE member_id = ?'}\`, member_id);
  const page = \`
    <html>
      <body>
        <div class="member">
          <h2>Hello \${${a}}</h2>
          <p>\${${b}}</p>
        </div>
      </body>
    </html>\`;

  ${opts.send ?? 'return res.status(200).send(page);'}
});
`;
    };
    // Lines in `route()`: 10 the conn().get read, 21 the response.
    const xssOf = async (code: string, form: 'arrow' | 'function' = 'arrow') => {
      const r = await analyzeProject([
        { filePath: 'src/lib/store.ts', language: 'typescript', code: lib(form) },
        { filePath: 'src/routes/statement.ts', language: 'typescript', code },
      ]);
      return r.files.find(f => f.file === 'src/routes/statement.ts')!.analysis.taint.flows
        .filter(f => f.sink_type === 'xss').map(f => `${f.source_line}->${f.sink_line}:${f.source_type}`).sort();
    };

    it('stored XSS from the conn().get line to the send line, for an arrow or a function accessor', async () => {
      expect(await xssOf(route())).toEqual(['10->21:db_input']);
      expect(await xssOf(route(), 'function')).toEqual(['10->21:db_input']);
    });

    it('one raw field next to an escaped one is still reported', async () => {
      expect(await xssOf(route({ imports: 'import escapeHtml from "escape-html";', fields: ['escapeHtml(row.display_name)', 'row.bio'] })))
        .toEqual(['10->21:db_input']);
    });

    it('a request value in a template over several lines is reflected XSS', async () => {
      expect(await xssOf(route({ fields: ['member_id', '"-"'] }))).toEqual(['9->21:http_param']);
    });

    it('no flow: res.json(row), escaped fields, numeric fields, an aggregate-only query', async () => {
      expect(await xssOf(route({ send: 'return res.status(200).json(row);' }))).toEqual([]);
      expect(await xssOf(route({ imports: 'import escapeHtml from "escape-html";', fields: ['escapeHtml(row.display_name)', 'escapeHtml(row.bio)'] }))).toEqual([]);
      expect(await xssOf(route({ fields: ['Number(row.visits)', 'parseInt(row.age, 10)'] }))).toEqual([]);
      // The request value is only a bound parameter of the query: the count is not it.
      expect(await xssOf(route({ sql: 'SELECT COUNT(*) AS n FROM members WHERE member_id = ?', fields: ['row.n', '"-"'] }))).toEqual([]);
    });

    it('a request value concatenated into the SQL text still taints the rows', async () => {
      const code = route({ sql: "SELECT COUNT(*) AS n FROM members WHERE member_id = '${member_id}'", fields: ['row.n', '"-"'] });
      expect(await xssOf(code)).toEqual(['9->21:http_param']);
    });
  });

  describe('negatives', () => {
    it('a JSON response, or text sent without markup or an HTML type', async () => {
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.json(rows);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send(row.title);"))).toEqual([]);
    });

    it('the field escaped with escape-html, he or lodash', async () => {
      const ts = (imp: string, call: string): string => `import express from 'express';
import { Pool } from 'pg';
${imp}
const pool = new Pool();
const app = express();
app.get('/p', async (req, res) => {
  const { rows } = await pool.query('SELECT title FROM posts');
  res.send(\`<h1>\${${call}(rows[0].title)}</h1>\`);
});
`;
      expect(await xss(ts("import escapeHtml from 'escape-html';", 'escapeHtml'), 'src/a.ts')).toEqual([]);
      expect(await xss(ts("import he from 'he';", 'he.encode'), 'src/a.ts')).toEqual([]);
      expect(await xss(ts("import _ from 'lodash';", '_.escape'), 'src/a.ts')).toEqual([]);
    });

    it('a numeric column: an aggregate-only query, or a field converted to a number', async () => {
      expect(await xss(sqlite("  const row = await db.get('SELECT COUNT(*) AS n FROM posts');\n  res.send(`<p>${row.n} posts</p>`);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT views FROM posts WHERE id = 1');\n  res.send(`<p>${Number(row.views)} views</p>`);"))).toEqual([]);
    });

    it('a cache or map get that is not a query', async () => {
      expect(await xss(sqlite("  const row = cache.get('home');\n  res.send(`<h1>${row.title}</h1>`);"))).toEqual([]);
    });

    it('a database read is not followed into SQL, command or path sinks', async () => {
      const flows = await flowsOf(`const express = require('express');
const sqlite3 = require('sqlite3');
const fs = require('fs');
const { exec } = require('child_process');
const db = new sqlite3.Database('app.db');
const app = express();
app.post('/copy', async (req, res) => {
  const row = await db.get('SELECT name, dir FROM jobs WHERE id = 1');
  db.exec("INSERT INTO log (t) VALUES ('" + row.name + "')");
  exec('ls ' + row.dir);
  fs.readFileSync(row.dir);
  res.json({ ok: true });
});
`);
      expect(flows.filter(f => f.source_type === 'db_input')).toEqual([]);
    });
  });
});
