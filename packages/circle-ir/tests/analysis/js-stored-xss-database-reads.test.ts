/**
 * JS/TS stored XSS: a row read back from a database (sqlite3, better-sqlite3,
 * pg, mysql2, knex) interpolated into an HTML response is CWE-79, with the
 * read as the source and a lower confidence than request input. Only an HTML
 * response counts: markup in the string, an HTML content type, or Express
 * `res.send(string)` with no other content type. Taint is followed per field:
 * a count, a condition, a number, a date or a numeric id carries no text.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { parse } from '../../src/core/parser.js';
import { findJsDatabaseReadSources, gateJsStoredContentFlows, jsStoredContentIndex } from '../../src/analysis/js-stored-content.js';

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
    it('a JSON response: res.json, or res.send of a row, rows or an object', async () => {
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.json(rows);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send(row);"))).toEqual([]);
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.send(rows.map(r => r.title));"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send({ title: row.title });"))).toEqual([]);
    });

    it('a string sent with a non-HTML content type', async () => {
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.type('text/plain');\n  res.send(row.title);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.set('Content-Type', 'text/plain; charset=utf-8');\n  res.send('<p>' + row.title + '</p>');"))).toEqual([]);
    });

    it('a count, a condition, a date or a number made of the row', async () => {
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.send(`<p>${rows.length} posts</p>`);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send(row ? '<p>found</p>' : '<p>missing</p>');"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  if (!row) return res.status(404).send('<p>missing</p>');\n  res.send('<p>ok</p>');"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT created_at FROM posts WHERE id = 1');\n  res.send(`<time>${new Date(row.created_at).toISOString()}</time>`);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT views FROM posts WHERE id = 1');\n  res.send(`<p>${row.views.toFixed(0)} views, ${row.views * 2} half-views</p>`);"))).toEqual([]);
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.send(`<p>${rows.filter(r => r.title).length} titled</p>`);"))).toEqual([]);
    });

    it('a numeric id column the schema declares, or a computed number in the SELECT list', async () => {
      const schema = "  await db.exec('CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT)');\n";
      expect(await xss(sqlite(schema + "  const rows = await db.all('SELECT id, author_id FROM posts');\n  res.send(rows.map(r => `<a href=\"/posts/${r.id}?by=${r.author_id}\">post</a>`).join(''));"))).toEqual([]);
      expect(await xss(sqlite(schema + "  const { id } = await db.get('SELECT * FROM posts WHERE id = 1');\n  res.send(`<a href=\"/posts/${id}\">post</a>`);"))).toEqual([]);
      expect(await xss(sqlite("  const row = await db.get('SELECT title, LENGTH(title) AS n FROM posts WHERE id = 1');\n  res.send(`<p>${row.n} characters</p>`);"))).toEqual([]);
    });
  });

  describe('per field', () => {
    it('Express res.send of a string is HTML by default', async () => {
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send(row.title);"))).toEqual(['6->7']);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.status(200).send(String(row.title));"))).toEqual(['6->7']);
    });

    it('a text field next to clean ones is reported', async () => {
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  res.send(`<h1>${rows.length} posts</h1>` + rows.map(r => `<li>${r.title}</li>`).join(''));"))).toEqual(['6->7']);
      expect(await xss(sqlite("  const row = await db.get('SELECT title FROM posts WHERE id = 1');\n  res.send(row ? `<p>${row.title}</p>` : '<p>missing</p>');"))).toEqual(['6->7']);
      const schema = "  await db.exec('CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, title TEXT)');\n";
      expect(await xss(sqlite(schema + "  const rows = await db.all('SELECT id, title FROM posts');\n  res.send(rows.map(r => `<a href=\"/posts/${r.id}\">${r.title}</a>`).join(''));"))).toEqual(['7->8']);
      // No schema in view: an id column may hold text.
      expect(await xss(sqlite("  const rows = await db.all('SELECT id FROM posts');\n  res.send(rows.map(r => `<a href=\"/posts/${r.id}\">post</a>`).join(''));"))).toEqual(['6->7']);
      // A text column of a table the schema declares.
      expect(await xss(sqlite(schema + "  const { title } = await db.get('SELECT * FROM posts WHERE id = 1');\n  res.send(`<h1>${title}</h1>`);"))).toEqual(['7->8']);
    });

    it('through a reduce: the accumulator holds what the callback returns', async () => {
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  const html = rows.reduce((acc, r) => acc + `<li>${r.title}</li>`, '');\n  res.send(html);"))).toEqual(['6->8']);
      expect(await xss(sqlite("  const rows = await db.all('SELECT title FROM posts');\n  const n = rows.reduce((acc, r) => acc + r.title.length, 0);\n  res.send(`<p>${n} characters</p>`);"))).toEqual([]);
    });

    it('drizzle table columns give the numeric ids', async () => {
      const code = `import express from 'express';
import Database from 'better-sqlite3';
import { sqliteTable, integer, text } from 'drizzle-orm/sqlite-core';
export const posts = sqliteTable('posts', { id: integer('id').primaryKey(), authorId: integer('author_id'), title: text('title') });
const db = new Database('app.db');
const app = express();
app.get('/p', (req, res) => {
  const rows = db.prepare('SELECT id, author_id FROM posts').all();
  res.send(rows.map(r => \`<a href="/u/\${r.author_id}/p/\${r.id}">post</a>\`).join(''));
});
`;
      expect(await xss(code, 'src/a.ts')).toEqual([]);
      expect(await xss(code.replace('SELECT id, author_id', 'SELECT id, author_id, title').replace('>post<', '>${r.title}<'), 'src/a.ts')).toEqual(['8->9']);
    });

    it('a Fastify reply.send of a string is plain text', async () => {
      const code = `import Fastify from 'fastify';
import Database from 'better-sqlite3';
const db = new Database('app.db');
const app = Fastify();
app.get('/p', async (request, reply) => {
  const row = db.prepare('SELECT title FROM posts WHERE id = 1').get();
  return reply.send(row.title);
});
`;
      expect(await xss(code, 'src/a.ts')).toEqual([]);
    });
  });

  describe('bindings from the syntax tree', () => {
    it('an object literal before the read, in code without semicolons', async () => {
      const code = `const express = require('express')
const sqlite3 = require('sqlite3')
const db = new sqlite3.Database('app.db')
const app = express()
app.get('/posts', async (req, res) => {
  const opts = {
    heading: 'Posts'
  }
  const rows = await db.all('SELECT title FROM posts')
  res.send('<ul>' + rows.map(r => \`<li>\${r.title}</li>\`).join('') + '</ul>')
})
`;
      expect(await xss(code)).toEqual(['9->10']);
      const flow = (await flowsOf(code)).find(f => f.sink_type === 'xss')!;
      expect(flow.source_type).toBe('db_input');
    });

    it('a JSX <select> is not SQL text', async () => {
      const code = `import express from 'express';
const app = express();
export function Picker() {
  return <select name="kind"><option>a</option></select>;
}
app.get('/p', (req, res) => {
  const row = cache.get('k');
  res.send(\`<p>\${row.title}</p>\`);
});
`;
      const ir = await analyze(code, 'src/a.tsx', 'typescript');
      expect(ir.taint.sources.filter(s => s.type === 'db_input')).toEqual([]);
    });

    it('the database-read rules on a 5,000-line file stay within a bound', async () => {
      // 760 handlers, each a read, an object literal, a JSX-like `<select>` string and a response.
      const handler = (i: number): string => `app.get('/p${i}', async (req, res) => {
  const opts${i} = { heading: 'Posts ${i}', limit: ${i} };
  const rows = await db.all('SELECT title FROM posts WHERE id > ${i}');
  const select = '<select>' + rows.length + '</select>';
  const html = rows.map(r => \`<li>\${r.title}</li>\`).join('');
  res.send('<ul>' + html + select + '</ul>');
});`;
      const blocks: string[] = [];
      for (let i = 0; i < 760; i++) blocks.push(handler(i));
      const code = "const express = require('express');\nconst sqlite3 = require('sqlite3');\nconst db = new sqlite3.Database('app.db');\nconst app = express();\n" + blocks.join('\n') + '\n';
      expect(code.split('\n').length).toBeGreaterThan(5000);
      const tree = await parse(code, 'javascript');
      try {
        const t0 = Date.now();
        const index = jsStoredContentIndex(tree.rootNode, code);
        const sources = findJsDatabaseReadSources(index, 'javascript', []);
        // One flow from each read to the response three lines below it.
        const sinks = sources.map(s => ({ type: 'xss' as const, cwe: 'CWE-79', line: s.line + 3, location: 'res.send()', method: 'send', confidence: 1 }));
        const taint = {
          sources,
          sinks,
          flows: sources.map(s => ({
            source_line: s.line, sink_line: s.line + 3, source_type: 'db_input' as const, sink_type: 'xss' as const,
            path: [{ variable: 'rows', line: s.line, type: 'source' as const }, { variable: 'html', line: s.line + 3, type: 'sink' as const }],
            confidence: 0.9, sanitized: false,
          })),
        };
        gateJsStoredContentFlows(taint, [], code, index);
        const ms = Date.now() - t0;
        expect(sources.length).toBe(760);
        expect(taint.flows.length).toBe(760);
        expect(ms).toBeLessThan(5_000);
      } finally {
        tree.delete();
      }
    }, 60_000);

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
