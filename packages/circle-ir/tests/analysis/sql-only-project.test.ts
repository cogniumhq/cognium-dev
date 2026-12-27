import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const route = {
  code: `import links from './queries';
export async function remove(req, res) {
  await links.updateOne(req.body, { visits: 1 });
  res.send('ok');
}`,
  filePath: 'src/routes.ts', language: 'typescript' as const,
};
const file = (filePath: string, code: string) => ({ code, filePath, language: 'typescript' as const });
const nosql = async (...files: Array<{ code: string; filePath: string; language: 'typescript' }>) =>
  (await analyzeProject([route, ...files])).files
    .flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'nosql_injection').length;

describe('a project whose only database is asked in SQL', () => {
  it('has no document query to inject into', async () => {
    expect(await nosql(file('src/knex.ts', `import knex from 'knex';\nexport default knex({ client: 'pg' });`))).toBe(0);
  });

  it('knows the name of a driver given to knex', async () => {
    expect(await nosql(file('src/knex.ts', `import knex from 'knex';\nexport default knex({ client: process.env.CLIENT || 'mysql2' });`))).toBe(0);
  });

  it('does not read the text of saved pages as a hint', async () => {
    const page = { code: '<html><body onload="openSearch()">firebase</body></html>', filePath: 'a.html', language: 'html' as const };
    const knex = file('src/knex.ts', `import knex from 'knex';\nexport default knex({ client: 'pg' });`);
    const { files } = await analyzeProject([route, knex, page]);
    expect(files.flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'nosql_injection')).toEqual([]);
  });

  it('keeps the sink when a document store is named anywhere', async () => {
    const knex = file('src/knex.ts', `import knex from 'knex';\nexport default knex({ client: 'pg' });`);
    expect(await nosql(knex, file('src/db.ts', `import { MongoClient } from 'mongodb';\nexport const c = new MongoClient(url);`))).toBeGreaterThan(0);
    expect(await nosql(knex, file('src/db.ts', `import monk from 'monk';\nexport const c = monk(url);`))).toBeGreaterThan(0);
  });

  it('keeps the sink when a store of another package is asked for a collection', async () => {
    const knex = file('src/knex.ts', `import knex from 'knex';\nexport default knex({ client: 'pg' });`);
    expect(await nosql(knex, file('src/db.ts', `import { db } from '@acme/store';\nexport const users = db.collection('users');`))).toBeGreaterThan(0);
    expect(await nosql(knex, file('src/db.ts', `import { getModelForClass } from '@typegoose/typegoose';\nexport const m = getModelForClass(User);`))).toBeGreaterThan(0);
  });

  it('keeps the sink for a library that reads an object as a condition', async () => {
    expect(await nosql(file('src/db.ts', `import mysql from 'mysql2/promise';\nexport const db = mysql.createPool({});`))).toBeGreaterThan(0);
    expect(await nosql(file('src/db.ts', `import { Sequelize } from 'sequelize';\nimport pg from 'pg';\nexport const db = new Sequelize(url, { dialectModule: pg });`))).toBeGreaterThan(0);
    const pool = file('src/pool.ts', `import pg from 'pg';\nexport const pool = new pg.Pool();`);
    for (const code of [`import { PrismaClient } from '@prisma/client';\nexport const db = new PrismaClient();`, `import { DataSource } from 'typeorm';\nexport const db = new DataSource({});`, `import mysql from 'mysql';\nexport const db = mysql.createPool({});`,
      `export const db = (await import('mysql2/promise')).createPool({});`, `import mysql from 'serverless-mysql';\nexport const db = mysql({});`,
      `import { factories } from '@strapi/strapi';\nexport default factories.createCoreService('api::a.a');`, `import payload from 'payload';\nexport const db = payload;`,
      `import { createDirectus } from '@directus/sdk';\nexport const db = createDirectus(url);`, `import { config } from '@keystone-6/core';\nexport default config({});`]) {
      expect(await nosql(pool, file('src/db.ts', code))).toBeGreaterThan(0);
    }
  });

  it('takes the word payload for a store only in an import', async () => {
    expect(await nosql(file('src/pool.ts', `import pg from 'pg';\nexport const pool = new pg.Pool();\nexport const key = 'payload';`))).toBe(0);
    expect(await nosql(file('src/db.ts', `import { drizzle } from 'drizzle-orm/mysql2';\nexport const db = drizzle(url);`))).toBe(0);
  });

  it('reads the imports of a file that looks like build output', async () => {
    const pool = file('src/pool.ts', `import pg from 'pg';\nexport const pool = new pg.Pool();`);
    const store = `const mongoose = require('mongoose');\nmodule.exports = mongoose.model('a', new mongoose.Schema({}));`;
    expect(await nosql(pool, file('src/store.ts', `const CERT = '${'QUJD'.repeat(3000)}';\n${store}`))).toBeGreaterThan(0);
    expect(await nosql(pool, file('src/geo-min.js', store))).toBeGreaterThan(0);
    // A bundled library that only contains the word is no sign of the store.
    expect(await nosql(pool, file('src/lib.min.js', `var langs=["mongodb","sql"];`))).toBe(0);
  });

  it('takes an import that is only written in a text for no use of the library', async () => {
    const view = { code: 'from flask import request\nfrom app.store import store\ndef rm():\n    store.delete_many(request.get_json())\n    return "ok"\n', filePath: 'app/views.py', language: 'python' as const };
    const sql = (code: string) => ({ code, filePath: 'app/sql.py', language: 'python' as const });
    const count = async (code: string) => (await analyzeProject([view, sql(code)])).files.flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'nosql_injection').length;
    expect(await count('"""\nimport sqlalchemy\n"""\nx = 1\n')).toBeGreaterThan(0);
    expect(await count('import sqlalchemy\nx = 1\n')).toBe(0);
    expect(await nosql(file('src/new.ts', "export const code = `\nimport pg from 'pg';\n`;"))).toBeGreaterThan(0);
  });

  it('takes no import in a quoted text for the use of an SQL library (#1945)', async () => {
    for (const code of [`"Connect with: import pg from 'pg'"`, `'const db = require("knex")'`, `["import a from 'a'", "import pg from 'pg'"]`, `'It\\'s import pg from "pg"'`]) {
      expect(await nosql(file('src/readme.ts', `export const help = ${code};`))).toBeGreaterThan(0);
    }
    for (const code of [`import pg from "pg";`, `import {\n  Pool\n} from\n  'pg';`, `import a from 'a'; import 'pg';`, `const pg = require( 'pg' );`, `export * from 'pg';`]) {
      expect(await nosql(file('src/pool.ts', `const s = "it's";\n${code}`))).toBe(0);
    }
  });

  it('reads every name of an import in a Python file that looks like build output (#1943)', async () => {
    const view = { code: 'from flask import request\nfrom app.store import store\ndef rm():\n    store.delete_many(request.get_json())\n    return "ok"\n', filePath: 'app/views.py', language: 'python' as const };
    const sql = { code: 'import sqlalchemy\n', filePath: 'app/sql.py', language: 'python' as const };
    const count = async (code: string) => (await analyzeProject([view, sql, { code: `CERT = "${'A'.repeat(6000)}"\n${code}\n`, filePath: 'app/store.py', language: 'python' }])).files
      .flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'nosql_injection').length;
    for (const code of ['import os, pymongo', 'import os, pymongo as m', 'import os; import pymongo', 'try: import pymongo\nexcept ImportError: pass', 'import os, \\\n  pymongo',
      'from pymongo import MongoClient', 'from app.ext import db, mongo', 'from app.ext import (\n  db,\n  mongo,\n)', 'import os, pymysql']) {
      expect(await count(code), code).toBeGreaterThan(0);
    }
    for (const code of ['import os, sys', 'from app.ext import db', 'LANGS = ["mongodb"]', 'import os\nNAME = "mongo"']) {
      expect(await count(code), code).toBe(0);
    }
  });

  it('takes no comment and no test for the use of an SQL library', async () => {
    expect(await nosql(file('src/db.ts', `// import pg from 'pg';\nexport const a = 1;`))).toBeGreaterThan(0);
    expect(await nosql(file('src/db.ts', `/* the rows come from 'pg' */\nexport const a = 1;`))).toBeGreaterThan(0);
    expect(await nosql(file('test/db.test.ts', `import sqlite3 from 'sqlite3';\nexport const a = 1;`))).toBeGreaterThan(0);
  });

  it('keeps the sink when only a script in another language asks an SQL database', async () => {
    const script = { code: 'import sqlite3\ncon = sqlite3.connect("a.db")\n', filePath: 'scripts/migrate.py', language: 'python' as const };
    const { files } = await analyzeProject([route, script]);
    expect(files.flatMap(f => f.analysis.taint.sinks).filter(s => s.type === 'nosql_injection').length).toBeGreaterThan(0);
  });

  it('keeps the sink when no SQL library is seen', async () => {
    expect(await nosql(file('src/queries.ts', `export default { updateOne: async (a, b) => driver.run(a, b) };`))).toBeGreaterThan(0);
  });
});
