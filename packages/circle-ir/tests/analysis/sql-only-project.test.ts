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
    for (const code of [`import { PrismaClient } from '@prisma/client';\nexport const db = new PrismaClient();`, `import { DataSource } from 'typeorm';\nexport const db = new DataSource({});`, `import mysql from 'mysql';\nexport const db = mysql.createPool({});`]) {
      expect(await nosql(pool, file('src/db.ts', code))).toBeGreaterThan(0);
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
