/**
 * Is the only database of a project one that is asked in SQL?
 *
 * `find`, `updateOne` and `delete_many` are sinks for a query object of a
 * document database (`{ $ne: null }`). By name alone they also match the
 * repository helpers of a project on Knex or SQLAlchemy, where a value is
 * bound and no such operator exists. The driver is mostly imported in another
 * file than the call, so this is decided for the project.
 */
import type { CircleIR } from '../types/index.js';
import { isMinified, maskComments } from './passes/_source-text.js';
import { isTestPath } from './path-classification.js';
import { pythonCodeOnly } from './python-imported-name.js';

/**
 * Imports of a library for SQL databases: JavaScript and TypeScript, Python.
 * Not `mysql`, which writes an object for `?` as SQL, nor Sequelize, TypeORM,
 * MikroORM and Prisma, which read operators in an object: a query object from
 * a request is a risk there, so they count as a hint below.
 */
const SQL_LIBRARY_RE =
  /\b(?:from|require\s*\(|import)\s*['"](?:knex|objection|drizzle-orm(?:\/[\w-]+)?|kysely|slonik|pg|pg-promise|postgres|sqlite3|better-sqlite3|mssql)['"]|^[ \t]*(?:from|import)[ \t]+(?:sqlalchemy|sqlmodel|flask_sqlalchemy|django\.db|peewee|psycopg2?|asyncpg|aiosqlite|sqlite3|pymysql|MySQLdb|databases|tortoise)\b/m;

/** Any word or call that hints at a store or library queried with objects, in code, a comment or a name. */
const OBJECT_QUERY_STORE_RE =
  /mongo|mongoose|\bbson\b|nedb|marsdb|tingodb|minimongo|meteor\/|couch|pouch|cosmos|documentdb|dynamo|firestore|firebase|\belastic(?:search)?\b|\bopensearch\b|rethink|arango|surreal|ravendb|orientdb|waterline|feathers|parse-server|beanie|odmantic|tinydb|\bmotor\b|pymodm|rxdb|typegoose|@loopback\/|cloudant|\bsequelize\b|typeorm|mikro-orm|@prisma\/|\b(?:from|require\s*\(|import)\s*['"]mysql2?(?:\/promise)?['"]|cassandra|scylla|astra-db|datastore|\bObjectId\b|\bget_collection\b|\.\s*collection\s*[(<]|['"](?:monk|nano|camo|mingo|sift|lokijs|lowdb)['"]|\$(?:where|ne|gt|regex|in|or)\b/i;

/** Files that share their libraries. A script in Python says nothing about a server in TypeScript. */
const FAMILY: Readonly<Record<string, string>> = { javascript: 'js', typescript: 'js', python: 'python' };

/** Does the code import such a library? Comments and test files do not count. */
function asksSql(file: { code: string; filePath: string; language: string }): boolean {
  if (!SQL_LIBRARY_RE.test(file.code) || isTestPath(file.filePath)) return false;
  return SQL_LIBRARY_RE.test(file.language === 'python' ? pythonCodeOnly(file.code, 'keep') : maskComments(file.code));
}

/** The families of the project whose files import an SQL library, or none when a document store is hinted at anywhere. */
export function familiesOnSqlOnly(files: ReadonlyArray<{ code: string; filePath: string; language: string }>): ReadonlySet<string> {
  const families = new Set(files.filter(f => FAMILY[f.language] && asksSql(f)).map(f => FAMILY[f.language]));
  // Saved pages and bundled libraries say nothing about the database.
  const documents = families.size > 0 && files.some(f => f.language !== 'html' && OBJECT_QUERY_STORE_RE.test(f.code) && !isMinified(f.filePath, f.code));
  return documents ? new Set() : families;
}

/** Removes the `nosql_injection` sinks and flows of the files of these families, in place. */
export function dropNoSqlSinks(analyses: ReadonlyArray<{ analysis: CircleIR }>, families: ReadonlySet<string>): void {
  for (const { analysis } of analyses) {
    if (!families.has(FAMILY[analysis.meta.language] ?? '')) continue;
    const taint = analysis.taint;
    taint.sinks = taint.sinks.filter(s => s.type !== 'nosql_injection');
    if (taint.flows) taint.flows = taint.flows.filter(f => f.sink_type !== 'nosql_injection');
  }
}
