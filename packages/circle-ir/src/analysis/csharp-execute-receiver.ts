/**
 * C#: is `x.Execute(text)` a call on something that is no database (#2104)?
 *
 * `Execute` and `ExecuteAsync` are registered as SQL sinks without a class,
 * because the connection of a Dapper call is often a `var` whose type cannot be
 * read from the file. Hosts, commands of a user interface, source generators
 * and compiler phases have methods of the same name.
 *
 * So the sink is dropped only on evidence: the receiver has a declared type,
 * its name says nothing of a database, its declaration in the file does not call
 * the parameter SQL, and the method that makes the call holds no SQL. A receiver
 * of unknown type keeps the sink.
 */
import type { CallInfo, SupportedLanguage, TypeInfo } from '../types/index.js';
import type { SinkPattern } from '../types/config.js';

const EXECUTES: ReadonlySet<string> = new Set(['Execute', 'ExecuteAsync']);

/** Parts of a type's name that speak of a database or of what stands before one. `ISession` is Cassandra's. */
const DATABASE_NAME_RE = new RegExp([
  'Conn', 'Command', 'Cmd', 'Db', 'DB', 'Sql', 'SQL', 'Query', 'Session', 'Context', 'Repo', 'Dao', 'DAO', 'Dal', 'DAL', 'Dapper', 'Data(?![a-z])',
  'Database', 'UnitOfWork', 'Uow', 'Transaction', 'Orm', 'ORM', 'Table', 'Store', 'Migrat', 'Statement', 'Procedure', 'Ado', 'Oracle', 'Postgres',
  'Pg(?![a-z])', 'Sqlite', 'Cassandra', 'Snowflake', 'ClickHouse', 'DuckDb', 'Persist', 'Entit',
].join('|'));

/** They say nothing of the value: a type parameter, `object`, `dynamic`. */
const SAYS_NOTHING_RE = /^(?:T|T[A-Z]\w*|var|dynamic|object|Object|string|String)$/;

const SQL_TEXT_RE = new RegExp([
  'select\\b[^;]{0,300}\\bfrom\\b', 'insert\\s+into\\b', 'update\\s+\\S{1,80}\\s+set\\b', 'delete\\s+from\\b', 'merge\\s+into\\b', 'truncate\\s+table\\b',
  '(?:create|alter|drop)\\s+(?:unique\\s+)?(?:table|index|view|procedure|function|trigger|database|schema|user|role|sequence)\\b',
  '"\\s*(?:select|update|delete|exec|execute|call|pragma|vacuum|grant|begin|use|set)\\s',
].join('|'), 'i');
const SQL_NAME_RE = /sql|quer(?:y|ies)|statement|stmt|ddl|dml|procedure/i;

function simpleTypeName(type: string): string {
  const end = type.search(/[<?]/);
  return (end < 0 ? type : type.slice(0, end)).split('.').pop()!.trim();
}

/** True when the call runs no SQL: its receiver is known to be something else. */
export function isCSharpNonDatabaseExecute(
  call: CallInfo,
  pattern: SinkPattern,
  language: SupportedLanguage | undefined,
  types: readonly TypeInfo[] | undefined,
  sourceLines: readonly string[] | undefined,
  ownMethodRunsSql: (type: TypeInfo, name: string) => boolean,
): boolean {
  if (language !== 'csharp' || pattern.type !== 'sql_injection' || pattern.class) return false;
  if (!EXECUTES.has(call.method_name) || !call.receiver_type || !sourceLines) return false;
  const type = simpleTypeName(call.receiver_type);
  if (type === '' || SAYS_NOTHING_RE.test(type) || DATABASE_NAME_RE.test(type)) return false;

  const text = call.arguments.find(a => a.position === 0)?.expression ?? '';
  if (SQL_NAME_RE.test(text)) return false;

  // A class of this file that runs its text as SQL.
  const own = (types ?? []).filter(t => t.name === type);
  if (own.some(t => ownMethodRunsSql(t, call.method_name))) return false;
  // A type of this file that names its parameter as SQL: `int Execute(string sql)`.
  if (own.some(t => t.methods.some(m => m.name === call.method_name && SQL_NAME_RE.test(m.parameters[0]?.name ?? '')))) return false;

  const line = call.location.line;
  const around = (types ?? []).flatMap(t => t.methods).filter(m => m.start_line <= line && line <= m.end_line);
  const from = around.length > 0 ? Math.min(...around.map(m => m.start_line)) : line;
  const to = around.length > 0 ? Math.max(...around.map(m => m.end_line)) : line;
  return !SQL_TEXT_RE.test(sourceLines.slice(from - 1, to).join('\n'));
}
