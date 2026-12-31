/**
 * A database password written into a connection text that is no address of the
 * form `scheme://user:password@host` (those are in `scan-secrets-pass.ts`):
 *
 *   go-sql-driver   `app:winter24@tcp(db:3306)/shop`
 *   libpq           `host=db user=app password=winter24 dbname=shop`
 *   JDBC            `jdbc:mysql://db/shop?user=app&password=winter24`,
 *                   `jdbc:sqlserver://db;user=sa;password=winter24`,
 *                   `jdbc:oracle:thin:app/winter24@db:1521:shop`
 *   ADO.NET, ODBC   `Server=db;Database=shop;User Id=sa;Password=winter24;`
 *   command line    `mysql -u root -pwinter24`, `PGPASSWORD=winter24 psql`
 *
 * One line at a time, and only the shape: whether the password is a
 * placeholder or a variable is for the caller to say.
 */

export interface ConnectionTextPassword {
  /** The kind of text, for the message. */
  form: string;
  password: string;
  /** Where the password starts in the line. */
  at: number;
}

const GO_DSN_RE = /["'`=\s][\w.-]{1,64}:([^\s:@"'`(){}]{1,100})@(?:tcp|unix)[46]?\(/;
const KEYWORD_RE = /(?:^|[\s;"'`?&])(?:password|pwd)\s?=\s?([^\s;"'`&]{1,100})/i;
const LIBPQ_NEIGHBOUR_RE = /(?:^|[\s"'`])(?:host|hostaddr|user|dbname|port|sslmode)=[^\s=]/;
const ADO_NEIGHBOUR_RE = /(?:^|[;"'`])\s*(?:server|data source|database|initial catalog|user id|uid|driver|host|username)\s?=[^;=]{1,200};/i;
const JDBC_ORACLE_RE = /\bjdbc:oracle:\w+:[\w.-]{1,64}\/([^\s/@"'`]{1,100})@/;
const MYSQL_COMMAND_RE = /(?:^|[\s"'`(;|&/])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\s(?:[^;|&]{0,200}\s)?(?:-p|--password=)["']?([^\s"'`;|&=-][^\s"'`;|&]{0,100})/;
const PG_COMMAND_RE = /\bPGPASSWORD=["']?([^\s"'`;|&]{1,100})["']?\s+(?:\w+=\S+\s+)*(?:\/\S+\/)?(?:psql|pg_dump|pg_dumpall|pg_restore|createdb|dropdb)\b/;

/** The string literal of `line` that holds the offset `at`, without its quotes. */
function literalAround(line: string, at: number): string | undefined {
  for (const quote of ['"', '`', "'"]) {
    const from = line.lastIndexOf(quote, at - 1);
    const to = line.indexOf(quote, at);
    if (from < 0 || to < 0) continue;
    // Between two literals, not in one: an odd number of quotes stands before a text that is open.
    if ((line.slice(0, at).split(quote).length - 1) % 2 === 1) return line.slice(from + 1, to);
  }
  return undefined;
}

/** The password in the connection text of a line, or null. */
export function connectionTextPassword(line: string): ConnectionTextPassword | null {
  if (line.length > 2000 || !/@(?:tcp|unix)|passw|pwd|jdbc:oracle|\s-p/i.test(line)) return null;
  // A comment row shows how such a text is written.
  if (/^\s*(?:\/\/|#|\*|\/\*|--\s)/.test(line)) return null;
  const found = (form: string, m: RegExpExecArray | null): ConnectionTextPassword | null =>
    m ? { form, password: m[1]!, at: m.index + m[0].lastIndexOf(m[1]!) } : null;

  const direct = found('MySQL', GO_DSN_RE.exec(line)) ?? found('Oracle', JDBC_ORACLE_RE.exec(line))
    ?? found('MySQL command', MYSQL_COMMAND_RE.exec(line)) ?? found('PostgreSQL command', PG_COMMAND_RE.exec(line));
  if (direct) return direct;

  const keyword = KEYWORD_RE.exec(line);
  if (!keyword) return null;
  const at = keyword.index + keyword[0].lastIndexOf(keyword[1]!);
  // `connect(user=u, password=p)` and `password="…"` are arguments, no connection text.
  const text = literalAround(line, at);
  if (text === undefined || !KEYWORD_RE.test(text)) return null;
  const form = /\bjdbc:\w+:/.test(text) ? 'JDBC' : ADO_NEIGHBOUR_RE.test(text) ? 'database' : LIBPQ_NEIGHBOUR_RE.test(text) ? 'PostgreSQL' : undefined;
  return form ? { form, password: keyword[1]!, at } : null;
}
