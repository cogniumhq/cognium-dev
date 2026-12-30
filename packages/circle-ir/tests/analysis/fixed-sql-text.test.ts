/**
 * Java, Go: a query whose text is written out in the code is no SQL injection,
 * whatever it binds; a text a value can get into is one.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const java = (members: string, body: string, param = '@RequestParam String id') => `import org.springframework.jdbc.core.JdbcTemplate;
@RestController
public class Cars {
  private final JdbcTemplate jdbcTemplate;
  ${members}
  @GetMapping("/cars")
  public Object find(${param}) {
    ${body}
  }
}
`;
const go = (top: string, body: string) => `package web

import (
	"database/sql"
	"net/http"
)

var db *sql.DB
${top}

func find(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	${body}
}
`;
const MAPPER = '(rs, n) -> new Car(rs.getInt("id"))';

async function reported(code: string, language: 'java' | 'go'): Promise<boolean> {
  const ir = await analyze(code, language === 'java' ? 'Cars.java' : 'find.go', language);
  return (ir.taint.flows ?? []).some(f => f.sink_type === 'sql_injection');
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('fixed query text: Java', () => {
  const SQL = 'private static final String BY_ID = "select * from cars where id = ?";';

  it.each([
    ['a constant with bound values and a row mapper', SQL, `return jdbcTemplate.query(BY_ID, new Object[] {id}, ${MAPPER});`],
    ['a constant made of another one', `${SQL}\n  static final String SORTED = BY_ID\n      + " order by name";`, `return jdbcTemplate.query(SORTED, new Object[] {id}, ${MAPPER});`],
    ['a statement that a lambda prepares', '', `return jdbcTemplate.query((conn) -> conn.prepareStatement("select * from cars where id=?"), (ps) -> { ps.setString(1, id); }, ${MAPPER});`],
    ['the rows of a batch', SQL, 'return jdbcTemplate.batchUpdate(BY_ID, List.of(new Object[] {id}, new Object[] {id}));'],
    ['a number', '', `Optional<Integer> no = parse(id);\n    return jdbcTemplate.query("select * from cars where id=" + no.get(), ${MAPPER});`],
    ['a text refused unless it is digits', '', `if (!id.matches("\\\\d+")) {\n      return null;\n    }\n    return jdbcTemplate.query("select * from cars where id=" + id, ${MAPPER});`],
  ])('is quiet for %s', async (_name, members, body) => {
    expect(await reported(java(members, body), 'java')).toBe(false);
  });

  it.each([
    ['a value joined to a constant', SQL, `return jdbcTemplate.query(BY_ID + id, ${MAPPER});`],
    ['a local that gets the value later', '', `String sql = "select * from cars where id=";\n    sql += id;\n    return jdbcTemplate.query(sql, ${MAPPER});`],
    ['a field that is set through this', 'private String sql = "select * from cars";', `this.sql = "select * from cars where id='" + id + "'";\n    return jdbcTemplate.queryForList(sql);`],
    ['a statement that a lambda prepares with the value', '', `return jdbcTemplate.query((conn) -> conn.prepareStatement("select * from cars where id=" + id), ${MAPPER});`],
    ['a check that only a part of the ways runs', '', `if (strict) {\n      if (!id.matches("\\\\d+")) { return null; }\n    }\n    return jdbcTemplate.query("select * from cars where id=" + id, ${MAPPER});`],
    ['a check that lets other text through', '', `if (!id.matches(".*\\\\d+")) { return null; }\n    return jdbcTemplate.query("select * from cars where id=" + id, ${MAPPER});`],
    ['a check without an answer', '', `if (!id.matches("\\\\d+")) { log.warn("odd id"); }\n    return jdbcTemplate.query("select * from cars where id=" + id, ${MAPPER});`],
  ])('reports %s', async (_name, members, body) => {
    expect(await reported(java(members, body), 'java')).toBe(true);
  });

  it('reports the parameter that hides a constant of the same name', async () => {
    expect(await reported(java('static final String sql = "select 1";', `return jdbcTemplate.query(sql, ${MAPPER});`, '@RequestParam String sql'), 'java')).toBe(true);
  });

  it('keeps the second statement of a batch', async () => {
    const ir = await analyze(java('', 'return jdbcTemplate.batchUpdate("delete from old_cars", "delete from cars where id=\'" + id + "\'");'), 'Cars.java', 'java');
    expect((ir.taint.flows ?? []).length).toBeGreaterThan(0);
  });

  it('does not report bound values as leaving the program', async () => {
    const ir = await analyze(java(SQL, 'return jdbcTemplate.update(BY_ID, id);'), 'Cars.java', 'java');
    expect(ir.taint.flows ?? []).toEqual([]);
  });
});

describe('fixed query text: Go', () => {
  it.each([
    ['a constant', 'const byID = `SELECT name\n  FROM users WHERE id = ?`', 'stmt, _ := db.Prepare(byID)\n\tstmt.QueryRow(id)'],
    ['a constant of a block', 'const (\n\tone = "a"\n\tbyID = "SELECT name FROM users WHERE id = ?"\n)', 'db.Query(byID, id)'],
    ['a local that is set once', '', 'q := "SELECT name FROM users WHERE id = ?"\n\tdb.Query(q, id)'],
  ])('is quiet for %s', async (_name, top, body) => {
    expect(await reported(go(top, body), 'go')).toBe(false);
  });

  it.each([
    ['a value joined to a constant', 'const byID = "SELECT name FROM users WHERE id = "', 'db.Query(byID + id)'],
    ['a local that is set again', '', 'q := "SELECT name FROM users WHERE id = "\n\tq = q + id\n\tdb.Query(q)'],
    ['a local that hides the constant', 'const q = "SELECT 1"', 'q := "SELECT name FROM users WHERE id = " + id\n\tdb.Query(q)'],
  ])('reports %s', async (_name, top, body) => {
    expect(await reported(go(top, body), 'go')).toBe(true);
  });
});

describe('Go: a request value read in the call whose result is assigned', () => {
  it.each([
    'rows, err := db.Query("SELECT name FROM users WHERE id = " + r.FormValue("q"))',
    'if _, err := db.Exec("DELETE FROM users WHERE id = " + r.FormValue("q")); err != nil { return }',
    'var rows, err = db.Query("SELECT name FROM users WHERE id = " + r.FormValue("q"))',
    'err = db.QueryRow("SELECT name FROM users WHERE id = " + r.FormValue("q")).Scan(&name)',
  ])('reports %s', async body => {
    expect(await reported(go('', body), 'go')).toBe(true);
  });

  it.each([
    'rows, err := db.Query("SELECT name FROM users WHERE id = ?", r.FormValue("q"))',
    'q := r.FormValue("q"); rows := db.QueryRow("SELECT name FROM users WHERE id = ?", q)',
  ])('is quiet for %s', async body => {
    expect(await reported(go('', body), 'go')).toBe(false);
  });
});
