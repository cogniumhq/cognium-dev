/**
 * #1893 in Python, Go and Rust: a query that binds values is reported when a
 * request value is seen to be written into its text, and only then.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { initParser, parse } from '../../src/core/parser.js';
import { rawQueryText } from '../../src/analysis/raw-query-text.js';

beforeAll(async () => {
  await initAnalyzer();
  await initParser();
});

type Language = 'python' | 'go' | 'rust';
const FILES: Record<Language, string> = { python: 'src/a.py', go: 'a.go', rust: 'src/a.rs' };
const indent = (body: string, by: string): string => body.split('\n').map(l => by + l).join('\n');

const PROGRAMS: Record<Language, (body: string) => string> = {
  python: body => `from flask import Flask, request, abort
import sqlite3
ALLOWED = {"a", "b"}
@app.route("/x")
${body.startsWith('@') ? body.slice(0, body.indexOf('\n') + 1) : ''}def f():
    db = sqlite3.connect("x").cursor()
    m = request.args.get("m")
    id = request.args.get("id")
${indent(body.replace(/^@.*\n/, ''), '    ')}
    return "ok"
`,
  go: body => `package main
var db *sql.DB
var cols = map[string]string{"a": "x"}
func h(w http.ResponseWriter, r *http.Request) {
	m := r.URL.Query().Get("m")
	id := r.URL.Query().Get("id")
${indent(body, '\t')}
}
`,
  rust: body => `use actix_web::{web, HttpResponse};
use rusqlite::{params, Connection};
struct Q { m: String, other: String, id: String, page: Option<u32> }
async fn h(q: web::Query<Q>) -> HttpResponse {
    let conn = Connection::open("x").unwrap();
    let m = q.m.clone();
    let id = q.id.clone();
${indent(body, '    ')}
    HttpResponse::Ok().finish()
}
`,
};
/** A query with `m` in its text, which a row writes as `RUN`. */
const RUN: Record<Language, string> = {
  python: 'db.execute(f"SELECT * FROM t WHERE id = ? ORDER BY {m}", [id])',
  go: 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", m), []any{id}...)',
  rust: 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 ORDER BY {}", m), [id]).unwrap();',
};

const reported = async (language: Language, body: string): Promise<boolean> => {
  const ir = await analyze(PROGRAMS[language](body.replaceAll('RUN', RUN[language])), FILES[language], language, {});
  return (ir.taint.flows ?? []).some(f => f.sink_type === 'sql_injection');
};

describe('#1893 Python: a query beside bound values', () => {
  it.each([
    ['+ and a list', 'db.execute("SELECT * FROM t WHERE id = ? AND a = " + m, [id])'],
    ['an f-string and a list', 'RUN'],
    ['an f-string and a tuple', 'db.execute(f"SELECT * FROM t WHERE id = ? ORDER BY {m}", (id,))'],
    ['an f-string over rows', 'db.execute(\n    "SELECT * FROM t "\n    f"WHERE id = ? AND a = {m}",\n    [id],\n)'],
    ['a local', 'sql = f"SELECT * FROM t WHERE id = ? ORDER BY {m}"\ndb.execute(sql, [id])'],
    ['+=', 'sql = "SELECT * FROM t WHERE id = ?"\nif m:\n    sql += " ORDER BY " + m\ndb.execute(sql, [id])'],
    ['%', 'db.execute("SELECT * FROM %s WHERE a = \'%s\' AND id = ?" % ("t", m), [id])'],
    ['format', 'db.execute("SELECT * FROM t WHERE id = ? AND a = {}".format(m), [id])'],
    ['format by name', 'db.execute("SELECT * FROM {t} WHERE id = ?".format(t=m), [id])'],
    ['a read in place', 'db.execute("SELECT * FROM t WHERE b = " + request.args.get("q"), [id])'],
    ['a stripped read', 'q = request.form["q"].strip()\ndb.execute(f"SELECT * FROM t WHERE id = ? ORDER BY {q}", [id])'],
    ['a default', 'q = request.args.get("q") or "id"\ndb.execute(f"SELECT * FROM t WHERE id = ? ORDER BY {q}", [id])'],
    ['the whole query is the value', 'db.execute(m, [id])'],
    ['bound as well', 'db.execute(f"SELECT * FROM {m} WHERE a = ?", [m])'],
    ['below a test for being there', 'if not m:\n    abort(400)\nif m is None or m == "":\n    abort(400)\nRUN'],
    ['below a log', 'print(m)\napp.logger.info("m %s", m)\nRUN'],
    ['below a login check', '@login_required\nRUN'],
    ['the request is used for other things', 'if request.method == "POST" and request.user:\n    print(request.path)\nRUN'],
    ['another key is checked', 'if request.args["q2"] not in ALLOWED:\n    pass\nq = request.args["q"]\ndb.execute(f"SELECT * FROM t WHERE id = ? AND b = {q}", [id])'],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported('python', body)).toBe(true);
  });

  it.each([
    ['fixed text', 'db.execute("SELECT * FROM t WHERE a = ? AND id = ?", [m, id])'],
    ['a bound pattern', 'p = "%" + m + "%"\ndb.execute("SELECT * FROM t WHERE a LIKE ?", [p])'],
    ['placeholders', 'marks = ",".join("?" * len(m))\ndb.execute(f"SELECT * FROM t WHERE id IN ({marks})", [*m])'],
    ['conditions from fixed texts', 'w = []\nif m:\n    w.append("a = ?")\ndb.execute("SELECT * FROM t WHERE " + " AND ".join(w), [m])'],
    ['a list check', 'if m not in ALLOWED:\n    abort(400)\nRUN'],
    ['a list check beside others', 'if m and (m, id) not in ALLOWED:\n    abort(400)\nRUN'],
    ['a list check in a name', 'ok = m in ALLOWED\nif not ok:\n    abort(400)\nRUN'],
    ['a list check of the text', 'key = "col_" + m\nif key not in ALLOWED:\n    abort(400)\nRUN'],
    ['a list check of the read', 'if request.args["q"] not in ALLOWED:\n    abort(400)\nq = request.args["q"]\ndb.execute(f"SELECT * FROM t WHERE id = ? AND b = {q}", [id])'],
    ['comparisons', 'if m != "a" and m != "b":\n    abort(400)\nRUN'],
    ['a pattern', 'if not PATTERN.fullmatch(m):\n    abort(400)\nRUN'],
    ['a method of the text', 'if not m.isalnum():\n    abort(400)\nRUN'],
    ['a function of the project', 'validate_column(m)\nRUN'],
    ['a look into the database', 'if not db.execute("SELECT 1 FROM c WHERE n = ?", [m]).fetchone():\n    abort(400)\nRUN'],
    ['a look into a cache', 'if cache.get(m) is None:\n    abort(400)\nRUN'],
    ['an assert', 'assert m in ALLOWED\nRUN'],
    ['a match', 'match m:\n    case "a":\n        RUN'],
    ['a table', 'm = COLS.get(m, "id")\nRUN'],
    ['a default', 'if m not in ALLOWED:\n    m = "a"\nRUN'],
    ['a choice', 'd = "DESC" if m == "desc" else "ASC"\ndb.execute("SELECT * FROM t WHERE id = ? ORDER BY a " + d, [id])'],
    ['a number', 'n = int(m)\ndb.execute(f"SELECT * FROM t WHERE id = ? LIMIT {n}", [id])'],
    ['a number by the framework', 'n = request.args.get("n", type=int)\ndb.execute(f"SELECT * FROM t WHERE id = ? LIMIT {n}", [id])'],
    ['a number in the format', 'db.execute("SELECT * FROM t WHERE id = ? LIMIT %d" % m, [id])\ndb.execute(f"SELECT * FROM t WHERE id = ? LIMIT {m:d}", [id])'],
    ['a quoted name', 'db.execute(f"SELECT * FROM t WHERE id = ? ORDER BY {quote_ident(m)}", [id])'],
    ...['valid_query_column', 'is_raw_ok', 'rules.query_allowed', 'rules.log', 'checker.error', 'validate_execute_arg']
      .map(check => [`a check named ${check}`, `if not ${check}(m):\n    abort(400)\nRUN`]),
    ['a check of all values', 'errors = Schema().validate(request.args)\nif errors:\n    abort(400)\nRUN'],
    ['a check of the request', 'validate(request)\nRUN'],
    ['a check of each value', 'for k, v in request.args.items():\n    if v not in ALLOWED:\n        abort(400)\nRUN'],
    ...['request.args["m"]', "request.args.get('m')", 'request.args.get("m", "")', 'request.values.get("m")']
      .map(same => [`a list check of ${same}`, `if ${same} not in ALLOWED:\n    abort(400)\nRUN`]),
    ['a list check through a name for the request', 'args = request.args\nif args.get("m") not in ALLOWED:\n    abort(400)\nRUN'],
    ['a decorator that checks', '@validate_args(m=ALLOWED)\nRUN'],
    ['a decorator with a dependency', '@app.get("/y", dependencies=[Depends(check)])\nRUN'],
    ['a form', 'form = SortForm()\nif not form.validate():\n    abort(400)\nRUN'],
    ['a check without an argument', 'check_sort_param()\nRUN'],
    ...['cache.fetch(m) is None', 'registry.query(m) is None', 'store.fetch_one(m) is None']
      .map(look => [`a look at the value: ${look}`, `if ${look}:\n    abort(400)\nRUN`]),
    ['a check around a closure', 'if request.args["q"] not in ALLOWED:\n    abort(400)\nrun(lambda: db.execute("SELECT * FROM t WHERE id = ? AND a = " + request.args["q"], [id]))'],
    ['a text that is set again', 'sql = "x" + m\nsql = "SELECT * FROM t WHERE a = ?"\ndb.execute(sql, [m])'],
  ])('stays quiet: %s', async (_name, body) => {
    expect(await reported('python', body)).toBe(false);
  });
});

describe('#1893 Python: a check outside the function', () => {
  const RUN_ON = (request: string): string => `db = sqlite3.connect("x").cursor()
m = ${request}.get("m")
id = ${request}.get("id")
${RUN.python}`;
  const sql = async (code: string): Promise<number> =>
    ((await analyze(code, FILES.python, 'python', {})).taint.flows ?? []).filter(f => f.sink_type === 'sql_injection').length;
  const HEAD = 'import sqlite3\nfrom flask import Flask, request, abort\nfrom fastapi import Depends, FastAPI, Request\napp = Flask(__name__)\n';
  const view = (before = '', request = 'request.args'): string => `${HEAD}${before}@app.route("/x")\ndef f():\n${indent(RUN_ON(request), '    ')}\n    return "ok"\n`;
  const api = (parameters: string): string => `${HEAD}@app.get("/x")\ndef f(request: Request${parameters}):\n${indent(RUN_ON('request.query_params'), '    ')}\n`;
  const inClass = (top: string, first = ''): string => `${HEAD}${top}class V(MethodView):\n${first}    def get(self):\n${indent(RUN_ON('request.args'), '        ')}\n`;

  it.each([
    ['a hook that looks at another value', view('@app.before_request\ndef login():\n    if not request.headers.get("token"):\n        abort(401)\n')],
    ['a hook that does not look at the request', view('@app.before_request\ndef login():\n    if not g.user:\n        abort(401)\n')],
    ['another parameter', api(', q: str = ""')],
    ['a plain class', inClass('')],
    ['a route that is named like a check', view().replace('"/x"', '"/checkout"')],
  ])('is reported: %s', async (_name, code) => {
    expect(await sql(code)).toBeGreaterThan(0);
  });

  it.each([
    ['a hook that checks the value', view('@app.before_request\ndef check():\n    if request.args.get("m") not in ALLOWED:\n        abort(400)\n')],
    ['a hook that checks the request', view('@app.before_request\ndef check():\n    validate(request)\n')],
    ['a hook that is added in a call', view('app.before_request(look)\n')],
    ['a dependency', api(', ok: bool = Depends(check_sort)')],
    ['a dependency of the router', api('').replace('app = Flask(__name__)', 'app = APIRouter(prefix="/a", dependencies=[Depends(check_sort)])')],
    ['a decorated class', inClass('@method_decorator(validate_sort, name="get")\n')],
    ['the decorators of a class', inClass('', '    decorators = [validate_sort]\n')],
    ['the dispatch of a class', inClass('', '    def dispatch_request(self):\n        look(request)\n        return super().dispatch_request()\n')],
  ])('stays quiet: %s', async (_name, code) => {
    expect(await sql(code)).toBe(0);
  });
});

describe('#1893 Go: a query beside bound values', () => {
  it.each([
    ['+ and a slice', 'db.Query("SELECT * FROM t WHERE id = ? AND a = " + m, []any{id}...)'],
    ['a format and a slice', 'RUN'],
    ['a format and a value', 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", m), id)'],
    ['a local', 'q := fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", m)\ndb.Query(q, []any{id}...)'],
    ['+=', 'q := "SELECT * FROM t WHERE id = ?"\nif m != "" {\n\tq += " ORDER BY " + m\n}\ndb.Query(q, []any{id}...)'],
    ['a context', 'db.QueryContext(r.Context(), fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", m), id)'],
    ['a read in place', 'db.Exec("DELETE FROM t WHERE id = ? AND a = "+r.FormValue("a"), []any{id}...)'],
    ['the request is used for other things', 'if r.Method != "POST" {\n\treturn\n}\nlog.Println(r.URL.Path, m)\nRUN'],
    ['a trimmed read', 'n := strings.TrimSpace(r.FormValue("n"))\ndb.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", n), id)'],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported('go', body)).toBe(true);
  });

  it.each([
    ['fixed text', 'db.Query("SELECT * FROM t WHERE id = ? AND a = ?", []any{id, m}...)'],
    ['a bound pattern', 'db.Query("SELECT * FROM t WHERE a LIKE ?", []any{"%"+m+"%"}...)'],
    ['placeholders', 'q := "SELECT * FROM t WHERE id IN (" + strings.Repeat("?,", len(m)) + "0)"\ndb.Query(q, []any{id}...)'],
    ['a switch', 'switch m {\ncase "a", "b":\ndefault:\n\treturn\n}\nRUN'],
    ['comparisons', 'if m != "a" && m != "b" {\n\treturn\n}\nRUN'],
    ['a map check', 'if _, ok := cols[m]; !ok {\n\treturn\n}\nRUN'],
    ['a map', 'c, ok := cols[m]\nif !ok {\n\treturn\n}\ndb.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", c), id)'],
    ['a pattern', 'if !re.MatchString(m) {\n\treturn\n}\nRUN'],
    ['a list check', 'if !slices.Contains(allowed, m) {\n\treturn\n}\nRUN'],
    ['a default', 'if m != "a" {\n\tm = "b"\n}\nRUN'],
    ['a number check', 'if _, err := strconv.Atoi(m); err != nil {\n\treturn\n}\nRUN'],
    ['a quoted name', 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", pq.QuoteIdentifier(m)), id)'],
    ...['!isValidQueryColumn(m)', '!v.ExecAllowed(m)', '!logger.Allowed(m)', '!fmt.Valid(m)', 'checkRawInput(m) != nil', 'validate(r) != nil',
      '!slices.Contains(allowed, r.FormValue("m"))'].map(check => [`a check: ${check}`, `if ${check} {\n\treturn\n}\nRUN`]),
    ...['!schema.Query(m)', 'cols.Raw(m) == nil'].map(look => [`a look at the value: ${look}`, `if ${look} {\n\treturn\n}\nRUN`]),
    ['a check of all headers', 's := r.Header.Get("X-Sort")\nif !validHeaders(r.Header) {\n\treturn\n}\ndb.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %s", s), id)'],
    ['a check through a name for the values', 'q := r.URL.Query()\nif !slices.Contains(allowed, q.Get("m")) {\n\treturn\n}\nRUN'],
    ['a check of each value', 'for _, v := range r.URL.Query() {\n\tif !cols[v[0]] {\n\t\treturn\n\t}\n}\nRUN'],
    ['a quoting verb', 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = ? ORDER BY %q", m), id)'],
  ])('stays quiet: %s', async (_name, body) => {
    expect(await reported('go', body)).toBe(false);
  });
});

describe('#1893 Rust: a query beside bound values', () => {
  it.each([
    ['a format', 'RUN'],
    ['a name in the format', 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 AND a = {m}"), [id]).unwrap();'],
    ['a field in the format', 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 AND a = {}", q.other), [id]).unwrap();'],
    ['a local', 'let sql = format!("SELECT * FROM t WHERE id = ?1 AND a = {}", m);\nconn.execute(&sql, [id]).unwrap();'],
    ['below a test for being there', 'if m.is_empty() { return HttpResponse::BadRequest().finish(); }\nprintln!("{}", m);\nRUN'],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported('rust', body)).toBe(true);
  });

  it.each([
    ['fixed text', 'conn.execute("SELECT * FROM t WHERE id = ?1 AND a = ?2", [id, m]).unwrap();'],
    ['a bound pattern', 'conn.execute("SELECT * FROM t WHERE a LIKE ?1", [format!("%{}%", m)]).unwrap();'],
    ['a comparison', 'if m != "a" { return HttpResponse::BadRequest().finish(); }\nRUN'],
    ['a list check', 'if !ALLOWED.contains(&m.as_str()) { return HttpResponse::BadRequest().finish(); }\nRUN'],
    ['a check of each letter', 'if !m.chars().all(|c| c.is_alphanumeric()) { return HttpResponse::BadRequest().finish(); }\nRUN'],
    ...['!valid_query_field(&m)', '!is_raw_ok(&m)', 'q.validate().is_err()', 'q.0.validate().is_err()']
      .map(check => [`a check: ${check}`, `if ${check} { return HttpResponse::BadRequest().finish(); }\nRUN`]),
    ['a match', 'match m.as_str() { "a" => {}, _ => return HttpResponse::BadRequest().finish() }\nRUN'],
    ['a choice', 'let d = match m.as_str() { "desc" => "DESC", _ => "ASC" };\nconn.execute(&format!("SELECT * FROM t WHERE id = ?1 ORDER BY a {}", d), [id]).unwrap();'],
    ['a number', 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 LIMIT {}", q.page), [id]).unwrap();'],
    ['a quoted name', 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 AND a = {}", quote(&m)), [id]).unwrap();'],
  ])('stays quiet: %s', async (_name, body) => {
    expect(await reported('rust', body)).toBe(false);
  });
});

it.each([
  ['while it is read', '{ m: String', '{ #[serde(deserialize_with = "only_columns")] m: String'],
  ['by the extractor', '{ m: String', '{ #[validate(custom = "only_columns")] m: String'],
  ['by the route', 'async fn h', '#[get("/x", guard = "sort_is_known")]\nasync fn h'],
])('#1893 Rust: a field that is checked %s stays quiet', async (_name, from, to) => {
  const code = PROGRAMS.rust(RUN.rust);
  const checked = code.replace(from, to);
  expect(checked).not.toBe(code);
  const ir = await analyze(checked, FILES.rust, 'rust', {});
  expect((ir.taint.flows ?? []).filter(f => f.sink_type === 'sql_injection')).toEqual([]);
});

describe('#1893: size', () => {
  const ask = async (rows: string[], line: number): Promise<{ raw: boolean[]; time: number }> => {
    const tree = await parse(`def f():\n    m = request.args.get("m")\n${rows.map(r => `    ${r}`).join('\n')}\n`, 'python');
    const isRaw = rawQueryText(tree.rootNode, 'python')!;
    const start = performance.now();
    const raw = rows.slice(line).map((_, i) => isRaw({ method_name: 'execute', location: { line: 3 + line + i, column: 4 } }, 0));
    return { raw, time: performance.now() - start };
  };

  it('reads a function with many queries once', async () => {
    const { raw, time } = await ask(Array.from({ length: 2000 }, () => 'db.execute(f"SELECT * FROM t WHERE id = ? AND a = {m}", [id])'), 0);
    expect(raw.every(Boolean)).toBe(true);
    expect(time).toBeLessThan(10_000);
  }, 60_000);

  it('reads a Rust function with many queries once', async () => {
    const rows = Array.from({ length: 1000 }, () => 'conn.execute(&format!("SELECT * FROM t WHERE id = ?1 AND a = {}", m), [id.clone()]).unwrap();');
    const code = PROGRAMS.rust(rows.join('\n'));
    const isRaw = rawQueryText((await parse(code, 'rust')).rootNode, 'rust')!;
    const first = code.slice(0, code.indexOf('conn.execute')).split('\n').length;
    const start = performance.now();
    expect(rows.every((_, i) => isRaw({ method_name: 'execute', location: { line: first + i, column: 4 } }, 0))).toBe(true);
    expect(performance.now() - start).toBeLessThan(10_000);
  }, 60_000);

  it('does not follow thousands of steps', async () => {
    const steps = Array.from({ length: 5000 }, (_, i) => `q${i + 1} = q${i} + " AND a = 1"`);
    expect((await ask(['q0 = "SELECT * FROM t WHERE b = " + m', ...steps, 'db.execute(q5000, [id])'], 5001)).raw).toEqual([false]);
    const sum = `db.execute("a" + m${' + "b"'.repeat(5000)}, [id])`;
    expect((await ask([sum], 0)).raw).toEqual([false]);
  }, 60_000);
});
