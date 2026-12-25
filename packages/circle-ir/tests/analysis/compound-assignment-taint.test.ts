/**
 * Text built up with `+=`: what the variable held stays, what is added counts.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

async function flowTypes(code: string, file: string, language: 'java' | 'go' | 'javascript'): Promise<string[]> {
  const result = await analyze(code, file, language);
  return (result.taint.flows ?? []).map((f) => f.sink_type);
}

const js = (body: string) => `app.get('/', (req, res) => {
  const id = req.query.id;
  const c = req.query.c;
  ${body}
});`;
const java = (body: string) => `import javax.servlet.http.*;
class A extends HttpServlet {
  void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String id = request.getParameter("id");
    ${body}
    java.sql.Statement st = conn.createStatement();
    st.executeQuery(sql);
  }
}`;
const go = (body: string) => `package main
import ("database/sql"; "net/http")
var db *sql.DB
func h(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	${body}
	db.Query(q)
}`;

describe('taint through a compound assignment', () => {
  beforeAll(() => initAnalyzer());

  it.each([
    ['a tainted variable', 'let sql = "SELECT 1";\n  sql += " AND id = " + id;\n  db.query(sql);', 'sql_injection'],
    ['a source read in place', 'let sql = "SELECT 1";\n  sql += req.query.id;\n  db.query(sql);', 'sql_injection'],
    ['inside a branch', 'let sql = "SELECT 1";\n  if (id) {\n    sql += ` AND id = ${id}`;\n  }\n  db.query(sql);', 'sql_injection'],
    ['plain text after it', 'let sql = "SELECT " + id;\n  sql += " LIMIT 1";\n  db.query(sql);', 'sql_injection'],
    ['page output', 'let h = "<b>";\n  h += id;\n  res.send(h);', 'xss'],
    ['an escaped value added after a raw one', 'let h = "<p>" + id;\n  h += escapeHtml(c);\n  res.send(h);', 'xss'],
    ['an escaped value added after a raw one was added', 'let h = "<p>";\n  h += id;\n  h += "-" + escapeHtml(c);\n  h += "</p>";\n  res.send(h);', 'xss'],
    ['a number added after a raw value', 'let sql = "S " + id;\n  sql += parseInt(c, 10);\n  db.query(sql);', 'sql_injection'],
    ['a base name added after a raw path', 'let p = "/x/" + id;\n  p += path.basename(c);\n  fs.readFile(p, cb);', 'path_traversal'],
    ['a raw value, then one escaped where it is read', 'let h = c;\n  h += escapeHtml(req.query.b);\n  h += escapeHtml(req.query.d);\n  res.send(h);', 'xss'],
    ['raw SQL, then a value escaped where it is read', 'let sql = "S " + c;\n  sql += db.escape(req.query.b);\n  db.query(sql);', 'sql_injection'],
    ['a raw path, then a base name of one read there', 'let p = "/x/" + c;\n  p += path.basename(req.query.b);\n  fs.readFile(p, cb);', 'path_traversal'],
    ['a value on the next line', 'let sql = "S ";\n  sql +=\n    "WHERE a=" + id;\n  db.query(sql);', 'sql_injection'],
    ['page output through ||=', 'let h = "";\n  h ||= id;\n  res.send(h);', 'xss'],
    ['page output, tainted first', 'let h = id;\n  h += "</b>";\n  res.send(h);', 'xss'],
  ])('JavaScript reports %s', async (_name, body, type) => {
    expect(await flowTypes(js(body), 'a.js', 'javascript')).toContain(type);
  });

  it.each([
    ['only constants added', 'let h = "<b>";\n  h += "x";\n  res.send(h);'],
    ['an escaped value added', 'let h = "<b>";\n  h += escapeHtml(id);\n  res.send(h);'],
    ['text added to an escaped value', 'let h = escapeHtml(id);\n  h += "</b>";\n  res.send(h);'],
    ['two values escaped where they are read', 'let h = escapeHtml(req.query.a);\n  h += escapeHtml(req.query.b);\n  res.send(h);'],
    ['a value escaped where it is read, then an escaped one', 'let h = "<p>" + escapeHtml(req.query.a);\n  h += escapeHtml(c);\n  res.end(h);'],
    ['the same with a plain concatenation', 'let h = escapeHtml(req.query.a);\n  h = h + escapeHtml(req.query.b);\n  res.send(h);'],
    ['two escaped values', 'let h = escapeHtml(id);\n  h += escapeHtml(c);\n  res.send(h);'],
    ['the whole text escaped later, more escaped text after', 'let h = "<p>" + id;\n  h = escapeHtml(h);\n  h += escapeHtml(c);\n  res.send(h);'],
    ['a length after a call added', 'let n = 0;\n  n += id.split(",").length;\n  res.send("<p>" + n);'],
    ['a Math result added', 'let n = 0;\n  n += Math.max(0, id);\n  res.send("<p>" + n);'],
    ['a score next to a configuration read', 'const f = config.get("x") ? 1 : 2;\n  let n = 0;\n  n += Math.max(0, f);\n  res.send("<p>" + n);'],
    ['a length added', 'let n = 0;\n  n += id.length;\n  res.send("<p>" + n);'],
    ['a product, which is a number', 'let n = 2;\n  n *= id;\n  res.send("<p>" + n);'],
    ['a number added', 'let h = "<b>";\n  h += parseInt(id, 10);\n  res.send(h);'],
  ])('JavaScript stays silent: %s', async (_name, body) => {
    expect(await flowTypes(js(body), 'a.js', 'javascript')).not.toContain('xss');
  });

  it.each([
    ['added', 'String sql = "S ";\n    sql += id;'],
    ['plain text after it', 'String sql = "S " + id;\n    sql += " X";'],
    ['added in a branch, text after it', 'String sql = "S ";\n    if (id != null) { sql += id; }\n    sql += " X";'],
  ])('Java reports it: %s', async (_name, body) => {
    expect(await flowTypes(java(body), 'A.java', 'java')).toContain('sql_injection');
  });

  it.each([
    ['only constants', 'String sql = "S ";\n    sql += "a";\n    sql += " X";'],
    ['overwritten before', 'String sql = id;\n    sql = "a";\n    sql += " X";'],
  ])('Java stays silent: %s', async (_name, body) => {
    expect(await flowTypes(java(body), 'A.java', 'java')).not.toContain('sql_injection');
  });

  it.each([
    ['added', 'q := "S "\n\tq += id'],
    ['plain text after it', 'q := "S " + id\n\tq += " X"'],
    ['added, text after it', 'q := "S "\n\tq += id\n\tq += " X"'],
  ])('Go reports it: %s', async (_name, body) => {
    expect(await flowTypes(go(body), 'a.go', 'go')).toContain('sql_injection');
  });

  it.each([
    ['only constants', 'q := "S "\n\tq += " X"'],
    ['overwritten before', 'q := "S " + id\n\tq = "a"\n\tq += " X"'],
  ])('Go stays silent: %s', async (_name, body) => {
    expect(await flowTypes(go(body), 'a.go', 'go')).not.toContain('sql_injection');
  });

  /** One page handler per language; its last line writes `h`. */
  const page = {
    javascript: (body: string) => `app.get('/', (req, res) => {\n${body}\nres.send(h);\n});`,
    java: (body: string) => `import javax.servlet.http.*;
class A extends HttpServlet {
  void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
${body}
    response.getWriter().println(h);
  }
}`,
    go: (body: string) => `package main
import ("fmt"; "html"; "net/http")
func p(w http.ResponseWriter, r *http.Request) {
${body}
	fmt.Fprint(w, h)
}`,
  };
  const file = { javascript: 'a.js', java: 'A.java', go: 'a.go' };
  const jEsc = (arg: string) => `StringEscapeUtils.escapeHtml4(${arg})`;
  const jReq = (name: string) => `request.getParameter("${name}")`;

  it.each([
    ['go', 'a raw variable added to an escaped value', 'h := html.EscapeString(r.URL.Query().Get("a"))\nb := r.URL.Query().Get("b")\nh += b'],
    ['go', 'raw and escaped input on one line, text after it', 'h := r.URL.Query().Get("b") + html.EscapeString(r.URL.Query().Get("a"))\nh += "<p>"'],
    ['java', 'raw input, text after it', `String h = "<p>" + ${jReq('a')};\nh += "</p>";`],
    ['java', 'raw and escaped input on one line, text after it', `String h = ${jEsc(jReq('a'))} + ${jReq('b')};\nh += "</p>";`],
    ['java', 'raw input added next to escaped input', `String h = ${jReq('a')};\nh = ${jEsc('h')};\nh += ${jReq('b')} + ${jEsc(jReq('c'))};`],
    ['javascript', 'raw input, a constant after it', 'const footer = "</b>";\nlet h = req.query.q;\nh += footer;'],
  ] as const)('%s page output: %s', async (language, _name, body) => {
    expect(await flowTypes(page[language](body), file[language], language)).toContain('xss');
  });

  it.each([
    ['go', 'escaped input, text after it', 'h := html.EscapeString(r.URL.Query().Get("a"))\nh += "<p>"'],
    ['go', 'escaped input added to escaped input', 'h := html.EscapeString(r.URL.Query().Get("a"))\nh += html.EscapeString(r.URL.Query().Get("b"))'],
    ['java', 'text, escaped input, text after it', `String h = "<p>" + ${jEsc(jReq('a'))};\nh += "</p>";`],
    ['java', 'an encoder object, text after it', `String h = "<p>" + ESAPI.encoder().encodeForHTML(${jReq('a')});\nh += "</p>";`],
    ['javascript', 'escaped input, a constant after it', 'const footer = "</b>";\nlet h = escapeHtml(req.query.q);\nh += footer;'],
  ] as const)('%s page output stays silent: %s', async (language, _name, body) => {
    expect(await flowTypes(page[language](body), file[language], language)).not.toContain('xss');
  });

  it('a compound assignment is no unused, shadowing or leaked variable', async () => {
    const code = `let cache;
function load() { cache ??= read(); return cache; }
function text(n) {
  let out = '';
  for (let i = 0; i < n; i++) { out += pick(i); }
  let count = 0;
  if (n) {
    count += 1;
  }
  log(count);
  total += n;
  return out;
}`;
    const result = await analyze(code, 'a.js', 'javascript');
    const rules = (result.findings ?? []).map((f) => f.rule_id);
    expect(rules).not.toContain('unused-variable');
    expect(rules).not.toContain('variable-shadowing');
    expect(rules).not.toContain('leaked-global');
  });
});
