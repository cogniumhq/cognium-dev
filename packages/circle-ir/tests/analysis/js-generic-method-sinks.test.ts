/**
 * JS/TS sinks matched by a common method name alone. `get`, `all`, `run`,
 * `each` and `exec` are sqlite3 methods and also HTTP clients, caches, cookies
 * and routers; `send` on a request takes the body; the web `File` opens no path.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

describe('JS/TS sinks matched by a common method name', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const flows = async (body: string, head = ''): Promise<string[]> => {
    const code = `${head}\nexport class A {\n  async handle(req, res) {\n    const id = req.query.id;\n    ${body}\n  }\n}\n`;
    const { taint } = await analyze(code, 'src/a.ts', 'typescript');
    return [...new Set((taint.flows ?? []).map((f) => f.sink_type))];
  };

  it.each([
    'return this.platformRegistry.get(id);',
    'return this.cookieService.get(`theme-${id}`);',
    "return this.translate.get('query.' + id);",
    'return security.users.get(req.query.id);',
    'return this.zone.run(() => this.open(id));',
    "app.route('/db/:id').get(id);",
    'return this.model.findOne({ id }).exec((err, row) => res.json(row));',
    'return this.tmdb.get(id);',
    'const q = "/items/" + id;\n    return this.http.get(q);',
    'let q = "SELECT 1";\n    q = "/items/" + id;\n    return this.http.get(q);',
    'const key = `item:${id}`;\n    const text = "SELECT * FROM t";\n    return this.store.get(key);',
  ])('is no SQL call: %s', async (body) => {
    expect(await flows(body)).not.toContain('sql_injection');
  });

  it.each([
    'return req.db.get("SELECT * FROM t WHERE id = " + id);',
    'return this.userDb.all(id);',
    'return ctx.app.sqlite.exec(id);',
    'return this.handle.get("SELECT * FROM t WHERE id = " + id);',
    'return this.handle.run(`DELETE FROM t WHERE id = ${id}`);',
    'const sql = "SELECT * FROM t WHERE id = " + id;\n    return this.handle.all(sql);',
    'const userQuery = "SELECT * FROM t WHERE id = " + id;\n    return this.handle.each(userQuery, cb);',
    'const q = "SELECT * FROM t WHERE id = " + id;\n    return this.store.all(q);',
    'const text = `\n      SELECT *\n      FROM t WHERE id = ${id}`;\n    return this.store.all(text);',
    'let cmd: string = "DELETE FROM t WHERE 1 = 1";\n    cmd += " AND id = " + id;\n    return this.store.run(cmd);',
    'return this.store.run("TRUNCATE TABLE t_" + id);',
    'return this.store.all("SELECT* FROM t WHERE id = " + id);',
    'return this.mydb.run(id);',
  ])('is still a SQL call: %s', async (body) => {
    expect(await flows(body)).toContain('sql_injection');
  });

  it.each([
    ["import request from 'supertest';", "const r = await request(app)\n      .post('/login')\n      .send({ id });"],
    ["import request from 'supertest';", 'const r = await request(app).get(`/users/${id}`);'],
    ["import superagent from 'superagent';", "await superagent.post('https://api.example.com/x').send({ id });"],
    ['', "const request = new XMLHttpRequest();\n    request.open('POST', '/x');\n    request.send(id);"],
  ])('sends a body, not an address: %s %s', async (head, body) => {
    expect(await flows(body, head)).not.toContain('ssrf');
  });

  it('still reports a request to an address from outside', async () => {
    expect(await flows('return superagent.get(id);', "import superagent from 'superagent';")).toContain('ssrf');
    expect(await flows('return fetch(id);')).toContain('ssrf');
  });

  it('takes the web File for bytes, not for a path', async () => {
    expect(await flows("return new File([id], 'a.png');")).not.toContain('path_traversal');
    const java = 'import java.io.File;\nclass A { void f(javax.servlet.http.HttpServletRequest request) throws Exception {\n String p = request.getParameter("p");\n new java.io.FileInputStream(new File(p));\n} }';
    const { taint } = await analyze(java, 'A.java', 'java');
    expect((taint.flows ?? []).map((f) => f.sink_type)).toContain('path_traversal');
  });
});
