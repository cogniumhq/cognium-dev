/**
 * Java calls that carry the name of a sink and do something of the program's
 * own (java-sink-evidence.ts), next to the near misses that stay reported.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const file = (body: string, imports = '', head = 'public class A'): string =>
  `package app;\n${imports}\n${head} {\n${body}\n}\n`;

async function sinks(code: string, type: string): Promise<string[]> {
  const r = await analyze(code, 'A.java', 'java');
  return r.taint.sinks.filter(s => s.type === type).map(s => s.method ?? '');
}

describe('Java: the declared type of the receiver outweighs its name', () => {
  it.each([
    ['a check that answers yes or no', 'xss', 'Rules rules;\n  boolean ok(Order order) { return rules.validate(order); }', ''],
    ['a renderer that answers an object', 'xss', 'Drawer drawer;\n  void draw(String id) {\n    Picture picture = drawer.render(id);\n  }', ''],
    ['a lookup by two keys', 'path_traversal', 'Lookup lookup;\n  Price find(String a, String b) { return lookup.resolve(a, b); }', ''],
    ['a static resolver', 'path_traversal', 'Object find(String a) { return Names.resolve(a); }', ''],
    ['a statement prepared before', 'sql_injection', 'void run(PreparedStatement statement) throws Exception { statement.executeQuery(); }', 'import java.sql.*;'],
  ])('is quiet on %s', async (_n, type, body, imports) => {
    expect(await sinks(file(`  ${body}`, imports), type)).toEqual([]);
  });
  it.each([
    ['a check by an object of unknown type', 'xss', 'boolean ok(String text) { return checker().validate(text); }', ''],
    ['a check of markup', 'xss', 'Rules rules;\n  boolean ok(String html) { return rules.validate(html); }', ''],
    ['a renderer that answers text', 'xss', 'Drawer drawer;\n  String draw(String id) {\n    String page = drawer.render(id);\n    return page;\n  }', ''],
    ['a path', 'path_traversal', 'Path root;\n  Path find(String a) { return root.resolve(a); }', 'import java.nio.file.Path;'],
    ['a text handed to a statement', 'sql_injection', 'void run(Statement statement, String sql) throws Exception { statement.executeQuery(sql); }', 'import java.sql.*;'],
  ])('reports %s', async (_n, type, body, imports) => {
    expect((await sinks(file(`  ${body}`, imports), type)).length).toBeGreaterThan(0);
  });
});

describe('Java: the row that runs a prepared statement', () => {
  const runs = (before: string): string => file(
    `  void run(Connection c, HttpServletRequest request) throws Exception {\n    String name = request.getParameter("name");\n    ${before}\n    statement.execute();\n  }`,
    'import java.sql.*;\nimport javax.servlet.http.*;');
  const rows = async (before: string): Promise<number> =>
    (await sinks(runs(before), 'sql_injection')).filter(m => m === 'execute').length;

  it('is reported when its text is put together', async () => {
    expect(await rows('String sql = "select * from t where n=\'" + name + "\'";\n    PreparedStatement statement = c.prepareStatement(sql);')).toBe(1);
    expect(await rows('CallableStatement statement =\n      c.prepareCall(\n        "{call " + name + "}");')).toBe(1);
  });
  it('is quiet when its text is written out', async () => {
    expect(await rows('PreparedStatement statement = c.prepareStatement("select * from t where n=?");')).toBe(0);
    expect(await rows('String sql = "select * from t where n=?";\n    PreparedStatement statement = c.prepareStatement(sql);')).toBe(0);
    expect(await rows('PreparedStatement statement = c.prepareStatement(FIND);')).toBe(0);
  });
});

describe('Java redos: the pattern has to come from outside', () => {
  it('is quiet on a literal and on a constant', async () => {
    const code = file('  static final String CODE = "[a-z]+";\n  boolean a(String s) { return s.matches("\\\\d+") || s.matches(CODE); }');
    expect(await sinks(code, 'redos')).toEqual([]);
  });
  it('reports a pattern that is a variable', async () => {
    const code = file('  boolean a(String s, String rule) { return s.matches(rule); }');
    expect((await sinks(code, 'redos')).length).toBeGreaterThan(0);
  });
});

describe('Java JSON-P: a parser of texts and numbers makes no objects of a chosen class', () => {
  it('is quiet on Json.createReader(…).readObject()', async () => {
    const code = file('  JsonObject read(String s) { return Json.createReader(new StringReader(s)).readObject(); }',
      'import jakarta.json.*;\nimport java.io.StringReader;');
    expect(await sinks(code, 'deserialization')).toEqual([]);
  });
  it('reports ObjectInputStream.readObject()', async () => {
    const code = file('  Object read(InputStream s) throws Exception { return new ObjectInputStream(s).readObject(); }', 'import java.io.*;');
    expect((await sinks(code, 'deserialization')).length).toBeGreaterThan(0);
  });
});

describe('Java JAX-RS: what Response.ok(entity) sends', () => {
  const rs = 'import jakarta.ws.rs.*;\nimport jakarta.ws.rs.core.*;';
  const resource = (produces: string, body: string): string => `${rs.length ? '' : ''}package app;\n${rs}\n@Path("a")\n${produces}\npublic class A {\n${body}\n}\n`;
  it.each([
    ['an object under a JSON declaration on the class', '@Produces(MediaType.APPLICATION_JSON)', '  @GET public Response get(@QueryParam("q") String q) { return Response.ok(q).build(); }'],
    ['a declared object', '', '  @POST public Response add(Device entity) { return Response.ok(entity).build(); }'],
    ['a stream with its media type', '', '  @GET public Response get(@QueryParam("q") String q) { return Response.ok(q, "video/mp2t").build(); }'],
  ])('is quiet on %s', async (_n, produces, body) => {
    expect(await sinks(resource(produces, body), 'xss')).toEqual([]);
  });
  it.each([
    ['a text under text/html', '@Produces(MediaType.TEXT_HTML)', '  @GET public Response get(@QueryParam("q") String q) { return Response.ok(q).build(); }'],
    ['a text without a declaration', '', '  @GET public Response get(@QueryParam("q") String q) { return Response.ok(q).build(); }'],
    ['a JSON class with an HTML method', '@Produces(MediaType.APPLICATION_JSON)', '  @GET @Produces("text/html") public Response get(@QueryParam("q") String q) { return Response.ok(q).build(); }'],
  ])('reports %s', async (_n, produces, body) => {
    expect((await sinks(resource(produces, body), 'xss')).length).toBeGreaterThan(0);
  });
});

describe('Java templates and sessions: a value stored under a name', () => {
  const velocity = 'import org.apache.velocity.VelocityContext;';
  it('is quiet on tools, numbers and objects', async () => {
    const code = file('  void fill(VelocityContext context, Device device, int count) {\n    context.put("esc", new EscapeTool());\n    context.put("device", device);\n    context.put("count", count);\n  }', velocity);
    expect(await sinks(code, 'xss')).toEqual([]);
  });
  it('reports a text and a list of texts', async () => {
    const code = file('  void fill(VelocityContext context, String name, List<String> names) {\n    context.put("name", name);\n    context.put("names", names);\n  }', velocity);
    expect(new Set(await sinks(code, 'xss'))).toEqual(new Set(['put']));
  });
  it('is quiet on session.setAttribute, which stays a trust boundary', async () => {
    const code = file('  void keep(HttpServletRequest request) {\n    HttpSession session = request.getSession();\n    session.setAttribute("q", request.getParameter("q"));\n  }', 'import javax.servlet.http.*;');
    expect(await sinks(code, 'xss')).toEqual([]);
    expect(await sinks(code, 'trust_boundary')).toContain('setAttribute');
  });
});

describe('Java cookies in tests: a cookie of the request is stored by no browser', () => {
  const rows = async (code: string): Promise<number> =>
    ((await analyze(code, 'A.java', 'java')).findings ?? []).filter(f => f.rule_id.startsWith('insecure-cookie')).length;
  it('is quiet on a cookie put into a mocked request', async () => {
    expect(await rows(file('  void a(MockHttpServletRequest poll) {\n    poll.setCookies(new Cookie("sid", "x"));\n  }', 'import jakarta.servlet.http.Cookie;'))).toBe(0);
    expect(await rows(file('  void a(MockMvc mvc) throws Exception {\n    mvc.perform(get("/me").cookie(new Cookie("sid", "x")));\n  }',
      'import jakarta.servlet.http.Cookie;\nimport org.springframework.test.web.servlet.MockMvc;'))).toBe(0);
  });
  it('reports a cookie added to a response, and a builder outside the mocks', async () => {
    expect(await rows(file('  void a(HttpServletResponse response) {\n    response.addCookie(new Cookie("sid", "x"));\n  }', 'import jakarta.servlet.http.*;'))).toBeGreaterThan(0);
    expect(await rows(file('  void a(Answer answer) {\n    answer.cookie(new Cookie("sid", "x"));\n  }', 'import jakarta.servlet.http.Cookie;'))).toBeGreaterThan(0);
  });
});
