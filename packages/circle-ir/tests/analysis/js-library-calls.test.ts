import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Calls whose library makes the danger of the matched name impossible. */
describe('library calls that only share a name with a sink', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (code: string): Promise<string[]> => {
    const ir = await analyze(code, 'src/a.ts', 'typescript');
    return ir.taint.sinks.map((s) => `${s.type}:${s.method}`);
  };
  const vue = 'import { useRoute, useRouter } from "vue-router";\nconst route = useRoute();\nconst router = useRouter();\n';
  const drizzle = 'import { sql } from "drizzle-orm";\n';
  const hook = 'import { useNavigation } from "./hooks";\nfunction A() {\n  const { router, renderUrl, updateParams } = useNavigation();\n';
  const test = 'import { test } from "./fixtures";\n';
  const worker = 'self.addEventListener("install", () => { self.skipWaiting(); });\nself.addEventListener("fetch", (event) => { event.respondWith(first(event.request)); });\n';

  const quiet: Array<[string, string, string]> = [
    ['a jump of Vue Router', `${vue}router.push(route.query.next);`, 'open_redirect:push'],
    ['a jump of Vue Router to a path', `${vue}router.replace({ path: route.query.next });`, 'open_redirect:replace'],
    ['a jump of the router on a component', 'export default { methods: { go() { this.$router.push(this.$route.query.next); } } };', 'open_redirect:push'],
    ['a path written in the call, completed by a hook', `${hook}  router.push(renderUrl(\`/items/\${id}\`, false));\n}`, 'open_redirect:push'],
    ['parameters added by a hook to the current address', `${hook}  router.push(updateParams({ page, sort: "asc" }));\n}`, 'open_redirect:push'],
    ['a function run in a transaction', 'const r = await this.db.transaction().execute(async (trx) => trx.selectFrom("a").execute());', 'sql_injection:execute'],
    ['a template that binds its values', `${drizzle}await db.execute(sql\`SELECT * FROM a WHERE id = \${req.query.id}\`);`, 'sql_injection:execute'],
    ['a template that binds its values, kept in a name', `${drizzle}const q = sql\`SELECT * FROM a WHERE id = \${req.query.id}\`;\nawait db.execute(q);`, 'sql_injection:execute'],
    ['a search with a function', 'const r = this.boards\n  .get(req.query.k)\n  ?.find((entry) => entry.path === req.query.p);', 'nosql_injection:find'],
    ['a condition built by a function', 'query = query.where((eb) => eb("name", "like", req.query.n));', 'nosql_injection:where'],
    ['a condition with a written operator', 'query = query.where("name", "=", req.query.n);', 'nosql_injection:where'],
    ['a find of a package', 'import { find } from "links";\nconst link = find(req.query.t, { kind: "url" });', 'nosql_injection:find'],
    ['a cache under the name of its module', 'import redis from "./redis";\nconst v = await redis.client.get(req.query.k);', 'ssrf:get'],
    ['the cache a file holds', 'import { createClient } from "redis";\nclass Cache {\n  async read(key) { return this.client.get(key); }\n}', 'ssrf:get'],
    ['a lock of the browser', 'await navigator.locks.request(req.query.n, async () => {});', 'ssrf:request'],
    ['a service worker of a page', `${worker}async function first(request) { return fetch(request); }`, 'ssrf:fetch'],
    ['the client of a test', `${test}test("reads", async ({ request }) => {\n  const res = await request.get(\`/api/\${id}\`);\n});`, 'ssrf:get'],
    ['fields added to a query', 'const newParams = new URLSearchParams();\nnewParams.append("a", req.query.a);', 'xss:append'],
    ['a file sent as it is', 'import fs from "fs";\nconst s = fs.createReadStream(p);\nres.type("text/html").send(s);', 'xss:send'],
    ['fields written in the call', 'Object.assign(state, { id: req.body.id, name });', 'mass_assignment:assign'],
  ];
  it.each(quiet)('leaves out %s', async (_what, code, sink) => {
    expect(await sinks(code)).not.toContain(sink);
  });

  it.each([
    ['a jump of another router', 'import { useRouter } from "next/navigation";\nconst router = useRouter();\nrouter.push(searchParams.get("next"));', 'open_redirect:push'],
    ['a router whose name is set again', `import { useRouter } from "vue-router";\nlet router = useRouter();\nrouter = other;\nrouter.push(location.search);`, 'open_redirect:push'],
    ['a target a hook\'s function is given', `${hook}  router.push(renderUrl(next));\n}`, 'open_redirect:push'],
    ['a target in an object', `${hook}  router.push(renderUrl({ to: next }));\n}`, 'open_redirect:push'],
    ['a query handed on as a whole', `${hook}  router.push(renderUrl({ ...rest }));\n}`, 'open_redirect:push'],
    ['a path that may start with two slashes', `${hook}  router.push(renderUrl(\`/\${next}\`));\n}`, 'open_redirect:push'],
    ['a server redirect', 'app.get("/", (req, res) => res.redirect(req.query.next));', 'open_redirect:redirect'],
    ['text written into a bound template', `${drizzle}await db.execute(sql\`SELECT * FROM a ORDER BY \${sql.raw(req.query.o)}\`);`, 'sql_injection:execute'],
    ['a plain template', `${drizzle}await db.execute(\`SELECT * FROM a WHERE id = \${req.query.id}\`);`, 'sql_injection:execute'],
    ['a tag of the file', 'const sql = (s, ...v) => String.raw(s, ...v);\nawait db.execute(sql`SELECT * FROM a WHERE id = ${req.query.id}`);', 'sql_injection:execute'],
    ['a part made in another file', 'import { sql } from "drizzle-orm";\nimport { orderBy } from "./order";\nawait db.execute(sql`SELECT * FROM a ${orderBy(req.query.id)}`);', 'sql_injection:execute'],
    ['a tag of an unknown module', 'import { sql } from "./sql";\nawait db.execute(sql`SELECT * FROM a WHERE id = ${req.query.id}`);', 'sql_injection:execute'],
    ['a search with an object', 'const u = await users.find({ name: req.query.n });', 'nosql_injection:find'],
    ['a find taken from a collection', 'const { find } = db.collection("users");\nfind({ name: req.query.n });', 'nosql_injection:find'],
    ['a web client called client', 'import axios from "axios";\nconst client = axios.create();\nawait client.get(req.query.u);', 'ssrf:get'],
    ['a web client beside a cache', 'import axios from "axios";\nimport { createClient } from "redis";\nconst client = axios.create();\nawait client.get(req.query.u);', 'ssrf:get'],
    ['a worker that answers for a server', 'addEventListener("fetch", (event) => { event.respondWith(go(event.request)); });\nasync function go(request) { return fetch(new URL(request.url).searchParams.get("u")); }', 'ssrf:fetch'],
    ['a request library in a route', 'const request = require("request");\napp.get("/", (req, res) => { request.get(req.query.u); });', 'ssrf:get'],
    ['markup added to a page', '$("#a").append(req.query.a);', 'xss:append'],
    ['a value sent', 'app.get("/", (req, res) => res.send("<b>" + req.query.a));', 'xss:send'],
    ['a body copied as a whole', 'app.post("/", (req, res) => { Object.assign(user, req.body); });', 'mass_assignment:assign'],
    ['a body spread into the fields', 'app.post("/", (req, res) => { Object.assign(user, { ...req.body, id: 1 }); });', 'mass_assignment:assign'],
    ['a field the request names', 'app.post("/", (req, res) => { Object.assign(user, { [req.body.k]: req.body.v }); });', 'mass_assignment:assign'],
  ])('keeps %s', async (_what, code, sink) => {
    expect(await sinks(code)).toContain(sink);
  });

  it('keeps a redirect header and leaves out others', async () => {
    const flows = async (name: string): Promise<string[]> => {
      const ir = await analyze(`app.get("/", (req, res) => {\n  const v = req.query.v;\n  res.header(${name}, v);\n});`, 'src/a.ts', 'typescript');
      return ir.taint.sinks.map((s) => s.type);
    };
    expect(await flows('"X-Total"')).not.toContain('open_redirect');
    expect(await flows('"Location"')).toContain('open_redirect');
    expect(await flows('name')).toContain('open_redirect');
  });
});
