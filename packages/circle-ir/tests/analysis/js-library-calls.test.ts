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

  const next = 'import { NextResponse } from "next/server";\nexport function middleware(req) {\n';
  const route = (body: string): string => `const express = require("express");\nconst app = express();\napp.post("/a", (req, res) => {\n${body}\n});\n`;

  const quiet: Array<[string, string, string]> = [
    ['a redirect to a page of the site', `${next}  return NextResponse.redirect(new URL("/login", req.url));\n}`, 'open_redirect:redirect'],
    ['one with a part of the request in the path', `${next}  return NextResponse.redirect(new URL(\`/items/\${req.nextUrl.searchParams.get("id")}\`, req.nextUrl.origin));\n}`, 'open_redirect:redirect'],
    ['one from the address taken out of the request', `${next}  const { nextUrl } = req;\n  return NextResponse.redirect(new URL("/", nextUrl));\n}`, 'open_redirect:redirect'],
    ['one with the way back in the query', `${next}  const to = new URL("/login", req.url);\n  to.searchParams.set("next", req.nextUrl.pathname);\n  return NextResponse.redirect(to);\n}`, 'open_redirect:redirect'],
    ['the address of the request with another path', `${next}  const to = req.nextUrl.clone();\n  to.pathname = "/" + req.nextUrl.searchParams.get("p");\n  return NextResponse.redirect(to);\n}`, 'open_redirect:redirect'],
    ['one in Hono', 'app.get("/x", (c) => c.redirect(new URL("/done?s=" + c.req.query("s"), c.req.url).toString()));', 'open_redirect:redirect'],
    ['one to an address of the environment', 'app.get("/x", (req, res) => res.redirect(`${process.env.APP_URL}/items/${req.query.id}`));', 'open_redirect:redirect'],
    ['one to a constant of the program', 'import { APP_URL } from "./config";\napp.get("/x", (req, res) => res.redirect(APP_URL + "/items/" + req.query.id));', 'open_redirect:redirect'],
    ['one of a few written answers', route('  const denied = check(req.body.file);\n  if (denied) { res.status(403).send(denied); return; }') + 'function check(file) {\n  if (!file) return "file-missing";\n  return isOpen(file) ? null : "file-not-allowed";\n}', 'xss:send'],
    ['an answer out of a table', 'const TEXTS = { a: "not found", b: "not allowed" };\n' + route('  res.status(400).send(TEXTS[req.body.code]);'), 'xss:send'],
    ['an object, after a helper was given the response', route('  const file = findFile(req.body.id, res, "not-found");\n  res.send({ ok: true, name: file.name, id: req.body.id });'), 'xss:send'],
    ['an object kept in a name', route('  const answer = { ok: true, id: req.body.id };\n  res.status(200).send(answer);'), 'xss:send'],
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
    ['a client that takes a function', 'app.get("/", (req, res) => { const id = req.query.id; billing.request((api) => api.prices.retrieve(id)); });', 'ssrf:request'],
    ['a lock of the browser', 'await navigator.locks.request(req.query.n, async () => {});', 'ssrf:request'],
    ['a service worker of a page', `${worker}async function first(request) { return fetch(request); }`, 'ssrf:fetch'],
    ['the client of a test', `${test}test("reads", async ({ request }) => {\n  const res = await request.get(\`/api/\${id}\`);\n});`, 'ssrf:get'],
    ['fields added to a query', 'const newParams = new URLSearchParams();\nnewParams.append("a", req.query.a);', 'xss:append'],
    ['a file sent as it is', 'import fs from "fs";\nconst s = fs.createReadStream(p);\nres.type("text/html").send(s);', 'xss:send'],
    ['the shape of what a procedure answers', 'export const route = procedure\n  .input(ZIn)\n  .output(ZOut)\n  .mutation(async ({ input }) => save(input));', 'xss:output'],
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
    ['a base out of the request', `${next}  return NextResponse.redirect(new URL("/login", req.nextUrl.searchParams.get("site")));\n}`, 'open_redirect:redirect'],
    ['a path out of the request on the own base', `${next}  return NextResponse.redirect(new URL(req.nextUrl.searchParams.get("next"), req.url));\n}`, 'open_redirect:redirect'],
    ['a path that may name a host', `${next}  return NextResponse.redirect(new URL(\`/\${req.nextUrl.searchParams.get("p")}\`, req.url));\n}`, 'open_redirect:redirect'],
    ['an address whose host is set', `${next}  const to = new URL("/login", req.url);\n  to.host = req.nextUrl.searchParams.get("h");\n  return NextResponse.redirect(to);\n}`, 'open_redirect:redirect'],
    ['a copied address that is set whole', `${next}  const to = req.nextUrl.clone();\n  to.href = req.nextUrl.searchParams.get("h");\n  return NextResponse.redirect(to);\n}`, 'open_redirect:redirect'],
    ['an address changed under another name', `${next}  const to = new URL("/login", req.url);\n  const same = to;\n  same.host = req.nextUrl.searchParams.get("h");\n  return NextResponse.redirect(to);\n}`, 'open_redirect:redirect'],
    ['a base that a function of another file gives', `import { back } from "./back";\n${next}  return NextResponse.redirect(new URL("/login", back()));\n}`, 'open_redirect:redirect'],
    ['an address without a slash after the host', 'app.get("/x", (req, res) => res.redirect(`${process.env.APP_URL}${req.query.id}`));', 'open_redirect:redirect'],
    ['an answer that repeats the request', route('  const denied = check(req.body.file);\n  if (denied) { res.status(403).send(denied); return; }') + 'function check(file) {\n  if (!file) return "file-missing";\n  return "not allowed: " + file;\n}', 'xss:send'],
    ['an answer out of a table that is filled one level down', 'const STORE = { items: [] };\n' + route('  STORE.items.push(req.body.text);\n  res.status(400).send("<b>" + STORE[req.body.code]);'), 'xss:send'],
    ['an answer out of a table under a second name', 'const TEXTS = { a: "b" };\nconst all = TEXTS;\n' + route('  all.b = req.body.text;\n  res.status(400).send("<b>" + TEXTS[req.body.code]);'), 'xss:send'],
    ['an answer out of a table that is filled', 'const TEXTS = {};\nTEXTS.a = process.argv[2];\n' + route('  TEXTS.b = req.body.text;\n  res.status(400).send(TEXTS[req.body.code]);'), 'xss:send'],
    ['a text beside an object', route('  res.send(req.body.id ? req.body.id : { ok: true });'), 'xss:send'],
    ['an object sent as a page', route('  res.type("html");\n  res.send({ id: req.body.id });'), 'xss:send'],
    ['an object after a function that says it sets a page', route('  asHtml(res);\n  res.send({ id: req.body.id });'), 'xss:send'],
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
    ['a client that takes an address and a function', 'app.get("/", (req, res) => { const id = req.query.id; billing.request(id, (r) => r); });', 'ssrf:request'],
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

  it('keeps an output that is no part of a procedure', async () => {
    expect(await sinks('app.get("/", (req, res) => { page.output(req.query.q); });')).toContain('xss:output');
    expect(await sinks('app.get("/", (req, res) => { page.output(req.query.q).end(); });')).toContain('xss:output');
  });

  it.each([
    ['the request target', 'app.get("/a", (req, res) => { res.redirect(req.url); });'],
    ['the request target with a query', 'app.get("/a", (req, res) => { res.redirect(req.url + "?a=1"); });'],
    ['the request target in Koa', 'router.get("/a", (ctx) => { ctx.redirect(ctx.request.url); });'],
  ])('keeps a redirect to %s, which may start with two slashes', async (_what, code) => {
    expect(await sinks(code)).toContain('open_redirect:redirect');
  });

  it('keeps an extend that hands its arguments to a deep merge', async () => {
    const code = 'function extend(a, b) { return deepMerge(a, b); }\napp.post("/a", (req, res) => { extend(state, req.body); });';
    expect(await sinks(code)).toContain('prototype_pollution:extend');
  });
});
