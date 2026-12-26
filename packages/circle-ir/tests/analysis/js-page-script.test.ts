import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** What a page's own script does in the visitor's browser. */
describe('a script of a page', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (code: string, file = 'static/js/page.js'): Promise<string[]> => {
    const ir = await analyze(code, file, 'javascript');
    return (ir.taint.flows ?? []).map((f) => `${f.sink_type}@${f.sink_line}`);
  };
  const ssrf = async (code: string): Promise<boolean> => (await sinks(code)).some((s) => s.startsWith('ssrf'));
  const xss = async (code: string): Promise<boolean> => (await sinks(code)).some((s) => s.startsWith('xss'));

  const post = 'function send(url) {\n  return fetch(url, { method: "POST" });\n}\n';
  const url = 'const url = document.getElementById("base").getAttribute("href") + "/x";\nfetch(url);\n';

  it('makes its requests from the browser', async () => {
    expect(await ssrf(`${post}document.addEventListener("click", (e) => send(e.target.dataset.url));`)).toBe(false);
    expect(await ssrf(url)).toBe(false);
    expect(await ssrf(`import { a } from "./a.js";\n${url}`)).toBe(false);
    expect(
      await ssrf(
        `document.getElementById('go').addEventListener('click', () => { try { const u = document.getElementById('u').value; fetch(u); } catch (e) {} });`,
      ),
    ).toBe(false);
    expect(
      await ssrf(
        `try { const u = location.hash.slice(1); document.querySelector('#out').textContent = 'x'; fetch(u); } catch (e) {}`,
      ),
    ).toBe(false);
    expect(
      await ssrf(
        `document.getElementById('go').onclick = () => { try { const el = document.body; fetch(location.hash.slice(1)); } catch (e) {} };`,
      ),
    ).toBe(false);
    expect(
      await ssrf(
        `document.getElementById('go').addEventListener('click', () => { try { const el = document.body; fetch(location.hash.slice(1)); } catch (e) {} });`,
      ),
    ).toBe(false);
    expect(
      await ssrf(
        `document.getElementById('go').addEventListener('click', () => { try { const t = document.title; fetch(location.hash.slice(1)); } catch (e) {} });`,
      ),
    ).toBe(false);
  });

  it.each([
    ['loads a package', `const x = require("x");\n${post}document.body;`],
    ['imports a package', `import x from "x";\n${post}document.body;`],
    ['drives a browser', `${post}async function shot(page) { return page.evaluate(() => document.body.innerHTML); }`],
    ['names the page only in a text', `${post}const html = "document.getElementById('a')";`],
    ['names the page only in a comment', `${post}// document.getElementById("a")`],
    ['reads the server environment', `${post}const base = process.env.BASE;\ndocument.body;`],
    ['reads a request', `document.body;\napp.get("/", (req, res) => fetch(req.query.url));`],
    ['reads a request with short param names', `document.body;\nserver.on("request", (rq, rs) => fetch(rq.url));`],
    ['answers a request', `${post}const page = () => new Response(document.body);`],
    ['reads a document it parsed', `${post}const document = parse(text);\ndocument.querySelector("a");`],
    ['is given a document', `${post}function links(document) { return document.querySelector("a"); }`],
    ['does not touch the page', post],
    ['probes document inside try/catch', `const url = location.hash.slice(1);\ntry { document.body; fetch(url); } catch {}`],
    ['asks whether there is a page', `function send(url) {\n  const t = typeof document !== 'undefined' ? document.cookie : '';\n  return fetch(url, { headers: { t } });\n}`],
    ['asks whether there is a window', `${post}if (typeof window !== "undefined") document.addEventListener("click", send);`],
    ['asks the global object for a page', `${post}if (globalThis.document) document.body.append("x");`],
    ['reads a header', `document.body;\napp.x((req, res) => fetch(req.headers["x-url"]));`],
    ['reads the query of a context', `document.body;\nr.x(async (ctx) => { await fetch(ctx.query.url); });`],
    ['reads an event of a function service', `document.body;\nasync function handler(event) { return fetch(event.queryStringParameters.url); }`],
    ['is a worker', `document.body;\naddEventListener("fetch", (e) => e.respondWith(handle(e.request)));\nfunction handle(r) { return fetch(new URL(r.url).searchParams.get("u")); }`],
    ['offers a function', `${post}export async function load({ url }) { document.body; return send(url); }`],
    ['offers a function the old way', `${post}exports.send = send;\ndocument.body;`],
    ['says that it runs on the server', `"use server";\n${post}document.body;`],
    ['uses a server runtime in a template', `document.body;\nfunction f(p) { return fetch(\`\${process.env.BASE}/\${p}\`); }\n${post}`],
    ['is a test that drives a browser', `${post}browser.execute(() => document.body.innerHTML);`],
    ['sets the document', `${post}window.document = parse(t);\ndocument.body;`],
  ])('is not one when it %s', async (_name, code) => {
    const ir = await analyze(code, 'src/a.js', 'javascript');
    expect(ir.taint.sinks.some((s) => s.type === 'ssrf')).toBe(true);
  });

  it('runs a ready handler, which is no markup', async () => {
    expect(await xss('$(function() {\n  $.ajax({ url: window.location.href });\n});')).toBe(false);
    expect(await xss('jQuery(() => { track(location.href); });')).toBe(false);
    expect(await xss('$(async function () {\n  go(location.hash);\n});')).toBe(false);
  });

  it('still reads markup and selectors', async () => {
    expect(await xss('$(location.hash);')).toBe(true);
    expect(await xss('$("<b>" + location.hash + "</b>");')).toBe(true);
    expect(await xss('$(function () { return location.hash; }());')).toBe(true);
    expect(await xss('$(function () { return location.hash; }() || {});')).toBe(true);
    expect(await xss('$(function () {\n  $(location.hash).show();\n});')).toBe(true);
    expect(await xss('$(function () {\n  $("#a").html(location.hash);\n});')).toBe(true);
  });

  it('follows a link of its own page', async () => {
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("href");')).toBe(false);
    expect(await xss('const a = document.querySelector("a");\nif (a) { window.location.href = a.getAttribute(\'href\'); }')).toBe(false);
  });

  it.each([
    ['a second assignment on the line', `const a = document.querySelector("a");\nconst h = location.hash;\nif (a) location.href = a.getAttribute('href'); else location.href = h;`],
    ['an address the script wrote', `const a = document.querySelector("a");\na.setAttribute('href', location.hash.slice(1));\nlocation.href = a.getAttribute('href');`],
    ['a property the script wrote', `const a = document.querySelector("a");\na.href = location.hash.slice(1);\nlocation.href = a.getAttribute('href');`],
    ['a link out of a text', `const a = new DOMParser().parseFromString(location.hash, "text/html").querySelector("a");\nlocation.href = a.getAttribute('href');`],
  ])('keeps %s', async (_name, code) => {
    expect(await xss(code)).toBe(true);
  });

  it('keeps every other attribute and every changed value', async () => {
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("data-url");')).toBe(true);
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("href") + a.getAttribute("data-q");')).toBe(true);
  });
});
