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
  });

  it.each([
    ['loads a package', `const x = require("x");\n${post}document.body;`],
    ['imports a package', `import x from "x";\n${post}document.body;`],
    ['drives a browser', `${post}async function shot(page) { return page.evaluate(() => document.body.innerHTML); }`],
    ['names the page only in a text', `${post}const html = "document.getElementById('a')";`],
    ['names the page only in a comment', `${post}// document.getElementById("a")`],
    ['reads the server environment', `${post}const base = process.env.BASE;\ndocument.body;`],
    ['reads a request', `document.body;\napp.get("/", (req, res) => fetch(req.query.url));`],
    ['answers a request', `${post}const page = () => new Response(document.body);`],
    ['reads a document it parsed', `${post}const document = parse(text);\ndocument.querySelector("a");`],
    ['is given a document', `${post}function links(document) { return document.querySelector("a"); }`],
    ['does not touch the page', post],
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
    expect(await xss('$(function () {\n  $(location.hash).show();\n});')).toBe(true);
    expect(await xss('$(function () {\n  $("#a").html(location.hash);\n});')).toBe(true);
  });

  it('follows a link of its own page', async () => {
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("href");')).toBe(false);
    expect(await xss('const a = document.querySelector("a");\nif (a) { window.location.href = a.getAttribute(\'href\'); }')).toBe(false);
  });

  it('keeps every other attribute and every changed value', async () => {
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("data-url");')).toBe(true);
    expect(await xss('const a = document.querySelector("a");\nlocation.href = a.getAttribute("href") + a.getAttribute("data-q");')).toBe(true);
  });
});
