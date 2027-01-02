/**
 * cognium-dev#2103 — links that lead nowhere dangerous, and requests of a
 * Playwright test, next to the forms that stay reported.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const flows = async (code: string, types: RegExp, file = 'a.js'): Promise<string[]> =>
  ((await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript')).taint.flows ?? []).map(f => f.sink_type).filter(t => types.test(t));

describe('#2103 a helper that returns an address with encoded parts', () => {
  const xss = (helper: string): Promise<string[]> => flows(`${helper}
document.addEventListener("submit", function (e) {
  var v = Object.fromEntries(new FormData(e.target));
  window.location.href = link(v);
});
`, /^xss$/);

  it.each([
    'function link(v) { return "mailto:hello@example.com?subject=" + encodeURIComponent(v.subject); }',
    'function link(v) { return `mailto:hello@example.com?subject=${encodeURIComponent(v.subject)}`; }',
    'const link = (v) => "mailto:a@b.c?subject=" + encodeURIComponent(v.s) + "&body=" + encodeURIComponent(v.b);',
    'const link = (v) => (v.s ? "https://example.com/?q=" + encodeURIComponent(v.s) : "/");',
    'const link = (v) => "/search?q=" + encodeURIComponent(v.s);',
  ])('%s is not reported', async helper => {
    expect(await xss(helper)).toEqual([]);
  });

  it.each([
    'function link(v) { return "javascript:" + encodeURIComponent(v.subject); }',
    'function link(v) { return " javascript:go(" + encodeURIComponent(v.subject) + ")"; }',
    'function link(v) { return "data:text/html," + encodeURIComponent(v.subject); }',
    'function link(v) { if (v.next) return v.next; return "mailto:a@b.c?s=" + encodeURIComponent(v.s); }',
    'function link(v) { return v.base + "?s=" + encodeURIComponent(v.s); }',
    'function link(v) { return `${v.base}?s=${encodeURIComponent(v.s)}`; }',
    'function link(v) { return "mailto:a@b.c?s=" + encodeURIComponent(v.s) + v.t; }',
    'const encodeURIComponent = (x) => x; function link(v) { return "/a?s=" + encodeURIComponent(v.s) + v.t; }',
  ])('%s stays reported', async helper => {
    expect(await xss(helper)).not.toEqual([]);
  });

  it('the value may not complete the host', async () => {
    const ssrf = (start: string): Promise<string[]> => flows(`const app = require("express")();
const link = (v) => "${start}" + encodeURIComponent(v);
app.get("/", async (req, res) => { await fetch(link(req.query.u)); res.end(); });
`, /^ssrf$/);
    expect(await ssrf('https://example.com')).not.toEqual([]);
    expect(await ssrf('https://example.com/?u=')).toEqual([]);
  });
});

describe('#2103 a link to a file the page shows', () => {
  const xss = (script: string): Promise<string[]> => flows(`const video = document.querySelector("video");
const link = document.querySelector("a");
${script}
`, /^xss$/);

  it.each([
    'link.href = video.querySelector("source")?.getAttribute("src") || "";',
    'link.href = video.getAttribute("src");',
    "link.href = video?.getAttribute('src') ?? '';",
    'link.href = document.querySelector(".player > video source, audio").getAttribute("src");',
  ])('%s is not reported', async script => {
    expect(await xss(script)).toEqual([]);
  });

  it.each([
    'link.href = video.getAttribute("data-url");',
    'link.href = video.getAttribute("src") + location.hash;',
    'video.setAttribute("src", location.hash.slice(1));\nlink.href = video.getAttribute("src");',
    'video.src = new URLSearchParams(location.search).get("v");\nlink.href = video.getAttribute("src");',
    'Object.assign(video, { src: location.hash.slice(1) });\nlink.href = video.getAttribute("src");',
    'link.innerHTML = video.getAttribute("src");',
    'const f = document.querySelector("iframe");\nlink.href = f.getAttribute("src");',
    'let f = document.querySelector("video");\nf = document.querySelector("iframe");\nlink.href = f.getAttribute("src");',
    'link.href = document.querySelector("video, iframe").getAttribute("src");',
  ])('%s stays reported', async script => {
    expect(await xss(script)).not.toEqual([]);
  });
});

describe('#2103 requests of a Playwright test', () => {
  const request = (code: string, file = 'a.ts'): Promise<string[]> => flows(code, /^(?:ssrf|external_taint_escape)$/, file);
  const TEST = 'import { test } from "@playwright/test";\n';

  it('are the own client and the own page of the test', async () => {
    expect(await request(`${TEST}test("a", async ({ request }) => { const p = "/x"; await request.get(p); });\n`)).toEqual([]);
    expect(await request(`${TEST}test("a", async ({ page }) => {\n  await page.route("**/x", (route) => { const u = route.request().url(); return route.fulfill({ body: u }); });\n});\n`)).toEqual([]);
  });

  it.each([
    ['the npm package request', 'const request = require("request");\nconst app = require("express")();\napp.get("/", (req, res) => { request.get(req.query.u, (e, r, b) => res.json(b)); });\n', 'a.js'],
    ['its import', 'import request from "request";\nimport express from "express";\nconst app = express();\napp.get("/", (req, res) => { request.post(req.query.u as string, () => res.end()); });\n', 'a.ts'],
    ['a server in a test file', `${TEST}import http from "http";\nhttp.createServer(async (request, response) => { const u = new URL(request.url!, "http://x").searchParams.get("t"); await fetch(u!); response.end(); });\n`, 'a.ts'],
  ])('%s stays reported', async (_name, code, file) => {
    expect(await request(code, file)).not.toEqual([]);
  });
});
