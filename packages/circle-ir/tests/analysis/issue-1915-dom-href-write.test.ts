/**
 * cognium-dev#1915 — `el.href = x` with `x` from the address of the page is
 * DOM XSS: a `javascript:` URL runs when the link is clicked. The rules are
 * those of a JSX `href` (jsx-url-attribute-gate.ts).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = 'const params = new URLSearchParams(location.search);\nconst next = params.get("next");\n';
const xss = async (code: string, file = 'page.js'): Promise<number> =>
  (await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript')).taint.flows.filter((f) => f.sink_type === 'xss').length;
const inFunction = (code: string): string => `function apply() {\n${code}\n}\n`;

describe('#1915 a DOM .href write', () => {
  it.each([
    ['an element read by id', 'const el = document.getElementById("link");\nel.href = next;'],
    ['an element read in place', 'document.querySelector("a.next").href = next;'],
    ['an element made as a link', 'const a = document.createElement("a");\na.href = next;'],
    ['a member', 'this.link.href = next;'],
    ['the parameter read in place', 'const el = document.getElementById("link");\nel.href = params.get("next");'],
    ['the hash', 'const el = document.getElementById("link");\nel.href = location.hash.slice(1);'],
    ['the value with a suffix', 'const el = document.getElementById("link");\nel.href = next + "?from=1";'],
    ['a default beside the value', 'const el = document.getElementById("link");\nel.href = next || "/home";'],
    ['a link that is also a URL elsewhere', 'let a = new URL("/x", location.origin);\na = document.getElementById("link");\na.href = next;'],
  ])('is xss: %s', async (_what, body) => {
    expect(await xss(HEAD + body)).toBeGreaterThan(0);
    expect(await xss(inFunction(HEAD + body))).toBeGreaterThan(0);
  });

  it('is xss behind a check of the scheme by its text', async () => {
    expect(await xss(inFunction(`${HEAD}const el = document.getElementById("link");\nif (next.indexOf("javascript:") !== 0) {\n  el.href = next;\n}`))).toBeGreaterThan(0);
  });

  it('is xss beside the address of a file', async () => {
    expect(await xss(inFunction(`${HEAD}const file = URL.createObjectURL(new Blob(["x"]));\nconst a = document.createElement("a");\na.href = next || file;`))).toBeGreaterThan(0);
  });

  it('is xss in TypeScript, with a cast', async () => {
    expect(await xss(`${HEAD}(document.getElementById("link") as HTMLAnchorElement).href = next as string;`, 'page.ts')).toBeGreaterThan(0);
  });

  it.each([
    ['a fixed address', 'const el = document.getElementById("link");\nel.href = "/home";\nconsole.log(next);'],
    ['a value behind a path', 'const el = document.getElementById("link");\nel.href = "/login?next=" + next;'],
    ['a value behind a path, in a template', 'const el = document.getElementById("link");\nel.href = `/login?next=${next}`;'],
    ['a mail address', 'const el = document.getElementById("link");\nel.href = "mailto:" + next;'],
    ['an encoded value', 'const el = document.getElementById("link");\nel.href = encodeURIComponent(next);'],
    ['a checked address', 'const el = document.getElementById("link");\nif (/^https?:\\/\\//.test(next)) {\n  el.href = next;\n}'],
    ['a checked scheme', 'const el = document.getElementById("link");\nconst u = new URL(next, location.origin);\nif (u.protocol === "https:") el.href = u.href;'],
    ['the address of the page', 'const el = document.getElementById("link");\nel.href = location.href;'],
    ['the referrer', 'const el = document.getElementById("link");\nel.href = document.referrer;'],
    ['a URL object', 'const u = new URL(location.origin);\nu.href = next;\nfetch(u);'],
    ['a style sheet', 'const css = document.createElement("link");\ncss.href = next;'],
    ['a comparison', 'const el = document.getElementById("link");\nif (el.href === next) el.className = "on";'],
    ['a navigation, which is an open redirect', 'location.href = next;'],
    ['a file made in the page', 'const a = document.createElement("a");\na.href = URL.createObjectURL(new Blob([next]));\na.click();'],
    ['a file made in the page, by name', 'const file = new Blob([next]);\nconst u = window.URL.createObjectURL(file);\nconst a = document.createElement("a");\na.href = u;\na.click();'],
  ])('is no xss: %s', async (_what, body) => {
    expect(await xss(HEAD + body)).toBe(0);
    expect(await xss(inFunction(HEAD + body))).toBe(0);
  });

  it('is no xss with an address the server sent', async () => {
    expect(await xss('async function save(id) {\n  const res = await fetch("/api/files/" + id);\n  const data = await res.json();\n  const a = document.createElement("a");\n  a.href = data.downloadUrl;\n  a.click();\n}\n')).toBe(0);
  });

  it.each([
    ['an object a server answers with', 'const express = require("express");\nconst app = express();\napp.get("/x", (req, res) => {\n  const link = {};\n  link.href = req.query.next;\n  res.json(link);\n});\n'],
    ['the options of a request', 'module.exports = (req, res, opts) => {\n  opts.href = req.query.u;\n  res.json(opts);\n};\n'],
    ['an object in a page', 'function f() {\n  const item = { title: "x" };\n  item.href = new URLSearchParams(location.search).get("u");\n  return item;\n}\n'],
    ['a link made to read an address', 'function host() {\n  const u = new URLSearchParams(location.search).get("u");\n  const a = document.createElement("a");\n  a.href = u;\n  return a.hostname + a.pathname;\n}\n'],
    ['what the visitor types', 'function preview() {\n  const v = document.getElementById("url").value;\n  document.getElementById("preview").href = v;\n}\n'],
    ['what the page stored', 'function theme() {\n  const t = localStorage.getItem("css");\n  document.getElementById("theme").href = t;\n}\n'],
  ])('is no xss: %s', async (_what, code) => {
    expect(await xss(code)).toBe(0);
  });

  it.each([
    ['a link made here and clicked', '  a.href = u;\n  a.click();'],
    ['a link made here and added to the page', '  a.href = u;\n  document.body.appendChild(a);'],
    ['a link made here and returned', '  a.href = u;\n  return a;'],
    ['a link made here, read and added', '  a.href = u;\n  console.log(a.hostname);\n  list.append(a);'],
  ])('is xss: %s', async (_what, body) => {
    expect(await xss(`function f(list) {\n  const u = new URLSearchParams(location.search).get("u");\n  const a = document.createElement("a");\n${body}\n}\n`)).toBeGreaterThan(0);
  });

  it('is xss with a value from a message', async () => {
    expect(await xss('window.addEventListener("message", (event) => {\n  const u = event.data;\n  document.getElementById("link").href = u;\n});\n')).toBeGreaterThan(0);
  });

  it('keeps an innerHTML write on the same row', async () => {
    expect(await xss(`${HEAD}const el = document.getElementById("link");\nel.href = "/home"; el.innerHTML = next;`)).toBeGreaterThan(0);
  });

  it('is reported at full confidence in a project on React 19', async () => {
    const r = await analyze(`${HEAD}document.getElementById("link").href = next;\n`, 'page.js', 'javascript', {
      dependencyContext: { js: { packageJson: '{"dependencies":{"react-dom":"19.0.0"}}' } },
    });
    const flows = r.taint.flows.filter((f) => f.sink_type === 'xss');
    expect(flows.length).toBeGreaterThan(0);
    expect(flows.every((f) => !f.tags?.includes('react-19:javascript-url-blocked'))).toBe(true);
  });
});
