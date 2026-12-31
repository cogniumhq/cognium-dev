import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const express = 'import express from "express";\nconst app = express();\n';
const files = 'import fs from "node:fs";\nimport path from "node:path";\n';
const zod = 'import { z } from "zod";\nconst Base = z.object({});\n';
const web = 'import axios from "axios";\n';

beforeAll(async () => { await initAnalyzer(); });

const sinks = async (code: string): Promise<string[]> => {
  const ir = await analyze(code, 'src/a.ts', 'typescript');
  return ir.taint.sinks.map((s) => `${s.type}:${s.method}`);
};

/** Sinks that the form of the call rules out. */
describe('calls that a sink rule matches by name only', () => {
  it.each<[string, string, string]>([
    ['the request of a browser test', 'await page.route("**/api", (route) => { const url = new URL(route.request().url()); });', 'ssrf:request'],
    ['an answer msw gives', 'import { http, HttpResponse } from "msw";\nserver.use(http.get(url, () => HttpResponse.json({})));', 'ssrf:get'],
    ['a cache in a field with a declared type', `import { Redis } from "ioredis";\n${web}class A {\n  private readonly client: Redis;\n  async read(k: string) { return this.client.get(k); }\n}`, 'ssrf:get'],
    ['a cache a field is set to', 'import axios from "axios";\nimport { createClient } from "redis";\nclass A {\n  constructor() { this.client = createClient({ url }); }\n  read(k) { return this.client.get(k); }\n}', 'ssrf:get'],
    ['a named client of a cache class', 'import Redis from "./redis";\nconst v = await Redis.sharedClient.get(req.query.k);', 'ssrf:get'],
    ['a request of the page to its own address', 'import { html } from "lit";\nclass Box {\n  async load(p) {\n    const at = new URL(p, window.location.href);\n    return fetch(at);\n  }\n}', 'ssrf:fetch'],
    ['a request in a listener of the page', 'import x from "pkg";\ndocument.addEventListener("click", (event) => {\n  fetch(`/item/${event.target.dataset.id}`);\n});', 'ssrf:fetch'],
    ['a request of an Angular service', 'import { inject, Injectable } from "@angular/core";\nimport { HttpClient } from "@angular/common/http";\n@Injectable()\nexport class Items {\n  http = inject(HttpClient);\n  load(id) { return this.http.get(this.base + id); }\n}', 'ssrf:get'],
    ['a path taken apart', 'import path from "path";\nconst { name } = path.parse(req.query.f);', 'xpath_injection:parse'],
    ['a condition for an ORM, given by its name', 'const share = await Share.findOne({\n  ...options,\n  where,\n});', 'nosql_injection:findOne'],
    ['a property with a written name', 'Object.defineProperty(node, "value", { value: req.query.v });', 'mass_assignment:defineProperty'],
    ['a schema with more fields', `${zod}export const A = Base.extend({ id: z.string(), list: z.array(z.number()) });`, 'prototype_pollution:extend'],
    ['a test runner with more fixtures', 'import { test as base } from "@playwright/test";\nexport const test = base.extend({ user: async ({}, use) => { await use(process.env.USER); } });', 'prototype_pollution:extend'],
    ['a copy of one level by lodash', 'import { extend } from "lodash";\nextend(target, JSON.parse(text));', 'prototype_pollution:extend'],
    ['a merge of the class that names its fields', 'class A {\n  merge(patch) { return { id: patch.id, name: patch.name ?? this.name }; }\n  save(req) { return this.merge(req.body); }\n}', 'prototype_pollution:merge'],
    ['a file beside the program', `${files}const ROOT = path.join(__dirname, "..");\nconst page = fs.readFileSync(path.join(ROOT, "a.html"), "utf8");`, 'path_traversal:readFileSync'],
    ['files named in the calls of a helper', `${files}function read(rel) { return fs.readFileSync(path.join(__dirname, rel), "utf8"); }\nread("a.txt");\nfor (const f of ["b.txt", "c.txt"]) read(f);`, 'path_traversal:readFileSync'],
    ['a new folder for temporary files', `${files}import os from "node:os";\nconst dir = fs.mkdtempSync(path.join(os.tmpdir(), "a-"));\nfs.writeFileSync(path.join(dir, "a.txt"), text);`, 'path_traversal:writeFileSync'],
    ['a command written here', 'import { execSync } from "node:child_process";\nfor (const name of ["a", "b"]) execSync(`make ${name}`, { stdio: "inherit" });', 'command_injection:execSync'],
    ['a redirect to a path of the site', `${express}const login = (c) => { const n = c === "a" ? "a" : "b"; return \`/?client=\${n}\`; };\napp.get("/", (req, res) => { res.redirect(login(req.query.c)); });`, 'open_redirect:redirect'],
  ])('leaves out %s', async (_what, code, sink) => {
    expect(await sinks(code)).not.toContain(sink);
  });

  it.each<[string, string, string]>([
    ['a request to a given address', 'import request from "request";\napp.get("/", (req, res) => { request(req.query.u); });', 'ssrf:request'],
    ['a request of Node beside msw', 'import http from "http";\nimport { rest } from "msw";\nhttp.get(req.query.u);', 'ssrf:get'],
    ['a web client in a field', `import { Redis } from "ioredis";\n${web}class A {\n  http = axios.create();\n  read(u) { return this.http.get(u); }\n}`, 'ssrf:get'],
    ['a request of code that may have no page', 'import x from "pkg";\nasync function load(p) {\n  const base = typeof window === "undefined" ? p : window.location.origin;\n  return fetch(base);\n}', 'ssrf:fetch'],
    ['a request of a server with a value called window', 'import x from "pkg";\nasync function load(p, window) { return fetch(window.location.origin + p); }', 'ssrf:fetch'],
    ['a request to an address of a server request', 'async function load(req) { const u = req.query.u; return await window.fetch(u); }', 'ssrf:fetch'],
    ['a request of code that tries whether there is a page', 'const u = location.hash.slice(1);\ntry { document.body; fetch(u); } catch {}', 'ssrf:fetch'],
    ['a request of a page a server renders', 'import { renderToString } from "react-dom/server";\nimport { createRoot } from "react-dom/client";\napp.get("/", async (req, res) => { await fetch(req.query.u); });', 'ssrf:fetch'],
    ['an XPath that is parsed', 'import xpath from "xpath";\nconst e = xpath.parse(req.query.q);', 'xpath_injection:parse'],
    ['a condition itself', 'const u = await users.findOne({ name: req.body.name });', 'nosql_injection:findOne'],
    ['a condition that a later spread may replace', 'const u = await User.findOne({ where, ...req.query });', 'nosql_injection:findOne'],
    ['a property the request names', 'Object.defineProperty(node, req.query.k, { value: req.query.v });', 'mass_assignment:defineProperty'],
    ['a deep copy by jQuery', '$.extend(true, target, JSON.parse(text));', 'mass_assignment:extend'],
    ['a deep merge by lodash', 'import { merge } from "lodash";\nmerge(target, req.body);', 'prototype_pollution:merge'],
    ['a merge of the file that writes any key', 'function merge(a, b) { for (const k in b) a[k] = b[k]; return a; }\nmerge({}, req.body);', 'prototype_pollution:merge'],
    ['fields given as a whole', 'config.extend({ ...req.body });', 'prototype_pollution:extend'],
    ['a file the request names', `${files}app.get("/", (req, res) => { fs.readFile(path.join(__dirname, req.query.f), cb); });`, 'path_traversal:readFile'],
    ['a helper one call gives a request value', `${files}function read(rel) { return fs.readFileSync(path.join(__dirname, rel)); }\nread("a.txt");\napp.get("/", (req, res) => res.send(read(req.query.f)));`, 'path_traversal:readFileSync'],
    ['a helper that other files can call', `${files}export function read(rel) { return fs.readFileSync(path.join(__dirname, rel)); }\nread("a.txt");`, 'path_traversal:readFileSync'],
    ['a file found by a function that calls itself', `${files}const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {\n  const p = path.join(dir, d.name);\n  return d.isDirectory() ? walk(p) : [p];\n});\nwalk(process.argv[2]).map((file) => fs.readFileSync(file, "utf8"));`, 'path_traversal:readFileSync'],
    ['a file named in another file', `${files}const list = fs.readFileSync("list.txt", "utf8").split("\\n");\nfs.readFileSync(list[0]);`, 'path_traversal:readFileSync'],
    ['a copy from a place the request names', `${files}app.get("/", (req, res) => { fs.promises.copyFile(req.query.f, "a.txt"); });`, 'path_traversal:copyFile'],
    ['a command with a given argument', 'import { spawnSync } from "node:child_process";\napp.get("/", (req, res) => { spawnSync("sh", ["-c", req.query.c]); });', 'command_injection:spawnSync'],
    ['a redirect that may start with two slashes', `${express}app.get("/", (req, res) => { res.redirect("/" + req.query.p); });`, 'open_redirect:redirect'],
    ['a redirect a function passes on', `${express}const to = (c) => { if (!c) return "/"; return c; };\napp.get("/", (req, res) => { res.redirect(to(req.query.c)); });`, 'open_redirect:redirect'],
  ])('keeps %s', async (_what, code, sink) => {
    expect(await sinks(code)).toContain(sink);
  });
});

describe('what is read, and where', () => {
  const run = async (code: string) => {
    const ir = await analyze(code, 'src/a.js', 'javascript');
    const { sources, sinks: found, flows, sanitizers } = ir.taint;
    return { ir, flows: flows ?? [], findings: generateFindings(sources, found, ir.dfg, 'src/a.js', code, 'javascript', sanitizers, ir.types, flows) };
  };

  it('does not take what a file holds for its path', async () => {
    const { flows } = await run('const fs = require("fs");\nmodule.exports.load = rel => fs.readFileSync(rel, "utf8");\n');
    expect(flows.filter((f) => f.sink_type === 'path_traversal')).toEqual([]);
  });

  it('keeps a request value read on the line of the call', async () => {
    const { flows } = await run('const fs = require("fs");\napp.get("/", (req, res) => res.send(fs.readFileSync(req.query.f, "utf8")));\n');
    expect(flows.some((f) => f.sink_type === 'path_traversal')).toBe(true);
  });

  it('does not take a function for the value its body reads', async () => {
    const { ir, findings } = await run('it("opens", () => {\n  const child = document.createElement("b");\n  box.append(child);\n  expect(pick(history.location.search)).toEqual("a");\n});\n');
    expect(ir.taint.sources.map((s) => s.line)).not.toContain(1);
    expect(findings).toEqual([]);
  });

  it('keeps the handler that is given the request', async () => {
    const { findings } = await run('app.post("/a", async (req, res) => {\n  await users.findOne({ name: req.body.name });\n});\n');
    expect(findings.map((f) => f.type)).toContain('nosql_injection');
  });

  it('does not take a value read below a call for its argument', async () => {
    const { findings } = await run('import { exec } from "child_process";\nfunction load(req) {\n  exec(make());\n  const tab = req.body.t;\n  use(tab);\n}\n');
    expect(findings.filter((f) => f.type === 'command_injection')).toEqual([]);
  });

  it('keeps a value read below when its name is used', async () => {
    const { findings } = await run('for (;;) {\n  title.innerHTML = tab;\n  tab = location.hash;\n}\n');
    expect(findings.map((f) => f.type)).toContain('xss');
  });

  it('does not take a setting of the program for request data', async () => {
    const { ir } = await run('import * as config from "./config";\nimport axios from "axios";\nexport const load = (id) => axios.get(`${config.get("url")}item/${id}`);\n');
    expect(ir.taint.sources.filter((s) => s.type === 'plugin_param' || s.type === 'config_param')).toEqual([]);
  });

  it('does not report an answer of msw as a request at load time', async () => {
    const { ir } = await run('import { http } from "msw";\nhttp.get("https://a.example/x", () => null);\n');
    expect((ir.findings ?? []).filter((f) => f.rule_id === 'module-side-effect')).toEqual([]);
    const { ir: node } = await run('import http from "http";\nhttp.get("http://a.example/x", () => null);\n');
    expect((node.findings ?? []).filter((f) => f.rule_id === 'module-side-effect')).toHaveLength(1);
  });
});

describe('files that come with the program', () => {
  const readsFile = async (code: string): Promise<boolean> => {
    const ir = await analyze(code, 'src/a.js', 'javascript');
    return ir.taint.sources.some((s) => s.type === 'file_input');
  };
  const fsPath = 'const fs = require("fs");\nconst path = require("path");\n';

  it.each([
    ['a file beside the program', `${fsPath}db.query(fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8"));`],
    ['a script in the project', `${fsPath}vm.runInContext(fs.readFileSync("server/report.js", "utf8"), context);`],
    ['files a helper reads by written names', `${fsPath}const read = (rel) => fs.readFileSync(path.join(__dirname, "..", rel), "utf8");\nvm.runInContext(read("a.js"), context);\nvm.runInContext(read("b.js"), context);`],
  ])('does not take %s for input', async (_what, code) => {
    expect(await readsFile(code)).toBe(false);
  });

  it.each([
    ['a file named by a request', `${fsPath}app.get("/", (req, res) => { eval(fs.readFileSync(path.join(__dirname, req.query.f), "utf8")); });`],
    ['a file the program fills', `${fsPath}eval(fs.readFileSync(path.join(__dirname, "rules.json"), "utf8"));`],
    ['an uploaded file', `${fsPath}eval(fs.readFileSync(path.join(__dirname, "uploads", "a.js"), "utf8"));`],
    ['a file elsewhere on the machine', `${fsPath}eval(fs.readFileSync("/srv/share/a.js", "utf8"));`],
    ['a file named by the environment', `${fsPath}eval(fs.readFileSync(process.env.RULES, "utf8"));`],
    ['a helper that other files give a name', `${fsPath}exports.run = (rel) => eval(fs.readFileSync(path.join(__dirname, rel), "utf8"));`],
  ])('takes %s for input', async (_what, code) => {
    expect(await readsFile(code)).toBe(true);
  });
});
