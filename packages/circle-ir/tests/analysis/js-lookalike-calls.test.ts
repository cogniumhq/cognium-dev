import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Calls that share a name with a dangerous one. */
describe('look-alike calls', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (code: string): Promise<string[]> => {
    const ir = await analyze(code, 'src/a.js', 'javascript');
    return ir.taint.sinks.map((s) => `${s.type}:${s.method}`);
  };
  const lodash = 'import _ from "lodash";\n';
  const md = 'import { html } from "lit";\nimport { md } from "./md.js";\n';
  const child = 'import child from "child_process";\n';

  it.each([
    ['a promise', 'Promise.resolve(response.body);', 'ssrf:resolve'],
    ['a lodash search', `${lodash}_.find(clients, { token });`, 'nosql_injection:find'],
    ['a lit template', 'import { LitElement, html } from "lit";\nconst a = (q) => html`<p>${q}</p>`;', 'xss:html'],
    ['a lit template with loops, conditions and attributes', 'import { LitElement, html, nothing } from "lit";\nclass A extends LitElement {\n  render() {\n    const text = this.question || "Sure?";\n    return html`<ul class="menu ${this.open ? "open" : ""}" @click=${(e) => this.pick(e)}>${this.tags.map((tag) => html`<li id=${tag.id} ?hidden=${tag.off}>${tag.name}</li>`)}</ul><b>${text}</b>${this.more ? html`<i>${this.more}</i>` : nothing}`;\n  }\n}', 'xss:html'],
    ['moved nodes', 'const panel = document.querySelector(".panel");\nbox.append(...panel.children);', 'xss:append'],
    ['a required lodash', 'const _ = require("lodash");\n_.find(clients, { token });', 'nosql_injection:find'],
    ['the user\'s editor in this terminal', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file], { stdio: "inherit" });`, 'command_injection:spawn'],
    ['the user\'s editor', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);`, 'command_injection:spawn'],
    ['the user\'s editor on a path of the file', `${child}import path from "path";\nconst open = (dir) => { const f = path.join(dir, "notes.txt"); child.spawn(process.env.EDITOR || "vi", ["notes", f], { cwd: dir }); };`, 'command_injection:spawn'],
    ['the user\'s editor on a path of the project', `${child}import settings from "./settings.js";\nconst open = (name) => child.spawn(process.env.EDITOR || "vi", [settings.userFilePath(name)], { stdio: "inherit" });`, 'command_injection:spawn'],
    ['the user\'s editor beside other settings', `${child}const { HOME } = process.env;\nconst open = (file) => { child.fork("a.js", [], { env: { ...process.env, HOME } }); child.spawn(process.env.EDITOR || "vi", [file]); };`, 'command_injection:spawn'],
    ['the user\'s editor on a file the program names', `${child}import path from "path";\nfunction edit(file) {\n  child.spawn(process.env.EDITOR || "vi", [file]);\n}\nconst notes = path.join(home, "notes.txt");\nedit(notes);\napp.get("/x", (req, res) => res.json(req.query));`, 'command_injection:spawn'],
    ['the user\'s editor on an item of a command line tool', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nprogram.command("edit").action((item) => open(item.path));`, 'command_injection:spawn'],
    ['the user\'s editor passed on by name', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nconst names = ["a", "b"];\nnames.forEach(open);\nmodule.exports = { open };\napp.get("/x", (req, res) => res.json(req.query));`, 'command_injection:spawn'],
    ['the user\'s editor on a draft with a body', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nconst draft = {};\ndraft.path = tmp;\ndraft.body = "";\nopen(draft.path);`, 'command_injection:spawn'],
    ['the user\'s editor on a job with headers', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nconst jobs = [];\njobs.push({ path: tmp, headers: false });\nopen(jobs[0].path);`, 'command_injection:spawn'],
    ['the user\'s editor in a list of commands', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nconst commands = { edit: open, body: "Edit a file" };\nrun(commands);`, 'command_injection:spawn'],
    ['the user\'s editor on each file of the program', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nfor (const f of ["a", "b"]) open(f);\n["c"].forEach((f) => open(f));\nconst go = open.bind(null);\ngo("d");`, 'command_injection:spawn'],
    ['a lit template with a part of a parameter', 'import { html } from "lit";\nconst a = (tag) => { const { name } = tag; const owner = tag.owner; return html`<p>${name} ${owner.name}</p>`; };', 'xss:html'],
    ['a lit template with words of the file', 'import { html } from "lit";\nconst words = { yes: "Yes" };\nconst a = () => html`<p>${words.yes}</p>`;', 'xss:html'],
    ['nodes of a new element', 'const panel = document.createElement("div");\nbox.append(...panel.children);', 'xss:append'],
  ])('leaves out %s', async (_what, code, sink) => {
    expect(await sinks(code)).not.toContain(sink);
  });

  it.each([
    ['a name lookup', 'import dns from "dns";\ndns.promises.resolve(req.query.host);', 'ssrf:resolve'],
    ['a search called _ that is no lodash', 'const _ = db.collection("users");\n// not require("lodash")\n_.find({ token: req.query.t });', 'nosql_injection:find'],
    ['children the script filled itself', 'const panel = { children: ["<b>" + q] };\n$("#a").append(...panel.children);', 'xss:append'],
    ['a shell where the editor is not set', `${child}child.spawn(process.env.EDITOR || "bash", ["a"]);`, 'command_injection:spawn'],
    ['lit told so under another name', 'import { html } from "lit";\nimport { unsafeHTML as raw } from "lit/directives/unsafe-html.js";\nconst a = (q) => html`<p>${raw(q)}</p>`;', 'xss:html'],
    ['lit given a raw value', 'import { html } from "lit";\nconst a = (q) => { const v = unsafeHTML(q); return html`<p>${v}</p>`; };', 'xss:html'],
    ['lit filling a script', 'import { html } from "lit";\nconst a = (q) => html`<script>${q}</script>`;', 'xss:html'],
    ['a parameter called _', `${lodash}all.map((_) => _.find({ token: req.query.t }));`, 'nosql_injection:find'],
    ['the program lodash is not', 'import { db as _ } from "lodash";\n_.find({ token: req.query.t });', 'nosql_injection:find'],
    ['children of an answer', 'const panel = await (await fetch(u)).json();\n$("#a").append(...panel.children);', 'xss:append'],
    ['children of a parameter', 'function show(panel) { $("#a").append(...panel.children); }', 'xss:append'],
    ['lit given markup by a helper', 'import { html } from "lit";\nimport { md } from "./md.js";\nconst a = (q) => html`<p>${md(q)}</p>`;', 'xss:html'],
    ['lit given markup by a helper, kept in a name', 'import { html } from "lit";\nimport { md } from "./md.js";\nconst a = (q) => { const v = md(q); return html`<p>${v}</p>`; };', 'xss:html'],
    ['lit given markup in a loop', 'import { html } from "lit";\nimport { md } from "./md.js";\nconst a = (all) => html`<p>${all.map((q) => html`<b>${md(q)}</b>`)}</p>`;', 'xss:html'],
    ['lit filling a property that may take markup', 'import { html } from "lit";\nconst a = (q) => html`<x-view .content=${q}></x-view>`;', 'xss:html'],
    ['lit filling an address behind other attributes', 'import { html } from "lit";\nconst a = (q) => html`<a class="b"\n  xlink:href = \'${q}\'>x</a>`;', 'xss:html'],
    ['lit filling a tag name', 'import { html } from "lit";\nconst a = (q) => html`<${q}>x</a>`;', 'xss:html'],
    ['an html tag of the file beside lit', 'import { html as h } from "lit";\nconst html = String.raw;\nconst a = (q) => html`<p>${q}</p>`;', 'xss:html'],
    ['a program from the request beside the editor', `${child}child.spawn(req.query.p || process.env.EDITOR, ["a"]);`, 'command_injection:spawn'],
    ['an editor the file sets', `${child}process.env.EDITOR = req.query.e;\nchild.spawn(process.env.EDITOR, ["a"]);`, 'command_injection:spawn'],
    ['a command for the editor', `${child}child.spawn(process.env.EDITOR || "vi", ["-c", req.query.c]);`, 'command_injection:spawn'],
    ['editor arguments from the request', `${child}child.spawn(process.env.EDITOR || "vi", req.body.args, { stdio: "inherit" });`, 'command_injection:spawn'],
    ['editor arguments spread from the request', `${child}child.spawn(process.env.EDITOR || "vi", [...req.body.args]);`, 'command_injection:spawn'],
    ['one editor argument from the request', `${child}child.spawn(process.env.EDITOR || "vi", [req.body.f]);`, 'command_injection:spawn'],
    ['one editor argument from the request under a name', `${child}const f = req.body.f;\nchild.spawn(process.env.EDITOR || "vi", [f]);`, 'command_injection:spawn'],
    ['one editor argument taken out of the request', `${child}const { f } = req.body;\nchild.spawn(process.env.EDITOR || "vi", [f]);`, 'command_injection:spawn'],
    ['a command for the editor in a list with a name', `${child}const args = ["-c", req.body.f];\nchild.spawn(process.env.EDITOR || "vi", args, { stdio: "inherit" });`, 'command_injection:spawn'],
    ['a command for the editor under a name', `${child}const flag = "-c";\nchild.spawn(process.env.EDITOR || "vi", [flag, "a"]);`, 'command_injection:spawn'],
    ['a command for the editor in brackets', `${child}child.spawn(process.env.EDITOR || "vi", [("-c"), "a"]);`, 'command_injection:spawn'],
    ['a command for the editor put together', `${child}child.spawn(process.env.EDITOR || "vi", ["+" + cmd]);`, 'command_injection:spawn'],
    ['a command for the editor in a template', `${child}child.spawn(process.env.EDITOR || "vi", [\`-c\${cmd}\`]);`, 'command_injection:spawn'],
    ['a command for the editor behind a path', `${child}import path from "path";\nchild.spawn(process.env.EDITOR || "vi", [path.join("+", cmd)]);`, 'command_injection:spawn'],
    ['the editor on a file from the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { open(req.query.file); res.end(); });`, 'command_injection:spawn'],
    ['the editor on a file from the request, in a function', `${child}function edit(file) {\n  child.spawn(process.env.EDITOR || "vi", [file]);\n}\napp.post("/x", (req, res) => { edit(req.body.file); });`, 'command_injection:spawn'],
    ['the editor on a file from the request under a name', `${child}function edit(file) { child.spawn(process.env.EDITOR || "vi", [file]); }\napp.post("/x", (req, res) => { const { name } = req.body; const f = name.trim(); edit(f); });`, 'command_injection:spawn'],
    ['the editor on a file from the request through another function', `${child}function edit(file) { child.spawn(process.env.EDITOR || "vi", [file]); }\nconst show = (f) => edit(f);\napp.post("/x", (req, res) => { show(req.params.f); });`, 'command_injection:spawn'],
    ['the editor on a file from the request, in a method', `${child}class A {\n  open(file) { child.spawn(process.env.EDITOR || "vi", [file]); }\n  post(ctx) { this.open(ctx.query.file); }\n}`, 'command_injection:spawn'],
    ['the editor on a file from the request, in an object', `${child}const tools = { open: (file) => { child.spawn(process.env.EDITOR || "vi", [file]); } };\napp.post("/x", (req, res) => { tools.open(req.query.file); });`, 'command_injection:spawn'],
    ['the editor on a file from the request, in an options object', `${child}const open = ({ file }) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { open({ file: req.query.file }); });`, 'command_injection:spawn'],
    ['the editor on each file of the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { req.body.files.forEach(open); });`, 'command_injection:spawn'],
    ['the editor on each file of a list of the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const files = req.body.files; files.map(open); });`, 'command_injection:spawn'],
    ['the editor on a promised file of the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { Promise.resolve(req.query.file).then(open); });`, 'command_injection:spawn'],
    ['the editor through call', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { open.call(null, req.query.file); });`, 'command_injection:spawn'],
    ['the editor through bind', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { open.bind(null)(req.query.file); });`, 'command_injection:spawn'],
    ['the editor under another name', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const go = open; go(req.query.file); });`, 'command_injection:spawn'],
    ['the editor on a file of an object filled from the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const job = {}; job.file = req.query.file; open(job.file); });`, 'command_injection:spawn'],
    ['the editor on a file of a list filled from the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const list = []; list.push(req.query.file); open(list[0]); });`, 'command_injection:spawn'],
    ['the editor in a function with two names', `${child}const a = function b(file) { child.spawn(process.env.EDITOR || "vi", [file]); };\napp.post("/x", (req, res) => { a(req.query.f); });`, 'command_injection:spawn'],
    ['the editor on a lambda parameter', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nexports.handler = async (event) => { open(event.queryStringParameters.file); };`, 'command_injection:spawn'],
    ['the editor on a file of a loop over the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { for (const f of req.body.files) open(f); });`, 'command_injection:spawn'],
    ['the editor in a callback over files of the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { req.body.files.forEach((f) => open(f)); });`, 'command_injection:spawn'],
    ['the editor bound to another name', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const go = open.bind(null); go(req.query.file); });`, 'command_injection:spawn'],
    ['the editor on a job set from the request', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const job = { file: req.query.file }; open(job.file); });`, 'command_injection:spawn'],
    ['the editor on a job given the body', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\napp.post("/x", (req, res) => { const job = {}; job.body = req.body.file; open(job.body); });`, 'command_injection:spawn'],
    ['the editor on a file set twice', `${child}const open = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\nlet f = "a";\nf = req.query.f;\nopen(f);`, 'command_injection:spawn'],
    ['a path of the project made from the request', `${child}import settings from "./settings.js";\nchild.spawn(process.env.EDITOR || "vi", [settings.userFilePath(req.query.n)]);`, 'command_injection:spawn'],
    ['another answer of a module of the project', `${child}import settings from "./settings.js";\nconst open = (name) => child.spawn(process.env.EDITOR || "vi", [settings.command(name)]);`, 'command_injection:spawn'],
    ['settings under another name', `${child}const e = process.env;\ne.EDITOR = req.body.e;\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['settings taken out of process', `${child}const { env } = process;\nenv.EDITOR = req.body.e;\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['settings filled by a pattern', `${child}({ e: process.env.EDITOR } = req.body);\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['settings imported', `${child}import { env } from "node:process";\nenv.EDITOR = req.body.e;\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['settings of the global object', `${child}globalThis.process.env.EDITOR = req.body.e;\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['settings filled at once', `${child}Object.assign(process.env, req.body);\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['a process of the file', `${child}const process = { env: req.body };\nchild.spawn(process.env.EDITOR || "vi", ["a"]);`, 'command_injection:spawn'],
    ['lit given a helper\'s answer in a text', `${md}const a = (q) => html\`<p>\${\`\${md(q)}\`}</p>\`;`, 'xss:html'],
    ['lit given a part of a helper\'s answer', `${md}const a = (q) => {  return html\`<p>\${md(q).out}</p>\`; };`, 'xss:html'],
    ['lit given a part of a helper\'s answer with a name', `${md}const a = (q) => { const v = md(q); return html\`<p>\${v.out}</p>\`; };`, 'xss:html'],
    ['lit given a name out of a helper\'s answer', `${md}const a = (q) => { const { out } = md(q); return html\`<p>\${out}</p>\`; };`, 'xss:html'],
    ['lit given a name of that name', `${md}const a = (q) => { const v = md(q); const w = v; return html\`<p>\${w.out}</p>\`; };`, 'xss:html'],
    ['lit given an object with a helper\'s answer', `${md}const a = (q) => { const v = { out: md(q) }; return html\`<p>\${v.out}</p>\`; };`, 'xss:html'],
    ['lit given a list with a helper\'s answer', `${md}const a = (q) => { const v = [md(q)]; return html\`<p>\${v[0]}</p>\`; };`, 'xss:html'],
    ['lit given an object filled later', `${md}const a = (q) => { const v = {}; v.out = md(q); return html\`<p>\${v.out}</p>\`; };`, 'xss:html'],
    ['lit given a list filled later', `${md}const a = (q) => { const v = []; v.push(md(q)); return html\`<p>\${v}</p>\`; };`, 'xss:html'],
    ['lit given an object filled by a call', `${md}const a = (q) => { const v = {}; Object.assign(v, md(q)); return html\`<p>\${v.out}</p>\`; };`, 'xss:html'],
    ['nodes of an element that is not the page\'s', 'const p = vdom.createElement("x", location.hash);\n$("#a").append(...p.children);', 'xss:append'],
    ['nodes of a document of the file', 'const document = vdom;\nconst p = document.createElement("x");\n$("#a").append(...p.children);', 'xss:append'],
    ['an option that may be a shell', `${child}child.spawn(process.env.EDITOR || "vi", ["a"], { ...opts });`, 'command_injection:spawn'],
    ['a database search', `${lodash}db.collection("users").find({ token: req.query.t });`, 'nosql_injection:find'],
    ['lit told not to escape', 'import { html } from "lit";\nconst a = (q) => html`\n  <p>${unsafeHTML(q)}</p>`;', 'xss:html'],
    ['lit setting markup', 'import { html } from "lit";\nconst a = (q) => html`\n  <p .innerHTML=${q}></p>`;', 'xss:html'],
    ['lit setting an address', 'import { html } from "lit";\nconst a = (q) => html`<a href="${q}">x</a>`;', 'xss:html'],
    ['another html tag', 'import { html } from "./raw.js";\nconst a = (q) => html`<p>${q}</p>`;', 'xss:html'],
    ['markup beside the nodes', '$(box).append("<b>" + location.hash + "</b>");', 'xss:append'],
    ['another program from the settings', `${child}child.spawn(process.env.TOOL, ["a"]);`, 'command_injection:spawn'],
    ['the editor with options from elsewhere', `${child}const o = { shell: true };\nchild.spawn(process.env.EDITOR, ["a"], o);`, 'command_injection:spawn'],
    ['lit setting a handler', 'import { html } from "lit";\nconst a = (q) => html`<a onclick="${q}">x</a>`;', 'xss:html'],
    ['the editor through a shell', `${child}child.spawn(process.env.EDITOR, ["a"], { shell: true });`, 'command_injection:spawn'],
  ])('keeps %s', async (_what, code, sink) => {
    expect(await sinks(code)).toContain(sink);
  });

  it('follows a long chain of functions without running out of stack', async () => {
    const chain = Array.from({ length: 400 }, (_, i) => `const f${i + 1} = (x) => f${i}(x);`).join('\n');
    expect(await sinks(`${child}const f0 = (file) => child.spawn(process.env.EDITOR || "vi", [file]);\n${chain}`)).toContain('command_injection:spawn');
  });
});
