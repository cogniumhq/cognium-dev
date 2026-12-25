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
  const child = 'import child from "child_process";\n';

  it.each([
    ['a promise', 'Promise.resolve(response.body);', 'ssrf:resolve'],
    ['a lodash search', `${lodash}_.find(clients, { token });`, 'nosql_injection:find'],
    ['a lit template', 'import { LitElement, html } from "lit";\nconst a = (q) => html`<p>${q}</p>`;', 'xss:html'],
    ['a lit template with loops, conditions and attributes', 'import { LitElement, html, nothing } from "lit";\nclass A extends LitElement {\n  render() {\n    const text = this.question || "Sure?";\n    return html`<ul class="menu ${this.open ? "open" : ""}" @click=${(e) => this.pick(e)}>${this.tags.map((tag) => html`<li id=${tag.id} ?hidden=${tag.off}>${tag.name}</li>`)}</ul><b>${text}</b>${this.more ? html`<i>${this.more}</i>` : nothing}`;\n  }\n}', 'xss:html'],
    ['moved nodes', 'const panel = document.querySelector(".panel");\nbox.append(...panel.children);', 'xss:append'],
    ['a required lodash', 'const _ = require("lodash");\n_.find(clients, { token });', 'nosql_injection:find'],
    ['the user\'s editor in this terminal', `${child}child.spawn(process.env.EDITOR || "vi", args, { stdio: "inherit" });`, 'command_injection:spawn'],
    ['the user\'s editor', `${child}child.spawn(process.env.EDITOR || "vi", [file]);`, 'command_injection:spawn'],
  ])('leaves out %s', async (_what, code, sink) => {
    expect(await sinks(code)).not.toContain(sink);
  });

  it.each([
    ['a name lookup', 'import dns from "dns";\ndns.promises.resolve(req.query.host);', 'ssrf:resolve'],
    ['a search called _ that is no lodash', 'const _ = db.collection("users");\n// not require("lodash")\n_.find({ token: req.query.t });', 'nosql_injection:find'],
    ['children the script filled itself', 'const panel = { children: ["<b>" + q] };\n$("#a").append(...panel.children);', 'xss:append'],
    ['a shell where the editor is not set', `${child}child.spawn(process.env.EDITOR || "bash", ["-c", file]);`, 'command_injection:spawn'],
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
    ['a program from the request beside the editor', `${child}child.spawn(req.query.p || process.env.EDITOR, [file]);`, 'command_injection:spawn'],
    ['an editor the file sets', `${child}process.env.EDITOR = req.query.e;\nchild.spawn(process.env.EDITOR, [file]);`, 'command_injection:spawn'],
    ['a command for the editor', `${child}child.spawn(process.env.EDITOR || "vi", ["-c", req.query.c]);`, 'command_injection:spawn'],
    ['an option that may be a shell', `${child}child.spawn(process.env.EDITOR || "vi", [file], { ...opts });`, 'command_injection:spawn'],
    ['a database search', `${lodash}db.collection("users").find({ token: req.query.t });`, 'nosql_injection:find'],
    ['lit told not to escape', 'import { html } from "lit";\nconst a = (q) => html`\n  <p>${unsafeHTML(q)}</p>`;', 'xss:html'],
    ['lit setting markup', 'import { html } from "lit";\nconst a = (q) => html`\n  <p .innerHTML=${q}></p>`;', 'xss:html'],
    ['lit setting an address', 'import { html } from "lit";\nconst a = (q) => html`<a href="${q}">x</a>`;', 'xss:html'],
    ['another html tag', 'import { html } from "./raw.js";\nconst a = (q) => html`<p>${q}</p>`;', 'xss:html'],
    ['markup beside the nodes', '$(box).append("<b>" + location.hash + "</b>");', 'xss:append'],
    ['another program from the settings', `${child}child.spawn(process.env.TOOL, [file]);`, 'command_injection:spawn'],
    ['the editor with options from elsewhere', `${child}const o = { shell: true };\nchild.spawn(process.env.EDITOR, [req.query.f], o);`, 'command_injection:spawn'],
    ['lit setting a handler', 'import { html } from "lit";\nconst a = (q) => html`<a onclick="${q}">x</a>`;', 'xss:html'],
    ['the editor through a shell', `${child}child.spawn(process.env.EDITOR, [req.query.f], { shell: true });`, 'command_injection:spawn'],
  ])('keeps %s', async (_what, code, sink) => {
    expect(await sinks(code)).toContain(sink);
  });
});
