import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { matchesPlainWordsOnly } from '../../src/analysis/js-checked-value.js';

/** A handler that refuses what is not on its list, or not of a fixed form. */
describe('a value checked before it is used', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const reported = async (body: string, top = ''): Promise<boolean> => {
    const code = `import express from "express";\nimport path from "path";\nimport { files, dir } from "./store.js";\n${top}\nconst app = express();\napp.get("/f/:pkg/:name", async (req, res) => {\n${body}\n});\n`;
    const ir = await analyze(code, 'src/app.js', 'javascript');
    return (ir.taint.flows ?? []).some((f) => f.sink_type === 'path_traversal' || f.sink_type === 'command_injection');
  };
  const name = 'const name = req.params.name;\n';
  const no = '{\n  return res.status(404).send("no");\n}\n';
  const send = 'return res.sendFile(path.join(dir, name));';

  it('reads an unchecked name', async () => {
    expect(await reported(name + send)).toBe(true);
  });

  it.each([
    ['a list', `${name}if (!files.includes(name)) ${no}${send}`],
    ['a list, on one line', `${name}if (!files.includes(name)) return res.status(404).end();\n${send}`],
    ['a set', `${name}if (!files.has(name)) ${no}${send}`],
    ['a list a call returns', `${name}if (!files.getFiles().includes(name)) ${no}${send}`],
    ['two names together', `${name}const pkg = req.params.pkg;\nif (!pkg || !files.includes(\`\${pkg}/\${name}\`)) ${no}return res.sendFile(path.join(dir, pkg, name));`],
    ['destructured names', `const { name } = req.params;\nif (!files.includes(name)) ${no}${send}`],
    ['a pattern with a name', `${name}const re = /^[0-9a-f]{16}$/;\nif (!re.test(name)) ${no}const sub = name.substring(0, 2);\nconst file = path.join(dir, sub, name);\nreturn res.sendFile(file);`],
  ])('accepts %s', async (_what, body) => {
    expect(await reported(body)).toBe(false);
  });

  it('accepts a pattern set at the top of the file', async () => {
    expect(await reported(`${name}if (!NAME.test(name)) ${no}${send}`, 'const NAME = /^[\\w-]+$/;')).toBe(false);
  });

  it('tells a declared name from a parameter elsewhere', async () => {
    expect(await reported(`${name}if (!files.includes(name)) ${no}const file = path.join(dir, name);\nreturn res.sendFile(file);`, 'function size(file) { return file.length; }')).toBe(false);
    expect(await reported(`${name}if (!files.includes(name)) ${no}const file = path.join(dir, name);\nreq.body.all.forEach((file) => res.sendFile(file));\nreturn res.sendFile(req.query.x);`)).toBe(true);
  });

  it.each([
    ['the check only logs', `${name}if (!files.includes(name)) {\n  console.log("odd");\n}\n${send}`],
    ['the check leaves only sometimes', `${name}if (!files.includes(name)) {\n  if (strict) return res.end();\n}\n${send}`],
    ['two things have to be wrong', `${name}if (!files.includes(name) && strict) ${no}${send}`],
    ['the check is the other way round', `${name}if (files.includes(name)) ${no}${send}`],
    ['a part of the name is looked for', `${name}if (!name.includes("..")) ${no}${send}`],
    ['the check is compared with something else', `${name}if (!files.open == files.includes(name)) ${no}${send}`],
    ['the list comes from the request', `${name}const list = req.query.list;\nif (!list.includes(name)) ${no}${send}`],
    ['the name is set again', `let name = req.params.name;\nif (!files.includes(name)) ${no}name = req.query.other;\n${send}`],
    ['another value joins in', `${name}const pkg = req.params.pkg;\nif (!files.includes(name)) ${no}return res.sendFile(path.join(dir, pkg, name));`],
    ['another value joins in directly', `${name}if (!files.includes(name)) ${no}return res.sendFile(path.join(dir, req.params.pkg, name));`],
    ['the check is in another block', `${name}if (strict) {\n  if (!files.includes(name)) ${no}}\n${send}`],
    ['the pattern lets a slash in', `${name}const re = /^[\\w./]+$/;\nif (!re.test(name)) ${no}${send}`],
    ['the pattern has no end', `${name}const re = /^[a-z]+/;\nif (!re.test(name)) ${no}${send}`],
    ['the check is in another case', `${name}switch (req.query.a) {\ncase "1":\n  if (!files.includes(name)) return res.end();\n  break;\ncase "2":\n  ${send}\n}`],
    ['the check runs only sometimes', `${name}if (strict) if (!files.includes(name)) return res.end();\n${send}`],
    ['the check is an else branch', `${name}if (strict) {\n  res.set("a", "b");\n} else if (!files.includes(name)) ${no}${send}`],
    ['the check is a loop body', `${name}for (const x of all) if (!files.includes(name)) return res.end();\n${send}`],
    ['the check throws and is caught', `${name}try { if (!files.includes(name)) throw new Error(); } catch (e) { log(e); }\n${send}`],
    ['the check leaves only a callback', `${name}all.forEach(() => { if (!files.includes(name)) return; });\n${send}`],
    ['the name is set again by destructuring', `let name = req.params.name;\nif (!files.includes(name)) ${no}[name] = [req.query.other];\n${send}`],
    ['the name is set again from an object', `let name = req.params.name;\nif (!files.includes(name)) ${no}({ name } = req.body);\n${send}`],
    ['a text is searched, not a list', `${name}if (!"abc/../x".includes(name)) ${no}${send}`],
  ])('keeps the finding when %s', async (_what, body) => {
    expect(await reported(body)).toBe(true);
  });

  it.each([
    ['a set', 'const seen = new Set();\napp.post("/u", (req, res) => { seen.add(req.body.id); });', 'seen.has(name)'],
    ['a map', 'const seen = new Map();\napp.post("/u", (req, res) => { seen.set(req.body.id, 1); });', 'seen.has(name)'],
    ['a list', 'const seen = [];\napp.post("/u", (req, res) => { const { id } = req.body; seen.push(id); });', 'seen.includes(name)'],
  ])('keeps the finding when requests fill %s', async (_what, fill, check) => {
    expect(await reported(`${name}if (!${check}) ${no}${send}`, `const app2 = express();\n${fill.replace('app.', 'app2.')}`)).toBe(true);
    const own = fill.replace(/app\.post.*/, check.startsWith('seen.has(') && fill.includes('Map') ? 'seen.set("a", 1);' : fill.includes('Set') ? 'seen.add("a");' : 'seen.push("a");');
    expect(await reported(`${name}if (!${check}) ${no}${send}`, own)).toBe(false);
  });

  it.each([
    ['a property', 'const store = { names: [] };\nfunction add(rq) { store.names.push(rq.body.n); }', 'store.names'],
    ['a member', 'function add(rq) { this.names.push(rq.body.n); }', 'this.names'],
    ['a member set whole', 'function add(request) { this.names = request.body.names; }', 'this.names'],
  ])('keeps the finding when requests fill %s', async (_what, fill, list) => {
    expect(await reported(`${name}if (!${list}.includes(name)) ${no}${send}`, fill)).toBe(true);
  });

  it('keeps an inner value of the same name', async () => {
    expect(await reported(`${name}if (!files.includes(name)) ${no}req.body.all.forEach((name) => {\n  res.sendFile(path.join(dir, name));\n});\nres.sendFile(path.join(dir, req.query.x));`)).toBe(true);
  });

  it.each([
    ['a set the file fills with fixed names', 'const seen = new Set();\nseen.add("a").add("b");', 'seen.has(name)'],
    ['a property of an object of the file', 'const store = { names: ["a"] };\nstore.names.push("b");', 'store.names.includes(name)'],
    ['the keys of an object', '', 'Object.keys(files).includes(name)'],
    ['a list written in the check', '', '["a", "b"].includes(name)'],
    ['a list read from disk', 'import fs from "fs";', 'fs.readdirSync(dir).includes(name)'],
  ])('accepts %s', async (_what, top, check) => {
    expect(await reported(`${name}if (!${check}) ${no}${send}`, top)).toBe(false);
  });

  it('accepts a list from a module whose settings the file writes elsewhere', async () => {
    const top = 'import pkgs from "./pkgs.js";\nconst theme = pkgs.theme("a");\npkgs.values.color = theme.color;\npkgs.values.name = "b";';
    expect(await reported(`${name}if (!pkgs.files().includes(name)) ${no}res.sendFile(path.join(pkgs.dir(name), name));`, top)).toBe(false);
    expect(await reported(`${name}if (!pkgs.files().includes(name)) ${no}res.sendFile(path.join(pkgs.dir(name), name));`, `${top}\nfunction set(req) { pkgs.values.dir = req.body.dir; }`)).toBe(true);
  });

  it('accepts a check in a loop', async () => {
    expect(await reported(`for (const name of req.body.all) {\n  if (!files.includes(name)) continue;\n  res.sendFile(path.join(dir, name));\n}`)).toBe(false);
  });

  const check = 'if (!files.includes(name)) return res.end();\n';
  const both = 'res.sendFile(path.join(dir, sub, name));';
  it.each([
    ['destructured beside a default', `const { a = 1, sub } = req.query;\n${both}`, ''],
    ['from a list', `const [a = 1, sub] = req.body;\n${both}`, ''],
    ['spread', 'res.sendFile(path.join(dir, name, ...req.body.more));', ''],
    ['read through this', 'res.sendFile(path.join(dir, name, this.req.query.sub));', ''],
    ['read through another name for the request', 'const { req: r } = res;\nres.sendFile(path.join(dir, name, r.query.sub));', ''],
    ['answered by a function of the file', 'res.sendFile(path.join(dir, name, load()));\nfunction load() { return req.query.x; }', ''],
    ['the default of a destructured setting', 'const { sub = req.query.sub } = cfg;\n'+both, 'import cfg from "./cfg.js";'],
    ['read by a helper for the request', 'res.sendFile(path.join(dir, name, cookies().get("sub").value));', 'import { cookies } from "next/headers";'],
    ['put into an object first', 'const o = {};\nObject.assign(o, req.query);\nres.sendFile(path.join(dir, name, o.sub));', ''],
    ['added to a property', 'const o = { sub: "a" };\no.sub += req.query.sub;\nres.sendFile(path.join(dir, name, o.sub));', ''],
    ['set by a loop without a declaration', `let sub = "";\nfor (sub of req.query.all) ${both}`, ''],
    ['of an outer name, in a function called earlier', `go();\nfunction go() { const other = req.query.x; res.sendFile(path.join(dir, name, other)); }`, ''],
  ])('keeps the finding when a value joins in: %s', async (_what, body, top) => {
    expect(await reported(name + check + body, top)).toBe(true);
  });

  it('keeps the finding in a declared function, which can run before the check', async () => {
    expect(await reported(`${name}go();\n${check}function go() {\n  ${send}\n}`)).toBe(true);
  });

  it.each([
    ['`!!`', `${name}if (!!files.includes(name)) return res.end();\n${send}`],
    ['a comma', `${name}if (!strict, !files.includes(name)) return res.end();\n${send}`],
    ['two spaces and an outer if', `${name}if  (strict) if (!files.includes(name)) return res.end();\n${send}`],
    ['a pattern with a bracket in it', `${name}if (strict) {\n  if (!files.includes(name)) return res.end();\n  x = y.split(/[{]/);\n}\n${send}`],
    ['a pattern with a quote in it', `${name}if (strict) {\n  if (!files.includes(name)) return res.end();\n  x = y.replace(/\`/g, "");\n}\n${send}`],
    ['the name set again with odd spacing', `let name = req.params.name;\n${check}name  =   req.query.other;\n${send}`],
    ['the name declared twice', `var name = "a";\n${check}var name = req.query.other;\n${send}`],
    ['the name decoded after the check', `${name}const re = /^[\\w-]+$/;\nif (!re.test(name)) return res.end();\nres.sendFile(path.join(dir, Buffer.from(name, "base64url").toString()));`],
  ])('is not misled by %s', async (_what, body) => {
    expect(await reported(body)).toBe(true);
  });

  it.each([
    ['(names || []).push(req.body.id);'], ['(req.body.a ? names : other).push(req.body.id);'], ['names.sort().push(req.body.id);'],
    ['names?.["push"](req.body.id);'], ['append(names, req.body.id);'], ['Object.values({ names })[0].push(req.body.id);'],
  ])('sees a list filled by %s', async (fill) => {
    expect(await reported(`${name}if (!names.includes(name)) return res.end();\n${send}`, `const names = ["a"];\nfunction put(req) { ${fill} }`)).toBe(true);
  });

  it.each([
    ['(store.a.names ||= []).push(req.body.id);'], ['append(store.a.names, req.body.id);'], ['Object.values(store)[0].names.push(req.body.id);'],
    ['for (const x of Object.values(store)) x.names.push(req.body.id);'], ['class K { list = store; }'],
  ])('sees a list in an object filled by %s', async (fill) => {
    expect(await reported(`${name}if (!store.a.names.includes(name)) return res.end();\n${send}`, `const store = { a: { names: ["a"] } };\nfunction put(req) { ${fill} }`)).toBe(true);
  });

  it.each([
    ['rooms.get("a").add(req.body.id);'], ['rooms.forEach((r) => r.add(req.body.id));'], ['for (const [, r] of rooms) r.add(req.body.id);'],
  ])('sees a set in a map filled by %s', async (fill) => {
    expect(await reported(`${name}if (!rooms.get("a").has(name)) return res.end();\n${send}`, `const rooms = new Map([["a", new Set()]]);\nfunction put(req) { ${fill} }`)).toBe(true);
  });

  it('accepts a list that the file only reads', async () => {
    const top = 'const names = ["a"];\nconst cfg = { dir: "x", names };\nlog(names.length, names.join());\nfor (const n of names) log(n);\nmkdir(...names);';
    expect(await reported(`${name}if (!names.includes(name)) return res.end();\n${send}`, top.replace(', names }', ' }'))).toBe(false);
    expect(await reported(`${name}if (!names.includes(name)) return res.end();\n${send}`, top)).toBe(true);
  });

  it.each([['_.includes(name, ".pdf")'], ['_.has(name, "length")']])('is not misled by a helper that looks into the name: %s', async (test) => {
    expect(await reported(`${name}if (!${test}) return res.end();\n${send}`, 'import _ from "lodash";')).toBe(true);
  });

  const cp = 'import { exec, execFile, spawn, spawnSync } from "child_process";';
  const plain = 'const re = /^[\\w-]+$/;\nif (!re.test(name)) return res.end();\n';
  it.each([
    ['exec(name);'], ['exec(`${name} --version`);'], ['spawn(name, []);'], ['const cmd = name + " -v";\nexec(cmd);'], ['exec([name, "-v"].join(" "));'],
    ['exec(" " + name);'], ['exec(` ${name} -v`);'], ['spawn("sh", ["-c", name]);'], ['spawn("/bin/bash", ["-c", name]);'], ['spawnSync("sh", ["-c", name]);'],
    ['execFile("bash", ["-c", name]);'], ['exec("sh -c " + name);'], ['exec(`sh -c ${name}`);'], ['exec("env " + name);'], ['exec("npx " + name);'],
    ['exec(`ls; ${name}`);'], ['exec(`ls && ${name}`);'], ['exec(`ls | ${name}`);'], ['exec("ls $(" + name + ")");'], ['exec(`cat x\n${name}`);'],
    ['spawn("ls", [";", name], { shell: true });'], ['spawn("ls", [name], { ...{ shell: true } });'],
  ])('keeps the finding when a pattern leaves the program open: %s', async (run) => {
    expect(await reported(name + plain + run, cp)).toBe(true);
    expect(await reported(name + check + run, cp)).toBe(false);
  });

  it('accepts a checked argument of a fixed program', async () => {
    expect(await reported(`${name}${plain}exec(\`ls \${name}\`);`, cp)).toBe(false);
    expect(await reported(`${name}${plain}spawn("ls", [name]);`, cp)).toBe(false);
    expect(await reported(`${name}${plain}spawn("ls", [name], { cwd: "/srv" });`, cp)).toBe(false);
  });

  it('accepts a named shell for exec, which always uses one, and not for spawn', async () => {
    expect(await reported(`${name}${plain}exec("ls " + name, { shell: "/bin/bash" });`, cp)).toBe(false);
    expect(await reported(`${name}${plain}exec("ls " + name, { shell: name });`, cp)).toBe(true);
    expect(await reported(`${name}${plain}spawn("ls", [name], { shell: "/bin/bash" });`, cp)).toBe(true);
  });

  it.each([
    ['name.split("-").join("/")'], ['name.replaceAll("_", "/")'], ['name.slice(0, 2)'], ['name[0], name[1]'], ['name.toLowerCase().replace("_", "/")'], ['LZ.decompress(name)'],
  ])('keeps the finding when text checked by a pattern is made into other text: %s', async (text) => {
    expect(await reported(`${name}const re = /^[\\w.-]{3,}$/;\nif (!re.test(name)) return res.end();\nconst p = path.join(dir, ${text});\nres.sendFile(p);`, 'import LZ from "lz";')).toBe(true);
  });

  it.each([
    ['const cfg = { names: "a,b" };', 'cfg.names.includes(name)'],
    ['const list = ["ab"];', 'list[0].includes(name)'],
    ['const { names } = { names: "a,b" };', 'names.includes(name)'],
    ['export const seen = new Set();', 'seen.has(name)'],
  ])('does not take for a list of the program: %s', async (top, list) => {
    expect(await reported(`${name}if (!${list}) return res.end();\n${send}`, top)).toBe(true);
  });

  it('does not take the letters of a list entry for a list', async () => {
    expect(await reported(`${name}for (const f of files) {\n  if (!f.includes(name)) continue;\n  res.sendFile(path.join(dir, name));\n}`)).toBe(true);
  });

  it.each([
    ['seen?.add(req.body.id);'], ['seen.add("a").add(req.body.id);'], ['seen\n  .add(req.body.id);'],
    ['const s = seen;\ns.add(req.body.id);'], ['req.body.ids.forEach(seen.add, seen);'], ['fill(seen, req);'],
  ])('sees a set filled by %s', async (fill) => {
    expect(await reported(`${name}if (!seen.has(name)) return res.end();\n${send}`, `const seen = new Set();\nfunction put(req) { ${fill} }`)).toBe(true);
  });

  it('knows a pattern of plain words', () => {
    for (const re of ['/^[0-9a-f]{16}$/', '/^[\\w-]+$/i', '/^(?:a|b)$/', '/^\\d+\\.png$/']) expect(matchesPlainWordsOnly(re)).toBe(true);
    for (const re of ['/^a|b$/', '/^.+$/', '/^[^/]+$/', '/^[+-z]+$/', '/^\\S+$/', '/^[a-z]+$/m', '/[a-z]+/', '/^[a-z ]+$/', '/^[\\w.-]+$/', '/^[\\w|-]+$/', '/^[(a|b)]+$/', '/^[a-z0-9\\.-z]+$/']) expect(matchesPlainWordsOnly(re)).toBe(false);
  });
});
