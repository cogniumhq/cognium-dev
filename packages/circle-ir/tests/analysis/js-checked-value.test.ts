import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { matchesPlainWordsOnly } from '../../src/analysis/js-checked-value.js';

/** A handler that refuses what is not on its list, or not of a fixed form. */
describe('a value checked before it is used', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const reported = async (body: string, top = ''): Promise<boolean> => {
    const code = `import express from "express";\nimport path from "path";\nimport { files, dir } from "./store.js";\n${top}\nconst app = express();\napp.get("/f/:pkg/:name", async (req, res) => {\n${body}\n});\n`;
    const ir = await analyze(code, 'src/app.js', 'javascript');
    return (ir.taint.flows ?? []).some((f) => f.sink_type === 'path_traversal');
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
    expect(await reported(`${name}if (!${list}.includes(name)) ${no}${send}`)).toBe(false);
  });

  it('keeps an inner value of the same name', async () => {
    expect(await reported(`${name}if (!files.includes(name)) ${no}req.body.all.forEach((name) => {\n  res.sendFile(path.join(dir, name));\n});\nres.sendFile(path.join(dir, req.query.x));`)).toBe(true);
  });

  it('knows a pattern of plain words', () => {
    for (const re of ['/^[0-9a-f]{16}$/', '/^[\\w-]+$/i', '/^(?:a|b)$/', '/^\\d+\\.png$/']) expect(matchesPlainWordsOnly(re)).toBe(true);
    for (const re of ['/^a|b$/', '/^.+$/', '/^[^/]+$/', '/^[+-z]+$/', '/^\\S+$/', '/^[a-z]+$/m', '/[a-z]+/', '/^[a-z ]+$/', '/^[\\w.-]+$/']) expect(matchesPlainWordsOnly(re)).toBe(false);
  });
});
