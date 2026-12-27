/**
 * cognium-dev#1823 — JS/TS: a request value passed to a local helper credits a
 * sink in the helper only when the parameter, or a value built from it, can be
 * what the sink receives. When that cannot be judged, the finding stays.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jsSinkCallParts } from '../../src/analysis/taint-propagation.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = [
  "const express = require('express');",
  "const fs = require('fs');",
  "const path = require('path');",
  "const { exec } = require('child_process');",
  'const app = express();',
  "const DIR = 'data';",
  '',
].join('\n');
const withRoute = (helper: string, call = 'h(key)'): string =>
  `${HEAD}${helper}\napp.get('/x/:key', (req, res) => {\n  const key = req.params.key;\n  res.json(${call});\n});\n`;

async function flows(code: string, file = 'h.js'): Promise<string[]> {
  const r = await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript');
  return (r.taint.flows ?? [])
    .filter((f) => f.sink_type === 'path_traversal' || f.sink_type === 'command_injection')
    .map((f) => `${f.sink_type}@${f.sink_line}`);
}

const ISSUE = `function h(key) {
  const files = fs.readdirSync(DIR);
  const out = [];
  for (const file of files) {
    if (file.startsWith(key)) out.push(fs.readFileSync(\`\${DIR}/\${file}\`, 'utf8'));
  }
  return out;
}`;

describe('#1823 a sink in a helper the parameter does not reach', () => {
  it.each([
    ['the issue example', ISSUE],
    ['the issue example as an arrow function', ISSUE.replace('function h(key) {', 'const h = (key) => {').replace(/}$/, '};')],
    ['the test on its own line', ISSUE.replace(
      "if (file.startsWith(key)) out.push(fs.readFileSync(`${DIR}/${file}`, 'utf8'));",
      "if (file.startsWith(key)) {\n      out.push(fs.readFileSync(`${DIR}/${file}`, 'utf8'));\n    }")],
    ['a filter callback before the sink', `function h(key) {
  const files = fs.readdirSync(DIR);
  return files.filter(f => f.startsWith(key)).map(f => fs.readFileSync(\`\${DIR}/\${f}\`));
}`],
    ['a comparison with the parameter', `function h(key) {
  const out = [];
  for (const f of fs.readdirSync(DIR)) {
    if (f === key + '.json') out.push(fs.readFileSync(path.join(DIR, f)));
  }
  return out;
}`],
    ['a lookup that is not used by the sink', `function h(key) {
  const hit = fs.readdirSync(DIR).find(f => f.includes(key));
  return fs.readFileSync(path.join(__dirname, 'index.json'));
}`],
    ['a command built from module constants only', `function h(name) {
  if (!/^[a-z]+$/.test(name)) return 0;
  exec('ls -la ' + DIR);
  return name;
}`],
  ])('is not reported: %s', async (_name, helper) => {
    expect(await flows(withRoute(helper))).toEqual([]);
  });

  it('is not reported in TypeScript', async () => {
    const helper = ISSUE.replace('function h(key) {', 'function h(key: string): string[] {').replace('const out = [];', 'const out: string[] = [];');
    expect(await flows(withRoute(helper), 'h.ts')).toEqual([]);
  });
});

describe('#1823 a sink in a helper the parameter reaches is still reported', () => {
  it.each([
    ['passed to the sink', 'function h(key) {\n  return fs.readFileSync(key);\n}'],
    ['inside a call in the argument', 'function h(key) {\n  return fs.readFileSync(path.join(DIR, key));\n}'],
    ['through a local', "function h(key) {\n  const p = DIR + '/' + key;\n  return fs.readFileSync(p);\n}"],
    ['through an array it was pushed to', "function h(key) {\n  const parts = [DIR];\n  parts.push(key);\n  return fs.readFileSync(parts.join('/'));\n}"],
    ['through an object property', 'function h(key) {\n  const o = {};\n  o.name = key;\n  return fs.readFileSync(o.name);\n}'],
    ['through a loop over it', "function h(key) {\n  const out = [];\n  for (const part of key.split(',')) out.push(fs.readFileSync(part));\n  return out;\n}"],
    ['through a callback given it', "function h(key) {\n  const out = [];\n  key.split(',').forEach(p => out.push(fs.readFileSync(p)));\n  return out;\n}"],
    ['through a module variable', 'let current;\nfunction h(key) {\n  current = key;\n  return fs.readFileSync(current);\n}'],
    ['through a rest parameter', 'function h(...args) {\n  return fs.readFileSync(args[0]);\n}'],
    ['through `arguments`', 'function h() {\n  return fs.readFileSync(arguments[0]);\n}'],
    ['after a test of it on the same line', 'function h(key) {\n  const out = [];\n  if (key.length) out.push(fs.readFileSync(key));\n  return out;\n}'],
    ['into a command', "function h(name) {\n  exec('ls ' + name);\n  return 1;\n}"],
    ['inside a nested callback', 'function h(key, cb) {\n  fs.readdir(DIR, (e, files) => fs.readFile(path.join(DIR, key), cb));\n}'],
    ['through a Map', "function h(key) {\n  const m = new Map();\n  m.set('k', key);\n  return fs.readFileSync(m.get('k'));\n}"],
    ['through Object.assign', 'function h(key) {\n  const o = {};\n  Object.assign(o, { p: key });\n  return fs.readFileSync(o.p);\n}'],
    ['in an arrow function', 'const h = (key) => fs.readFileSync(`${DIR}/${key}`);'],
    ['in the sink of a chain that filters by it', 'function h(key) {\n  const files = fs.readdirSync(DIR);\n  return files.filter(f => f.startsWith(key)).map(f => fs.readFileSync(`${DIR}/${key}/${f}`));\n}'],
    ['through a module function that stores it', 'let state;\nfunction setS(v) { state = v; }\nfunction getS() { return state; }\nfunction h(key) {\n  setS(key);\n  return fs.readFileSync(getS());\n}'],
    ['in a loop that tests it', "function h(key) {\n  const out = [];\n  for (const file of fs.readdirSync(DIR)) {\n    if (file.startsWith(key)) out.push(fs.readFileSync(`${DIR}/${key}`, 'utf8'));\n  }\n  return out;\n}"],
    ['through `+=`', "function h(key) {\n  let p = DIR;\n  p += '/' + key;\n  return fs.readFileSync(p);\n}"],
    ['through a destructured array', 'function h(key) {\n  const [a] = [key];\n  return fs.readFileSync(a);\n}'],
    ['through a mapped listing', 'function h(key) {\n  const files = fs.readdirSync(DIR).map(f => f + key);\n  return files.map(f => fs.readFileSync(f));\n}'],
    ['inside a Promise executor', 'function h(key) {\n  return new Promise(r => fs.readFile(key, r));\n}'],
  ])('%s', async (_name, helper) => {
    expect((await flows(withRoute(helper))).length).toBeGreaterThan(0);
  });

  it('through a field of the class', async () => {
    const helper = 'class Svc {\n  read(key) {\n    this.k = key;\n    return fs.readFileSync(this.k);\n  }\n}\nconst svc = new Svc();';
    expect((await flows(withRoute(helper, 'svc.read(key)'))).length).toBeGreaterThan(0);
  });
});

describe('jsSinkCallParts', () => {
  const line = '  if (key.startsWith("a")) out.push(fs.readFileSync(path.join(DIR, key.trim()), "utf8")), log(key);';
  const call = (method_name: string, column: number) => ({ method_name, location: { line: 3, column } });
  const calls = [call('startsWith', 6), call('push', 27), call('readFileSync', 36), call('join', 52), call('trim', 67), call('log', 90)];

  it('keeps the sink call and the calls inside it', () => {
    const parts = jsSinkCallParts(calls, { method: 'readFileSync', callColumn: 36 }, line);
    expect(parts.map((c) => c.method_name)).toEqual(['readFileSync', 'join', 'trim']);
  });

  it('keeps every call when the sink call is not found', () => {
    expect(jsSinkCallParts(calls, { method: 'readFileSync', callColumn: 5 }, line)).toHaveLength(calls.length);
    expect(jsSinkCallParts(calls, { method: 'readFileSync' }, line)).toHaveLength(calls.length);
    expect(jsSinkCallParts(calls, { method: 'readFileSync', callColumn: 36 }, undefined)).toHaveLength(calls.length);
  });

  it('keeps the rest of the line when the call is not closed on it', () => {
    const open = '  out.push(fs.readFileSync(path.join(DIR,';
    const parts = jsSinkCallParts([call('push', 2), call('readFileSync', 11), call('join', 27)], { method: 'readFileSync', callColumn: 11 }, open);
    expect(parts.map((c) => c.method_name)).toEqual(['readFileSync', 'join']);
  });

  it('skips brackets inside strings', () => {
    const text = '  fs.readFileSync(")" + p), log(key);';
    const parts = jsSinkCallParts([call('readFileSync', 2), call('log', 29)], { method: 'readFileSync', callColumn: 2 }, text);
    expect(parts.map((c) => c.method_name)).toEqual(['readFileSync']);
  });
});
