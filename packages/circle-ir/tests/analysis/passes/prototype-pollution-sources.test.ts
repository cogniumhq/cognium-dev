/**
 * `prototype-pollution` (CWE-1321): where the key, or the merged object, is
 * read (`source`), the places it passes through (`steps`), one-key writes
 * through a lazily initialised first level (`slot.enabled = v`), and
 * recursive merges handed request input on the server.
 *
 * Fixtures in `tests/fixtures/prototype-pollution/`:
 *   - lazy-init-vulnerable.ts — every FLAG line gives exactly one finding, its
 *                               source is the SOURCE line before it
 *   - lazy-init-safe.ts       — `Map`, `Object.create(null)`, guard, allow-list,
 *                               constant key: zero
 *   - server-merge.js         — merge calls with request input: one finding per
 *                               FLAG line, the recursive write (STEP) a step
 *   - server-merge-safe.js    — guarded merge, `Object.hasOwn`, spread of a
 *                               `structuredClone`: zero
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import { detectPrototypePollution } from '../../../src/analysis/passes/prototype-pollution-pass.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../../fixtures/prototype-pollution');
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');
const marked = (code: string, mark: string) => code.split('\n').flatMap((l, i) => (l.includes(`// ${mark}`) ? [i + 1] : []));
type R = Awaited<ReturnType<typeof analyze>>;
const pp = (r: R) => (r.findings ?? []).filter((f) => f.rule_id === 'prototype-pollution');

describe('prototype-pollution: sources and steps', () => {
  it('browser keys through a lazily initialised alias: source, key binding and alias as steps', () => {
    const code = [
      'export function loadPrefs() {',
      '  const q = new URLSearchParams(window.location.search);',
      "  const group = q.get('group') || 'main';",
      "  const name = q.get('name') || 'theme';",
      "  const val = q.get('val') || '';",
      '  const store = { main: {}, side: {} };',
      '  const slot = store[group] || (store[group] = {});',
      '  slot[name] = val;',
      '  return store;',
      '}',
    ].join('\n');
    const [h] = detectPrototypePollution(code);
    expect(h).toMatchObject({ line: 8, shape: 'browser-keys', sourceLine: 2, alias: 'slot', input: 'browser' });
    expect(h.steps?.map((s) => s.line)).toEqual([3, 7]);
    expect(h.steps?.[0].note).toBe('`group` holds the browser input');
  });

  it('request keys destructured from the body: the destructuring is the source', () => {
    const code = [
      "app.post('/prefs', (req, res) => {",
      '  const { section, key, value } = req.body;',
      '  settings[section] = settings[section] || {};',
      '  settings[section][key] = value;',
      '});',
    ].join('\n');
    const [h] = detectPrototypePollution(code);
    expect(h).toMatchObject({ line: 4, shape: 'request-keys', sourceLine: 2, input: 'request', steps: [] });
  });

  it('request keys written inline: the write line is the source', () => {
    const [h] = detectPrototypePollution('app.post("/x", function save(req, res) {\n  store[req.body.a][req.body.b] = 1;\n});');
    expect(h).toMatchObject({ line: 2, shape: 'request-keys', sourceLine: 2, steps: [] });
  });

  it('a key derived in several bindings lists each of them', () => {
    const code = [
      "window.addEventListener('message', (event) => {",
      '  const msg = JSON.parse(event.data);',
      '  const group = msg.group;',
      '  settings[group][msg.key] = msg.value;',
      '});',
    ].join('\n');
    const [h] = detectPrototypePollution(code);
    expect(h).toMatchObject({ line: 4, sourceLine: 2 });
    expect(h.steps?.map((s) => s.line)).toEqual([3]);
  });

  it('analyze(): the finding carries `source` and `steps` with its file', async () => {
    await initAnalyzer();
    const code = fixture('lazy-init-vulnerable.ts');
    const [f] = pp(await analyze(code, 'composable.ts', 'typescript'));
    expect(f.source).toEqual({ file: 'composable.ts', line: 9 });
    expect(f.steps).toEqual([
      { file: 'composable.ts', line: 10, note: '`group` holds the browser input' },
      { file: 'composable.ts', line: 12, note: expect.stringContaining('`slot` is `prefs[…]`') },
    ]);
  });
});

describe('prototype-pollution: a property written through a lazily initialised first level', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('`slot.enabled = val` after `const slot = flags[group] || (flags[group] = {})`', () => {
    const code = [
      'export function loadFlags() {',
      '  const q = new URLSearchParams(window.location.search);',
      "  const group = q.get('group') || 'main';",
      "  const val = q.get('val') || '';",
      '  const flags = { main: {}, side: {} };',
      '  const slot = flags[group] || (flags[group] = {});',
      '  slot.enabled = val;',
      '  return flags;',
      '}',
    ].join('\n');
    const [h] = detectPrototypePollution(code);
    expect(h).toMatchObject({ line: 7, shape: 'browser-keys', target: 'flags', key: 'group', prop: 'enabled', sourceLine: 2 });
    expect(h.steps?.map((s) => s.line)).toEqual([3, 6]);
  });

  it('request input: `const bucket = cache[req.params.ns] ??= {}` then `bucket.updated = …`', () => {
    const code = [
      "app.put('/cache/:ns', (req, res) => {",
      '  const bucket = (cache[req.params.ns] ??= {});',
      '  bucket.updated = Date.now();',
      '});',
    ].join('\n');
    expect(detectPrototypePollution(code)).toMatchObject([{ line: 3, shape: 'request-keys', prop: 'updated', sourceLine: 2 }]);
  });

  it('lazy-init-vulnerable.ts: one high finding per FLAG line, each with its SOURCE line', async () => {
    const code = fixture('lazy-init-vulnerable.ts');
    const found = pp(await analyze(code, 'lazy-init-vulnerable.ts', 'typescript'));
    expect(found.map((f) => f.line)).toEqual(marked(code, 'FLAG'));
    expect(found.map((f) => f.source?.line)).toEqual(marked(code, 'SOURCE'));
    expect(found.every((f) => f.severity === 'high' && f.cwe === 'CWE-1321')).toBe(true);
  });

  it('lazy-init-safe.ts: no finding', async () => {
    expect(pp(await analyze(fixture('lazy-init-safe.ts'), 'lazy-init-safe.ts', 'typescript'))).toEqual([]);
  });

  it.each([
    ['a property of the object itself', "function f() { const g = location.hash.slice(1); settings.theme = g; }"],
    ['a nested property of the alias', "function f() { const g = location.hash.slice(1); const s = o[g] || (o[g] = {}); s.a.b = 1; }"],
    ['the alias compared, not written', "function f() { const g = location.hash.slice(1); const s = o[g]; return s.enabled === 1; }"],
    ['a method called on the alias', "function f() { const g = location.hash.slice(1); const s = o[g] || (o[g] = []); s.push(1); }"],
  ])('%s: no finding', (_label, code) => {
    expect(detectPrototypePollution(code)).toEqual([]);
  });
});

describe('prototype-pollution: recursive merge of request input on the server', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('server-merge.js: the merge calls are the findings, the request read the source, the write a step', async () => {
    const code = fixture('server-merge.js');
    const found = pp(await analyze(code, 'server-merge.js', 'javascript'));
    const [step] = marked(code, 'STEP');
    expect(found.map((f) => f.line)).toEqual(marked(code, 'FLAG'));
    expect(found.every((f) => f.severity === 'high' && f.cwe === 'CWE-1321')).toBe(true);
    const [first, second] = found;
    expect(first.source).toEqual({ file: 'server-merge.js', line: marked(code, 'SOURCE')[0] });
    expect(first.steps?.map((s) => s.line)).toEqual([first.source!.line + 1, step]);
    expect(first.steps?.[1].note).toContain('`deepMerge` writes each key');
    expect(second.source?.line).toBe(second.line);
    expect(second.steps?.map((s) => s.line)).toEqual([step]);
    expect(first.message).toContain('called with request input');
  });

  it('server-merge-safe.js: no finding', async () => {
    expect(pp(await analyze(fixture('server-merge-safe.js'), 'server-merge-safe.js', 'javascript'))).toEqual([]);
  });

  it('a merge with no request input stays one medium finding at its write', () => {
    const code = [
      'function deepMerge(t, s) { for (const k in s) { if (typeof s[k] === "object") t[k] = deepMerge(t[k] || {}, s[k]); else t[k] = s[k]; } return t; }',
      'router.post("/x", (req, res) => { res.json(deepMerge(base, defaults)); });',
    ].join('\n');
    expect(detectPrototypePollution(code)).toMatchObject([{ line: 1, shape: 'recursive-merge' }]);
    expect(detectPrototypePollution(code)[0].inputLine).toBeUndefined();
  });

  it('each call with request input is its own finding', () => {
    const code = [
      'function merge(t, s) { for (const k in s) { if (typeof s[k] === "object") t[k] = merge(t[k] || {}, s[k]); else t[k] = s[k]; } return t; }',
      'router.post("/a", (req, res) => { res.json(merge({}, req.body)); });',
      'router.post("/b", (req, res) => { const { patch } = req.body; res.json(merge({}, JSON.parse(patch))); });',
    ].join('\n');
    expect(detectPrototypePollution(code).map((h) => [h.line, h.sourceLine])).toEqual([[2, 2], [3, 3]]);
  });

  const MERGE = 'function merge(t, s) { for (const k in s) { if (typeof s[k] === "object") t[k] = merge(t[k] || {}, s[k]); else t[k] = s[k]; } return t; }';

  it('route parameters are not merge input: their keys are the route\'s own names', () => {
    const code = [
      MERGE,
      'router.get("/a/:section/:key", (req, res) => { res.json(merge({}, req.params)); });',
      'router.get("/b/:id", (req, res) => { const p = req.params; res.json(merge({}, p)); });',
    ].join('\n');
    expect(detectPrototypePollution(code).map((h) => [h.line, h.inputLine])).toEqual([[1, undefined]]);
  });

  it('route parameters as written keys still count: `obj[req.params.a][req.params.b] = v`', () => {
    const code = 'router.put("/:a/:b", (req, res) => { store[req.params.a][req.params.b] = req.body.v; res.end(); });';
    expect(detectPrototypePollution(code)).toMatchObject([{ line: 1, shape: 'request-keys', input: 'request' }]);
  });

  it('the parsed query string merged is speculative; parsed from JSON, or mixed with the body, it is not', async () => {
    const code = [
      MERGE,
      'router.get("/q", (req, res) => { res.json(merge({}, req.query)); });',
      'router.get("/j", (req, res) => { res.json(merge({}, JSON.parse(req.query.data))); });',
      'router.post("/m", (req, res) => { res.json(merge({}, { ...req.params, ...req.body })); });',
    ].join('\n');
    expect(detectPrototypePollution(code).map((h) => [h.line, h.speculative === true])).toEqual([[2, true], [3, false], [4, false]]);
    const shown = pp(await analyze(code, 'q.js', 'javascript'));
    expect(shown.map((f) => f.line)).toEqual([3, 4]);
    const all = pp(await analyze(code, 'q.js', 'javascript', { includeSpeculative: true }));
    expect(all.map((f) => [f.line, f.confidence])).toEqual([[2, 'medium'], [3, undefined], [4, undefined]]);
    expect(all[0].message).toContain('query parsers');
    expect(all[0].source).toEqual({ file: 'q.js', line: 2 });
  });

  it('the textbook merge with a plain-object test, handed a parsed body, is reported at the call', () => {
    const code = [
      'function merge(target, src) {',
      '  for (const k in src) {',
      '    if (src[k] && typeof src[k] === "object" && src[k].constructor === Object) {',
      '      if (!target[k]) target[k] = {};',
      '      merge(target[k], src[k]);',
      '    } else target[k] = src[k];',
      '  }',
      '  return target;',
      '}',
      'app.post("/p", (req, res) => { res.json(merge({}, JSON.parse(req.body.prefs))); });',
    ].join('\n');
    expect(detectPrototypePollution(code)).toMatchObject([{ line: 10, inputLine: 10, writeLine: 4, input: 'request' }]);
  });

  it('the merged object is the target, not the source: not handed input', () => {
    const code = [
      'function merge(t, s) { for (const k in s) { if (typeof s[k] === "object") t[k] = merge(t[k] || {}, s[k]); else t[k] = s[k]; } return t; }',
      'router.post("/a", (req, res) => { res.json(merge(req.body, DEFAULTS)); });',
    ].join('\n');
    expect(detectPrototypePollution(code).map((h) => [h.line, h.inputLine])).toEqual([[1, undefined]]);
  });
});
