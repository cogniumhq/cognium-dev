/**
 * cognium-dev#1876: which `Map` a `named.set(…)` writes to is looked up in the
 * scopes around the write. One that is gone when its function returns is no
 * shared cache, whatever else in the file has the same name.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const WRITE = 'named.set(req.query.k, req.query.v);';
const MODULE = 'const named = new Map();\n';
const local = (more = ''): string => `function a(req, res) {\n  const named = new Map();\n  ${WRITE}\n${more}}\n`;

async function reported(code: string, language: 'javascript' | 'typescript' = 'javascript'): Promise<boolean> {
  const ir = await analyze(code, language === 'typescript' ? 'src/a.ts' : 'src/a.js', language);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === 'cache_poisoning')
    || (ir.findings ?? []).some((f) => f.rule_id === 'cache_poisoning');
}

describe('#1876 a Map that lives in one function', () => {
  it.each([
    ['another function has a parameter of the name', `${local()}function b(named) {\n  return named;\n}\n`],
    ['a method has a parameter of the name', `${local()}class K { size(named) { return named.size; } }\n`],
    ['another function passes its own variable of the name', `${local()}function b(x) {\n  const named = x.y;\n  send(named);\n}\n`],
    ['it hides a Map of the module', MODULE + local()],
    ['it hides a Map of the module in a nested function', `${MODULE}function outer() {\n${local()}return a;\n}\n`],
    ['it hides a Map of the module in a block', `${MODULE}function a(req) {\n  if (req.x) {\n    const named = new Map();\n    ${WRITE}\n  }\n}\n`],
    ['another object hides a Map of the module', `${MODULE}function a(req) {\n  const named = new Headers();\n  ${WRITE}\n}\n`],
    ['a parameter hides a Map of the module', `${MODULE}function a(req, named) {\n  ${WRITE}\n}\n`],
    ['a parameter is given a local Map', `${MODULE}function a(req, named) {\n  ${WRITE}\n}\napp.get('/', (req) => {\n  const m = new Map();\n  a(req, m);\n});\n`],
    ['it is made after the declaration', `function a(req) {\n  let named;\n  named = new Map();\n  ${WRITE}\n}\nfunction b(named) {}\n`],
    ['it is written in a callback that runs at once', `function a(req) {\n  const named = new Map();\n  [1].forEach(() => {\n    ${WRITE}\n  });\n}\nfunction b(named) {}\n`],
    ['it is written by a helper inside', `function a(req) {\n  const named = new Map();\n  const add = (v) => named.set('k', v);\n  add(req.query.v);\n}\nfunction b(named) {}\n`],
    ['its entries are sent', local('  res.json(Object.fromEntries(named));\n')],
    ['it is returned to a function that only reads it', `${local('  return named;\n')}function b(req, res) {\n  const named = a(req);\n  res.json(Object.fromEntries(named));\n}\n`],
    ['it is returned and read in the same expression', `${local('  return named;\n')}function b(req, res) {\n  res.json([...a(req)]);\n}\nfunction c(named) {}\n`],
    ['it is returned through two functions', `${local('  return named;\n')}const b = (req) => a(req);\nfunction c(req, res) {\n  const m = b(req);\n  res.send(m.get('k'));\n}\nfunction d(named) {}\n`],
    ['its name is cache', 'function a(req) {\n  const cache = new Map();\n  cache.set(req.query.k, req.query.v);\n}\n'],
    ['it is written by a helper that a helper inside calls', `function a(req) {\n  const named = new Map();\n  const add = (v) => named.set('k', v);\n  const put = (v) => add(v);\n  put(req.query.v);\n}\nfunction b(named) {}\n`],
  ])('is not reported: %s', async (_name, code) => {
    expect(await reported(code)).toBe(false);
  });

  it('is not reported with types', async () => {
    const code = `function a(req: Request) {\n  const named: Map<string, string> = new Map();\n  ${WRITE}\n}\nfunction b(named: Map<string, string>) {\n  return named;\n}\n`;
    expect(await reported(code, 'typescript')).toBe(false);
  });
});

describe('#1876 a Map that more than one request can reach', () => {
  it.each([
    ['of the module, written in a nested function', `${MODULE}function outer() {\n  function a(req) {\n    ${WRITE}\n  }\n  return a;\n}\n`],
    ['of the module, hidden in another function', `${MODULE}function a(req) {\n  ${WRITE}\n}\nfunction b() {\n  const named = new Map();\n  return named;\n}\n`],
    ['of the module, hidden in a block above the write', `${MODULE}function a(req) {\n  if (req.x) {\n    const named = new Map();\n    named.set('a', 1);\n  }\n  ${WRITE}\n}\n`],
    ['of the module, another function has a parameter of the name', `${MODULE}function a(req) {\n  ${WRITE}\n}\nfunction b(named) {}\n`],
    ['of the module, passed to the function that writes', `${MODULE}function a(req, named) {\n  ${WRITE}\n}\napp.get('/', (req) => a(req, named));\n`],
    ['given to a registry', local('  registry.add(named);\n')],
    ['kept in a variable of the module', `let last;\n${local('  last = named;\n')}function b(named) {}\n`],
    ['returned to one that keeps it in the module', `let shared;\n${local('  return named;\n')}function boot(req) { shared = a(req); }\nfunction other(named) { return named; }\n`],
    ['returned to one that keeps it in a field', `${local('  return named;\n')}class K { boot(req) { this.m = a(req); } }\nfunction other(named) {}\n`],
    ['returned to the top of the module', `${local('  return named;\n')}const shared = a(boot);\nfunction other(named) {}\n`],
    ['returned in an object', `let shared;\n${local('  return { named };\n')}function boot(req) { shared = a(req); }\nfunction other(named) {}\n`],
    ['returned through a local', `let shared;\n${local('  return named;\n')}function boot(req) {\n  const m = a(req);\n  shared = m;\n}\nfunction other(named) {}\n`],
    ['returned through two functions', `let shared;\n${local('  return named;\n')}const b = (req) => a(req);\nfunction boot(req) { shared = b(req); }\nfunction other(named) {}\n`],
    ['returned as a promise', `let shared;\nasync ${local('  return named;\n')}function boot(req) {\n  a(req).then((m) => { shared = m; });\n}\nfunction other(named) {}\n`],
    ['returned by an exported function', `export ${local('  return named;\n')}function other(named) {}\n`],
    ['returned by a function that is passed on', `${local('  return named;\n')}register(a);\nfunction other(named) {}\n`],
    ['returned by a method', `class K {\n  a(req) {\n    const named = new Map();\n    ${WRITE}\n    return named;\n  }\n}\nfunction other(named) {}\n`],
    ['returned by its own `set`', `let shared;\nfunction a(req) {\n  const named = new Map();\n  shared = named.set(req.query.k, req.query.v);\n}\nfunction other(named) {}\n`],
    ['a parameter that is returned and kept', `let shared;\n${MODULE}function a(req, named) {\n  ${WRITE}\n  return named;\n}\nfunction boot(req) { shared = a(req, new Map()); }\n`],
    ['kept in a field', `${local('  this.last = { named };\n')}function b(named) {}\n`],
    ['set to one from elsewhere', `${MODULE}function a(req) {\n  let named = new Map();\n  named = shared();\n  ${WRITE}\n}\n`],
    ['made once around the handlers', `function make(app) {\n  const named = new Map();\n  app.get('/', (req, res) => {\n    ${WRITE}\n  });\n}\nfunction b(named) {}\n`],
    ['a parameter called cache', "function a(cache, req) {\n  cache.set('k', req.query.v);\n}\n"],
    ['written by an arrow helper that a middleware calls', `module.exports = function (app) {\n  const named = new Map();\n  const remember = (req) => named.set(req.query.k, req.query.v);\n  app.use((req, res, next) => { remember(req); next(); });\n};\nfunction b(named) {}\n`],
    ['written by a function declaration that a handler calls', `function setup(app) {\n  const named = new Map();\n  function put(k, v) { named.set(k, v); }\n  app.get('/x', (req, res) => { put(req.query.k, req.query.v); res.end(); });\n}\nfunction b(named) {}\n`],
    ['written by a helper that a handler calls, in a module function', `(function () {\n  const named = new Map();\n  const put = (req) => { named.set(req.query.k, req.query.v); };\n  app.get('/x', (req, res) => { put(req); res.end(); });\n})();\nfunction b(named) {}\n`],
    ['written by a helper that a helper called by a handler calls', `function setup(app) {\n  const named = new Map();\n  const add = (req) => { named.set(req.query.k, req.query.v); };\n  const put = (req) => { add(req); };\n  put({ query: {} });\n  app.get('/x', (req, res) => { put(req); res.end(); });\n}\nfunction b(named) {}\n`],
    ['written by a helper that calls itself', `function setup(req) {\n  const named = new Map();\n  function put(n) { if (n > 0) put(n - 1); named.set(req.query.k, req.query.v); }\n  put(2);\n}\nfunction b(named) {}\n`],
    ['written through a parameter of a function that is bound', `${MODULE}function track(named, req) {\n  ${WRITE}\n}\napp.use(track.bind(null, named));\n`],
    ['written through a parameter of a function called with call', `${MODULE}function track(named, req) {\n  ${WRITE}\n}\napp.use((req) => track.call(null, new Map(), req));\n`],
    ['written through a parameter of a function passed as a value', `${MODULE}function track(named, req) {\n  ${WRITE}\n}\nregister(track);\n`],
    ['written through a parameter of an exported function', `${MODULE}export function track(named, req) {\n  ${WRITE}\n}\n`],
    ['written through a parameter of a function in module.exports', `${MODULE}function track(named, req) {\n  ${WRITE}\n}\nmodule.exports = { track };\n`],
  ])('is still reported: %s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });
});

// Each helper calls the next one twice: following every path to the write would
// take 2^30 steps, so these end only because each helper is followed once.
describe('#1876 a long chain of helpers', () => {
  const LEVELS = 30;
  const chain = Array.from({ length: LEVELS }, (_, i) => `  const h${i + 1} = (req) => { h${i}(req); h${i}(req); };\n`).join('');
  const setup = (last: string): string => `function setup(app, req) {\n  const named = new Map();\n  const h0 = (req) => {\n    ${WRITE}\n  };\n${chain}  ${last}\n}\nfunction b(named) {}\n`;

  it('is not reported when the function itself runs it', async () => {
    expect(await reported(setup(`h${LEVELS}(req);`))).toBe(false);
  });
  it('is still reported when a handler runs it', async () => {
    expect(await reported(setup(`h${LEVELS}(req);\n  app.get('/x', (req, res) => { h${LEVELS}(req); res.end(); });`))).toBe(true);
  });
  it('follows a returned Map through every function once', async () => {
    const returns = Array.from({ length: LEVELS }, (_, i) => `function f${i + 1}(req) {\n  if (req.x) return f${i}(req);\n  return f${i}(req);\n}\n`).join('');
    const code = (use: string): string => `let shared;\n${local('  return named;\n').replace('function a(req, res)', 'function f0(req)')}${returns}function other(named) {}\n${use}\n`;
    expect(await reported(code(`function read(req, res) { res.json([...f${LEVELS}(req)]); }`))).toBe(false);
    expect(await reported(code(`function boot(req) { shared = f${LEVELS}(req); }`))).toBe(true);
  });
});
