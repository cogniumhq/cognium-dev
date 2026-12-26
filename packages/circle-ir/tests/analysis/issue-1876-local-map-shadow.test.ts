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
    ['its name is cache', 'function a(req) {\n  const cache = new Map();\n  cache.set(req.query.k, req.query.v);\n}\n'],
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
    ['kept in a field', `${local('  this.last = { named };\n')}function b(named) {}\n`],
    ['set to one from elsewhere', `${MODULE}function a(req) {\n  let named = new Map();\n  named = shared();\n  ${WRITE}\n}\n`],
    ['made once around the handlers', `function make(app) {\n  const named = new Map();\n  app.get('/', (req, res) => {\n    ${WRITE}\n  });\n}\nfunction b(named) {}\n`],
    ['a parameter called cache', "function a(cache, req) {\n  cache.set('k', req.query.v);\n}\n"],
  ])('is still reported: %s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });
});
