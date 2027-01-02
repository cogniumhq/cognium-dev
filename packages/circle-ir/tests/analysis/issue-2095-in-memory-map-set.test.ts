/**
 * cognium-dev#2095: a parameter written to a `Map` of this process is ordinary
 * bookkeeping, wherever the Map is kept. Request data written to one that more
 * than one request can reach, and any write to a store that is not known to be
 * a Map, stay reported.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

async function lines(code: string, file = 'lib/a.ts'): Promise<number[]> {
  const ir = await analyze(code, file, file.endsWith('.js') ? 'javascript' : 'typescript');
  return [...new Set((ir.taint.flows ?? []).filter((f) => f.sink_type === 'cache_poisoning').map((f) => f.sink_line))].sort((a, b) => a - b);
}

describe('#2095 a parameter written to a Map in memory is not reported', () => {
  it.each([
    ['a field with a new Map', 'export class A {\n  private readonly assignCache = new Map<string, string>();\n  put(key: string, v: string) { this.assignCache.set(key, v.trim()); }\n}'],
    ['a field with a type, set in the constructor', 'export class A {\n  private byId: Map<string, string>;\n  constructor() { this.byId = new Map(); }\n  put(key: string, v: string) { this.byId.set(key, [v][0]); }\n}'],
    ['a field declared by the constructor', 'export class A {\n  constructor(private readonly byId: Map<string, string>) {}\n  put(key: string, v: string) { this.byId.set(key, v); }\n}'],
    ['a private name', 'export class A {\n  #cache = new WeakMap<object, string>();\n  put(key: object, v: string) { this.#cache.set(key, v ?? null); }\n}'],
    ['a field made when first used', 'export class A {\n  private seen?: Map<string, string>;\n  put(key: string, v: string) { (this.seen ??= new Map()).set(key, v); this.seen.set(v, v); }\n}'],
    ['a member of an interface', 'interface Facts { axios: Map<string, string>; names: string[] }\nexport function add(facts: Facts, name: string) { facts.axios.set(name, name); }'],
    ['a member whose name another type uses for a list', 'interface State { names: Map<string, string> }\ninterface Other { names: string[] }\nexport function add(st: State, name: string) { st.names.set(name, `^${name}`); }'],
    ['a member of an object made here', 'interface Env { names: Map<string, string> }\nexport function add(name: string) { const env: Env = { names: new Map() }; env.names.set(name, name); return env; }'],
    ['a local', "export function count(text: string) {\n  const byName = new Map<string, string[]>();\n  byName.set(text, [text]);\n  return byName;\n}"],
    ['a local from a Map of Maps', 'const states = new Map<string, Map<string, string>>();\nexport function add(a: string, b: string) {\n  const byName = states.get(a) ?? new Map<string, string>();\n  byName.set(b, b);\n  states.set(a, byName);\n}'],
    ['a local that is made when it is missing', 'const states = new WeakMap<object, Map<string, string>>();\nexport function add(a: object, b: string) {\n  let cache = states.get(a);\n  if (!cache) states.set(a, (cache = new Map()));\n  cache.set(b, b);\n}'],
    ['a parameter with the type', 'export function add(env: Map<string, string> | undefined, name: string) { env?.set(name, name); }'],
    ['a parameter with a name for the type', 'type Env = Map<string, string>;\nexport function add(env: Env, name: string) { env.set(name, name); }'],
    ['a WeakMap of the module, with a new object', 'const known = new WeakMap<object, object>();\nexport function add(key: object, code: string) {\n  let values: object;\n  known.set(key, values = { code });\n  return values;\n}'],
    ['a Map of the module in a let that nothing sets again', 'let cache = new Map<string, string>();\nexport function add(key: string, v: string) { cache.set(key, v); }'],
    ['a write over several lines', 'const seen = new Map<string, unknown>();\nexport function add(key: string, v: string) {\n  seen.set(\n    key,\n    { v },\n  );\n}'],
  ])('%s', async (_name, code) => {
    expect(await lines(code)).toEqual([]);
  });

  it('a field of a JavaScript class', async () => {
    expect(await lines('class A {\n  constructor() { this.cache = new Map(); }\n  put(key, v) { this.cache.set(key, v); }\n}\nmodule.exports = A;\n', 'lib/a.js')).toEqual([]);
  });
});

describe('#2095 is still reported', () => {
  const REDIS = "import { Redis } from 'ioredis';\n";
  it.each<[string, string, number[]]>([
    ['a let that is also set to Redis', `${REDIS}let cache: any = new Map();\nif (process.env.R) cache = new Redis();\nexport function add(key: string, v: string) { cache.set(key, v); }`, [4]],
    ['a field of Redis beside a Map of the name', `${REDIS}const cache = new Map<string, string>();\nexport class A {\n  private cache = new Redis();\n  put(key: string, v: string) { this.cache.set(key, v); }\n}`, [5]],
    ['a field that is later set to Redis', `${REDIS}export class A {\n  private cache: any = new Map();\n  connect() { this.cache = new Redis(); }\n  put(key: string, v: string) { this.cache.set(key, v); }\n}`, [5]],
    ['the cache of a context', 'const cache = new Map<string, string>();\nexport function add(ctx: any, key: string, v: string) { ctx.cache.set(key, v); }', [2]],
    ['a store or a Map', `${REDIS}const shared = new Redis();\nexport function add(key: string, v: string) {\n  const cache = shared ?? new Map<string, string>();\n  cache.set(key, v);\n}`, [5]],
    ['a type that is a Map or a store', `${REDIS}export function add(cache: Map<string, string> | Redis, key: string, v: string) { cache.set(key, v); }`, [2]],
    ['a cache that is not declared', "export function add(host: string) { cache.set('oidc', { issuer: 'https://' + host }); }", [1]],
    ['two writes on a row, one of them to a store', 'const seen = new Map<string, string>();\nexport function add(key: string, v: string) { seen.set(key, v); cache.set(key, v); }', [2]],
    ['request data in a Map of the module', "const seen = new Map<string, string>();\napp.get('/x', (req, res) => { seen.set('k', String(req.query.v)); res.end(); });", [2]],
    ['a parameter that is given request data', "const seen = new Map<string, string>();\nfunction add(v: string) {\n  seen.set('k', v);\n}\napp.get('/x', (req, res) => { add(req.query.v); res.end(); });", [3]],
  ])('%s', async (_name, code, expected) => {
    expect(await lines(code)).toEqual(expected);
  });

  it('names that are set to each other end the search', async () => {
    expect(await lines('let a: any = b;\nlet b: any = a;\nlet cache: any = a;\na = cache;\nexport function add(key: string, v: string) { cache.set(key, v); }')).toEqual([5]);
  });
});
