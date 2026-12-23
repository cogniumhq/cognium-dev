/**
 * cognium-dev#1372 — JS/TS key-value cache client reads (Redis / Memcached).
 *
 * A read from a Redis or Memcached client returns whatever was written
 * earlier, so it is a second-order `db_input` source. The receiver name says
 * nothing about that: `client.get(key)` is a Redis read in one file and an
 * HTTP request (`axios.create()`) or a `Map` lookup in another. The source is
 * seeded only when the file gives two pieces of evidence:
 *
 *   1. it imports a cache client module (`redis`, `ioredis`, `memcached`),
 *      through `import` or `require`; and
 *   2. it binds the receiver — a bare identifier, or the last property of
 *      `this.x` — to a client: `= [await] [redis.]createClient(`,
 *      `= new Redis(`, `= new Memcached(`, or `= <client>.duplicate(` where
 *      `<client>` is itself bound to a client in this file.
 *
 * A parameter that happens to be named `client` carries neither and stays
 * a plain value.
 */
import type { ImportInfo } from '../types/index.js';

/** Modules whose clients make a JS/TS `get`-style read a cache read. */
export const JS_KV_CLIENT_MODULES: readonly string[] = ['redis', 'ioredis', 'memcached'];

/** Read methods of the node-redis, ioredis and memcached clients. */
const JS_KV_READ_METHODS: ReadonlySet<string> = new Set([
  'get', 'hGet', 'hget', 'mGet', 'mget', 'lRange', 'lrange',
]);

/** Bound on `.duplicate()` chains followed back to a client binding. */
const MAX_DUPLICATE_DEPTH = 4;

const IDENT = /^[A-Za-z_$][\w$]*$/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** The file imports `redis`, `ioredis` or `memcached` (or a subpath of one). */
export function importsJsKvClientModule(imports: ReadonlyArray<ImportInfo> | undefined): boolean {
  if (!imports) return false;
  return imports.some((imp) => {
    const from = (imp.from_package ?? '').replace(/^node:/, '');
    return JS_KV_CLIENT_MODULES.some((m) => from === m || from.startsWith(m + '/'));
  });
}

/**
 * The binding name of a call receiver: a bare identifier, or the property
 * of `this.<name>` (also `this.#name`). Anything else has no name to look up.
 */
export function jsKvReceiverName(receiver: string | null | undefined): string | null {
  let r = (receiver ?? '').trim();
  if (r.startsWith('this.')) r = r.slice('this.'.length);
  if (r.startsWith('#')) r = r.slice(1);
  return IDENT.test(r) ? r : null;
}

/**
 * This file assigns `name` (as a local or as `this.name`) from a cache client
 * constructor, or from `.duplicate()` of another such binding.
 */
export function isJsKvClientBinding(name: string, sourceLines: readonly string[], depth = 0): boolean {
  if (depth > MAX_DUPLICATE_DEPTH || !IDENT.test(name)) return false;
  const n = escapeRe(name);
  // `<name> [: Type] = [await] ...` with `<name>` not a property of anything
  // other than `this` (so `opts.client = createClient()` does not bind `client`).
  const lhs = `(?:^|[^\\w$.#])(?:this\\.)?#?${n}\\s*(?::[^=;]*)?=\\s*(?:await\\s+)?`;
  const ctor = new RegExp(`${lhs}(?:(?:redis\\.)?createClient\\s*\\(|new\\s+(?:Redis|Memcached)\\s*\\()`);
  if (sourceLines.some((l) => ctor.test(l))) return true;
  const dup = new RegExp(`${lhs}(?:this\\.)?#?([A-Za-z_$][\\w$]*)\\s*\\.\\s*duplicate\\s*\\(`);
  for (const l of sourceLines) {
    const m = dup.exec(l);
    if (m && m[1] !== name && isJsKvClientBinding(m[1], sourceLines, depth + 1)) return true;
  }
  return false;
}

/**
 * `<recv>.get|hGet|hget|mGet|mget|lRange|lrange(...)` is a cache client read:
 * the file imports a cache client module and binds `<recv>` to a client.
 */
export function isJsKvClientRead(
  method: string,
  receiver: string | null | undefined,
  sourceLines: readonly string[] | undefined,
  imports: ReadonlyArray<ImportInfo> | undefined,
): boolean {
  if (!sourceLines || !JS_KV_READ_METHODS.has(method)) return false;
  const name = jsKvReceiverName(receiver);
  if (!name) return false;
  if (!importsJsKvClientModule(imports)) return false;
  return isJsKvClientBinding(name, sourceLines);
}
