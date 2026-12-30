/**
 * JS/TS calls that a sink rule matches by their method name, although the
 * library they belong to makes the danger impossible:
 *
 *   router.push(route.query.next)          // Vue Router puts the site's own origin in front
 *   reply.header('X-Total', n)             // only `Location` and `Refresh` lead elsewhere
 *   db.execute(sql`… ${id}`)               // the tag binds what it fills in
 *   db.transaction().execute(async (t) => …)  // a function, no query text
 *   rows.find((r) => r.id === id)          // a search in memory
 *   redis.get(key)                         // a cache, no web address
 *   test('…', async ({ request }) => { await request.get(url) })  // the test's own client
 *   Object.assign(state, { id, name })     // only the fields written here
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';
import { maskComments } from './passes/_source-text.js';

/** Sink types this module knows a harmless form of. */
export const JS_LIBRARY_CALL_TYPES: readonly string[] = ['open_redirect', 'sql_injection', 'nosql_injection', 'ssrf', 'xss', 'mass_assignment', 'prototype_pollution'];

const SQL_TAG_MODULE_RE = /^(?:drizzle-orm|kysely|slonik|sql-template-tag|@vercel\/postgres|@neondatabase\/serverless)(?:\/|$)/;
/** What a tag offers to write text into a statement unchanged: `sql.raw(x)`, `sql.lit(x)`, `sql.unsafe(x)`. */
const RAW_SQL_RE = /(?:\.|\?\.)\s{0,20}(?:raw|lit|unsafe|unsafely)\b|\{[^{}]{0,200}\b(?:raw|unsafe)\b[^{}]{0,200}\}\s{0,20}=|\bimport\s{0,20}\{[^{}]{0,2000}\braw\b/;
const CACHE_MODULE_RE = /^(?:redis|ioredis|@redis\/[\w-]+|@upstash\/redis|memcached|memjs|keyv|cache-manager|node-cache|lru-cache|@vercel\/kv)(?:\/|$)/;
const HTTP_MODULE_RE = /^(?:node:)?(?:https?|http2)$|^(?:axios|got|undici|node-fetch|cross-fetch|superagent|needle|request|request-promise(?:-native)?|ky|ofetch|phin|bent|wretch|@angular\/common\/http)(?:\/|$)/;
/** Collections of the language and the web platform: `get(key)` looks a value up. */
const COLLECTION_RE = /^(?:Map|WeakMap|URLSearchParams|FormData|Headers)$/;
/** `append(name, value)` of these fills a form or a query, not a page. */
const FIELD_LIST_RE = /^(?:URLSearchParams|FormData|Headers)$/;
/** Give a list of the program's own values. */
const GIVES_LIST_RE = /^(?:from|entries|values|keys|filter|map|flatMap|slice|sort|concat|split|toSorted|reverse)$/;
/** Files a page is served from, streamed as they are. */
const FILE_STREAM_RE = /^createReadStream$/;

/** An argument that may carry the target itself: `{ to: next }`, `{ ...query }`, a value read from the address. */
const NAMES_TARGET_RE = /\.{3}|\b(?:searchParams|URLSearchParams|location|query|params)\b|(?<![\w$])["']?(?:url|uri|to|href|path|pathname|next|target|goto|dest\w*|redirect\w*|return\w*|callback\w*)["']?\s{0,9}[:,}]/i;

const isFunction = (node: SyntaxNode | null): boolean => /^(?:arrow_function|function_expression|function)$/.test(node?.type ?? '');
const fixedText = (node: SyntaxNode | null): string | undefined =>
  node?.type === 'string' || (node?.type === 'template_string' && !node.namedChildren.some((c) => c?.type === 'template_substitution'))
    ? node.text.slice(1, -1) : undefined;

class LibraryCalls {
  private readonly code: string;
  private readonly modules: string[];
  private rawSql: boolean | undefined;
  private worker: boolean | undefined;

  constructor(private readonly names: JsBindings, root: SyntaxNode) {
    this.code = root.text;
    this.modules = [...this.code.matchAll(/\b(?:from|require\s{0,9}\(|import(?:\s{0,9}\()?)\s{0,9}['"]([^'"\n]{1,120})['"]/g)].map((m) => m[1]!);
  }

  is(type: string, method: string, row: number, column: number | undefined): boolean {
    const found = this.names.callsOnRow(row).filter((c) => c.type === 'call_expression' && (column === undefined || c.startPosition.column === column) && calledName(c) === method);
    return found.length > 0 && found.every((call) => this.callIs(type, method, call));
  }

  private callIs(type: string, method: string, call: SyntaxNode): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    const args = callArguments(call);
    switch (type) {
      case 'open_redirect':
        if (method === 'push' || method === 'replace') return this.isVueRouter(owner) || this.staysOnSite(args[0]);
        return /^(?:header|setHeader|append)$/i.test(method) && this.isOtherHeader(args[0]);
      case 'sql_injection':
        return !!owner && (isFunction(args[0] ?? null) && args.length === 1 || this.isBoundTemplate(args[0]));
      case 'nosql_injection':
        return this.searchesInMemory(method, callee, owner, args);
      case 'ssrf':
        return this.isServiceWorker() || this.isNoRequest(method, owner);
      case 'xss':
        if (method === 'append') return args.length >= 2 && this.isMade(owner, FIELD_LIST_RE);
        return method === 'send' && this.isFileStream(args[0]);
      case 'mass_assignment':
      case 'prototype_pollution':
        return method === 'assign' && owner?.text === 'Object' && args.length > 1 && args.slice(1).every((a) => this.namesItsFields(a));
      default:
        return false;
    }
  }

  /** The binding of a plain name that keeps the value it is declared with. */
  private kept(node: SyntaxNode | null): JsBinding | undefined {
    const binding = node?.type === 'identifier' ? this.names.of(node) : undefined;
    return binding && !binding.changes ? binding : undefined;
  }

  /** `useRouter()` or `createRouter()` of vue-router, or `this.$router` / `$router`, the name the library puts on a component. */
  private isVueRouter(owner: SyntaxNode | null): boolean {
    if (owner?.type === 'member_expression') return owner.childForFieldName('property')?.text === '$router';
    if (owner?.text === '$router') return true;
    const binding = this.kept(owner);
    const made = binding?.kind === 'value' && !binding.part ? unwrap(binding.init) : null;
    if (made?.type !== 'call_expression') return false;
    const maker = this.kept(unwrap(made.childForFieldName('function')));
    return maker?.kind === 'import' && maker.module === 'vue-router' && /^(?:useRouter|createRouter)$/.test(maker.exported ?? '');
  }

  /**
   * `router.push(renderUrl('/boards'))`, `router.push(updateParams({ page }))`
   * with the function out of a hook that also gives the current address: only
   * the path or the parameters written in the call are chosen here.
   */
  private staysOnSite(target: SyntaxNode | undefined): boolean {
    const call = unwrap(target);
    if (call?.type !== 'call_expression') return false;
    const maker = this.kept(unwrap(call.childForFieldName('function')));
    const hook = maker?.kind === 'value' && maker.part ? unwrap(maker.init) : null;
    if (hook?.type !== 'call_expression' || !/^use[A-Z]/.test(calledName(hook))) return false;
    const [first, ...rest] = callArguments(call);
    const plain = (n: SyntaxNode | null): boolean => !!n && /^(?:object|true|false|null|undefined|number)$/.test(n.type) && !NAMES_TARGET_RE.test(n.text);
    if (!rest.every((a) => plain(unwrap(a)))) return false;
    const path = unwrap(first);
    return !path || plain(path) || (/^(?:string|template_string)$/.test(path.type) && /^.\/[\w-]/.test(path.text));
  }

  private isOtherHeader(name: SyntaxNode | undefined): boolean {
    const text = fixedText(unwrap(name));
    return text !== undefined && !/^(?:location|refresh)$/i.test(text.trim());
  }

  /** `` sql`…` `` of a library that binds each value, in a file that writes no text into a statement unchanged. */
  private isBoundTemplate(query: SyntaxNode | undefined): boolean {
    let node = unwrap(query);
    const held = this.kept(node);
    if (held?.kind === 'value' && !held.part) node = unwrap(held.init);
    if (node?.type !== 'call_expression' || node.childForFieldName('arguments')?.type !== 'template_string') return false;
    const tag = this.kept(unwrap(node.childForFieldName('function')));
    if (tag?.kind !== 'import' || !SQL_TAG_MODULE_RE.test(tag.module ?? '')) return false;
    if (this.callsAnotherFile(node.childForFieldName('arguments'))) return false;
    return !(this.rawSql ??= RAW_SQL_RE.test(maskComments(this.code)));
  }

  /** `` sql`… ${orderBy(x)}` `` with a function of another file of the project, which may give raw text. */
  private callsAnotherFile(node: SyntaxNode | null): boolean {
    if (!node) return false;
    if (node.type === 'call_expression') {
      const made = this.kept(unwrap(node.childForFieldName('function')));
      if (made?.kind === 'import' && /^(?:\.|@\/|~\/|#)/.test(made.module ?? '')) return true;
    }
    return node.namedChildren.some(c => this.callsAnotherFile(c));
  }

  private searchesInMemory(method: string, callee: SyntaxNode | null, owner: SyntaxNode | null, args: SyntaxNode[]): boolean {
    const first = unwrap(args[0]);
    // `find((x) => …)` tests each item; `where((eb) => …)` builds a condition.
    if (/^(?:find|filter|where)$/.test(method) && isFunction(first)) return true;
    // `find(text)`: a function of a package, not a method of a collection.
    if (method === 'find' && callee?.type === 'identifier') return /^(?:import|function)$/.test(this.kept(callee)?.kind ?? '');
    // `where('id', '=', id)`: a value beside a written operator is compared, never read as one.
    if (method === 'where') return args.length === 3 && fixedText(first) !== undefined && fixedText(unwrap(args[1])) !== undefined;
    if (method !== 'find') return false;
    return owner?.type === 'array' || (owner?.type === 'call_expression' && GIVES_LIST_RE.test(calledName(owner)) && !this.queriesStore(owner));
  }

  /** `db.collection('x').filter(…)`: a list that a store gives. */
  private queriesStore(node: SyntaxNode): boolean {
    for (let at: SyntaxNode | null = node; at; at = unwrap(at.childForFieldName(at.type === 'call_expression' ? 'function' : 'object'))) {
      if (at.type === 'call_expression' && /^(?:collection|model)$/.test(calledName(at))) return true;
    }
    return false;
  }

  /** `test('…', async ({ request }) => { await request.get('/api') })`: the client a test runner hands to a test. */
  private isTestClient(owner: SyntaxNode): boolean {
    const binding = owner.text === 'request' ? this.kept(owner) : undefined;
    const test = binding?.kind === 'param' ? binding.owner : undefined;
    if (!test || !isFunction(test) || test.childForFieldName('parameters')?.namedChild(0)?.text.trimStart().startsWith('{') !== true) return false;
    const list = this.names.parent(test);
    const call = list?.type === 'arguments' ? this.names.parent(list) : undefined;
    return /^(?:test|it|setup)(?:\s*\.\s*[\w$]+)*$/.test(call?.childForFieldName('function')?.text ?? '');
  }

  private isNoRequest(method: string, owner: SyntaxNode | null): boolean {
    if (!owner) return false;
    if (this.isTestClient(owner)) return true;
    if (method === 'request') return owner.text === 'navigator.locks' || owner.text === 'window.navigator.locks';
    if (method !== 'get') return false;
    if (owner.type === 'super') return this.extendsCollection(owner);
    if (this.isMade(owner, COLLECTION_RE)) return true;
    if (this.modules.some((m) => HTTP_MODULE_RE.test(m))) return false;
    // `redis.get`, `redis.client.get`: the name of the store; `client.get` in a file that imports only a store.
    const binding = this.kept(owner);
    if (binding?.kind === 'import' && CACHE_MODULE_RE.test(binding.module ?? '')) return true;
    const path = owner.text.replace(/^this\s*\.\s*#?/, '');
    if (!/^[\w$.?\s]+$/.test(path)) return false;
    return /^_?(?:redis|memcached)(?:Client)?(?:\??\.client)?$/i.test(path) || (/^_?client$/.test(path) && this.modules.some((m) => CACHE_MODULE_RE.test(m)));
  }

  private extendsCollection(node: SyntaxNode): boolean {
    for (let at: SyntaxNode | undefined = node; at; at = this.names.parent(at)) {
      if (!/^(?:abstract_)?class(?:_declaration)?$/.test(at.type)) continue;
      const base = /^(?:extends\s+)([\w$]+)/.exec(at.namedChildren.find((c) => c?.type === 'class_heritage')?.text ?? '')?.[1];
      return !!base && COLLECTION_RE.test(base);
    }
    return false;
  }

  /** `new Map()`, straight or in a name that keeps it. */
  private isMade(owner: SyntaxNode | null, kind: RegExp): boolean {
    const binding = this.kept(owner);
    const made = binding?.kind === 'value' && !binding.part ? unwrap(binding.init) : owner;
    return made?.type === 'new_expression' && kind.test(calledName(made)) && !this.names.of(unwrap(made.childForFieldName('constructor'))!);
  }

  /** A browser's service worker: what it fetches, the visitor's browser fetches. */
  private isServiceWorker(): boolean {
    return (this.worker ??= /\baddEventListener\s{0,9}\(\s{0,9}['"]fetch['"]/.test(this.code)
      && /\b(?:skipWaiting|clients\s{0,9}\.\s{0,9}claim)\s{0,9}\(/.test(maskComments(this.code)));
  }

  private isFileStream(value: SyntaxNode | undefined): boolean {
    let node = unwrap(value);
    const held = this.kept(node);
    if (held?.kind === 'value' && !held.part) node = unwrap(held.init);
    return node?.type === 'call_expression' && FILE_STREAM_RE.test(calledName(node));
  }

  /** `{ id, name: x }`: no spread, no computed key, no `__proto__`. */
  private namesItsFields(value: SyntaxNode): boolean {
    const node = unwrap(value);
    return node?.type === 'object' && node.namedChildren.every((p) => {
      if (!p || p.type === 'comment' || p.type === 'method_definition') return true;
      const key = p.type === 'pair' ? p.childForFieldName('key') : p.type === 'shorthand_property_identifier' ? p : null;
      return !!key && key.type !== 'computed_property_name' && !/__proto__/.test(key.text);
    });
  }
}

/** As `jsLookalikeCalls`: does the call at this row and column (from 0) belong to one of the harmless forms above? */
export function jsLibraryCalls(root: SyntaxNode, names: () => JsBindings): (type: string, method: string, row: number, column: number | undefined) => boolean {
  let calls: LibraryCalls | undefined;
  return (type, method, row, column) => JS_LIBRARY_CALL_TYPES.includes(type) && (calls ??= new LibraryCalls(names(), root)).is(type, method, row, column);
}
