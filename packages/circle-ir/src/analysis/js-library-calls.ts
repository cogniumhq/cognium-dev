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
 *   Object.defineProperty(node, 'x', d)    // the one property named here
 *   route.request()                        // nothing is given an address
 *   http.get(url, () => reply)             // msw: an answer for a test, no request
 *   fetch(new URL(path, window.location))  // the visitor's own browser asks
 *   path.parse(name)                       // Node's `path`, not XPath
 *   User.findOne({ where: { id } })        // an ORM that writes SQL
 *   Base.extend({ id: z.string() })        // the keys are written here
 *   extend(target, source)                 // lodash copies one level
 *   fs.readFile(join(__dirname, 'a.txt'))  // no part comes from outside
 *   NextResponse.redirect(new URL('/login', req.url))  // the path is written, the host is the site's
 *   res.send(denied(file))                 // a function of the file with a few written answers
 *   procedure.input(A).output(B).query(f)  // tRPC, oRPC: the shape of the answer, no output
 *   db.query('… = ' + n.indexOf('a'))      // a query of the file's own words and numbers
 *   res.send({ ok: true, name })           // Express sends an object as JSON
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';
import { functionCalled, returnsOf } from './js-text-checks.js';
import { isFixedJsText, isOwnJsText, ownPathParts } from './js-fixed-text.js';
import { withoutText } from './js-page-script.js';
import { maskComments } from './passes/_source-text.js';

/** Sink types this module knows a harmless form of. */
export const JS_LIBRARY_CALL_TYPES: readonly string[] = ['open_redirect', 'sql_injection', 'nosql_injection', 'ssrf', 'xss', 'mass_assignment', 'prototype_pollution', 'xpath_injection', 'path_traversal', 'command_injection'];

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

const PROCEDURE_END_RE = /^(?:query|mutation|subscription|handler)$/;

const PATH_MODULE_RE = /^(?:node:)?path(?:\/(?:posix|win32))?$/;
const FILE_MODULE_RE = /^(?:(?:node:)?fs(?:\/promises)?|fs-extra|graceful-fs)$/;
const CHILD_PROCESS_RE = /^(?:node:)?child_process$/;
const REQUIRE_RE = /^require\(\s{0,9}["']([^"'\n]{1,120})["']\s{0,9}\)(?:\.(?:posix|win32|default))?$/;
const LODASH_RE = /^(?:lodash|lodash-es|underscore)(?:\/|$)/;
/** lodash and underscore: copy the values of one object into another as they are, without going into them. */
const COPIES_ONE_LEVEL_RE = /^(?:extend|extendOwn|assignIn|assign)$/;
/** What an ORM is told besides the condition itself. */
const ORM_OPTION_RE = /^["']?(?:where|select|populate|include|orderBy|relations|attributes)["']?$/;
/** The page and its address, which exist in a browser only. */
const PAGE_RE = /(?<![\w$.])(?:window|document)\s{0,9}\??\.\s{0,9}[a-zA-Z]|(?<![\w$.])location\s{0,9}\.\s{0,9}(?:href|origin|host|protocol|search|pathname)\b/;
/** Packages that work on the page of a browser; what renders on a server too (`react`, `vue`) is not one. */
const BROWSER_MODULE_RE = /^(?:@angular\/(?:core|common\/http|router)|react-dom(?:\/client)?|htmx\.org|jquery|notistack|react-admin|workbox-[\w-]+)$/;
const SERVER_MODULE_RE = /^(?:node:.*|https?|http2|net|tls|fs|fs\/promises|child_process|path|os|express|koa|fastify|hapi|next(?:\/.*)?|@nestjs\/.*|@angular\/(?:ssr|platform-server)(?:\/.*)?|react-dom\/server.*|@remix-run\/.*|jsdom)$/;
/** Code that asks whether there is a page, uses a server's runtime, or hands functions to a browser it drives. */
const MAYBE_NO_PAGE_RE = /\btypeof\s{0,9}\(?\s{0,9}(?:window|document|location|globalThis|self)\b|\.\s{0,9}(?:evaluate\w{0,20}|\$\$?eval|waitForFunction|executeScript|addInitScript)\s{0,9}[(<]|\b(?:JSDOM|happy-dom|puppeteer)\b|(?<![\w$])(?:process|Deno|Bun)\s{0,9}\./;

/** A part of the request a server is given. */
const SERVER_REQUEST_RE = /(?<![\w$.])(?:req|request|ctx|context)\s{0,9}\??\.\s{0,9}(?:query|body|params|headers|request|cookies)\b|\.\s{0,9}queryStringParameters\b/;

/** A name out of the request, in what is to be an address of the program. */
const NAMES_REQUEST_RE = /(?<![\w$])(?:req|request|ctx|query|params|headers|cookies|body|searchParams|session)(?![\w$])/i;
/** A type that a browser shows as a page, one that is not written out, or a function that sets one on the response it is given. */
const PAGE_TYPE_RE = new RegExp([
  /['"`](?:text\/(?:html|xml)|html|xml|svg|application\/(?:xhtml|xml)|image\/svg)/.source,
  /\.\s{0,9}(?:type|contentType)\s{0,9}\(\s{0,9}[^'"`\s)]/.source,
  /\.\s{0,9}(?:set|header|headers)\s{0,9}\(\s{0,9}[\w$.]{1,80}\s{0,9}\)/.source,
  /(?<![\w$.])(?:res|resp|response|reply|rep)\s{0,9}\.\s{0,9}(?:set|header|setHeader|writeHead)\s{0,9}\(\s{0,9}(?:[\w$.]{1,80}\s{0,9},\s{0,9})?[^'"`{\s\d]/.source,
  /content-type['"`]?\]?\s{0,9}[,:]\s{0,9}(?!['"`][\w\/+.-]{1,80}(?:;[^'"`$]{0,80})?['"`])/.source,
  /\b\w{0,40}(?:html|page|render|type|header)\w{0,40}\s{0,9}\([^()]{0,200}(?<![\w$.])(?:res|resp|response|reply|rep)\s{0,9}[,)]/.source,
].join('|'), 'i');

const isFunction = (node: SyntaxNode | null): boolean => /^(?:arrow_function|function_expression|function)$/.test(node?.type ?? '');
const fixedText = (node: SyntaxNode | null): string | undefined =>
  node?.type === 'string' || (node?.type === 'template_string' && !node.namedChildren.some((c) => c?.type === 'template_substitution'))
    ? node.text.slice(1, -1) : undefined;

class LibraryCalls {
  private readonly code: string;
  private readonly modules: string[];
  private rawSql: boolean | undefined;
  private worker: boolean | undefined;
  private pageUnsure: boolean | undefined;
  private setsPageType: boolean | undefined;

  constructor(private readonly names: JsBindings, private readonly root: SyntaxNode) {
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
      case 'path_traversal':
        return this.isOwnPath(method, callee, args);
      case 'command_injection':
        return CHILD_PROCESS_RE.test(this.moduleOf(callee)) && args.length > 0 && args.every((a, i) => this.isOwnCommandPart(a, i));
      case 'xpath_injection':
        return method === 'parse' && this.isModule(owner, PATH_MODULE_RE);
      case 'open_redirect':
        if (this.startsOnSite(args[/^redirect$/.test(method) && args.length === 2 && unwrap(args[0])?.type === 'number' ? 1 : 0], 0)) return true;
        if (method === 'push' || method === 'replace') return this.isVueRouter(owner) || this.staysOnSite(args[0]);
        return /^(?:header|setHeader|append)$/i.test(method) && this.isOtherHeader(args[0]);
      case 'sql_injection':
        return !!owner && this.isOwnQuery(owner, args);
      case 'nosql_injection':
        return this.searchesInMemory(method, callee, owner, args) || (/^find/.test(method) && this.isOrmOptions(args[0]));
      case 'ssrf':
        // `client.request((api) => api.prices.list())`: a function is no address.
        if (args.length === 1 && isFunction(unwrap(args[0]))) return true;
        return args.length === 0 || this.isServiceWorker() || this.isNoRequest(method, owner) || this.runsInPage(call);
      case 'xss':
        if (method === 'output') return this.declaresProcedure(call);
        if (method === 'append') return args.length >= 2 && this.isMade(owner, FIELD_LIST_RE);
        if (/^(?:send|end|write)$/.test(method) && args.length > 0 && isOwnJsText(this.names, args[0], 'page')) return true;
        return method === 'send' && (this.isFileStream(args[0]) || (args.length === 1 && this.isSentAsJson(args[0], owner)));
      case 'mass_assignment':
      case 'prototype_pollution':
        if (method === 'defineProperty') return owner?.text === 'Object' && this.isFixedKey(args[1]);
        if (type === 'prototype_pollution' && method === 'extend' && args.length === 1 && owner && !/^(?:\$|jQuery|_|lodash)$/.test(owner.text) && this.extendsSchema(args[0])) return true;
        if (type === 'prototype_pollution' && /^(?:extend|merge)$/.test(method) && this.isOwnCopy(callee)) return true;
        if (type === 'prototype_pollution' && this.copiesOneLevel(callee, owner)) return true;
        return method === 'assign' && owner?.text === 'Object' && args.length > 1 && args.slice(1).every((a) => this.namesItsFields(a));
      default:
        return false;
    }
  }

  /**
   * No query text at all, a tag that binds its values, or a query written in
   * this file: `'… ORDER BY ' + (n === 'a' ? 'x' : 'y')`, with bound values,
   * options or a callback at most.
   */
  private isOwnQuery(owner: SyntaxNode, args: readonly SyntaxNode[]): boolean {
    if ((isFunction(args[0] ?? null) && args.length === 1) || this.isBoundTemplate(args[0])) return true;
    return args.length > 0 && !/\beval\s{0,9}\(/.test(this.code) && this.isOwnConnection(owner) && isOwnJsText(this.names, args[0], 'query')
      && args.slice(1).every((a) => isFunction(unwrap(a)) || /^(?:array|object)$/.test(unwrap(a)?.type ?? ''));
  }

  /** Is the object that gets the query no query itself, as `db.where('n = ' + n)` is? One of the whole file, of a parameter or of another module is none. */
  private isOwnConnection(owner: SyntaxNode | null, depth = 0): boolean {
    const node = owner?.type === 'await_expression' ? unwrap(owner.namedChild(0)) : owner;
    if (!node || depth > 9) return false;
    if (node.type === 'member_expression') return this.isOwnConnection(unwrap(node.childForFieldName('object')), depth + 1);
    if (/^(?:call|new)_expression$/.test(node.type)) {
      const callee = unwrap(node.childForFieldName('function') ?? node.childForFieldName('constructor'));
      return (callee?.type !== 'identifier' || !functionCalled(this.names, callee))
        && callArguments(node).every((a) => isOwnJsText(this.names, a, 'query')) && this.isOwnConnection(callee, depth + 1);
    }
    if (node.type !== 'identifier') return node.type === 'this';
    const binding = this.names.of(node);
    if (binding?.kind !== 'value' || binding.scope.type === 'program') return true;
    return !binding.changes && this.isOwnConnection(unwrap(binding.init), depth + 1);
  }

  /** `….output(Schema)….query(handler)`: the chain ends in the handler of a procedure. */
  private declaresProcedure(node: SyntaxNode): boolean {
    let at: SyntaxNode | undefined = node;
    for (let i = 0; at && i < 12; i++) {
      const member: SyntaxNode | undefined = this.names.parent(at);
      if (member?.type !== 'member_expression') return false;
      if (PROCEDURE_END_RE.test(member.childForFieldName('property')?.text ?? '')) return true;
      at = this.names.parent(member);
      if (at?.type !== 'call_expression') return false;
    }
    return false;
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
    const from = this.kept(owner);
    if (from?.kind === 'import' && from.module === 'msw') return true;
    if (method === 'request') return owner.text === 'navigator.locks' || owner.text === 'window.navigator.locks';
    if (method !== 'get') return false;
    if (owner.type === 'super') return this.extendsCollection(owner);
    if (this.isMade(owner, COLLECTION_RE)) return true;
    if (this.isHeldCache(owner)) return true;
    if (this.modules.some((m) => HTTP_MODULE_RE.test(m))) return false;
    // `redis.get`, `redis.client.get`: the name of the store; `client.get` in a file that imports only a store.
    const binding = this.kept(owner);
    if (binding?.kind === 'import' && CACHE_MODULE_RE.test(binding.module ?? '')) return true;
    const path = owner.text.replace(/^this\s*\.\s*#?/, '');
    if (!/^[\w$.?\s]+$/.test(path)) return false;
    return /^_?(?:redis|memcached)(?:Client)?(?:\??\.\w{0,40}client)?$/i.test(path) || (/^_?client$/.test(path) && this.modules.some((m) => CACHE_MODULE_RE.test(m)));
  }

  /** `this.store.get(key)` with `store: Redis` or `this.store = new Redis(…)`, the class out of a cache package. */
  private isHeldCache(owner: SyntaxNode): boolean {
    const field = /^this\s*\.\s*(#?[\w$]+)$/.exec(owner.text)?.[1];
    if (!field || !this.modules.some((m) => CACHE_MODULE_RE.test(m))) return false;
    const name = field.replace(/[$]/g, '\\$&');
    const types = [...this.code.matchAll(new RegExp(`(?<![\\w$])${name}\\s{0,9}[?!]?\\s{0,9}(?::\\s{0,9}(?:Promise<)?([\\w$]+)|=\\s{0,9}(?:await\\s{1,9})?(?:new\\s{1,9})?([\\w$]+)\\s{0,9}(?:<[^<>()\\n]{0,200}>)?\\()`, 'g'))].map((m) => m[1] ?? m[2]!);
    return types.length > 0 && types.every((type) => this.names.declarationsOf(type).some(({ binding }) =>
      (binding.kind === 'import' ? CACHE_MODULE_RE.test(binding.module ?? '') : CACHE_MODULE_RE.test(REQUIRE_RE.exec(unwrap(binding.init)?.text ?? '')?.[1] ?? ''))));
  }

  /** The file uses a package for the page, or the statement of the file around a call works on the page it runs in: what it fetches, the visitor's browser fetches. */
  private runsInPage(call: SyntaxNode): boolean {
    this.pageUnsure ??= MAYBE_NO_PAGE_RE.test(maskComments(this.code));
    if (this.pageUnsure) return false;
    if (this.modules.some((m) => SERVER_MODULE_RE.test(m))) return false;
    if (this.modules.some((m) => BROWSER_MODULE_RE.test(m))) return true;
    let around: SyntaxNode | undefined;
    for (let at: SyntaxNode | undefined = call; at && at.type !== 'program'; at = this.names.parent(at)) around = at;
    // Only a name of the platform counts; `document` may be one of the file.
    if (['window', 'document', 'location'].some((name) => this.names.declarationsOf(name).length > 0)) return false;
    // `try { document.body … } catch {}` at the top asks whether there is a page.
    if (!around || around.type === 'try_statement') return false;
    const text = withoutText(maskComments(around.text));
    return PAGE_RE.test(text) && !SERVER_REQUEST_RE.test(text);
  }

  private isModule(owner: SyntaxNode | null, module: RegExp): boolean {
    const node = owner?.type === 'member_expression' && /^(?:posix|win32)$/.test(owner.childForFieldName('property')?.text ?? '') ? unwrap(owner.childForFieldName('object')) : owner;
    const binding = this.kept(node);
    if (binding?.kind === 'import') return module.test(binding.module ?? '');
    return module.test(REQUIRE_RE.exec((binding ? unwrap(binding.init) : node)?.text ?? '')?.[1] ?? '');
  }

  /** The module that `fs.readFile`, `fs.promises.readFile` or `readFile` belongs to; '' where the file does not say. */
  private moduleOf(callee: SyntaxNode | null): string {
    let root = callee;
    while (root?.type === 'member_expression') root = unwrap(root.childForFieldName('object'));
    const binding = this.names.of(root ?? this.root);
    if (binding?.changes) return '';
    return binding?.module ?? /^require\(\s{0,9}["']([^"'\n]{1,120})["']\s{0,9}\)/.exec((binding ? unwrap(binding.init) : root)?.text ?? '')?.[1] ?? '';
  }

  /** Every path given to Node's `fs`, or to `res.sendFile`, is written in this file. What is written into the file is no path. */
  private isOwnPath(method: string, callee: SyntaxNode | null, args: SyntaxNode[]): boolean {
    if (!/^(?:sendFile|download)$/.test(method) && !FILE_MODULE_RE.test(this.moduleOf(callee))) return false;
    const paths = /^(?:rename|copyFile|link|symlink|cp)(?:Sync)?$/.test(method) ? args.slice(0, 2) : args.slice(0, 1);
    return paths.length > 0 && paths.every((path) => isOwnJsText(this.names, path, 'path'));
  }

  private isOwnCommandPart(arg: SyntaxNode, index: number): boolean {
    const node = unwrap(arg);
    if (index > 0 && isFunction(node)) return true;
    if (index > 0 && node?.type === 'object') return !/\.{3}|\b(?:shell|env)\b/.test(node.text);
    return isOwnJsText(this.names, node, 'command');
  }

  /**
   * `new URL('/login', req.url)`: the path starts at the root of the site, so
   * the host is the one of the base. The base has to be the site itself: with
   * `new URL('/login', req.query.site)` somebody else names it.
   */
  private isUrlOfSite(made: SyntaxNode, depth: number): boolean {
    if (made.childForFieldName('constructor')?.text !== 'URL') return false;
    const [path, base] = callArguments(made);
    if (!path || (base && !this.isOwnOrigin(base) && !this.isOwnAddress(base))) return false;
    return this.startsOnSite(path, depth + 1) || (!!base && isOwnJsText(this.names, path, 'command'));
  }

  /** An address of the program: written here, set in the environment, or a constant of a module of its own. A function of another file may read the request. */
  private isOwnOrigin(value: SyntaxNode | null | undefined): boolean {
    const node = unwrap(value);
    if (node?.type === 'call_expression' && (callArguments(node).length > 0 || !functionCalled(this.names, unwrap(node.childForFieldName('function'))))) return false;
    return !!node && !NAMES_REQUEST_RE.test(node.text) && isFixedJsText(this.names, node);
  }

  /** `req.url`, `request.nextUrl`, `const { nextUrl } = req`: the address the visitor has just asked for, on this site. */
  private isOwnAddress(value: SyntaxNode | null | undefined): boolean {
    const node = unwrap(value);
    if (node?.type === 'member_expression') {
      const name = node.childForFieldName('property')?.text ?? '';
      const of = unwrap(node.childForFieldName('object'));
      if (/^(?:origin|href)$/.test(name)) return this.isOwnAddress(of);
      if (!/^(?:url|nextUrl)$/.test(name)) return false;
      // `c.req.url` of Hono, `ctx.request.url`, `event.request.url`
      const holder = of?.type === 'member_expression' && /^(?:req|request)$/.test(of.childForFieldName('property')?.text ?? '') ? unwrap(of.childForFieldName('object')) : of;
      return this.kept(holder)?.kind === 'param';
    }
    const binding = this.kept(node);
    if (binding?.kind === 'param') return binding.part ? /^(?:url|nextUrl)$/.test(node!.text) && this.isRequestPart(binding) : false;
    if (binding?.kind !== 'value') return false;
    if (!binding.part) return this.isOwnAddress(binding.init);
    return node!.text === 'nextUrl' && this.kept(unwrap(binding.init))?.kind === 'param';
  }

  /** `({ request: { url } }) => …`, `({ nextUrl }) => …`; a plain `{ url }` may be anything. */
  private isRequestPart(binding: JsBinding): boolean {
    const text = binding.owner?.childForFieldName('parameters')?.text ?? '';
    return /\bnextUrl\b|\brequest\s{0,9}:\s{0,9}\{[^{}]{0,200}\burl\b/.test(text);
  }

  /** `url.host = x`, `url.href = x` or a function that is given the `URL` may lead it elsewhere; its path and its query do not. */
  private keepsItsHost(binding: JsBinding): boolean {
    const init = unwrap(binding.init);
    if (init?.type !== 'new_expression' && !(init?.type === 'call_expression' && calledName(init) === 'clone') && init?.type !== 'member_expression') return true;
    return binding.uses.every((use) => {
      const up = this.names.parent(use);
      if (up?.type === 'arguments') return /^(?:redirect|URL|String|fetch|log|info|debug|warn|error|get|set)$/.test(calledName(this.names.parent(up)!));
      if (up?.type !== 'member_expression' && up?.type !== 'subscript_expression') {
        // Kept under another name, through which it may be changed.
        return !/^(?:pair|array|variable_declarator|assignment_expression|object)$/.test(up?.type ?? '');
      }
      const over = this.names.parent(up);
      const isSet = /assignment_expression$/.test(over?.type ?? '') && over!.childForFieldName('left')?.id === up.id;
      return !isSet || (up.type === 'member_expression' && /^(?:pathname|search|hash|username|password)$/.test(up.childForFieldName('property')?.text ?? ''));
    });
  }

  /**
   * Express and Fastify send an object or a list as JSON when no type is set.
   * Not when the file sets a page type somewhere, or gives the response to a
   * function whose name says that it does.
   */
  private isSentAsJson(value: SyntaxNode | undefined, owner: SyntaxNode | null): boolean {
    if (!owner || !/^[\w$]+(?:\s*\.\s*(?:status|code)\s*\([^()]*\))*$/.test(owner.text) || !this.givesObject(value, 0)) return false;
    return !(this.setsPageType ??= PAGE_TYPE_RE.test(maskComments(this.code)));
  }

  private givesObject(value: SyntaxNode | undefined | null, depth: number): boolean {
    const node = unwrap(value);
    if (!node || depth > 5) return false;
    if (node.type === 'object' || node.type === 'array') return true;
    if (node.type === 'ternary_expression') return ['consequence', 'alternative'].every((f) => this.givesObject(node.childForFieldName(f), depth + 1));
    if (node.type === 'identifier') {
      const binding = this.kept(node);
      return binding?.kind === 'value' && !binding.part && !binding.owner && this.givesObject(binding.init, depth + 1);
    }
    const fn = node.type === 'call_expression' ? functionCalled(this.names, unwrap(node.childForFieldName('function'))) : undefined;
    const body = fn?.childForFieldName('body');
    if (!body || /^async\b/.test(fn!.text)) return false;
    if (body.type !== 'statement_block') return this.givesObject(body, depth + 1);
    const results = returnsOf(fn!);
    return results.length > 0 && results.every((r) => this.givesObject(r.namedChild(0), depth + 1));
  }

  /** `/?tab=a`, `'/items/' + id`, or a function of the file that gives only such addresses: the path is on the site itself. */
  private startsOnSite(target: SyntaxNode | undefined | null, depth: number, more = false): boolean {
    const node = unwrap(target);
    if (!node || depth > 6) return false;
    const inside = (n: SyntaxNode | null | undefined, then = more): boolean => this.startsOnSite(n, depth + 1, then);
    switch (node.type) {
      case 'string':
      case 'template_string': {
        // `/${id}` and `'/' + id` may become `//elsewhere`.
        const [start, ...rest] = node.text.slice(1, -1).split('${');
        if (start === '' && rest.length > 0) return /^[^{}]*\}\/[\w?#-]/.test(rest[0]!) && this.isOwnOrigin(node.namedChild(0)?.namedChild(0));
        return /^\/[\w?#-]/.test(start!) || (start === '/' && rest.length === 0 && !more);
      }
      case 'binary_expression':
        return node.childForFieldName('operator')?.text === '+' && (inside(node.childForFieldName('left'), true)
          || (/^\/[\w?#-]/.test(fixedText(unwrap(node.childForFieldName('right'))) ?? '') && this.isOwnOrigin(node.childForFieldName('left'))));
      case 'ternary_expression':
        return inside(node.childForFieldName('consequence')) && inside(node.childForFieldName('alternative'));
      case 'identifier': {
        const binding = this.kept(node);
        return binding?.kind === 'value' && !binding.part && inside(binding.init) && this.keepsItsHost(binding);
      }
      case 'new_expression':
        return this.isUrlOfSite(node, depth);
      case 'member_expression':
        // `url.href`, `req.nextUrl`
        return node.childForFieldName('property')?.text === 'href' ? inside(node.childForFieldName('object')) : /^nextUrl$/.test(node.childForFieldName('property')?.text ?? '') && this.isOwnAddress(node);
      case 'call_expression': {
        const callee = unwrap(node.childForFieldName('function'));
        const of = callee?.type === 'member_expression' && callArguments(node).length === 0 ? callee.childForFieldName('object') : null;
        if (of && /^(?:toString|clone)$/.test(calledName(node))) return calledName(node) === 'clone' ? this.isOwnAddress(of) : inside(of);
        const fn = functionCalled(this.names, unwrap(node.childForFieldName('function')));
        const body = fn?.childForFieldName('body');
        if (!body) return false;
        if (body.type !== 'statement_block') return inside(body);
        const results = returnsOf(fn!);
        return results.length > 0 && results.every((result) => inside(result.namedChild(0)));
      }
      default:
        return false;
    }
  }

  /** `{ ...options, where }`; what is spread in after the condition may replace it. */
  private isOrmOptions(options: SyntaxNode | undefined): boolean {
    const node = unwrap(options);
    return node?.type === 'object' && node.namedChildren.some((p, at, all) => !all.slice(at).some((later) => later?.type === 'spread_element') &&
      ORM_OPTION_RE.test((p?.type === 'pair' ? p.childForFieldName('key') : p?.type === 'shorthand_property_identifier' ? p : null)?.text ?? ''));
  }

  private isFixedKey(key: SyntaxNode | undefined): boolean {
    return !!key && isFixedJsText(this.names, key) && !/__proto__/.test(this.code);
  }

  /** `schema.extend({ id: z.string() })`: the keys, and what makes each value, are written in the call. */
  private extendsSchema(fields: SyntaxNode | undefined): boolean {
    if (!fields || !this.namesItsFields(fields)) return false;
    return unwrap(fields)!.namedChildren.every((p) => {
      const value = p?.type === 'pair' ? unwrap(p.childForFieldName('value')) : null;
      return p?.type !== 'pair' || isFunction(value) || value?.type === 'array' || (value?.type === 'call_expression' && this.isImportedCall(value)) || isFixedJsText(this.names, value);
    });
  }

  /** `z.string().optional()`, `Base.extend(…)`: a chain of calls that starts at a name of the file or an import, not at a parameter. */
  private isImportedCall(call: SyntaxNode): boolean {
    let at: SyntaxNode | null = call;
    while (at && /^(?:call|member)_expression$/.test(at.type)) at = unwrap(at.childForFieldName(at.type === 'call_expression' ? 'function' : 'object'));
    const binding = this.kept(at);
    return binding?.kind === 'import' || (binding?.kind === 'value' && binding.scope.type === 'program');
  }

  /** A `merge` or `extend` of this file that writes only properties it names, and hands nothing to another such function. */
  private isOwnCopy(callee: SyntaxNode | null): boolean {
    let made: SyntaxNode | undefined;
    if (callee?.type === 'identifier') made = functionCalled(this.names, callee);
    else if (callee?.type === 'member_expression' && unwrap(callee.childForFieldName('object'))?.type === 'this') {
      const name = callee.childForFieldName('property')?.text;
      let at = this.names.parent(callee);
      while (at && at.type !== 'class_body') at = this.names.parent(at);
      const methods = (at?.namedChildren ?? []).filter((m) => m?.type === 'method_definition' && m.childForFieldName('name')?.text === name);
      if (methods.length === 1) made = methods[0]!;
    }
    const body = made?.childForFieldName('body');
    if (!body) return false;
    const inside = body.descendantsOfType(['assignment_expression', 'augmented_assignment_expression', 'call_expression']);
    return inside.every((n) => {
      if (!n) return true;
      if (n.type === 'call_expression') return !/^(?:\w*(?:merge|extend|assign|copy|defaults)\w*|set|defineProperty|defineProperties|reduce)$/i.test(calledName(n));
      let left = unwrap(n.childForFieldName('left'));
      while (left?.type === 'member_expression') left = unwrap(left.childForFieldName('object'));
      return left?.type !== 'subscript_expression';
    });
  }

  private copiesOneLevel(callee: SyntaxNode | null, owner: SyntaxNode | null): boolean {
    const name = callee?.type === 'member_expression' ? callee.childForFieldName('property')?.text : this.kept(callee)?.exported ?? this.kept(callee)?.module?.split('/')[1]?.replace(/\.js$/, '');
    if (!COPIES_ONE_LEVEL_RE.test(name ?? '')) return false;
    if (callee?.type === 'member_expression') return this.isModule(owner, LODASH_RE);
    const binding = this.kept(callee);
    return binding?.kind === 'import' && LODASH_RE.test(binding.module ?? '');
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

const READS_FILE_RE = /^(?:readFile|readFileSync|createReadStream)$/;
const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?|vue|svelte|html?|css|scss|less|sql|sh|wasm|ejs|hbs|pug|njk|tmpl)$/;
/** Files that a running program fills, as opposed to the code and the pages it comes with. */
const DATA_FILE_RE = /\.(?:json\w*|db|sqlite\d?|csv|tsv|log|ya?ml|toml|ini|env|txt|xml|dat)$|(?:^|[\\/])(?:uploads?|data|tmp|temp|cache|storage|logs?|public|user\w*)(?:[\\/]|$)/i;

/**
 * Is what a row (from 0) reads only files that come with the program:
 * `fs.readFileSync(path.join(__dirname, 'schema.sql'))`, also through a helper
 * that every call in the file gives a written name? Nobody but its author
 * chooses what they hold.
 */
export function jsShippedFileReads(names: () => JsBindings): (row: number) => boolean {
  return (row) => {
    const bindings = names();
    const reads = bindings.callsOnRow(row).filter((c) => c.type === 'call_expression' && READS_FILE_RE.test(calledName(c)));
    return reads.length > 0 && reads.every((read) => {
      const parts = ownPathParts(bindings, callArguments(read)[0]);
      if (!parts || parts.some((p) => DATA_FILE_RE.test(p))) return false;
      return parts.includes('__dirname') || (parts.some((p) => CODE_FILE_RE.test(p)) && !parts.some((p) => /^(?:[\\/~]|\w:)/.test(p)));
    });
  };
}
