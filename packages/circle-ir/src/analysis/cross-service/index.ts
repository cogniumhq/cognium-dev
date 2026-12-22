/**
 * Taint across the HTTP route between a backend and a front end in one
 * project.
 *
 * A project scan analyses each file on its own; this module links them
 * through HTTP. It indexes the backend's routes (Spring, NestJS, Express, Go
 * net/http / gorilla/mux / gin / chi, Flask / FastAPI) with what each
 * handler's response carries: request data it returns, or data it reads back
 * from a store the project fills from request input (JPA entities, Mongo
 * collections, gorm models, SQL tables). It then finds the front end's HTTP
 * calls, matches each to a route by method and path, and follows the
 * response to HTML sinks, honouring escapes only in the contexts they cover.
 * Thymeleaf templates are checked against the model their handlers set.
 *
 * Every finding is an XSS (CWE-79) taint path from the backend source line,
 * through the save and the route, to the sink. Its confidence is the
 * strength of the call's match to the route (paths.ts): a whole known path
 * on the page's own server, a path after a base that is the project's own
 * API, or a weak match (another host, a dynamic segment standing for a
 * literal one), which is reported only with `includeSpeculative`. Only a
 * whole-path match decides the per-file flows of the call's response.
 *
 * The module reads only files that can take part: backend files that
 * register routes (and, for Go, the files that declare handlers, structs or
 * stores) and front-end files that make HTTP calls, call a function that
 * does, or hold a module a URL is read from. It reuses the syntax trees the
 * caller kept, parses the rest, and skips files over its size budget, which
 * it names in `skipped`. It needs the parser initialised (`initAnalyzer`),
 * and does nothing without it.
 */
import type { CircleIR, SupportedLanguage, TaintHop, TaintPath } from '../../types/index.js';
import { parse, disposeTree, isInitialized, type Tree } from '../../core/parser.js';
import { logger } from '../../utils/logger.js';
import { buildJavaIndex, analyzeJavaFile } from './java-backend.js';
import { analyzeNestFile, analyzeExpressFile, expressRoutes, nestApps, NEST_BOOTSTRAP, type ExpressFile, type NestApp } from './js-backend.js';
import { analyzeGoFile, emptyGoIndex, indexGoFile } from './go-backend.js';
import { analyzePythonFile, pythonPrefixes } from './py-backend.js';
import { FrontendTracer, type ClientCall, type ScriptUnit, type SinkHit } from './frontend.js';
import { analyzeTemplates } from './thymeleaf.js';
import { MATCH_CONFIDENCE, matchRoutes, type RouteMatch } from './paths.js';
import { resolveModule } from './modules.js';
import { safeIn, describeContext, type Escape, type HtmlContext } from './html-context.js';
import { firstOrigin, hasOpaque, lookup, merge, resolveReads } from './value.js';
import type { BackendRoute, Origin, StoreWrite, TV, ViewModel } from './types.js';

type InputFile = { code: string; filePath: string; language: SupportedLanguage };

export interface CrossServiceInput {
  files: ReadonlyArray<InputFile>;
  analyses: ReadonlyArray<{ file: string; analysis: CircleIR }>;
  /**
   * Syntax trees of whole files the caller already parsed, by file path, with
   * the grammar this module would use. They are read, not disposed: the
   * caller keeps them and disposes them.
   */
  trees?: ReadonlyMap<string, Tree>;
  /** Also report links that rest on a weak match (another host, a dynamic segment for a literal one). */
  includeSpeculative?: boolean;
  /** A file longer than this (characters) is not read. Default 512 KiB. */
  maxFileChars?: number;
  /** The phase reads at most this many characters of source in all. Default 24 MiB. */
  maxTotalChars?: number;
}

/**
 * Per-file taint flows a matched route decides: the flow's source is the
 * response of a call to a project route, so the route's analysis replaces
 * it. `sinkLines === 'all'` when the route's response carries no request data.
 */
export interface Superseded {
  file: string;
  sourceLines: ReadonlySet<number>;
  sinkLines: ReadonlySet<number> | 'all';
}

export interface CrossServiceResult {
  taintPaths: TaintPath[];
  superseded: Superseded[];
  /** Files the phase did not read, with the reason. */
  skipped: Array<{ file: string; reason: string }>;
  stats: { routes: number; clientCalls: number; matchedCalls: number; templates: number; ms: number };
}

export const CROSS_SERVICE_TAG = 'cross-service';

const BACKEND_JAVA = /@(?:Rest)?Controller\b|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/;
// A NestJS controller, or a module that loads Express.
const BACKEND_JS = /@nestjs\/common|\brequire\(\s*['"]express['"]\s*\)|\bfrom\s+['"]express['"]/;
// What the NestJS and Express readers act on: a controller class, or an app or router made in the file.
const NEST_CONTROLLER = /@Controller\s*\(/;
const EXPRESS_FACTORY = /\bexpress\s*\(|\bRouter\b|require\(\s*['"]express['"]\s*\)\s*\(/;
// A route registration: a router method called with a path literal.
const BACKEND_GO = /\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch|Route|Group|PathPrefix)\(\s*"(?:[A-Z]+ )?\//;
// What a Go file can add to the route analysis: a struct a body decodes into, a
// handler or helper that takes the response, a collection variable, a mount.
const GO_FACTS = /\bstruct\s*\{|http\.ResponseWriter|\*http\.Request|\*gin\.Context|echo\.Context|fiber\.Ctx|\.Collection\(|\.Mount\(/;
const BACKEND_PY = /@\w+\.(?:route|get|post|put|delete|patch|api_route)\(/;
const CLIENT_JS = /\bfetch\s*\(|\baxios\b|\bHttpClient\b|(?:\$|\bjQuery)\.(?:getJSON|get|post)\s*\(/;
const TEMPLATE = /\bth:utext\b|\[\(/;
/** A page that only pulls in a fragment holds no unescaped output itself, but the fragment sees its model. */
const TEMPLATE_INCLUDE = /\bth:(?:replace|insert|include)\b/;

const DEFAULT_MAX_FILE_CHARS = 512 * 1024;
const DEFAULT_MAX_TOTAL_CHARS = 24 * 1024 * 1024;

/** Names too common to pick the files a wrapper's callers may be in by text. */
const COMMON_NAMES = new Set(['get', 'post', 'put', 'delete', 'patch', 'request', 'fetch', 'then', 'load', 'send', 'init', 'run']);

function empty(ms = 0, skipped: Array<{ file: string; reason: string }> = []): CrossServiceResult {
  return { taintPaths: [], superseded: [], skipped, stats: { routes: 0, clientCalls: 0, matchedCalls: 0, templates: 0, ms } };
}

function isScript(language: SupportedLanguage): boolean {
  return language === 'javascript' || language === 'typescript' || language === 'tsx';
}

function grammarFor(file: string, language: SupportedLanguage): SupportedLanguage {
  const lower = file.toLowerCase();
  if (isScript(language)) {
    return lower.endsWith('.tsx') || lower.endsWith('.jsx') ? 'tsx' : language === 'tsx' ? 'tsx' : language;
  }
  return language;
}

interface Selection {
  backend: InputFile[];
  /** Front-end files: scripts and pages that make HTTP calls, and modules that import such a script. */
  clients: InputFile[];
  templates: InputFile[];
}

/** The files the phase starts from. */
function selectFiles(files: ReadonlyArray<InputFile>): Selection | null {
  const backend = files.filter(f =>
    (f.language === 'java' && BACKEND_JAVA.test(f.code))
    || (isScript(f.language) && BACKEND_JS.test(f.code))
    || (f.language === 'go' && BACKEND_GO.test(f.code))
    || (f.language === 'python' && BACKEND_PY.test(f.code)));
  if (backend.length === 0) return null;
  const clients = files.filter(f =>
    (isScript(f.language) && CLIENT_JS.test(f.code))
    || (f.language === 'html' && /<script\b/i.test(f.code) && CLIENT_JS.test(f.code)));
  const templates = files.filter(f => f.language === 'html' && /\/templates\//.test(f.filePath)
    && (TEMPLATE.test(f.code) || TEMPLATE_INCLUDE.test(f.code)));
  if (clients.length === 0 && templates.length === 0) return null;
  // A module that imports a client module (an axios instance, an API helper) can call it.
  const projectFiles = new Set(files.map(f => f.filePath));
  const clientSet = new Set(clients.map(f => f.filePath));
  for (const f of files) {
    if (!isScript(f.language) || clientSet.has(f.filePath)) continue;
    for (const m of f.code.matchAll(/(?:\bfrom\s*|\brequire\(\s*)['"](\.[^'"\n]*)['"]/g)) {
      const target = resolveModule(f.filePath, m[1], projectFiles);
      if (target && clientSet.has(target)) { clients.push(f); break; }
    }
  }
  return { backend, clients, templates };
}

/**
 * The whole files whose syntax trees the route phase reads first, so a
 * caller that parses them anyway can keep the trees for it (`trees`). Files
 * it reads only in a later round are parsed then. Empty when the project has
 * no backend route or no front end for one.
 */
export function crossServiceTreeFiles(files: ReadonlyArray<InputFile>): Set<string> {
  const sel = selectFiles(files);
  const out = new Set<string>();
  if (!sel) return out;
  for (const f of sel.backend) {
    if (f.language === 'go') continue;
    // A JS/TS module is read only for a controller class or an app or router made in it.
    if (isScript(f.language) && !NEST_CONTROLLER.test(f.code) && !EXPRESS_FACTORY.test(f.code)) continue;
    out.add(f.filePath);
  }
  if (sel.backend.some(f => f.language === 'go')) {
    for (const f of files) if (f.language === 'go' && (BACKEND_GO.test(f.code) || GO_FACTS.test(f.code))) out.add(f.filePath);
  }
  if (sel.backend.length > 0) for (const f of sel.clients) if (f.language !== 'html') out.add(f.filePath);
  if (sel.backend.some(f => isScript(f.language) && NEST_CONTROLLER.test(f.code))) {
    for (const f of files) if (isScript(f.language) && NEST_BOOTSTRAP.test(f.code)) out.add(f.filePath);
  }
  return out;
}

/** Inline `<script>` blocks of a page that hold JavaScript, with the line each starts on. */
export function inlineScripts(html: string): Array<{ code: string; lineOffset: number }> {
  const out: Array<{ code: string; lineOffset: number }> = [];
  const lower = html.toLowerCase();
  const re = /<script\b([^>]*)>/gi;
  let line = 0;
  let counted = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1];
    const start = m.index + m[0].length;
    const end = lower.indexOf('</script', start);
    if (end < 0) break;
    re.lastIndex = end;
    if (/\bsrc\s*=/.test(attrs)) continue;
    const type = /\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs)?.[1]?.toLowerCase();
    if (type && !/^(?:text\/javascript|application\/javascript|module|text\/babel)$/.test(type)) continue;
    for (let i = html.indexOf('\n', counted); i >= 0 && i < start; i = html.indexOf('\n', i + 1)) line++;
    counted = start;
    out.push({ code: html.slice(start, end), lineOffset: line });
  }
  return out;
}

export async function analyzeCrossService(input: CrossServiceInput): Promise<CrossServiceResult> {
  const t0 = Date.now();
  if (!isInitialized()) return empty();
  const codeOf = new Map(input.files.map(f => [f.filePath, f]));
  const linesOf = (file: string): string[] => (codeOf.get(file)?.code ?? '').split('\n');
  const maxFileChars = input.maxFileChars ?? DEFAULT_MAX_FILE_CHARS;
  const maxTotalChars = input.maxTotalChars ?? DEFAULT_MAX_TOTAL_CHARS;
  const skipped: Array<{ file: string; reason: string }> = [];
  const skippedSet = new Set<string>();
  let totalChars = 0;
  /** Whether a file is within the size budget; counts it when it is. */
  const admit = (f: InputFile): boolean => {
    if (skippedSet.has(f.filePath)) return false;
    let reason: string | undefined;
    if (f.code.length > maxFileChars) reason = `longer than the HTTP-route phase reads (${maxFileChars} characters)`;
    else if (totalChars + f.code.length > maxTotalChars) reason = `past the HTTP-route phase's size budget (${maxTotalChars} characters)`;
    if (reason) {
      skippedSet.add(f.filePath);
      skipped.push({ file: f.filePath, reason });
      return false;
    }
    totalChars += f.code.length;
    return true;
  };

  const sel = selectFiles(input.files);
  if (!sel) return empty(Date.now() - t0);
  const { backend, clients: clientFiles, templates } = sel;

  const owned: Tree[] = [];
  const read = new Map<string, Tree | null>();
  /** A whole file's tree: the caller's, or parsed here once. */
  const treeOf = async (f: InputFile): Promise<Tree | null> => {
    if (read.has(f.filePath)) return read.get(f.filePath) ?? null;
    const tree = !admit(f) ? null : input.trees?.get(f.filePath) ?? await parseOwned(f.code, grammarFor(f.filePath, f.language));
    read.set(f.filePath, tree);
    return tree;
  };
  const parseOwned = async (code: string, grammar: SupportedLanguage): Promise<Tree | null> => {
    try {
      const t = await parse(code, grammar);
      owned.push(t);
      return t;
    } catch {
      return null;
    }
  };

  try {
    // ---- Backend ----------------------------------------------------------
    const routes: BackendRoute[] = [];
    const writes: StoreWrite[] = [];
    const views: ViewModel[] = [];
    const projectFiles = new Set(input.files.map(f => f.filePath));

    if (backend.some(f => f.language === 'java')) {
      const index = buildJavaIndex(input.analyses
        .filter(a => a.analysis.meta.language === 'java')
        .map(a => ({ file: a.file, ir: a.analysis, code: codeOf.get(a.file)?.code ?? '' })));
      for (const f of backend.filter(x => x.language === 'java')) {
        const tree = await treeOf(f);
        if (!tree) continue;
        const facts = analyzeJavaFile(f.filePath, tree.rootNode, linesOf(f.filePath), index);
        routes.push(...facts.routes);
        writes.push(...facts.writes);
        views.push(...facts.views);
      }
    }

    const jsBackend = backend.filter(f => isScript(f.language));
    if (jsBackend.length > 0) {
      // How each NestJS app serves its routes: global prefix and URI versioning, from its bootstrap file.
      const apps: NestApp[] = [];
      if (jsBackend.some(f => NEST_CONTROLLER.test(f.code))) {
        for (const f of input.files.filter(x => isScript(x.language) && NEST_BOOTSTRAP.test(x.code))) {
          const tree = await treeOf(f);
          if (tree) apps.push(...nestApps(tree.rootNode));
        }
      }
      const express = new Map<string, ExpressFile>();
      for (const f of jsBackend) {
        const nest = NEST_CONTROLLER.test(f.code) && /@nestjs\/common/.test(f.code);
        // A module that only imports types or decorators registers no route.
        if (!nest && !EXPRESS_FACTORY.test(f.code)) continue;
        const tree = await treeOf(f);
        if (!tree) continue;
        if (nest) routes.push(...analyzeNestFile(f.filePath, tree.rootNode, linesOf(f.filePath), apps));
        const ex = analyzeExpressFile(f.filePath, tree.rootNode, linesOf(f.filePath), projectFiles);
        if (ex) express.set(f.filePath, ex);
      }
      routes.push(...expressRoutes(express));
    }

    if (backend.some(f => f.language === 'go')) {
      const goIndex = emptyGoIndex();
      const goTrees: Array<{ file: string; tree: Tree }> = [];
      for (const f of input.files.filter(x => x.language === 'go' && (BACKEND_GO.test(x.code) || GO_FACTS.test(x.code)))) {
        const tree = await treeOf(f);
        if (!tree) continue;
        indexGoFile(f.filePath, tree.rootNode, f.code, goIndex);
        goTrees.push({ file: f.filePath, tree });
      }
      for (const { file, tree } of goTrees) {
        const facts = analyzeGoFile(file, tree.rootNode, goIndex.lines.get(file) ?? [], goIndex);
        routes.push(...facts.routes);
        writes.push(...facts.writes);
      }
    }

    const pyBackend = backend.filter(f => f.language === 'python');
    if (pyBackend.length > 0) {
      const prefixes = new Map<string, string>();
      for (const f of input.files.filter(x => x.language === 'python')) pythonPrefixes(f.code, prefixes);
      for (const f of pyBackend) {
        const tree = await treeOf(f);
        if (tree) routes.push(...analyzePythonFile(f.filePath, tree.rootNode, linesOf(f.filePath), prefixes));
      }
    }

    // What every store holds, then what every route returns.
    const stores = new Map<string, TV>();
    for (const w of writes) {
      const m = merge(stores.get(w.key), w.value);
      if (m) stores.set(w.key, m);
    }
    for (const r of routes) r.response = resolveReads(r.response, stores);

    const taintPaths: TaintPath[] = [];
    const superseded: Superseded[] = [];
    let clientCalls = 0;
    let matchedCalls = 0;

    // ---- Front end --------------------------------------------------------
    if (clientFiles.length > 0 && routes.length > 0) {
      const loaded = new Set<string>();
      const loadable = (file: string): boolean => {
        const f = codeOf.get(file);
        return !!f && isScript(f.language) && !loaded.has(file) && !skippedSet.has(file);
      };
      const tracer = new FrontendTracer(projectFiles, loadable);
      const load = async (f: InputFile): Promise<ScriptUnit[]> => {
        if (loaded.has(f.filePath)) return [];
        loaded.add(f.filePath);
        const lines = f.code.split('\n');
        if (f.language === 'html') {
          if (!admit(f)) return [];
          const out: ScriptUnit[] = [];
          for (const s of inlineScripts(f.code)) {
            const tree = await parseOwned(s.code, 'javascript');
            if (tree) out.push({ file: f.filePath, lineOffset: s.lineOffset, root: tree.rootNode, lines });
          }
          return out;
        }
        const tree = await treeOf(f);
        return tree ? [{ file: f.filePath, lineOffset: 0, root: tree.rootNode, lines }] : [];
      };

      const matched = new Map<ClientCall, RouteMatch>();
      const take = (calls: readonly ClientCall[]): void => {
        for (const c of calls) {
          clientCalls++;
          const m = matchRoutes(c.method, c.url, routes, []);
          if (m.routes.length === 0) continue;
          if (m.strength === 'weak' && input.includeSpeculative !== true) continue;
          matched.set(c, m);
          tracer.trace(c);
        }
      };
      const first: ScriptUnit[] = [];
      for (const f of clientFiles) first.push(...await load(f));
      take(tracer.addUnits(first));

      // A function that returns a call's response is followed to its callers,
      // which may be in files with no HTTP call of their own; a URL or a
      // response value may need a module the front end imports. Load the
      // files that name such a function, and those modules, and go on (a few
      // rounds at most). Which files call a name is read once, on demand.
      let callers: Map<string, string[]> | null = null;
      const callersByName = (): Map<string, string[]> => {
        if (callers) return callers;
        callers = new Map();
        for (const f of input.files) {
          if (!isScript(f.language) || loaded.has(f.filePath)) continue;
          const names = new Set<string>();
          // From the start of a name only, so a long name is not scanned again from each of its letters.
          for (const m of f.code.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) names.add(m[1]);
          for (const n of names) {
            const list = callers.get(n);
            if (list) list.push(f.filePath); else callers.set(n, [f.filePath]);
          }
        }
        return callers;
      };
      const searched = new Set<string>();
      for (let round = 0; round < 3; round++) {
        const names = [...tracer.wanted].filter(n => !searched.has(n) && !COMMON_NAMES.has(n));
        for (const n of names) searched.add(n);
        const toLoad = new Set<string>(tracer.wantedModules);
        if (names.length > 0) for (const n of names) for (const file of callersByName().get(n) ?? []) toLoad.add(file);
        const added: ScriptUnit[] = [];
        for (const file of toLoad) {
          const f = codeOf.get(file);
          if (f && isScript(f.language)) added.push(...await load(f));
        }
        for (const file of toLoad) tracer.wantedModules.delete(file);
        if (added.length === 0) break;
        const calls = tracer.addUnits(added);
        tracer.resume();
        take(calls);
      }
      take(tracer.flushPending());
      matchedCalls = matched.size;

      // One path per source and sink line, from the strongest match that reaches it.
      const best = new Map<string, TaintPath>();
      for (const hit of tracer.hits) {
        const m = matched.get(hit.call);
        if (!m) continue;
        for (const r of m.routes) {
          const origin = hitOrigin(hit, r.response);
          if (!origin) continue;
          const verdict = sanitised(hit, origin);
          if (verdict.safe) continue;
          const key = `${origin.file}:${origin.line}>${hit.sink.file}:${hit.sink.line}`;
          const confidence = MATCH_CONFIDENCE[m.strength];
          const have = best.get(key);
          if (have && have.confidence >= confidence) continue;
          best.set(key, frontendPath(hit, r, origin, verdict.why, confidence));
        }
      }
      for (const p of best.values()) taintPaths.push({ ...p, id: `cs-${taintPaths.length}-${p.id}` });
      for (const [c, m] of matched) {
        // Only a whole known path on the project's own server decides the call's response.
        if (m.strength !== 'exact') continue;
        const rs = m.routes;
        // A handler the analysis could not read decides nothing.
        if (rs.some(r => r.unresolved || hasOpaque(r.response))) continue;
        const clean = rs.every(r => !firstOrigin(r.response));
        for (const [file, lines] of tracer.touched.get(c) ?? []) {
          const sinks = tracer.sinkLines.get(c)?.get(file) ?? new Set<number>();
          superseded.push({ file, sourceLines: lines, sinkLines: clean ? 'all' : sinks });
        }
      }
    }

    // ---- Server-rendered templates -----------------------------------------
    if (templates.length > 0 && views.length > 0) {
      for (const v of views) {
        for (const [k, a] of v.attrs) v.attrs.set(k, { ...a, value: resolveReads(a.value, stores) });
      }
      const trace = { scopes: 0 };
      const hits = analyzeTemplates(templates.map(t => ({ file: t.filePath, code: t.code })), views, trace);
      logger.debug('analyzeCrossService: thymeleaf', { templates: templates.length, views: views.length, scopes: trace.scopes, hits: hits.length });
      for (const h of hits) {
        const hops: TaintHop[] = dedupeHops([
          originHop(h.origin),
          ...h.origin.hops,
          ...h.steps,
          { file: h.file, method: h.what, line: h.line, code: h.code, variable: '' },
        ]);
        taintPaths.push({
          id: `cs-tpl-${taintPaths.length}-${h.origin.file}:${h.origin.line}→${h.file}:${h.line}`,
          source: { file: h.origin.file, line: h.origin.line, type: h.origin.type, code: h.origin.code },
          sink: { file: h.file, line: h.line, type: 'xss', cwe: 'CWE-79', code: h.code },
          hops,
          sanitizers_in_path: [],
          path_exists: true,
          confidence: 0.8,
          tags: [CROSS_SERVICE_TAG],
        });
      }
    } else if (templates.length > 0 || views.length > 0) {
      // Views without a template (or templates without a view) cannot meet: say so, so a drop is visible.
      logger.debug('analyzeCrossService: thymeleaf', { templates: templates.length, views: views.length, scopes: 0, hits: 0 });
    }

    if (skipped.length > 0) {
      logger.warn('analyzeCrossService: files over the size budget were not read', { skipped: skipped.length, maxFileChars, maxTotalChars });
    }
    return {
      taintPaths,
      superseded,
      skipped,
      stats: { routes: routes.length, clientCalls, matchedCalls, templates: templates.length, ms: Date.now() - t0 },
    };
  } finally {
    for (const t of owned) disposeTree(t);
  }
}

function hitOrigin(hit: SinkHit, response: TV | null): Origin | undefined {
  if (!response) return undefined;
  // A length or a number read off the body (`data.length`, `Number(d.n)`) carries no markup.
  if (hit.path.some(p => p.startsWith('#'))) return undefined;
  if (hit.path[0] === '*') return firstOrigin(response);
  return lookup(response, hit.path);
}

/** Whether the escapes on a hit's path cover the HTML context it lands in. */
function sanitised(hit: SinkHit, origin: Origin): { safe: boolean; why: string } {
  const firstCtx = hit.events.findIndex(e => e.kind === 'ctx');
  const ctx: HtmlContext = firstCtx >= 0 ? (hit.events[firstCtx] as { kind: 'ctx'; ctx: HtmlContext }).ctx : { kind: 'text' };
  const before = (firstCtx >= 0 ? hit.events.slice(0, firstCtx) : hit.events).filter(e => e.kind === 'escape') as Array<{ kind: 'escape'; esc: Escape }>;
  const after = firstCtx >= 0 ? hit.events.slice(firstCtx + 1).filter(e => e.kind === 'escape') as Array<{ kind: 'escape'; esc: Escape }> : [];
  // An escape applied to the whole markup afterwards neutralises it.
  if (after.some(e => e.esc.full || e.esc.chars.has('<'))) return { safe: true, why: '' };
  let esc: Escape | undefined;
  for (const e of before) {
    esc = esc
      ? { chars: new Set([...esc.chars, ...e.esc.chars]), urlSafe: esc.urlSafe || e.esc.urlSafe, full: esc.full || e.esc.full, name: `${esc.name}, ${e.esc.name}` }
      : e.esc;
  }
  if (safeIn(ctx, esc, origin.prefix)) return { safe: true, why: '' };
  const where = describeContext(ctx);
  return { safe: false, why: esc ? `${esc.name}() does not cover ${where}` : `unescaped in ${where}` };
}

function originHop(o: Origin): TaintHop {
  return { file: o.file, method: '', line: o.line, code: o.code, variable: '' };
}

function dedupeHops(hops: TaintHop[]): TaintHop[] {
  const out: TaintHop[] = [];
  for (const h of hops) {
    const last = out[out.length - 1];
    if (last && last.file === h.file && last.line === h.line) continue;
    out.push(h);
  }
  return out;
}

function frontendPath(hit: SinkHit, route: BackendRoute, origin: Origin, why: string, confidence: number): TaintPath {
  const c = hit.call;
  const callLine = c.node.startPosition.row + 1 + c.unit.lineOffset;
  const methods = route.methods ? [...route.methods].join('|') : 'ANY';
  const routeHop: TaintHop = {
    file: route.file, method: route.handler, line: route.line,
    code: `${methods} /${route.segments.join('/')}`, variable: '',
  };
  // The route comes before what its handler reads and returns.
  const backend = [...origin.hops];
  const inHandler = backend.findIndex(h => h.file === route.file && h.line >= route.line && h.line <= route.responseLine);
  backend.splice(inHandler >= 0 ? inHandler : backend.length, 0, routeHop);
  const hops = dedupeHops([
    originHop(origin),
    ...backend,
    { file: c.unit.file, method: c.kind, line: callLine, code: (c.unit.lines[callLine - 1] ?? '').trim(), variable: '' },
    ...hit.steps,
    { file: hit.sink.file, method: hit.sink.what, line: hit.sink.line, code: hit.sink.code, variable: why },
  ]);
  return {
    id: `${origin.file}:${origin.line}→${hit.sink.file}:${hit.sink.line}`,
    source: { file: origin.file, line: origin.line, type: origin.type, code: origin.code },
    sink: { file: hit.sink.file, line: hit.sink.line, type: 'xss', cwe: 'CWE-79', code: hit.sink.code },
    hops,
    sanitizers_in_path: [],
    path_exists: true,
    confidence,
    tags: [CROSS_SERVICE_TAG],
  };
}

// `http_response`: response data the front-end rule (js-response-data-flows.ts) follows.
const RESPONSE_SOURCE_TYPES = new Set(['http_body', 'network_input', 'http_response']);

/**
 * Drop the per-file flows (and same-file paths) a matched route decides: their
 * source is the response of a call to a project route, and the route's
 * analysis either found nothing in it or followed it to these sinks itself.
 */
export function applySuperseded(
  analyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  taintPaths: TaintPath[],
  superseded: readonly Superseded[],
): TaintPath[] {
  if (superseded.length === 0) return taintPaths;
  const decides = (file: string, sourceLine: number, sinkLine: number, sourceType: string): boolean =>
    RESPONSE_SOURCE_TYPES.has(sourceType) && superseded.some(s =>
      s.file === file && s.sourceLines.has(sourceLine) && (s.sinkLines === 'all' || s.sinkLines.has(sinkLine)));
  for (const fa of analyses) {
    if (!superseded.some(s => s.file === fa.file)) continue;
    const flows = fa.analysis.taint.flows;
    if (!flows) continue;
    fa.analysis.taint.flows = flows.filter(f =>
      (f.source_file !== undefined && f.source_file !== fa.file) || !decides(fa.file, f.source_line, f.sink_line, f.source_type));
  }
  return taintPaths.filter(p =>
    p.source.file !== p.sink.file || !decides(p.source.file, p.source.line, p.sink.line, p.source.type));
}
