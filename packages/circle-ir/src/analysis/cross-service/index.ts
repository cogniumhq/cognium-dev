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
 * through the save and the route, to the sink.
 *
 * The module parses only files that can take part: backend files that
 * register routes and front-end files that make HTTP calls (or call a
 * function that does). It needs the parser initialised (`initAnalyzer`), and
 * does nothing without it.
 */
import type { CircleIR, SupportedLanguage, TaintHop, TaintPath } from '../../types/index.js';
import { parse, disposeTree, isInitialized, type Tree } from '../../core/parser.js';
import { buildJavaIndex, analyzeJavaFile } from './java-backend.js';
import { analyzeNestFile, analyzeExpressFile, expressRoutes, nestGlobalPrefixes, type ExpressFile } from './js-backend.js';
import { analyzeGoFile, emptyGoIndex, indexGoFile } from './go-backend.js';
import { analyzePythonFile, pythonPrefixes } from './py-backend.js';
import { FrontendTracer, type ClientCall, type ScriptUnit, type SinkHit } from './frontend.js';
import { analyzeTemplates } from './thymeleaf.js';
import { matchRoutes } from './paths.js';
import { resolveModule } from './modules.js';
import { safeIn, describeContext, type Escape, type HtmlContext } from './html-context.js';
import { firstOrigin, hasOpaque, lookup, merge, resolveReads } from './value.js';
import type { BackendRoute, Origin, StoreWrite, TV, ViewModel } from './types.js';

export interface CrossServiceInput {
  files: ReadonlyArray<{ code: string; filePath: string; language: SupportedLanguage }>;
  analyses: ReadonlyArray<{ file: string; analysis: CircleIR }>;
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
  stats: { routes: number; clientCalls: number; matchedCalls: number; templates: number; ms: number };
}

export const CROSS_SERVICE_TAG = 'cross-service';

const BACKEND_JAVA = /@(?:Rest)?Controller\b|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/;
// A NestJS controller, or a module that loads Express.
const BACKEND_JS = /@nestjs\/common|\brequire\(\s*['"]express['"]\s*\)|\bfrom\s+['"]express['"]/;
// A route registration: a router method called with a path literal.
const BACKEND_GO = /\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch|Route|Group|PathPrefix)\(\s*"(?:[A-Z]+ )?\//;
const BACKEND_PY = /@\w+\.(?:route|get|post|put|delete|patch|api_route)\(/;
const CLIENT_JS = /\bfetch\s*\(|\baxios\b|\bHttpClient\b|(?:\$|\bjQuery)\.(?:getJSON|get|post)\s*\(/;
const TEMPLATE = /\bth:utext\b|\[\(/;

/** Names too common to pick the files a wrapper's callers may be in by text. */
const COMMON_NAMES = new Set(['get', 'post', 'put', 'delete', 'patch', 'request', 'fetch', 'then', 'load', 'send', 'init', 'run']);

function empty(ms = 0): CrossServiceResult {
  return { taintPaths: [], superseded: [], stats: { routes: 0, clientCalls: 0, matchedCalls: 0, templates: 0, ms } };
}

function grammarFor(file: string, language: SupportedLanguage): SupportedLanguage {
  const lower = file.toLowerCase();
  if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
    return lower.endsWith('.tsx') || lower.endsWith('.jsx') ? 'tsx' : language === 'tsx' ? 'tsx' : language;
  }
  return language;
}

/** Inline `<script>` blocks of a page that hold JavaScript, with the line each starts on. */
export function inlineScripts(html: string): Array<{ code: string; lineOffset: number }> {
  const out: Array<{ code: string; lineOffset: number }> = [];
  const re = /<script\b([^>]*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1];
    const start = m.index + m[0].length;
    const end = html.toLowerCase().indexOf('</script', start);
    if (end < 0) break;
    re.lastIndex = end;
    if (/\bsrc\s*=/.test(attrs)) continue;
    const type = /\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs)?.[1]?.toLowerCase();
    if (type && !/^(?:text\/javascript|application\/javascript|module|text\/babel)$/.test(type)) continue;
    const lineOffset = html.slice(0, start).split('\n').length - 1;
    out.push({ code: html.slice(start, end), lineOffset });
  }
  return out;
}

export async function analyzeCrossService(input: CrossServiceInput): Promise<CrossServiceResult> {
  const t0 = Date.now();
  if (!isInitialized()) return empty();
  const codeOf = new Map(input.files.map(f => [f.filePath, f]));
  const linesOf = (file: string): string[] => (codeOf.get(file)?.code ?? '').split('\n');

  const backend = input.files.filter(f =>
    (f.language === 'java' && BACKEND_JAVA.test(f.code))
    || ((f.language === 'javascript' || f.language === 'typescript' || f.language === 'tsx') && BACKEND_JS.test(f.code))
    || (f.language === 'go' && BACKEND_GO.test(f.code))
    || (f.language === 'python' && BACKEND_PY.test(f.code)));
  if (backend.length === 0) return empty(Date.now() - t0);
  const isScript = (f: { language: SupportedLanguage }): boolean => f.language === 'javascript' || f.language === 'typescript' || f.language === 'tsx';
  const clientFiles = input.files.filter(f =>
    (isScript(f) && CLIENT_JS.test(f.code))
    || (f.language === 'html' && /<script\b/i.test(f.code) && CLIENT_JS.test(f.code)));

  const templates = input.files.filter(f => f.language === 'html' && TEMPLATE.test(f.code) && /\/templates\//.test(f.filePath));
  if (clientFiles.length === 0 && templates.length === 0) return empty(Date.now() - t0);

  const trees: Tree[] = [];
  const parseFile = async (code: string, file: string, language: SupportedLanguage): Promise<Tree | null> => {
    try {
      const t = await parse(code, grammarFor(file, language));
      trees.push(t);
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

    const javaFiles = input.files.filter(f => f.language === 'java');
    if (backend.some(f => f.language === 'java')) {
      const index = buildJavaIndex(input.analyses
        .filter(a => a.analysis.meta.language === 'java')
        .map(a => ({ file: a.file, ir: a.analysis, code: codeOf.get(a.file)?.code ?? '' })));
      for (const f of javaFiles.filter(x => BACKEND_JAVA.test(x.code))) {
        const tree = await parseFile(f.code, f.filePath, 'java');
        if (!tree) continue;
        const facts = analyzeJavaFile(f.filePath, tree.rootNode, linesOf(f.filePath), index);
        routes.push(...facts.routes);
        writes.push(...facts.writes);
        views.push(...facts.views);
      }
    }

    const jsBackend = backend.filter(f => f.language === 'javascript' || f.language === 'typescript' || f.language === 'tsx');
    if (jsBackend.length > 0) {
      const prefixes = input.files
        .filter(f => f.language === 'typescript' || f.language === 'javascript')
        .flatMap(f => nestGlobalPrefixes(f.code));
      const express = new Map<string, ExpressFile>();
      for (const f of jsBackend) {
        const tree = await parseFile(f.code, f.filePath, f.language);
        if (!tree) continue;
        if (/@Controller\s*\(/.test(f.code) && /@nestjs\/common/.test(f.code)) routes.push(...analyzeNestFile(f.filePath, tree.rootNode, linesOf(f.filePath), prefixes));
        const ex = analyzeExpressFile(f.filePath, tree.rootNode, linesOf(f.filePath), projectFiles);
        if (ex) express.set(f.filePath, ex);
      }
      routes.push(...expressRoutes(express));
    }

    if (backend.some(f => f.language === 'go')) {
      const goIndex = emptyGoIndex();
      const goTrees: Array<{ file: string; tree: Tree }> = [];
      for (const f of input.files.filter(x => x.language === 'go')) {
        const tree = await parseFile(f.code, f.filePath, 'go');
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
        const tree = await parseFile(f.code, f.filePath, 'python');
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
      // A module that imports a client module (an axios instance, an API helper) can call it.
      const clientSet = new Set(clientFiles.map(f => f.filePath));
      for (const f of input.files) {
        if (!isScript(f) || clientSet.has(f.filePath)) continue;
        for (const m of f.code.matchAll(/(?:\bfrom\s*|\brequire\(\s*)['"](\.[^'"\n]*)['"]/g)) {
          const target = resolveModule(f.filePath, m[1], projectFiles);
          if (target && clientSet.has(target)) { clientFiles.push(f); break; }
        }
      }
      const units: ScriptUnit[] = [];
      const loaded = new Set<string>();
      const load = async (f: { code: string; filePath: string; language: SupportedLanguage }): Promise<void> => {
        if (loaded.has(f.filePath)) return;
        loaded.add(f.filePath);
        const lines = f.code.split('\n');
        if (f.language === 'html') {
          for (const s of inlineScripts(f.code)) {
            const tree = await parseFile(s.code, f.filePath + '.js', 'javascript');
            if (tree) units.push({ file: f.filePath, lineOffset: s.lineOffset, root: tree.rootNode, lines });
          }
          return;
        }
        const tree = await parseFile(f.code, f.filePath, f.language);
        if (tree) units.push({ file: f.filePath, lineOffset: 0, root: tree.rootNode, lines });
      };
      for (const f of clientFiles) await load(f);

      // A function that returns a call's response is followed to its callers,
      // which may be in files with no HTTP call of their own: load the files
      // that name it and trace again (a few rounds at most).
      let tracer = new FrontendTracer(units, projectFiles);
      let matched = new Map<ClientCall, BackendRoute[]>();
      const searched = new Set<string>();
      for (let round = 0; round < 3; round++) {
        tracer = new FrontendTracer(units, projectFiles);
        matched = new Map();
        const calls = tracer.findCalls();
        clientCalls = calls.length;
        for (const c of calls) {
          const rs = matchRoutes(c.method, c.url, routes, []);
          if (rs.length === 0) continue;
          matched.set(c, rs);
          tracer.trace(c);
        }
        const fresh = [...tracer.wanted].filter(n => !searched.has(n) && !COMMON_NAMES.has(n));
        if (fresh.length === 0) break;
        for (const n of fresh) searched.add(n);
        const before = units.length;
        for (const f of input.files) {
          if (loaded.has(f.filePath)) continue;
          if (!(f.language === 'javascript' || f.language === 'typescript' || f.language === 'tsx')) continue;
          if (fresh.some(n => f.code.includes(n + '('))) await load(f);
        }
        if (units.length === before) break;
      }
      matchedCalls = matched.size;

      const reported = new Set<string>();
      for (const hit of tracer.hits) {
        for (const r of matched.get(hit.call) ?? []) {
          const origin = hitOrigin(hit, r.response);
          if (!origin) continue;
          const verdict = sanitised(hit, origin);
          if (verdict.safe) continue;
          // One path per source and sink line: a template two writes reach is one finding per write place.
          const key = `${origin.file}:${origin.line}>${hit.sink.file}:${hit.sink.line}`;
          if (reported.has(key)) continue;
          reported.add(key);
          taintPaths.push(frontendPath(hit, r, origin, verdict.why, taintPaths.length));
        }
      }
      for (const [c, rs] of matched) {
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
      const hits = analyzeTemplates(templates.map(t => ({ file: t.filePath, code: t.code })), views);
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
    }

    return {
      taintPaths,
      superseded,
      stats: { routes: routes.length, clientCalls, matchedCalls, templates: templates.length, ms: Date.now() - t0 },
    };
  } finally {
    for (const t of trees) disposeTree(t);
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

function frontendPath(hit: SinkHit, route: BackendRoute, origin: Origin, why: string, n: number): TaintPath {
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
    id: `cs-${n}-${origin.file}:${origin.line}→${hit.sink.file}:${hit.sink.line}`,
    source: { file: origin.file, line: origin.line, type: origin.type, code: origin.code },
    sink: { file: hit.sink.file, line: hit.sink.line, type: 'xss', cwe: 'CWE-79', code: hit.sink.code },
    hops,
    sanitizers_in_path: [],
    path_exists: true,
    confidence: 0.8,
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
