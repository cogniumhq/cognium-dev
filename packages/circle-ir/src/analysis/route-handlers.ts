/**
 * HTTP route handler facts for an access-control audit (RealVuln study fix 1).
 *
 * Lists the HTTP handlers in a source file (Express/Fastify/Nest, exported
 * `(req, res)` handlers and handler factories, Next.js route handlers and
 * server actions, Spring MVC/WebFlux/JAX-RS/servlets, JSP scriptlets, Grails
 * and Groovy service scripts, Flask/Connexion/FastAPI/Django/aiohttp/Tornado
 * views, graphene resolvers) with the lines around each one (decorators,
 * annotations, guards) through the end of the handler, plus the project-wide auth configuration lines
 * (Spring Security, interceptors, `app.use(auth)`, Nest `APP_GUARD`, Django
 * permission classes, `before_request`, web.xml constraints).
 *
 * No verdict here: a downstream caller judges missing authentication (CWE-862)
 * and object access by a caller-supplied id without an ownership check
 * (CWE-639) from the batches.
 */

const ROUTE_EXT_RE = /\.(?:py|js|ts|tsx|jsx|mjs|java|kt|jsp|groovy)$/i;
const JVM_EXT_RE = /\.(?:java|kt|groovy|scala)$/i;
const JS_EXT_RE = /\.(?:js|ts|tsx|jsx|mjs|cjs)$/i;
/** Directories outside the audit by role (tests, vendored, generated), at any depth. */
const ROLE_SKIP_RE = /(?:^|\/)(?:node_modules|dist|\.git|\.cognium|vendor|test|tests|__tests__|spec|e2e|migrations)(?:\/|$)/;
/**
 * Directories outside the audit by name (samples, build output). Applied only
 * above a JVM source root: below `src/` these segments are package names
 * (`org/example`, `anthos/samples/...`, `modules/demo/...`).
 */
const NAME_SKIP_RE = /(?:^|\/)(?:build|target|static|examples?|samples?|demo)(?:\/|$)/;

const HANDLER_RES: RegExp[] = [
  /^\s*@(app|router|bp|blueprint|api|\w+_bp|\w+_router|\w+)\.(get|post|put|delete|patch|route|api_route)\(/,
  /^\s*@(api_view|action)\b/,
  /^\s*(?:async\s+)?def \w+\(\s*request\b/,
  // Django class-based view methods.
  /^\s+(?:async\s+)?def\s+(?:get|post|put|patch|delete)\s*\(\s*self\s*,\s*request\b/,
  /\b(router|app|server|fastify|api|r|routes)\.(get|post|put|delete|patch|all)\(\s*['"`/]/,
  /^\s*@(Get|Post|Put|Delete|Patch|All)\(\s*['"]?/,
  /^\s*export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH|loader|action)\b/,
  /^\s*export\s+const\s+(GET|POST|PUT|DELETE|PATCH|loader|action)\s*=/,
  /@(Get|Post|Put|Delete|Patch|Request)Mapping\b/,
  /^\s*@(GET|POST|PUT|DELETE|PATCH)\s*$/,
  /\b(protected|public)\s+void\s+do(Get|Post|Put|Delete)\s*\(/,
  // Spring WebFlux functional endpoints: handler methods and route registrations.
  /^\s*(?:(?:public|private|protected|static|final)\s+)*[\w.]+(?:<[^()]{0,120}>)?\s+\w+\s*\(\s*(?:final\s+)?ServerRequest\s+\w+\s*\)/,
  /\bfun\s+\w+\s*\(\s*\w+\s*:\s*ServerRequest\s*\)/,
  /\bRouterFunctions\s*\.\s*route\s*\(|\broute\(\)\s*\.\s*(?:GET|POST|PUT|DELETE|PATCH)\s*\(/,
];
const CLASS_LEVEL_RE = /^\s*@RequestMapping\b/;
const SERVER_ACTION_RE = /^\s*export\s+(async\s+)?function\s+\w+/;
const DECORATION_RE = /^\s*(@|#\[|\/\/|\*|\/\*)/;
const HEADER_RE = /^(?:\s*(?:import|from|@|const .*require|class |export class|public class|router =|app =|bp =|<%@)|.*Blueprint\()/;
const MUTATING_RE = /post|put|delete|patch|Post|Put|Delete|Patch|\{\w*id\}|:\w*id\b|<\w*id>|PathVariable|params\./;
const AUTH_CONFIG_RE = /authorizeHttpRequests|authorizeRequests|antMatchers|requestMatchers|permitAll|\.authenticated\(|hasRole|hasAuthority|SecurityFilterChain|@EnableWebSecurity|addInterceptors|HandlerInterceptor|SaInterceptor|filterChainDefinition|shiro|APP_GUARD|useGlobalGuards|app\.use\([^)]*(auth|jwt|passport|session|protect|login)|router\.use\([^)]*(auth|jwt|protect|login|require)|fastify\.addHook\(|onRequest|preHandler|DEFAULT_PERMISSION_CLASSES|DEFAULT_AUTHENTICATION_CLASSES|LoginRequiredMiddleware|before_request|@login_manager|middleware\.(ts|js)|matcher:|security-constraint|auth-constraint|<url-pattern>/i;

// JS/TS: Express `router.route('/p')` with chained verbs.
const ROUTE_CHAIN_RE = /\.route\(\s*['"`]/;
const ROUTE_CHAIN_INLINE_RE = /\.route\([^)]*\)\s*\.(?:get|post|put|patch|delete|all)\s*\(/;
const CHAIN_VERB_RE = /^\s*\.(?:get|post|put|patch|delete|all)\s*\(/;
// JS/TS: `(req, res[, next])` handlers exported from their own module, or returned by an exported factory.
const REQ_RES = String.raw`\(\s*(?:req|request)\b[^,()]*,\s*(?:res|response|reply)\b`;
const FN_HEAD = String.raw`(?:async\s+)?(?:function\b[^(]*)?`;
const EXPORTED_HANDLER_RES: RegExp[] = [
  new RegExp(String.raw`^\s*(?:module\.)?exports(?:\.[\w$]+)?\s*=\s*` + FN_HEAD + REQ_RES),
  new RegExp(String.raw`^\s*export\s+(?:default\s+)?(?:async\s+)?function\b[^(]*` + REQ_RES),
  new RegExp(String.raw`^\s*export\s+(?:const|let)\s+[\w$]+\s*(?::[^=]*)?=\s*` + FN_HEAD + REQ_RES),
];
const RETURNED_HANDLER_RE = new RegExp(String.raw`^\s*return\s+` + FN_HEAD + REQ_RES);
const HAS_EXPORT_RE = /^\s*(?:export\s|module\.exports\b|exports\.)/;
// Next.js: `export const POST = handler` / `export { handler as POST }`.
const NEXT_ALIAS_RE = /^\s*export\s+const\s+(?:GET|POST|PUT|DELETE|PATCH)\s*=\s*([A-Za-z_$][\w$]*)\s*(?:;\s*)?(?:\/\/.*)?$/;
const NEXT_EXPORT_LIST_RE = /^\s*export\s*\{([^}]*)\}/;
// Java: controller methods without a mapping annotation (mapped in a subclass or by convention).
const CONTROLLER_CLASS_RE = /\bclass\s+\w*(?:Controller|Resource|Endpoint)\b|@(?:Rest)?Controller\b/;
const PUBLIC_METHOD_RE = /^\s*public\s+(?:(?:static|final|synchronized)\s+)*(?:<[^<>()]{0,80}>\s+)?[\w.$]+(?:<[^()]{0,120}>)?(?:\[\])*\s+\w+\s*\(/;
const WEB_PARAM_RE = /\b(?:HttpServletRequest|HttpServletResponse|HttpSession|Model|ModelMap|RedirectAttributes|ServerWebExchange)\b|@(?:PathVariable|RequestParam|RequestBody|ModelAttribute)\b/;
const SPRING_CONTROLLER_RE = /@(?:Rest)?Controller\b/;
// Python.
const PY_DEF_RE = /^\s*(?:async\s+)?(?:def|class)\b/;
const PY_CLASS_VERB_RE = /^\s+(?:async\s+)?def\s+(?:get|post|put|delete|patch)\s*\(\s*self\b/;
const PY_HANDLER_BASE_RE = /Handler\b|\bMethodView\b|\bResource\b/;
const GRAPHENE_RESOLVER_RE = /^\s+(?:async\s+)?def\s+(?:mutate|mutate_and_get_payload|resolve_\w+)\s*\(/;
const FLASK_FROM_IMPORT_RE = /^\s*from\s+(?:flask|connexion|quart)\s+import\b/;
const CONNEXION_IMPORT_RE = /^\s*import\s+connexion\b/;
const PY_TOP_DEF_RE = /^(?:async\s+)?def\s+\w+\s*\(/;
const FLASK_REQUEST_READ_RE = /\b(?:connexion\.)?request\.(?:get_json|json|args|form|values|files|data|get_data)\b/;
// Groovy: Grails controller actions and OFBiz-style service scripts.
const GRAILS_ACTION_RE = /^\s+(?:public\s+)?def\s+\w+\s*(?:\(|=\s*\{)/;
const GROOVY_TOP_FN_RE = /^(?:def|void|Map|List|String|Object|boolean|Boolean|Long|Integer)\s+\w+\s*\(/;
const GROOVY_PARAMS_RE = /\bparam(?:eter)?s\s*(?:\.|\[)/;
// JSP: a scriptlet that reads the request or session.
const JSP_REQUEST_RE = /\b(?:request|session)\.\w/;

/** Largest file (lines) worth listing handlers for. */
export const MAX_ROUTE_FILE_LINES = 20_000;
/** Hard cap on handler body lines shown after the handler line; a snippet otherwise ends where the handler ends. */
export const MAX_HANDLER_BODY_LINES = 200;

export interface RouteHandlerFact {
  /** 1-based line of the route decorator/annotation/registration. */
  line: number;
  /** Numbered source lines: decorations above the handler, then its body. */
  snippet: string;
  /** Mutating verb or a caller-supplied id in the route: judged first. */
  mutating: boolean;
}

export interface RouteFileFacts {
  /** Project-relative path, `/`-separated. */
  file: string;
  /** Numbered imports, decorators and class lines above the first handler. */
  header: string;
  handlers: RouteHandlerFact[];
}

export interface RouteAuditBatch {
  file: string;
  header: string;
  handlers: RouteHandlerFact[];
}

/** True when a project-relative path is outside the route audit (tests, vendored, generated, samples). */
export function isRouteAuditSkippedPath(relPath: string): boolean {
  const p = relPath.split('\\').join('/');
  const dir = p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '';
  if (ROLE_SKIP_RE.test(dir)) return true;
  let above = dir;
  if (JVM_EXT_RE.test(p)) {
    // Below the last `src/` segment of a JVM path, directories are packages.
    const roots = [...dir.matchAll(/(?:^|\/)src\//g)];
    const root = roots[roots.length - 1];
    if (root?.index !== undefined) above = dir.slice(0, root.index + root[0].length);
  }
  return NAME_SKIP_RE.test(above);
}

/** True for a source file the route audit reads. */
export function isRouteSourceFile(relPath: string): boolean {
  return ROUTE_EXT_RE.test(relPath) && !isRouteAuditSkippedPath(relPath);
}

/** True for a file whose auth configuration lines matter but that holds no handlers (web.xml). */
export function isRouteConfigFile(relPath: string): boolean {
  return /(?:^|\/)web\.xml$/.test(relPath.split('\\').join('/')) && !isRouteAuditSkippedPath(relPath);
}

const numbered = (lines: string[], n: number): string => `${n}: ${lines[n - 1].slice(0, 200)}`;

/** A brace-language line with string literals and comments removed. */
const braceCode = (t: string): string =>
  t.replace(/\\./g, '').replace(/"[^"]*"|'[^']*'|`[^`]*`/g, '""').replace(/\/\*.*?\*\//g, '').split('//')[0];
/** A Python line with string literals and the comment removed. */
const pyCode = (t: string): string => t.replace(/\\./g, '').replace(/"[^"]*"|'[^']*'/g, '""').split('#')[0];
const indentOf = (t: string): number => t.length - t.trimStart().length;

function nestDelta(c: string): number {
  let d = 0;
  for (const ch of c) {
    if (ch === '(' || ch === '{' || ch === '[') d++;
    else if (ch === ')' || ch === '}' || ch === ']') d--;
  }
  return d;
}

/** True when a statement that looks complete continues on the next line. */
const CONTINUES_RE = /(?:[,=(+?:&|]|=>)$/;
const CONTINUATION_START_RE = /^\s*(?:\{|\.|throws\b|=>|\)|\?|:|\+|&&|\|\|)/;

/**
 * Last line of the brace-language declaration starting at `s`: annotations
 * and decorators, then a signature, then a `{ ... }` body (or a statement
 * ending in `;` or at the end of a balanced expression). At most `last`.
 */
function braceEnd(L: string[], s: number, limit: number): number {
  const last = Math.min(L.length, limit);
  let depth = 0;
  let paren = 0;
  let opened = false;
  let annot = false;
  for (let n = s; n <= last; n++) {
    const c = braceCode(L[n - 1]);
    if (paren <= 0 && /^\s*@/.test(c)) annot = true;
    for (const ch of c) {
      if (ch === '(') paren++;
      else if (ch === ')') paren--;
      else if (annot && paren > 0) continue; // an annotation argument: `@RequestMapping(value = {"/a"})`
      else if (ch === '{') { depth++; opened = true; }
      else if (ch === '}') depth--;
    }
    if (opened && depth <= 0) return n;
    if (depth < 0) return n;
    if (paren > 0 || opened) continue;
    if (annot) { annot = false; continue; }
    const t = c.trim();
    if (t === '' || /^(?:\*|\/\*)/.test(t)) continue;
    if (t.endsWith(';')) return n;
    if (CONTINUES_RE.test(t)) continue;
    let nx = n + 1;
    while (nx <= last && L[nx - 1].trim() === '') nx++;
    if (nx <= last && CONTINUATION_START_RE.test(L[nx - 1])) continue;
    return n;
  }
  return last;
}

/** Last line of the Python `def` / `class` at or just below line `s` (decorators first). */
function pyEnd(L: string[], s: number, limit: number): number {
  const last = Math.min(L.length, limit);
  let d = s;
  while (d <= last && d < s + 12 && !PY_DEF_RE.test(L[d - 1])) d++;
  if (d > last || d >= s + 12) return s;
  const ind = indentOf(L[d - 1]);
  let n = d;
  let paren = 0;
  for (; n < last; n++) {
    paren += nestDelta(pyCode(L[n - 1]));
    if (paren <= 0) break;
  }
  let end = n;
  for (let m = n + 1; m <= last; m++) {
    const t = L[m - 1];
    const trimmed = t.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (indentOf(t) <= ind) break;
    end = m;
  }
  return end;
}

/** Base-class list of the Python class whose body holds line `i`, or null. */
function pyClassBases(L: string[], i: number): string | null {
  const ind = indentOf(L[i - 1]);
  for (let b = i - 1; b >= 1; b--) {
    const t = L[b - 1];
    const trimmed = t.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (indentOf(t) < ind) {
      const m = /^\s*class\s+\w+\s*\(([^)]*)\)/.exec(t);
      return m ? m[1] : null;
    }
  }
  return null;
}

interface Candidate {
  line: number;
  /** First snippet line when it is not the decorations above `line`. */
  start?: number;
  /** A declaration range shown with the handler (Next.js alias target). */
  extra?: [number, number];
  /** Explicit snippet lines (JSP code lines). */
  lines?: number[];
}

type Lang = 'py' | 'jsp' | 'brace';

/** Line of `ident`'s function or variable declaration in the file, or 0. */
function findDeclaration(L: string[], ident: string): number {
  const id = ident.replace(/\$/g, '\\$');
  const re = new RegExp(String.raw`^\s*(?:export\s+)?(?:(?:async\s+)?function\s*\*?\s*${id}\s*[(<]|(?:const|let|var)\s+${id}\s*[:=])`);
  for (let n = 1; n <= L.length; n++) if (re.test(L[n - 1])) return n;
  return 0;
}

/** JSP: one handler per page, at the first scriptlet that reads `request.` / `session.`, showing the code lines. */
function jspCandidate(L: string[]): Candidate | null {
  const isCode: boolean[] = [false];
  const opens: boolean[] = [false];
  let mode = 0; // 0 markup, 1 code, 2 comment, 3 directive
  for (let i = 1; i <= L.length; i++) {
    const t = L[i - 1];
    let code = mode === 1;
    let open = false;
    let j = 0;
    while (j < t.length) {
      if (mode === 0) {
        const k = t.indexOf('<%', j);
        if (k < 0) break;
        if (t.startsWith('<%--', k)) { mode = 2; j = k + 4; }
        else if (t.startsWith('<%@', k)) { mode = 3; j = k + 3; }
        else { mode = 1; code = true; open = true; j = k + 2; }
      } else {
        const close = mode === 2 ? '--%>' : '%>';
        const k = t.indexOf(close, j);
        if (k < 0) break;
        mode = 0;
        j = k + close.length;
      }
    }
    isCode.push(code);
    opens.push(open);
  }
  let first = 0;
  for (let i = 1; i <= L.length && first === 0; i++) if (isCode[i] && JSP_REQUEST_RE.test(L[i - 1])) first = i;
  if (first === 0) return null;
  while (first > 1 && !opens[first] && isCode[first - 1]) first--;
  const lines: number[] = [];
  for (let i = first; i <= L.length && lines.length < MAX_HANDLER_BODY_LINES; i++) if (isCode[i]) lines.push(i);
  return { line: first, lines };
}

/** The HTTP handlers of one source file, or null when it has none. */
export function findRouteHandlers(file: string, source: string): RouteFileFacts | null {
  const L = source.split('\n');
  if (L.length > MAX_ROUTE_FILE_LINES) return null;
  const relPath = file.split('\\').join('/');
  const lang: Lang = /\.py$/i.test(relPath) ? 'py' : /\.jsp$/i.test(relPath) ? 'jsp' : 'brace';
  const cands = new Map<number, Candidate>();
  const add = (c: Candidate): void => { if (!cands.has(c.line)) cands.set(c.line, c); };
  /** True when line `m` is the declaration under an already listed decorator / annotation. */
  const decorated = (m: number): boolean => {
    for (let b = m - 1; b >= 1 && b > m - 10 && DECORATION_RE.test(L[b - 1]); b--) if (cands.has(b)) return true;
    return false;
  };

  if (lang === 'jsp') {
    const c = jspCandidate(L);
    if (c) add(c);
  } else {
    const useServer = L.slice(0, 5).some((l) => l.includes('"use server"') || l.includes("'use server'"));
    const classLevel: number[] = [];
    for (let i = 1; i <= L.length; i++) {
      const l = L[i - 1];
      if (HANDLER_RES.some((re) => re.test(l))) {
        if (CLASS_LEVEL_RE.test(l) && L.slice(i, i + 3).some((x) => /\bclass\b/.test(x))) { classLevel.push(i); continue; }
        const alias = NEXT_ALIAS_RE.exec(l);
        const d = alias ? findDeclaration(L, alias[1]) : 0;
        add(d > 0 ? { line: i, extra: [d, braceEnd(L, d, d + MAX_HANDLER_BODY_LINES)] } : { line: i });
      } else if (useServer && SERVER_ACTION_RE.test(l)) {
        add({ line: i });
      }
    }

    if (JS_EXT_RE.test(relPath)) collectJs(L, add);
    if (lang === 'py') collectPython(L, add, decorated);
    if (/\.java$/i.test(relPath) && CONTROLLER_CLASS_RE.test(source)) {
      for (let i = 1; i <= L.length; i++) {
        if (!PUBLIC_METHOD_RE.test(L[i - 1]) || decorated(i)) continue;
        const sig = L.slice(i - 1, i + 5).join(' ');
        const cut = sig.search(/[{;]/);
        if (cut < 0 || sig[cut] === ';') continue;
        if (WEB_PARAM_RE.test(sig.slice(sig.indexOf('('), cut))) add({ line: i });
      }
    }
    if (/\.groovy$/i.test(relPath)) {
      const grails = /Controller\.groovy$/i.test(relPath);
      for (let i = 1; i <= L.length; i++) {
        const l = L[i - 1];
        if (grails ? GRAILS_ACTION_RE.test(l) : GROOVY_TOP_FN_RE.test(l)) {
          if (decorated(i)) continue;
          const e = braceEnd(L, i, Math.min(L.length, i + MAX_HANDLER_BODY_LINES));
          if (grails || GROOVY_PARAMS_RE.test(L.slice(i - 1, e).join('\n'))) add({ line: i });
        }
      }
    }
    // A class-level mapping whose class lists no handler (they are inherited): judge the class itself.
    if (cands.size === 0 && SPRING_CONTROLLER_RE.test(source)) for (const i of classLevel) add({ line: i });
  }

  const cs = [...cands.values()].sort((x, y) => x.line - y.line);
  if (cs.length === 0) return null;
  const handlers = cs.map((c, k) => {
    const s = c.line;
    let ns: number[];
    if (c.lines) {
      ns = c.lines;
    } else {
      let a = c.start ?? s;
      if (c.start === undefined) while (a > 1 && a > s - 8 && DECORATION_RE.test(L[a - 2])) a--;
      const last = Math.min(L.length, k + 1 < cs.length ? cs[k + 1].line - 1 : L.length, s + MAX_HANDLER_BODY_LINES);
      const e = Math.max(s, lang === 'py' ? pyEnd(L, s, last) : braceEnd(L, s, last));
      const set = new Set<number>();
      if (c.extra) for (let n = c.extra[0]; n <= c.extra[1]; n++) set.add(n);
      for (let n = a; n <= e; n++) set.add(n);
      ns = [...set].sort((x, y) => x - y);
    }
    const out = ns.map((n) => numbered(L, n));
    const snippet = out.join('\n');
    return { line: s, snippet, mutating: MUTATING_RE.test(`${numbered(L, s)}${out[0]}${snippet.slice(0, 400)}`) };
  });
  const header: string[] = [];
  for (let n = 1; n < Math.min(cs[0].line, 60); n++) {
    if (HEADER_RE.test(L[n - 1])) header.push(numbered(L, n));
  }
  return { file: relPath, header: header.slice(-25).join('\n'), handlers };
}

/** JS/TS: Express route chains, exported `(req, res)` handlers and handler factories, Next.js export lists. */
function collectJs(L: string[], add: (c: Candidate) => void): void {
  const exported = L.some((l) => HAS_EXPORT_RE.test(l));
  let chain = 0;
  let depth = 0;
  for (let i = 1; i <= L.length; i++) {
    const l = L[i - 1];
    const c = braceCode(l);
    if (chain && depth <= 0) {
      if (CHAIN_VERB_RE.test(l)) add({ line: i, start: chain });
      else if (c.trim() !== '' && !/^\s*(?:\*|\/\*)/.test(l)) chain = 0;
    }
    if (!chain && ROUTE_CHAIN_RE.test(l) && !/^\s*@/.test(l)) {
      chain = i;
      depth = 0;
      if (ROUTE_CHAIN_INLINE_RE.test(l)) add({ line: i });
    }
    if (chain) {
      depth += nestDelta(c);
      if (depth <= 0 && c.trim().endsWith(';')) chain = 0;
    }
    if (EXPORTED_HANDLER_RES.some((re) => re.test(l)) || (exported && RETURNED_HANDLER_RE.test(l))) add({ line: i });
    const list = NEXT_EXPORT_LIST_RE.exec(l);
    if (list) {
      const m = /(?<![\w$])([A-Za-z_$][\w$]*)\s+as\s+(?:GET|POST|PUT|DELETE|PATCH)\b/.exec(list[1]);
      const d = m ? findDeclaration(L, m[1]) : 0;
      if (d > 0) add({ line: i, extra: [d, braceEnd(L, d, d + MAX_HANDLER_BODY_LINES)] });
    }
  }
}

/** True when the module imports `request` from flask / connexion / quart (single-line or parenthesised import). */
function importsRequest(L: string[]): boolean {
  for (let i = 0; i < L.length; i++) {
    if (CONNEXION_IMPORT_RE.test(L[i])) return true;
    if (!FLASK_FROM_IMPORT_RE.test(L[i])) continue;
    let names = pyCode(L[i]);
    names = names.slice(names.indexOf('import') + 6);
    if (names.includes('(')) {
      for (let j = i + 1; j < L.length && j <= i + 30 && !names.includes(')'); j++) names += ` ${pyCode(L[j])}`;
    }
    if (/\brequest\b/.test(names)) return true;
  }
  return false;
}

/** Python: Tornado / MethodView verb methods, graphene resolvers, undecorated Flask / Connexion views. */
function collectPython(L: string[], add: (c: Candidate) => void, decorated: (m: number) => boolean): void {
  const src = L.join('\n');
  const graphene = /\bgraphene\b/.test(src);
  const flask = importsRequest(L);
  for (let i = 1; i <= L.length; i++) {
    const l = L[i - 1];
    if (PY_CLASS_VERB_RE.test(l)) {
      const bases = pyClassBases(L, i);
      if (bases !== null && PY_HANDLER_BASE_RE.test(bases)) add({ line: i });
    } else if (graphene && GRAPHENE_RESOLVER_RE.test(l)) {
      add({ line: i });
    } else if (flask && PY_TOP_DEF_RE.test(l) && !decorated(i)) {
      const e = pyEnd(L, i, L.length);
      if (FLASK_REQUEST_READ_RE.test(L.slice(i, e).join('\n'))) add({ line: i });
    }
  }
}

/** The project-wide auth configuration lines of one file (`file:line: text`). */
export function findAuthConfigLines(file: string, source: string, max = 40): string[] {
  const out: string[] = [];
  const L = source.split('\n');
  if (L.length > MAX_ROUTE_FILE_LINES) return out;
  const f = file.split('\\').join('/');
  for (let i = 1; i <= L.length && out.length < max; i++) {
    const l = L[i - 1];
    if (l.length < 300 && AUTH_CONFIG_RE.test(l)) out.push(`${f}:${i}: ${l.trim().slice(0, 160)}`);
  }
  return out;
}

/**
 * Per-file batches of at most `maxHandlers` handlers / `maxChars` snippet
 * characters, batches with the most mutating or id-taking handlers first,
 * capped at `maxBatches`. `total` is the batch count before the cap.
 */
export function buildRouteAuditBatches(
  files: RouteFileFacts[],
  opts: { maxHandlers?: number; maxChars?: number; maxBatches?: number } = {},
): { batches: RouteAuditBatch[]; total: number } {
  const maxHandlers = opts.maxHandlers ?? 6;
  const maxChars = opts.maxChars ?? 7000;
  const maxBatches = opts.maxBatches ?? 30;
  const items: Array<{ score: number; order: number; batch: RouteAuditBatch }> = [];
  for (const f of files) {
    let cur: RouteHandlerFact[] = [];
    let size = 0;
    const flush = () => {
      if (cur.length === 0) return;
      items.push({ score: cur.filter((h) => h.mutating).length, order: items.length, batch: { file: f.file, header: f.header, handlers: cur } });
      cur = [];
      size = 0;
    };
    for (const h of f.handlers) {
      if (cur.length > 0 && (cur.length >= maxHandlers || size + h.snippet.length > maxChars)) flush();
      cur.push(h);
      size += h.snippet.length;
    }
    flush();
  }
  items.sort((a, b) => b.score - a.score || a.order - b.order);
  return { batches: items.slice(0, maxBatches).map((x) => x.batch), total: items.length };
}
