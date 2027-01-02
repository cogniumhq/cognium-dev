/**
 * Pass 142: fastapi-route-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.fastapiRouteWithoutAuth`
 * (and is skipped by `disabledPasses: ['fastapi-route-without-auth']`), so a
 * default scan does not change. Issue #2073.
 *
 * Pattern pass for Python (FastAPI), one file at a time. One decidable shape:
 * routes on one router take an authentication dependency, and a state-changing
 * route on the same router takes none.
 *
 *   @router.get("/items/{item_id}")
 *   def read_item(item_id: int, user: User = Depends(get_current_user)): ...
 *
 *   @router.delete("/items/{item_id}")          # reported
 *   def delete_item(item_id: int): ...
 *
 * Routes: `@<r>.{get,post,put,patch,delete}(...)` decorators where `<r>` is a
 * plain identifier (`app`, `router`, `items_router`); `@<r>.api_route(...)` is
 * read as a guarded sibling only. Reported: a `post` / `put` / `patch` /
 * `delete` route with no authentication dependency, when another route on the
 * same receiver has one.
 *
 * A route is guarded by, in its decorator or its signature:
 *   - `Security(...)` of any name;
 *   - `Depends(<name>)` where `<name>` is bound in the file to one of FastAPI's
 *     security schemes (`security = HTTPBasic()`, `HTTPBearer()`,
 *     `OAuth2PasswordBearer(...)`, `APIKeyHeader(...)`, …), or a parameter typed
 *     `HTTPBasicCredentials` / `HTTPAuthorizationCredentials`;
 *   - `Depends(<name>)` where the last name of `<name>` is an authentication or
 *     role name (`get_current_user`, `verify_token`, `oauth2_scheme`,
 *     `require_admin`, `api_key_auth`, …), in a parameter default, in
 *     `Annotated[...]` or in the decorator's `dependencies=[...]`;
 *   - a parameter annotated with an `Annotated` alias of such a dependency
 *     declared in the file (`CurrentUser = Annotated[User, Depends(get_current_user)]`);
 *   - a parameter named like the signed-in caller (`current_user`,
 *     `current_active_user`, `current_superuser`) or annotated with a
 *     `Current…User` type: such a type is usually an imported alias.
 *
 * Precision (abstain rather than guess):
 *   - `APIRouter(...)` / `FastAPI(...)` / `.include_router(...)` with
 *     `dependencies=` anywhere in the file, an authentication middleware added
 *     in the file (`add_middleware(AuthenticationMiddleware, …)`), or an HTTP
 *     middleware that answers 401 / 403: the whole file is skipped.
 *   - The route has another decorator besides its route (`@requires(...)`,
 *     `@login_required`, a custom one): it may be the guard.
 *   - The handler checks the caller itself: it reads `request.state.user`,
 *     `request.user`, the session or the `Authorization` header, or answers
 *     401 / 403.
 *   - A path public by name (`/login`, `/token`, `/signup`, `/register`,
 *     `/forgot-password`, `/password-recovery/{email}`, `/webhooks/...`, `/health`, …).
 *   - Test files.
 *
 * Known limit: a router guarded where it is mounted, in another file
 * (`app.include_router(router, dependencies=[...])` in `main.py`), is not
 * seen; a route there that takes the user only to read it is a sibling, and
 * its unguarded neighbour is reported although the mount guards it.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface FastapiRouteWithoutAuthResult {
  findings: Array<{ line: number; route: string; guardedBy: string }>;
}

const ROUTE_METHODS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'api_route']);
const MUTATING_METHODS: ReadonlySet<string> = new Set(['post', 'put', 'patch', 'delete']);

/** An authentication or role dependency, by its last name, lower case without `_`. */
const AUTH_DEP_RE =
  /currentuser|activeuser|superuser|getuser|requireuser|authuser|userfromtoken|auth(?!or)|token|login|jwt|apikey|oauth|bearer|verify|admin|permission|role|scope|principal|credential|identity|signedin|loggedin|guard|protect/;
/** Dependencies that are not about the caller, although a name above might match. */
const NOT_AUTH_DEP_RE = /^(getdb|db|getsession|session|getsettings|settings|pagination|paginate)$/;
/**
 * A name whose last word is a noun of data or bookkeeping is about that thing,
 * not about the caller, even when an authentication word comes first
 * (`get_token_count`, `verify_signature_format`, `admin_settings`,
 * `token_usage`): not a guard. Whole words of the name as written (split at
 * `_` and at a change of case), so `verify_account` and
 * `verify_jwt_blocklist` stay guards.
 */
const NOT_AUTH_TAIL_WORDS: ReadonlySet<string> = new Set([
  'count', 'counts', 'format', 'formats', 'size', 'limit', 'limits', 'length', 'usage', 'budget', 'cache',
  'stats', 'metrics', 'config', 'settings', 'list', 'page', 'pagination', 'schema',
]);

/** FastAPI's security schemes: a name bound to one in the file is an authentication dependency. */
const SCHEME_CTOR_RE =
  /^(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:\w+\.)*(?:HTTPBasic|HTTPBearer|HTTPDigest|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|OAuth2|OpenIdConnect|APIKeyHeader|APIKeyQuery|APIKeyCookie)\s*\(/gm;
/** The credentials those schemes hand to a route. */
const AUTH_CREDENTIALS_TYPE_RE = /:\s*(?:\w+\.)*(?:HTTPBasicCredentials|HTTPAuthorizationCredentials)\b/;

function schemeNames(code: string): Set<string> {
  const out = new Set<string>();
  for (const m of code.matchAll(SCHEME_CTOR_RE)) out.add(m[1]);
  return out;
}

const CALLER_PARAM_RE = /^(current_user|current_active_user|current_superuser|current_admin)$/;
const CALLER_TYPE_RE = /^Current\w*User$/;

const PUBLIC_PATH_RE =
  /(^|\/)(login|logout|signin|sign-in|sign_in|signup|sign-up|sign_up|register|token|refresh|auth|oauth|oauth2|callback|forgot-password|forgot_password|reset-password|reset_password|password-reset|password_reset|password-recovery|password_recovery|recover-password|recover_password|recovery|verify|verify-email|verify_email|confirm|activate|webhook|webhooks|health|healthz|ready|readyz|docs|openapi\.json|public|contact|subscribe|unsubscribe)(\/|$|\{)/i;

const SELF_CHECK_RE =
  /request\.state\.user|request\.user\b|request\.session|request\.headers(?:\.get)?\s*[([]\s*["'](?:authorization|x-api-key)|status_code\s*=\s*40[13]\b|HTTP_40[13]_|HTTPException\(\s*40[13]\b|is_authenticated/i;

interface Route {
  line: number;
  receiver: string;
  method: string;
  path: string;
  guarded: boolean;
  otherDecorators: number;
  body: string;
}

/** The text from `open` (an index of `(` or `[`) to its matching close, or to the end. */
function balanced(code: string, open: number): string {
  const openCh = code[open];
  const closeCh = openCh === '(' ? ')' : ']';
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < code.length; i++) {
    const ch = code[i];
    if (quote !== null) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#') { const nl = code.indexOf('\n', i); if (nl < 0) break; i = nl; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0 && ch === closeCh) return code.slice(open + 1, i);
    }
  }
  return code.slice(open + 1);
}

function normName(expr: string): string {
  const head = expr.trim().split('(')[0].trim();
  const segs = head.split('.');
  return segs[segs.length - 1].replace(/_/g, '').toLowerCase();
}

/** The last word of the name as written: `get_token_count` → `count`, `verifyAccount` → `account`. */
function lastWord(expr: string): string {
  const head = expr.trim().split('(')[0].trim();
  const segs = head.split('.');
  const words = segs[segs.length - 1].replace(/([a-z0-9])([A-Z])/g, '$1_$2').split('_').filter((w) => w !== '');
  return words.length > 0 ? words[words.length - 1].toLowerCase() : '';
}

function isAuthDep(expr: string): boolean {
  const n = normName(expr);
  return n.length > 0 && AUTH_DEP_RE.test(n) && !NOT_AUTH_DEP_RE.test(n) && !NOT_AUTH_TAIL_WORDS.has(lastWord(expr));
}

/** Whether a decorator's arguments or a signature carries an authentication dependency. */
function hasAuthDependency(text: string, aliases: ReadonlySet<string>, schemes: ReadonlySet<string>): boolean {
  if (/\bSecurity\s*\(/.test(text)) return true;
  if (AUTH_CREDENTIALS_TYPE_RE.test(text)) return true;
  const depRe = /\bDepends\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = depRe.exec(text)) !== null) {
    const arg = balanced(text, m.index + m[0].length - 1).split(',')[0].trim();
    if (arg !== '' && (isAuthDep(arg) || schemes.has(arg))) return true;
  }
  for (const a of aliases) if (new RegExp(`:\\s*${a}\\b`).test(text)) return true;
  return false;
}

function hasCallerParam(signature: string): boolean {
  for (const raw of signature.split(',')) {
    const p = raw.trim();
    const name = p.split(/[:=]/)[0].trim();
    if (CALLER_PARAM_RE.test(name)) return true;
    const ann = /^[\w*]+\s*:\s*([\w.]+)/.exec(p);
    if (ann && CALLER_TYPE_RE.test(ann[1].split('.').pop() ?? '')) return true;
  }
  return false;
}

/** `Name = Annotated[..., Depends(auth)]` (or `Security(...)`) declared in the file. */
function authAliases(code: string, schemes: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  const re = /^(\w+)\s*(?::\s*[\w.]+\s*)?=\s*Annotated\s*\[/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const inner = balanced(code, m.index + m[0].length - 1);
    if (hasAuthDependency(inner, new Set(), schemes)) out.add(m[1]);
  }
  return out;
}

/** Router or app dependencies, auth middleware, or an HTTP middleware that answers 401/403. */
function fileIsGuarded(code: string): boolean {
  const ctorRe = /\b(?:APIRouter|FastAPI)\s*\(|\.include_router\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = ctorRe.exec(code)) !== null) {
    if (/\bdependencies\s*=/.test(balanced(code, m.index + m[0].length - 1))) return true;
  }
  const mwRe = /\.add_middleware\s*\(/g;
  while ((m = mwRe.exec(code)) !== null) {
    const first = balanced(code, m.index + m[0].length - 1).split(',')[0];
    if (/auth|jwt|token|login/i.test(first)) return true;
  }
  const httpMw = /^[ \t]*@\w+\.middleware\s*\(\s*["']http["']\s*\)/gm;
  while ((m = httpMw.exec(code)) !== null) {
    const rest = code.slice(m.index, m.index + 4000);
    if (/40[13]\b|unauthori[sz]ed|forbidden|authorization/i.test(rest)) return true;
  }
  return false;
}

/** Each route decorator with the function it decorates. */
function routesOf(code: string, aliases: ReadonlySet<string>, schemes: ReadonlySet<string>): Route[] {
  const lines = code.split('\n');
  const offsets: number[] = [];
  let off = 0;
  for (const l of lines) { offsets.push(off); off += l.length + 1; }
  const routes: Route[] = [];
  const decRe = /^([ \t]*)@(\w+)\.(\w+)\s*\(/;
  for (let i = 0; i < lines.length; i++) {
    const dm = decRe.exec(lines[i]);
    if (!dm || !ROUTE_METHODS.has(dm[3])) continue;
    const indent = dm[1].length;
    const decArgs = balanced(code, offsets[i] + dm[0].length - 1);
    const pathM = /^\s*(?:path\s*=\s*)?[rbuf]?["']([^"']*)["']/.exec(decArgs);
    const path = pathM ? pathM[1] : '';
    // Walk the decorator block up and down, to the `def`.
    let others = 0;
    for (let k = i - 1; k >= 0; k--) {
      const t = lines[k].trim();
      if (t === '' || t.startsWith('#')) continue;
      if (!t.startsWith('@')) break;
      const om = /^@(\w+)\.(\w+)\s*\(/.exec(t);
      if (!(om && ROUTE_METHODS.has(om[2]))) others++;
    }
    let defLine = -1;
    for (let k = i + 1; k < lines.length; k++) {
      const t = lines[k].trim();
      if (/^(async\s+)?def\s+\w+\s*\(/.test(t)) { defLine = k; break; }
      if (t.startsWith('@')) {
        const om = /^@(\w+)\.(\w+)\s*\(/.exec(t);
        if (!(om && ROUTE_METHODS.has(om[2]))) others++;
      }
    }
    if (defLine < 0) continue;
    const defOpen = offsets[defLine] + lines[defLine].indexOf('(');
    const signature = balanced(code, defOpen);
    const bodyLines: string[] = [];
    for (let k = defLine + 1; k < lines.length; k++) {
      const l = lines[k];
      if (l.trim() === '') { bodyLines.push(l); continue; }
      const ind = l.length - l.trimStart().length;
      if (ind <= indent && !/^[)\]]/.test(l.trim())) break;
      bodyLines.push(l);
    }
    routes.push({
      line: i + 1,
      receiver: dm[2],
      method: dm[3],
      path,
      guarded: hasAuthDependency(decArgs, aliases, schemes) || hasAuthDependency(signature, aliases, schemes) || hasCallerParam(signature),
      otherDecorators: others,
      body: bodyLines.join('\n'),
    });
  }
  return routes;
}

export class FastapiRouteWithoutAuthPass implements AnalysisPass<FastapiRouteWithoutAuthResult> {
  readonly name = 'fastapi-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): FastapiRouteWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: FastapiRouteWithoutAuthResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    if (!/\bfastapi\b/.test(code)) return { findings };
    if (fileIsGuarded(code)) return { findings };

    const schemes = schemeNames(code);
    const routes = routesOf(code, authAliases(code, schemes), schemes);
    if (routes.length < 2) return { findings };

    for (const r of routes) {
      if (!MUTATING_METHODS.has(r.method) || r.guarded || r.otherDecorators > 0) continue;
      if (PUBLIC_PATH_RE.test(r.path)) continue;
      const sibling = routes.find(s => s !== r && s.receiver === r.receiver && s.guarded);
      if (!sibling) continue;
      if (SELF_CHECK_RE.test(r.body)) continue;
      const route = `${r.method.toUpperCase()} ${r.path}`;
      const siblingRoute = `${sibling.method === 'api_route' ? 'ROUTE' : sibling.method.toUpperCase()} ${sibling.path}`;
      findings.push({ line: r.line, route, guardedBy: siblingRoute });
      ctx.addFinding({
        id: `${this.name}-${file}-${r.line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-306',
        severity: 'high',
        level: 'error',
        message:
          `\`@${r.receiver}.${r.method}("${r.path}")\` changes state with no authentication dependency, ` +
          `while \`${siblingRoute}\` on the same router requires one. Anyone can call this route.`,
        file,
        line: r.line,
        fix:
          `Add the same authentication dependency as \`${siblingRoute}\` to this route ` +
          '(a `Depends(...)` parameter or `dependencies=[Depends(...)]` on the decorator), or guard ' +
          'the whole router with `APIRouter(dependencies=[...])`.',
        evidence: { route, guardedSibling: siblingRoute, receiver: r.receiver, language },
      });
    }
    return { findings };
  }
}
