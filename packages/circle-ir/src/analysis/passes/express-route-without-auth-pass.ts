/**
 * Pass: express-route-without-auth (CWE-306, category: security)
 *
 * Opt-in pass (OFF by default; enable via `AnalyzerOptions.expressRouteWithoutAuth`).
 *
 * Pattern pass for JavaScript / TypeScript Express-style routers. It reports a
 * route with no authentication or role middleware on a router that guards at
 * least one other route with an authentication middleware:
 *
 *   router.get('/notes/:id', requireAuth, showNote);
 *   router.get('/notes', listNotes);                 // reported
 *   router.put('/notes/:id', validate, updateNote);  // reported
 *
 * Unlike `missing-auth-middleware` (on by default, one narrow shape), this
 * pass considers every verb, routes with or without a `:param` segment, and
 * routes that carry other, non-auth middleware.
 *
 * Routes: `<r>.{get,post,put,patch,delete,all}('<path>', ...handlers)` where
 * `<r>` is a plain identifier (`app`, `router`, `notesRouter`) and the path a
 * string literal. A route is guarded when any handler argument, or an element
 * of a middleware array, is an authentication or role middleware by the names
 * `missing-auth-middleware` uses (`guardKind`).
 *
 * Abstains (no finding) when:
 *   - any `.use(...)` in the file carries an authentication or role middleware,
 *     or an authentication-looking middleware name, except session setup,
 *     mounted routers, limiters, strategies, csrf, and .use on passport or
 *     an interceptor (router-level guards and their order are not modelled);
 *   - the router of the route has no route with an authentication middleware;
 *   - the handler (inline, or a function declared in the file) checks the
 *     caller itself (`req.user`, `req.session`, 401 / 403, ...);
 *   - the path is public by name (`/`, login, logout, signin, signup,
 *     register, health, healthz, status, ping, metrics, webhook(s), auth,
 *     oauth, password reset / forgot, docs, static, public, assets, favicon);
 *   - `missing-auth-middleware` ran and already reports the same line;
 *   - any catch-all route in the file is guarded, or has an authentication-looking
 *     name (order and router are not checked); a catch-all route is never reported;
 *   - a route's middleware name looks like authentication (auth, token, jwt,
 *     login, session, apikey, signed) even when it is not a known guard name.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { guardKind, middlewareName, type MissingAuthMiddlewareResult } from './missing-auth-middleware-pass.js';

const ROUTE_METHODS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

/** Path segments that name a route meant to be reachable without a session. */
const PUBLIC_SEGMENTS: ReadonlySet<string> = new Set([
  'login', 'logout', 'signin', 'sign-in', 'signup', 'sign-up', 'register', 'registration',
  'health', 'healthz', 'healthcheck', 'status', 'ping', 'metrics', 'ready', 'readyz', 'livez',
  'webhook', 'webhooks', 'auth', 'oauth', 'oauth2', 'callback',
  'reset', 'reset-password', 'resetpw', 'forgot', 'forgotpw', 'forgot-password', 'password-reset', 'recover',
  'docs', 'static', 'public', 'assets', 'favicon.ico',
]);

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && (ch === '_' || ch === '$' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'));
}

function isIdentifier(s: string): boolean {
  if (s.length === 0 || (s[0] >= '0' && s[0] <= '9')) return false;
  for (const ch of s) if (!isIdentChar(ch)) return false;
  return true;
}

function stringLiteral(expr: string | undefined): string | null {
  const e = (expr ?? '').trim();
  if (e.length < 2) return null;
  const q = e[0];
  if ((q !== "'" && q !== '"' && q !== '`') || e[e.length - 1] !== q) return null;
  const body = e.slice(1, -1);
  if (body.includes(q) || body.includes('\\') || (q === '`' && body.includes('${'))) return null;
  return body;
}

/** First static segment after an optional `api` / `v<n>` prefix; '' when there is none. */
function resourceOf(path: string): string {
  for (const raw of path.split('/')) {
    const s = raw.trim().toLowerCase();
    if (s === '' || s.startsWith(':') || s === '*') continue;
    if (s === 'api') continue;
    if (s.length >= 2 && s[0] === 'v' && [...s.slice(1)].every(c => c >= '0' && c <= '9')) continue;
    return s;
  }
  return '';
}


function isPublicPath(path: string): boolean {
  const segs = path.split('/').map(s => s.trim().toLowerCase()).filter(s => s !== '');
  if (segs.length === 0) return true;
  return segs.some(s => PUBLIC_SEGMENTS.has(s));
}

/** Signals that a handler checks the caller itself. */
const SELF_CHECK_MARKERS: readonly string[] = [
  'req.user', 'req.session', 'req.auth', 'request.user', 'request.session', 'res.locals.user',
  'isAuthenticated(', 'status(401)', 'status(403)', 'sendStatus(401)', 'sendStatus(403)',
];

/** A middleware name that may be authentication even when guardKind does not know it. */
const AUTH_HINT = /auth|token|jwt|login|session|apikey|api_key|signed/i;

function mayBeAuthMiddleware(expr: string): boolean {
  const e = expr.trim();
  if (e === '' || e.includes('=>') || /^(?:async\s+)?(?:function\b|\()/.test(e)) return false;
  return AUTH_HINT.test(e);
}

/**
 * A .use(...) argument that is an authentication guard.
 * Known guard names count, and so do auth-looking names such as authenticateToken.
 * Session setup does not: session(...) and passport.session() contain "session"
 * but do not check the caller, and they appear in most Express entry files.
 */
function useArgLooksLikeAuth(expr: string): boolean {
  const e = expr.trim();
  if (e.startsWith("'") || e.startsWith('"') || e.startsWith(String.fromCharCode(96))) return false;
  if (guardKind(e) !== null) return true;
  const last = middlewareName(e);
  if (last === null) return false;
  if (/(?:router|routes|route|controller|limiter|strategy)$/i.test(last)) return false;
  if (/^csrf/i.test(last)) return false;
  if (!AUTH_HINT.test(last)) return false;
  if (/session/i.test(last) && !/auth|token|jwt|login|apikey|api_key|signed/i.test(last)) return false;
  return true;
}

function checksCallerItself(text: string): boolean {
  return SELF_CHECK_MARKERS.some(m => text.includes(m));
}

/** The text of a function declared in the file under `name` (to its closing brace at column 0), or null. */
function sameFileFunctionText(lines: string[], name: string): string | null {
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trimStart();
    const isDecl =
      t.startsWith(`function ${name}(`) || t.startsWith(`async function ${name}(`) ||
      t.startsWith(`export function ${name}(`) || t.startsWith(`export async function ${name}(`) ||
      t.startsWith(`const ${name} =`) || t.startsWith(`export const ${name} =`);
    if (!isDecl) continue;
    const out: string[] = [];
    for (let j = i; j < lines.length && j < i + 200; j++) {
      out.push(lines[j]);
      if (j > i && lines[j].startsWith('}')) break;
      if (j === i && lines[j].trimEnd().endsWith(';') && !lines[j].includes('{')) break;
    }
    return out.join('\n');
  }
  return null;
}

interface Route {
  call: CallInfo;
  receiver: string;
  method: string;
  path: string;
  resource: string;
  guard: 'authn' | 'authz' | null;
  handler: string;
  /** Arguments between the path and the handler. */
  middlewareCount: number;
  /** Middleware arguments, not counting the final handler. */
  middleware: string[];
  /** The path is '*' or has a '*' segment, so the route can cover later routes. */
  catchAll: boolean;
}

function routeOf(call: CallInfo): Route | null {
  if (!ROUTE_METHODS.has(call.method_name)) return null;
  const receiver = (call.receiver ?? '').trim();
  if (!isIdentifier(receiver)) return null;
  const args = [...call.arguments].sort((a, b) => a.position - b.position);
  if (args.length < 2) return null;
  const path = stringLiteral(args[0].expression);
  if (path === null || (!path.startsWith('/') && path !== '*')) return null;
  let guard: Route['guard'] = null;
  const exprs: string[] = [];
  const middleware: string[] = [];
  const rest = args.slice(1);
  for (const [i, a] of rest.entries()) {
    const e = (a.expression ?? '').trim();
    const parts = e.startsWith('[') && e.endsWith(']') ? e.slice(1, -1).split(',') : [e];
    exprs.push(...parts);
    if (i < rest.length - 1) middleware.push(...parts.map(x => x.trim()));
  }
  for (const e of exprs) {
    const k = guardKind(e);
    if (k === 'authn') { guard = 'authn'; break; }
    if (k === 'authz') guard = 'authz';
  }
  return {
    call, receiver, method: call.method_name, path, resource: resourceOf(path), guard,
    handler: (args[args.length - 1].expression ?? '').trim(),
    middlewareCount: args.length - 2,
    middleware,
    catchAll: path.split('/').some(s => s.includes('*')),
  };
}

export interface ExpressRouteWithoutAuthResult {
  findings: Array<{ line: number; route: string; guardedBy: string }>;
}

export class ExpressRouteWithoutAuthPass implements AnalysisPass<ExpressRouteWithoutAuthResult> {
  readonly name = 'express-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): ExpressRouteWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: ExpressRouteWithoutAuthResult['findings'] = [];
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    const calls = graph.ir.calls;

    for (const c of calls) {
      if (c.method_name !== 'use') continue;
      const receiver = (c.receiver ?? '').trim();
      if (receiver === 'passport' || receiver.includes('interceptors')) continue;
      // A known guard name counts on any other receiver, including a chained
      // router.use(...).use(requireAuth) and this.app.use(requireAuth).
      if (c.arguments.some(a => guardKind(a.expression ?? '') !== null)) return { findings };
      if (c.arguments.some(a => useArgLooksLikeAuth(a.expression ?? ''))) return { findings };
    }

    const routes = calls.map(routeOf).filter((r): r is Route => r !== null);
    if (routes.length < 2) return { findings };
    const lines = code.split('\n');
    const file = graph.ir.meta.file;
    // Skip a line only when missing-auth-middleware actually ran and reported it.
    // If that pass is disabled, this pass reports the line itself.
    const alreadyReported = new Set<number>();
    if (ctx.hasResult('missing-auth-middleware')) {
      const prev = ctx.getResult<MissingAuthMiddlewareResult>('missing-auth-middleware');
      for (const f of prev.findings ?? []) alreadyReported.add(f.line);
    }
    const seen = new Set<number>();

    // A guarded catch-all route can protect the routes written after it.
    // Treat it like an auth .use(...). A guarded route with no handler on an
    // ordinary path (for example a login route) does not silence the file.
    if (routes.some(r => r.catchAll && (r.guard !== null || mayBeAuthMiddleware(r.handler) || r.middleware.some(mayBeAuthMiddleware)))) return { findings };

    for (const r of routes) {
      if (r.guard !== null) continue;
      if (r.catchAll) continue;
      if (r.middleware.some(mayBeAuthMiddleware)) continue;
      if (guardKind(r.handler) === null && mayBeAuthMiddleware(r.handler) && r.middlewareCount === 0) continue;
      if (isPublicPath(r.path)) continue;
      const sibling = routes.find(s => s !== r && s.receiver === r.receiver && s.guard === 'authn' && !isPublicPath(s.path));
      if (!sibling) continue;
      const handlerText = isIdentifier(r.handler) ? sameFileFunctionText(lines, r.handler) ?? '' : r.handler;
      if (checksCallerItself(handlerText)) continue;
      const line = r.call.location.line;
      if (alreadyReported.has(line) || seen.has(line)) continue;
      seen.add(line);
      const route = `${r.method.toUpperCase()} ${r.path}`;
      const siblingRoute = `${sibling.method.toUpperCase()} ${sibling.path}`;
      findings.push({ line, route, guardedBy: siblingRoute });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-306',
        severity: 'medium',
        level: 'warning',
        message:
          `\`${r.receiver}.${r.method}('${r.path}')\` has no authentication middleware, while ` +
          `\`${siblingRoute}\` on the same router requires one. Anyone may be able to call this route.`,
        file,
        line,
        fix:
          `Add the same authentication middleware as \`${siblingRoute}\` to this route, or guard the ` +
          'whole router with `router.use(...)`. If the route is meant to be public, leave it as it is.',
        evidence: { route, guardedSibling: siblingRoute, receiver: r.receiver, language },
      });
    }
    return { findings };
  }
}
