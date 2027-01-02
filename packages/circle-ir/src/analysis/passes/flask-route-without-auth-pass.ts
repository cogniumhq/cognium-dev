/**
 * Pass 143: flask-route-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.flaskRouteWithoutAuth`
 * (and is skipped by `disabledPasses: ['flask-route-without-auth']`), so a
 * default scan does not change. Issue #2075.
 *
 * Pattern pass for Python (Flask), one file at a time. One decidable shape:
 * routes on one app or blueprint carry an authentication decorator, and a
 * state-changing route on the same app or blueprint carries none.
 *
 *   @bp.get("/notes/<int:nid>")
 *   @login_required
 *   def show(nid): ...
 *
 *   @bp.route("/notes/<int:nid>", methods=["DELETE"])      # reported
 *   def remove(nid): ...
 *
 * Routes: `@<r>.route(path, methods=[...])` (GET when `methods` is absent) and
 * `@<r>.{get,post,put,patch,delete}(path)` where `<r>` is a plain identifier
 * (`app`, `bp`, `notes`). Reported: a route with a `POST`, `PUT`, `PATCH` or
 * `DELETE` method and no authentication decorator, when another route on the
 * same receiver has one.
 *
 * A route is guarded by a decorator of its `def` whose last name is an
 * authentication or role name: `login_required`, `jwt_required()`,
 * `auth.login_required`, `token_required`, `roles_required(...)`,
 * `roles_accepted(...)`, `permission_required(...)`, `admin_required`, … .
 *
 * Precision (abstain rather than guess):
 *   - A `before_request` / `before_app_request` hook in the file: it may guard
 *     every route (the whole file is skipped).
 *   - The route has another decorator that is not known to be harmless
 *     (`limiter.limit`, `cache.cached`, `csrf.exempt`, `cross_origin`, …).
 *   - The handler checks the caller itself: `current_user.is_authenticated`,
 *     the signed-in user in `session` (read or tested with `in`) or `g.user`, `verify_jwt_in_request()`,
 *     `get_jwt_identity()`, the `Authorization` header, `abort(401)` /
 *     `abort(403)` or a `401` / `403` answer; or it reads a `password` field,
 *     as a sign-up or sign-in does (`POST /users` of an API).
 *   - A path public by name (`/login`, `/register`, `/signup`, `/token`,
 *     `/forgot-password`, `/setup`, `/webhooks/...`, `/health`, …).
 *   - Test files, and Python files that do not name `flask`.
 *
 * Known limits: a blueprint guarded in another file (a `before_request` there)
 * is not seen; class-based views (`MethodView`, Flask-RESTful `Resource`) are
 * not read; a file with one route gives no sibling.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface FlaskRouteWithoutAuthResult {
  findings: Array<{ line: number; route: string; guardedBy: string }>;
}

const SHORTCUTS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete']);
const MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Authentication or role decorators, by last name, lower case without `_`. */
const AUTH_DECORATOR_RE =
  /login|auth(?!or)|jwt|token|role|permission|admin|superuser|apikey|verify|protect|guard|signedin|loggedin|principal|credential|identity|requireuser|currentuser|staff/;

/** Decorators that are known not to change who may call the route. */
const HARMLESS_DECORATOR_RE =
  /^(limit|cached|memoize|exempt|crossorigin|swagfrom|doc|expect|expects|marshalwith|response|input|output|usekwargs|useargs|validate|arguments|timeit|compress|nocache|jsonify)$/;

const PUBLIC_PATH_RE =
  /(^|\/)(login|logout|signin|sign-in|sign_in|signup|sign-up|sign_up|register|token|refresh|auth|oauth|oauth2|callback|forgot-password|forgot_password|reset-password|reset_password|password-reset|password_reset|password-recovery|password_recovery|recover-password|recover_password|recovery|verify|verify-email|verify_email|confirm|activate|webhook|webhooks|health|healthz|ready|readyz|public|contact|subscribe|unsubscribe|setup|install)(\/|$|<)/i;

/** A handler that reads a password from the request is a sign-up or sign-in flow. */
const READS_PASSWORD_RE = /["'](?:password|passwd|new_password)["']/;

const SELF_CHECK_RE =
  /current_user\.is_(?:authenticated|anonymous)|is_authenticated|["'](?:user|uid|user_id|userid|username|logged_in|account_id)["']\s+(?:not\s+)?in\s+session\b|session(?:\.get\(\s*|\s*\[\s*)["'](?:user|uid|user_id|userid|username|logged_in|account_id)["']|\bg\.user\b|verify_jwt_in_request|get_jwt_identity|request\.headers(?:\.get)?\s*[([]\s*["'](?:authorization|x-api-key)|abort\(\s*40[13]\b|status(?:_code)?\s*=\s*40[13]\b|\breturn\b[^\n]*,\s*40[13]\b/i;

interface Route {
  line: number;
  receiver: string;
  methods: string[];
  path: string;
  guarded: boolean;
  unknownDecorators: number;
  body: string;
}

/** The text from `open` (an index of `(`) to its matching `)`, or to the end. */
function balanced(code: string, open: number): string {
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
      if (depth === 0) return code.slice(open + 1, i);
    }
  }
  return code.slice(open + 1);
}

/** The decorator's dotted name without its call: `@auth.login_required` → `auth.login_required`. */
function decoratorName(line: string): string {
  const m = /^@([\w.]+)/.exec(line.trim());
  return m ? m[1] : '';
}

function norm(name: string): string {
  const segs = name.split('.');
  return segs[segs.length - 1].replace(/_/g, '').toLowerCase();
}

function fileIsGuarded(code: string): boolean {
  return /\.before(?:_app)?_request\b/.test(code);
}

function routesOf(code: string): Route[] {
  const lines = code.split('\n');
  const offsets: number[] = [];
  let off = 0;
  for (const l of lines) { offsets.push(off); off += l.length + 1; }
  // The last line of each decorator → its first line.
  const decoratorStartOf = new Map<number, number>();
  for (let k = 0; k < lines.length; k++) {
    if (!lines[k].trimStart().startsWith('@')) continue;
    let end = k;
    const paren = lines[k].indexOf('(');
    if (paren >= 0) {
      const inner = balanced(code, offsets[k] + paren);
      end = k + (inner.match(/\n/g)?.length ?? 0);
    }
    decoratorStartOf.set(end, k);
  }
  const routes: Route[] = [];
  for (let d = 0; d < lines.length; d++) {
    const defM = /^([ \t]*)(?:async\s+)?def\s+\w+\s*\(/.exec(lines[d]);
    if (!defM) continue;
    const indent = defM[1].length;
    // The decorator block above the `def`; a decorator may span lines.
    const block: number[] = [];
    for (let k = d - 1; k >= 0; k--) {
      const t = lines[k].trim();
      if (t === '' || t.startsWith('#')) continue;
      const start = decoratorStartOf.get(k);
      if (start === undefined) break;
      block.unshift(start);
      k = start;
    }
    if (block.length === 0) continue;
    const found: Array<{ line: number; receiver: string; methods: string[]; path: string }> = [];
    let guarded = false;
    let unknown = 0;
    for (const k of block) {
      const text = lines[k].trim();
      const rm = /^@(\w+)\.(\w+)\s*\(/.exec(text);
      if (rm && (rm[2] === 'route' || SHORTCUTS.has(rm[2]))) {
        const args = balanced(code, offsets[k] + lines[k].indexOf('(', lines[k].indexOf('@')));
        const pathM = /^\s*(?:rule\s*=\s*)?[rbu]?["']([^"']*)["']/.exec(args);
        let methods: string[];
        if (rm[2] === 'route') {
          const mm = /\bmethods\s*=\s*[[(]([^\])]*)[\])]/.exec(args);
          methods = mm ? [...mm[1].matchAll(/["'](\w+)["']/g)].map(x => x[1].toUpperCase()) : ['GET'];
        } else {
          methods = [rm[2].toUpperCase()];
        }
        found.push({ line: k + 1, receiver: rm[1], methods, path: pathM ? pathM[1] : '' });
        continue;
      }
      const n = norm(decoratorName(text));
      if (n === '') { unknown++; continue; }
      if (AUTH_DECORATOR_RE.test(n)) guarded = true;
      else if (!HARMLESS_DECORATOR_RE.test(n)) unknown++;
    }
    if (found.length === 0) continue;
    const bodyLines: string[] = [];
    for (let k = d + 1; k < lines.length; k++) {
      const l = lines[k];
      if (l.trim() === '') { bodyLines.push(l); continue; }
      const ind = l.length - l.trimStart().length;
      if (ind <= indent && !/^[)\]]/.test(l.trim())) break;
      bodyLines.push(l);
    }
    const body = bodyLines.join('\n');
    for (const f of found) routes.push({ ...f, guarded, unknownDecorators: unknown, body });
  }
  return routes;
}

export class FlaskRouteWithoutAuthPass implements AnalysisPass<FlaskRouteWithoutAuthResult> {
  readonly name = 'flask-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): FlaskRouteWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: FlaskRouteWithoutAuthResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    if (!/\bflask\b/.test(code)) return { findings };
    if (fileIsGuarded(code)) return { findings };

    const routes = routesOf(code);
    if (routes.length < 2) return { findings };

    for (const r of routes) {
      if (r.guarded || r.unknownDecorators > 0) continue;
      const changing = r.methods.filter(m => MUTATING.has(m));
      if (changing.length === 0) continue;
      if (PUBLIC_PATH_RE.test(r.path)) continue;
      const sibling = routes.find(s => s !== r && s.receiver === r.receiver && s.guarded);
      if (!sibling) continue;
      if (SELF_CHECK_RE.test(r.body) || READS_PASSWORD_RE.test(r.body)) continue;
      const route = `${changing.join(',')} ${r.path}`;
      const siblingRoute = `${sibling.methods.join(',')} ${sibling.path}`;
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
          `The route \`${route}\` on \`${r.receiver}\` changes state with no authentication decorator, ` +
          `while \`${siblingRoute}\` on the same ${r.receiver === 'app' ? 'app' : 'blueprint'} requires one. ` +
          'Anyone can call this route.',
        file,
        line: r.line,
        fix:
          `Add the same authentication decorator as \`${siblingRoute}\` to this route, or guard the ` +
          'whole blueprint with a `before_request` check.',
        evidence: { route, guardedSibling: siblingRoute, receiver: r.receiver, language },
      });
    }
    return { findings };
  }
}
