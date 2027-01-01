/**
 * Pass 146: fastify-route-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.fastifyRouteWithoutAuth`
 * (and is skipped by `disabledPasses: ['fastify-route-without-auth']`), so a
 * default scan does not change. Issue #2083.
 *
 * Pattern pass for JavaScript and TypeScript (Fastify), one file at a time,
 * read from the call list of the syntax tree. One decidable shape: routes on
 * one Fastify instance carry an authentication hook, and a state-changing
 * route on the same instance carries none.
 *
 *   fastify.get('/notes/:id', { preHandler: [fastify.authenticate] }, async (req) => load(req.params.id));
 *   fastify.delete('/notes/:id', async (req) => remove(req.params.id));   // reported
 *
 * Routes: `<r>.{get,post,put,patch,delete}(path, [options,] handler)` and
 * `<r>.route({ method, url, ..., handler })`, where `<r>` is a plain
 * identifier. Reported: a route with a `POST`, `PUT`, `PATCH` or `DELETE`
 * method and no authentication hook, when another route on the same receiver
 * has one.
 *
 * A route is guarded by an `onRequest`, `preValidation` or `preHandler` option
 * whose value names authentication (`fastify.authenticate`,
 * `fastify.auth([...])`, `verifyJWT`, `requireUser`, …) or a role check
 * (`request.isAdmin(reply)`, `checkRole('admin')`, …). Only a route guarded by
 * authentication is a sibling: a role check presumes that something else has
 * already authenticated the caller (an autoload `autohooks` file, say).
 *
 * Precision (abstain rather than guess):
 *   - An `addHook('onRequest' | 'preParsing' | 'preValidation' | 'preHandler', …)`
 *     in the file: it may guard every route (the whole file is skipped).
 *   - Options that are not an object literal, a hook whose value is not known
 *     to be about authentication, or a key not known to be harmless.
 *   - A handler that is not written inline (its body cannot be read).
 *   - The handler checks the caller itself: `request.user`, `jwtVerify()`,
 *     the `authorization` header, a session user, a `401` / `403` answer; or
 *     it reads a `password` field, as a sign-up or sign-in does.
 *   - A path public by name (`/login`, `/register`, `/token`, `/webhooks/...`,
 *     `/health`, …).
 *   - Test files, files that do not name `fastify`, and files that name
 *     `express` (Express routes have the same call shape).
 *
 * Known limits: an instance guarded in another file (a hook in the plugin
 * that registers this one) is not seen; a file with one route gives no
 * sibling.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface FastifyRouteWithoutAuthResult {
  findings: Array<{ line: number; route: string; guardedBy: string }>;
}

const SHORTCUTS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete']);
const MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const HOOK_KEYS: ReadonlySet<string> = new Set(['onRequest', 'preValidation', 'preHandler']);
/** Route option keys known not to change who may call the route. */
const HARMLESS_KEYS: ReadonlySet<string> = new Set([
  'schema', 'config', 'bodyLimit', 'logLevel', 'logSerializers', 'constraints', 'attachValidation',
  'exposeHeadRoute', 'prefixTrailingSlash', 'version', 'method', 'url', 'path', 'handler',
  'errorHandler', 'validatorCompiler', 'serializerCompiler', 'schemaErrorFormatter', 'websocket',
]);

/** A hook value that names authentication: it proves who the caller is. */
const AUTHN_HOOK_RE =
  /auth(?!or)|jwt|token|login|session|verify|apikey|api_key|bearer|currentuser|requireuser|ensureuser|signedin|loggedin|credential|identity/i;
/**
 * A hook value that names only a role or permission check. It guards its own
 * route, but it presumes a caller that something else (a hook in another file,
 * such as an autoload `autohooks` file) has already authenticated, so it does
 * not make the route a guarded sibling.
 */
const ROLE_HOOK_RE = /role|permission|admin|moderator|owner|acl|scope|guard|protect/i;
/** A camel-case predicate in a hook (`request.isAdmin`, `canEdit`, `hasRole`): a role check. */
const ROLE_CAMEL_RE = /\b(?:is|can|has)[A-Z]/;

const PUBLIC_PATH_RE =
  /(^|\/)(login|logout|signin|sign-in|signup|sign-up|register|token|refresh|auth|oauth|oauth2|callback|forgot-password|reset-password|password-reset|recovery|verify|verify-email|confirm|activate|webhook|webhooks|health|healthz|ready|readyz|public|contact|subscribe|unsubscribe|setup|install)(\/|$|:|\?)/i;

const READS_PASSWORD_RE = /\b(?:password|passwd|newPassword)\b/;

const SELF_CHECK_RE =
  /\b(?:request|req)\.user\b|jwtVerify\s*\(|\bheaders\s*(?:\.|\[\s*['"])authorization\b|\b(?:request|req)\.session\b|\.(?:code|status)\s*\(\s*40[13]\b|statusCode\s*=\s*40[13]\b|\bUnauthorized\b|\bForbidden\b/;

interface Route {
  line: number;
  receiver: string;
  methods: string[];
  path: string;
  guarded: boolean;
  /** Guarded by a hook that names authentication, not only a role. */
  authn: boolean;
  unknown: boolean;
  body: string;
}

/** Top-level `key: value` pairs of an object literal's text; null when it is not one. */
function objectEntries(text: string): Map<string, string> | null {
  const t = text.trim();
  if (!t.startsWith('{') || !t.endsWith('}')) return null;
  const inner = t.slice(1, -1);
  const out = new Map<string, string>();
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  const parts: string[] = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote !== null) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { parts.push(inner.slice(start, i)); start = i + 1; }
  }
  parts.push(inner.slice(start));
  for (const p of parts) {
    const s = p.trim();
    if (s === '') continue;
    const m = /^['"]?([A-Za-z_$][\w$]*)['"]?\s*(?::([\s\S]*))?$/.exec(s);
    if (!m) { out.set('…', s); continue; }
    if (m[2] === undefined) {
      // Shorthand (`{ handler }`) or a method (`handler(req) {…}`).
      const method = /^(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(/.exec(s);
      out.set(method ? method[1] : m[1], method ? s : m[1]);
    } else {
      out.set(m[1], m[2].trim());
    }
  }
  return out;
}

function stringLiteral(text: string | undefined): string | null {
  if (text === undefined) return null;
  const m = /^\s*(['"`])([^'"`]*)\1\s*$/.exec(text);
  return m ? m[2] : null;
}

function isInlineFunction(text: string): boolean {
  const t = text.trim();
  return /^(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)/.test(t) ||
    /^(?:async\s+)?[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{/.test(t);
}

/** Guarded (and by authentication or only a role), unknown, or neither, from a route's option entries. */
function readOptions(entries: Map<string, string>): { guarded: boolean; authn: boolean; unknown: boolean } {
  let guarded = false;
  let authn = false;
  let unknown = false;
  for (const [key, value] of entries) {
    if (HOOK_KEYS.has(key)) {
      if (AUTHN_HOOK_RE.test(value)) { guarded = true; authn = true; }
      else if (ROLE_HOOK_RE.test(value) || ROLE_CAMEL_RE.test(value)) guarded = true;
      else unknown = true;
    } else if (!HARMLESS_KEYS.has(key)) {
      unknown = true;
    }
  }
  return { guarded, authn, unknown };
}

function routeOf(call: CallInfo): Route | null {
  const receiver = call.receiver ?? '';
  if (!/^[A-Za-z_$][\w$]*$/.test(receiver)) return null;
  const args = [...call.arguments].sort((a, b) => a.position - b.position).map((a) => a.expression);
  const line = call.location.line;
  if (SHORTCUTS.has(call.method_name)) {
    if (args.length < 2) return null;
    const path = stringLiteral(args[0]);
    if (path === null || !path.startsWith('/')) return null;
    const handler = args[args.length - 1];
    let guarded = false;
    let authn = false;
    let unknown = !isInlineFunction(handler);
    if (args.length >= 3) {
      const entries = objectEntries(args[1]);
      if (entries === null || args.length > 3) unknown = true;
      else {
        const o = readOptions(entries);
        guarded = o.guarded;
        authn = o.authn;
        unknown = unknown || o.unknown;
      }
    }
    return { line, receiver, methods: [call.method_name.toUpperCase()], path, guarded, authn, unknown, body: handler };
  }
  if (call.method_name === 'route' && args.length === 1) {
    const entries = objectEntries(args[0]);
    if (entries === null) return null;
    const path = stringLiteral(entries.get('url') ?? entries.get('path'));
    const methodText = entries.get('method');
    if (path === null || methodText === undefined) return null;
    const methods = [...methodText.matchAll(/['"`](\w+)['"`]/g)].map((m) => m[1].toUpperCase());
    if (methods.length === 0) return null;
    const handler = entries.get('handler');
    const o = readOptions(entries);
    const unknown = o.unknown || handler === undefined || !isInlineFunction(handler) || entries.has('…');
    return { line, receiver, methods, path, guarded: o.guarded, authn: o.authn, unknown, body: handler ?? '' };
  }
  return null;
}

export class FastifyRouteWithoutAuthPass implements AnalysisPass<FastifyRouteWithoutAuthResult> {
  readonly name = 'fastify-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): FastifyRouteWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: FastifyRouteWithoutAuthResult['findings'] = [];
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    if (!/\bfastify\b/i.test(code)) return { findings };
    if (/['"]express['"]/.test(code)) return { findings };
    if (/\.addHook\s*\(\s*['"](?:onRequest|preParsing|preValidation|preHandler)['"]/.test(code)) return { findings };

    const routes: Route[] = [];
    for (const call of graph.ir.calls) {
      const r = routeOf(call);
      if (r) routes.push(r);
    }
    if (routes.length < 2) return { findings };

    for (const r of routes) {
      if (r.guarded || r.unknown) continue;
      const changing = r.methods.filter((m) => MUTATING.has(m));
      if (changing.length === 0) continue;
      if (PUBLIC_PATH_RE.test(r.path)) continue;
      const sibling = routes.find((s) => s !== r && s.receiver === r.receiver && s.authn);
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
          `The route \`${route}\` on \`${r.receiver}\` changes state with no authentication hook, ` +
          `while \`${siblingRoute}\` on the same instance has one. Anyone can call this route.`,
        file,
        line: r.line,
        fix:
          `Add the same \`onRequest\` / \`preHandler\` authentication hook as \`${siblingRoute}\` to this route, ` +
          'or guard the whole plugin with `addHook(\'onRequest\', …)`.',
        evidence: { route, guardedSibling: siblingRoute, receiver: r.receiver, language },
      });
    }
    return { findings };
  }
}
