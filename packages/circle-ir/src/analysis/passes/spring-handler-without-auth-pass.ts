/**
 * Pass 145: spring-handler-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.springHandlerWithoutAuth`
 * (and is skipped by `disabledPasses: ['spring-handler-without-auth']`), so a
 * default scan does not change. Issue #2079.
 *
 * Pattern pass for Java Spring MVC, one file at a time, read from the syntax
 * tree's types (`ir.types`: class and method annotations, parameters). One
 * decidable shape: handlers of a controller carry a method security
 * annotation, and a handler that changes state carries none.
 *
 *   @RestController
 *   class NoteController {
 *     @PreAuthorize("isAuthenticated()")
 *     @GetMapping("/{id}") Note show(@PathVariable long id) { ... }
 *
 *     @DeleteMapping("/{id}")                        // reported
 *     void delete(@PathVariable long id) { repo.deleteById(id); }
 *   }
 *
 * A handler is a method of a class annotated `@Controller` or
 * `@RestController` with a mapping annotation. It changes state with
 * `@DeleteMapping`, `@PutMapping`, `@PatchMapping`, or `@RequestMapping` with
 * `RequestMethod.DELETE` / `PUT` / `PATCH`; a `@PostMapping` (or
 * `RequestMethod.POST`) only when its body also calls something that writes
 * (`save`, `delete…`, `create…`, `update…`, `remove…`, `add…`, `insert…`,
 * `persist`, `merge`, `register…`, `submit…`), since a POST is also used to
 * search or preview. It is guarded by `@PreAuthorize`, `@PostAuthorize`,
 * `@Secured` or `@RolesAllowed` that does not permit everyone.
 *
 * Precision (abstain rather than guess):
 *   - The class carries a security annotation (guarded or public as a whole).
 *   - The file configures URL security (`SecurityFilterChain`,
 *     `authorizeHttpRequests`, `authorizeRequests`,
 *     `WebSecurityConfigurerAdapter`).
 *   - The handler has another annotation that is not known to be harmless: it
 *     may be a security annotation of the project (`@IsAdmin`, meta-annotated
 *     with `@PreAuthorize`).
 *   - `@PermitAll`, `@PreAuthorize("permitAll()")` or `isAnonymous()`: public
 *     by intent, neither reported nor a guarded sibling.
 *   - The handler takes the caller (`Principal`, `Authentication`, a
 *     parameter `@AuthenticationPrincipal` / `@CurrentUser`) or checks it
 *     (`SecurityContextHolder`, `isUserInRole`, `getUserPrincipal`, an
 *     `AccessDeniedException`, a `FORBIDDEN` / `UNAUTHORIZED` answer).
 *   - A public path (`/login`, `/register`, `/signup`, `/password…`,
 *     `/webhook…`, `/callback`, `/health`, `/public/…`, `/oauth…`, `/token`).
 *   - Test files.
 *
 * Known limits: URL security configured in another file (the usual case in
 * Spring Boot) is not seen, which is why a guarded handler of the same class
 * is required; Kotlin is not read.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { MethodInfo, TypeInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface SpringHandlerWithoutAuthResult {
  findings: Array<{ line: number; handler: string; guardedBy: string }>;
}

const CONTROLLERS = new Set(['Controller', 'RestController']);
const GUARDS = new Set(['PreAuthorize', 'PostAuthorize', 'Secured', 'RolesAllowed']);
const PUBLIC_ANNOTATIONS = new Set(['PermitAll', 'AnonymousAllowed']);
const MAPPINGS = new Set(['GetMapping', 'PostMapping', 'PutMapping', 'PatchMapping', 'DeleteMapping', 'RequestMapping']);
const HARMLESS = new Set([
  'ResponseStatus', 'ResponseBody', 'Transactional', 'Override', 'Deprecated', 'CrossOrigin', 'Timed', 'Counted',
  'Operation', 'ApiOperation', 'ApiResponse', 'ApiResponses', 'Parameter', 'Parameters', 'Tag', 'Hidden',
  'Validated', 'Valid', 'SuppressWarnings', 'Cacheable', 'CacheEvict', 'CachePut', 'Async', 'Nullable', 'NonNull',
  'Loggable', 'Timeout', 'RateLimiter', 'Retry', 'JsonView',
]);
const URL_SECURITY_RE = /\b(?:SecurityFilterChain|authorizeHttpRequests|authorizeRequests|authorizeExchange|WebSecurityConfigurerAdapter)\b/;
const PERMIT_ALL_RE = /permitAll\s*\(|isAnonymous\s*\(|"ROLE_ANONYMOUS"|"IS_AUTHENTICATED_ANONYMOUSLY"/;
const CALLER_TYPES = new Set([
  'Principal', 'Authentication', 'UsernamePasswordAuthenticationToken', 'JwtAuthenticationToken', 'Jwt',
  'OAuth2User', 'OidcUser', 'OAuth2AuthenticationToken', 'UserDetails',
]);
const CALLER_PARAM_ANNOTATIONS = new Set(['AuthenticationPrincipal', 'CurrentUser', 'CurrentSecurityContext', 'RegisteredOAuth2AuthorizedClient']);
const SELF_CHECK_RE =
  /\bSecurityContextHolder\b|\bisUserInRole\s*\(|\bgetUserPrincipal\s*\(|\bgetRemoteUser\s*\(|\bAccessDeniedException\b|HttpStatus\.(?:FORBIDDEN|UNAUTHORIZED)\b|SC_(?:FORBIDDEN|UNAUTHORIZED)\b|\bpassword\b/i;
const WRITES_RE =
  /\.(?:save\w*|delete\w*|create\w*|update\w*|remove\w*|add\w*|insert\w*|persist|merge|register\w*|submit\w*|put|increment\w*|approve\w*|reject\w*|cancel\w*|publish\w*|send\w*)\s*\(/;
const PUBLIC_PATH_RE =
  /\/(?:login|logout|signin|sign-in|signup|sign-up|register|registration|password|reset-password|forgot-password|forgot|verify|activate|confirm|webhooks?|callback|health|healthz|actuator|public|oauth2?|token|refresh|captcha|contact|subscribe|unsubscribe)(?:[/?{-]|$)/i;

function annName(a: string): string {
  const at = a.replace(/^@/, '');
  const paren = at.indexOf('(');
  const full = paren >= 0 ? at.slice(0, paren) : at;
  const segs = full.trim().split('.');
  return segs[segs.length - 1];
}

function annArgs(a: string): string {
  const paren = a.indexOf('(');
  if (paren < 0) return '';
  const close = a.lastIndexOf(')');
  return close > paren ? a.slice(paren + 1, close) : a.slice(paren + 1);
}

function firstPath(a: string): string {
  const m = /"([^"]*)"/.exec(annArgs(a));
  return m ? m[1] : '';
}

type Access = 'guarded' | 'public' | 'none';

function accessOf(annotations: string[]): Access {
  let access: Access = 'none';
  for (const a of annotations) {
    const n = annName(a);
    if (PUBLIC_ANNOTATIONS.has(n)) return 'public';
    if (GUARDS.has(n)) {
      if (PERMIT_ALL_RE.test(annArgs(a))) return 'public';
      access = 'guarded';
    }
  }
  return access;
}

interface Handler {
  method: MethodInfo;
  access: Access;
  changing: boolean;
  unknown: boolean;
  path: string;
  body: string;
}

function handlerOf(m: MethodInfo, prefix: string, body: string): Handler | null {
  const mapping = m.annotations.find(a => MAPPINGS.has(annName(a)));
  if (!mapping) return null;
  const kind = annName(mapping);
  const args = annArgs(mapping);
  let changing = false;
  if (kind === 'DeleteMapping' || kind === 'PutMapping' || kind === 'PatchMapping') changing = true;
  else if (kind === 'RequestMapping' && /RequestMethod\.(?:DELETE|PUT|PATCH)\b/.test(args)) changing = true;
  else if (kind === 'PostMapping' || (kind === 'RequestMapping' && /RequestMethod\.POST\b/.test(args))) {
    changing = WRITES_RE.test(body);
  }
  const unknown = m.annotations.some(a => {
    const n = annName(a);
    return !MAPPINGS.has(n) && !GUARDS.has(n) && !PUBLIC_ANNOTATIONS.has(n) && !HARMLESS.has(n);
  });
  return { method: m, access: accessOf(m.annotations), changing, unknown, path: `${prefix}/${firstPath(mapping)}`, body };
}

function takesCaller(m: MethodInfo): boolean {
  return m.parameters.some(p => {
    const raw = p.type ?? '';
    const lt = raw.indexOf('<');
    const t = (lt >= 0 ? raw.slice(0, lt) : raw).split('.').pop() ?? '';
    return CALLER_TYPES.has(t) || p.annotations.some(a => CALLER_PARAM_ANNOTATIONS.has(annName(a)));
  });
}

export class SpringHandlerWithoutAuthPass implements AnalysisPass<SpringHandlerWithoutAuthResult> {
  readonly name = 'spring-handler-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): SpringHandlerWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: SpringHandlerWithoutAuthResult['findings'] = [];
    if (language !== 'java') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    if (!/\bspringframework\b|@(?:Rest)?Controller\b/.test(code)) return { findings };
    if (URL_SECURITY_RE.test(code)) return { findings };

    const lines = code.split('\n');
    const types: TypeInfo[] = graph.ir.types ?? [];
    for (const t of types) {
      if (!t.annotations.some(a => CONTROLLERS.has(annName(a)))) continue;
      if (t.annotations.some(a => GUARDS.has(annName(a)) || PUBLIC_ANNOTATIONS.has(annName(a)))) continue;
      const classMapping = t.annotations.find(a => annName(a) === 'RequestMapping');
      const prefix = classMapping ? firstPath(classMapping) : '';
      const handlers: Handler[] = [];
      for (const m of t.methods) {
        const body = lines.slice(Math.max(0, m.start_line - 1), m.end_line).join('\n');
        const h = handlerOf(m, prefix, body);
        if (h) handlers.push(h);
      }
      const sibling = handlers.find(h => h.access === 'guarded');
      if (!sibling) continue;
      for (const h of handlers) {
        if (!h.changing || h.access !== 'none' || h.unknown) continue;
        if (PUBLIC_PATH_RE.test(h.path.replace(/\/+/g, '/'))) continue;
        if (takesCaller(h.method)) continue;
        if (SELF_CHECK_RE.test(h.body)) continue;
        const line = h.method.start_line;
        findings.push({ line, handler: h.method.name, guardedBy: sibling.method.name });
        ctx.addFinding({
          id: `${this.name}-${file}-${line}`,
          pass: this.name,
          category: this.category,
          rule_id: this.name,
          cwe: 'CWE-306',
          severity: 'high',
          level: 'error',
          message:
            `The handler \`${t.name}.${h.method.name}\` changes state with no security annotation, while ` +
            `\`${sibling.method.name}\` in the same controller has one. Anyone can call this handler.`,
          file,
          line,
          fix:
            `Add the same security annotation as \`${sibling.method.name}\` (\`@PreAuthorize\`, \`@Secured\` or ` +
            '`@RolesAllowed`) to this handler, or guard its path in the security configuration.',
          evidence: { handler: h.method.name, controller: t.name, guardedSibling: sibling.method.name, path: h.path.replace(/\/+/g, '/'), language },
        });
      }
    }
    return { findings };
  }
}
