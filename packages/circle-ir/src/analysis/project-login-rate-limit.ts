/**
 * Login brute-force rule (precision phase 2, CWE-307: improper restriction of
 * excessive authentication attempts).
 *
 * Whether a login can be guessed against is a fact about the whole project:
 * a rate limiter or account lockout is installed once (middleware, a Django
 * app, a Spring filter) and covers every login route. So this is a project
 * rule, not a per-file pass:
 *
 *  1. If any project file or dependency manifest shows throttling, rate
 *     limiting or lockout (express-rate-limit, slowapi, django-axes,
 *     bucket4j, ThrottlerGuard, "too many attempts", a 429 response, ...),
 *     the project is assumed to defend its logins and nothing is reported.
 *  2. Otherwise each credential-guessing endpoint is reported once, at its
 *     route line: a POST route whose path names a login, token, password
 *     reset, one-time-code or MFA step (FastAPI / Flask / Express / Fastify /
 *     Spring / JAX-RS / servlet), a Django LoginView / PasswordResetView URL,
 *     a Spring Security formLogin(), and in JS / TS the line that verifies a
 *     submitted password (bcrypt.compare(password, ...), verifyPassword(password, ...))
 *     when no route in that file is just above it.
 *
 * Abstains on test, vendored, build and example directories, on client-side
 * calls (api.post('/login', { email, password })), on helper definitions of the
 * verify functions, and on a password change (currentPassword, oldPassword).
 * Findings on lines within 2 of each other collapse into one (a decorator and
 * its def).
 */

import type { SastFinding } from '../types/index.js';

export const LOGIN_RATE_LIMIT_RULE_ID = 'login-no-rate-limit';
export const LOGIN_RATE_LIMIT_PASS = 'login-rate-limit';

const SOURCE_EXT_RE = /\.(?:py|js|ts|tsx|jsx|mjs|cjs|java|kt)$/i;
const PY_EXT_RE = /\.py$/i;
const JS_EXT_RE = /\.(?:js|ts|tsx|jsx|mjs|cjs)$/i;
const SKIP_DIR_RE = /(?:^|\/)(?:node_modules|dist|build|target|\.git|vendor|static|tests?|__tests__|spec|e2e|migrations|docs?|examples?|samples?|fixtures?|mocks?|__mocks__|cypress|playwright)(?:\/|$)/;
const MANIFEST_RE = /(?:^|\/)(?:package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|pom\.xml|build\.gradle(?:\.kts)?|settings\.py|application[\w.-]*\.(?:ya?ml|properties))$/i;
const MAX_FILE_CHARS = 600_000;
const MAX_EVIDENCE_CHARS = 300_000;

/** Throttling, rate limiting or lockout anywhere in the project. */
const DEFENCE_RE = /express-rate-limit|rate-limiter-flexible|express-slow-down|@nestjs\/throttler|ThrottlerGuard|slowapi|flask[-_]limiter|django[-_]axes|django[-_]ratelimit|django-defender|django_brute_force|bucket4j|resilience4j|RateLimiter|ratelimit|rate_limit|rateLimit|rate-limit|fastify-rate-limit|@fastify\/rate-limit|throttl|lockout|lock_out|accountLocked|AccountLocked|LockedException|failedAttempts|failed_attempts|loginAttempts|login_attempts|failed_login|failedLogin|maxAttempts|max_attempts|too many (?:requests|attempts)|status_code\s*=\s*429|\b429\b/i;

/** Path of an endpoint that checks a guessable secret (a password, a token, a one-time code). */
const AUTH_PATH_RE = /(?:^|[/_.-])(?:log-?in|sign-?in|authenticate|token|password[-_/]?reset|reset[-_/]?password|forgot[-_/]?password|password\/(?:reset|forgot)|reset\/(?:confirm|initiate|request)|otp|mfa|2fa|register|sign-?up|verify[-_]?(?:code|otp|mfa|token))(?:[/_.-]|$)/i;

const DJANGO_AUTH_VIEW_RE = /LoginView|PasswordResetView|PasswordResetConfirmView|TokenObtainPairView|ObtainAuthToken|obtain_auth_token|TokenObtain/;
const PY_ROUTE_RE = /^\s*@\w+(?:\.\w+)*\.(post|put|api_route|route|websocket)\((.*)/;
const PY_URL_RE = /^\s*(?:path|re_path|url)\(/;
const PY_AUTH_DEF_RE = /^\s*(?:async )?def (?:login|signin|sign_in|authenticate|user_login|login_view|api_login|token|obtain_token|password_reset\w*|reset_password\w*|forgot_password\w*|verify_otp|verify_code|confirm_reset\w*)\(/;
const PY_AUTH_DEF_ARGS_RE = /request|payload|body|form|credentials|data/;
const JS_ROUTE_RE = /\b(?:router|app|server|fastify|\w+Router|\w+Routes|route)\.(?:post|put|all)\(\s*(?:'([^']*)'|"([^"]*)"|\x60([^\x60]*)\x60)\s*,(.*)/;
const JS_VERIFY_RE = /(verifyPassword|comparePassword|bcrypt\.compare(?:Sync)?|argon2\.verify|checkPassword|compareSync)\(\s*([\w.]*)/;
const JS_VERIFY_DEF_RE = /^\s*(?:export\s+)?(?:async\s+)?function\b|^\s*return\b|^\s*(?:export\s+)?const\s+\w+\s*=\s*(?:async\s*)?\(/;
const JS_PASSWORD_ARG_RE = /(?:pass(?:word)?$|\.pass(?:word)?$|^(?:pwd|pw)$)/i;
const JS_OTHER_PASSWORD_RE = /current|old|new|prev/i;
const JS_CLIENT_CALL_RE = /\{\s*(?:email|username|password)/;

type Kind =
  | 'py-route' | 'py-django-url' | 'py-def' | 'js-route' | 'js-verify'
  | 'spring' | 'jaxrs' | 'servlet' | 'form-login';

interface Candidate { file: string; line: number; kind: Kind }

function isCommentLine(trimmed: string): boolean {
  return trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
}

function stringLiterals(text: string): string[] {
  const out: string[] = [];
  const re = /["'\x60]([^"'\x60]*)["'\x60]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) out.push(m[1]);
  return out;
}

/** Text inside the parentheses of an annotation that starts on line i (at most 6 lines), or ''. */
function annotationArgs(lines: string[], i: number): string {
  let depth = 0;
  let started = false;
  let out = '';
  for (let j = i; j < Math.min(lines.length, i + 6); j++) {
    for (const ch of lines[j]) {
      if (ch === '(') {
        depth++;
        started = true;
        if (depth === 1) continue;
      } else if (ch === ')') {
        depth--;
        if (started && depth === 0) return out;
      }
      if (started) out += ch;
    }
    out += ' ';
  }
  return started ? out : '';
}

function relativeTo(path: string, root: string | undefined): string {
  const p = path.replace(/\\/g, '/');
  if (!root) return p;
  let r = root.replace(/\\/g, '/');
  while (r.endsWith('/')) r = r.slice(0, -1);
  return p.startsWith(r + '/') ? p.slice(r.length + 1) : p;
}

function pyCandidates(file: string, lines: string[], out: Candidate[]): void {
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (isCommentLine(l.trim())) continue;
    const j3 = lines.slice(i, i + 3).map(x => x.trim()).join(' ');
    const route = PY_ROUTE_RE.exec(l);
    if (route && (route[1].includes('post') || j3.toUpperCase().includes('POST') || route[1] === 'api_route')) {
      const lit = stringLiterals(j3.includes('(') ? j3.slice(j3.indexOf('(') + 1) : '');
      if (lit.length > 0 && AUTH_PATH_RE.test(lit[0])) out.push({ file, line: i + 1, kind: 'py-route' });
    }
    if (PY_URL_RE.test(l) && DJANGO_AUTH_VIEW_RE.test(j3)) {
      const lit = stringLiterals(j3.slice(j3.indexOf('(') + 1));
      if (lit.length > 0 && AUTH_PATH_RE.test(lit[0])) out.push({ file, line: i + 1, kind: 'py-django-url' });
    }
    if (PY_AUTH_DEF_RE.test(l) && PY_AUTH_DEF_ARGS_RE.test(l)) out.push({ file, line: i + 1, kind: 'py-def' });
  }
}

function jsCandidates(file: string, lines: string[], out: Candidate[]): void {
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (isCommentLine(l.trim())) continue;
    const route = JS_ROUTE_RE.exec(l);
    // A client call (api.post('/login', { email, password })) passes the credentials, not a handler.
    if (route && AUTH_PATH_RE.test(route[1] ?? route[2] ?? route[3] ?? '') && !JS_CLIENT_CALL_RE.test(route[4].slice(0, 40))) {
      out.push({ file, line: i + 1, kind: 'js-route' });
    }
    const verify = JS_VERIFY_RE.exec(l);
    if (verify && !JS_VERIFY_DEF_RE.test(l) && JS_PASSWORD_ARG_RE.test(verify[2]) && !JS_OTHER_PASSWORD_RE.test(verify[2])) {
      out.push({ file, line: i + 1, kind: 'js-verify' });
    }
  }
}

function javaCandidates(file: string, lines: string[], out: Candidate[]): void {
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (isCommentLine(l.trim())) continue;
    const mapping = /^\s*@(Post|Put|Request)Mapping\b/.exec(l);
    if (mapping) {
      const args = annotationArgs(lines, i);
      const postLike = mapping[1] !== 'Request' || /\bPOST\b/.test(args);
      if (postLike && stringLiterals(args).slice(0, 3).some(s => AUTH_PATH_RE.test(s))) out.push({ file, line: i + 1, kind: 'spring' });
    }
    if (/^\s*@POST\b/.test(l)) {
      const near = lines.slice(Math.max(0, i - 2), i + 4).join(' ');
      const p = /@Path\(\s*"([^"]*)"/.exec(near);
      if (p && AUTH_PATH_RE.test(p[1])) out.push({ file, line: i + 1, kind: 'jaxrs' });
    }
    if (/protected\s+void\s+doPost\(/.test(l) && /Login|SignIn|Auth|Password|Reset/.test(file)) out.push({ file, line: i + 1, kind: 'servlet' });
    if (/\.formLogin\b/.test(l)) out.push({ file, line: i + 1, kind: 'form-login' });
  }
}

/** True when the project shows throttling, rate limiting or lockout anywhere. */
export function projectHasLoginDefence(
  sources: ReadonlyMap<string, string>,
  resources?: ReadonlyMap<string, string>,
  root?: string,
): boolean {
  const check = (path: string, text: string): boolean => {
    if (SKIP_DIR_RE.test(relativeTo(path, root))) return false;
    return DEFENCE_RE.test(text.length > MAX_EVIDENCE_CHARS ? text.slice(0, MAX_EVIDENCE_CHARS) : text);
  };
  for (const [path, text] of sources) if (SOURCE_EXT_RE.test(path) && check(path, text)) return true;
  if (resources) for (const [path, text] of resources) if (MANIFEST_RE.test(path) && check(path, text)) return true;
  return false;
}

/**
 * CWE-307 findings for a project (see the module doc). sources maps a source
 * file path to its text; resources is the project's config and manifest files
 * (AnalyzerOptions.resources). Paths are reported as given; root (when the
 * paths are absolute) is stripped only to decide which directories to skip.
 */
export function scanProjectLoginRateLimit(
  sources: ReadonlyMap<string, string>,
  resources?: ReadonlyMap<string, string>,
  root?: string,
): SastFinding[] {
  if (projectHasLoginDefence(sources, resources, root)) return [];
  const cands: Candidate[] = [];
  for (const [path, text] of sources) {
    if (!SOURCE_EXT_RE.test(path) || text.length > MAX_FILE_CHARS) continue;
    if (SKIP_DIR_RE.test(relativeTo(path, root))) continue;
    const lines = text.split('\n');
    if (PY_EXT_RE.test(path)) pyCandidates(path, lines, cands);
    else if (JS_EXT_RE.test(path)) jsCandidates(path, lines, cands);
    else javaCandidates(path, lines, cands);
  }
  if (cands.length === 0) return [];

  // One finding per line; a password check just below a route in the same file belongs to that route.
  const byLine = new Map<string, Candidate>();
  for (const c of cands) {
    const key = c.file + '\u0000' + c.line;
    if (!byLine.has(key)) byLine.set(key, c);
  }
  const routeLines = new Map<string, number[]>();
  for (const c of byLine.values()) {
    if (c.kind === 'js-verify') continue;
    const list = routeLines.get(c.file) ?? [];
    list.push(c.line);
    routeLines.set(c.file, list);
  }
  const live = [...byLine.values()].filter(c =>
    c.kind !== 'js-verify' || !(routeLines.get(c.file) ?? []).some(r => c.line - r >= 0 && c.line - r <= 40));
  live.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  const kept: Candidate[] = [];
  for (const c of live) {
    if (kept.some(k => k.file === c.file && Math.abs(k.line - c.line) <= 2)) continue;
    kept.push(c);
  }

  return kept.map(c => {
    const lines = (sources.get(c.file) ?? '').split('\n');
    return {
      id: LOGIN_RATE_LIMIT_RULE_ID + '-' + c.file + '-' + c.line,
      pass: LOGIN_RATE_LIMIT_PASS,
      category: 'security',
      rule_id: LOGIN_RATE_LIMIT_RULE_ID,
      cwe: 'CWE-307',
      severity: 'medium',
      level: 'warning',
      message:
        'This login / credential-check endpoint has no rate limiting or account lockout, and the project ' +
        'has none anywhere. An attacker can guess passwords, tokens or one-time codes without limit.',
      file: c.file,
      line: c.line,
      snippet: (lines[c.line - 1] ?? '').trim().slice(0, 200),
      fix:
        'Throttle repeated attempts per account and per client (rate limiter middleware, django-axes, ' +
        'Spring / bucket4j filter), lock the account or add a growing delay after repeated failures, ' +
        'and return the same response for unknown users and wrong passwords.',
      evidence: { kind: c.kind },
    } as SastFinding;
  });
}
