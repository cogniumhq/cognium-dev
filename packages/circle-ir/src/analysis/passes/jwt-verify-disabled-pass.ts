/**
 * Pass: jwt-verify-disabled (CWE-347, category: security)
 *
 * Pattern pass — flags places where JWT signature verification is explicitly
 * disabled or set to the `none` algorithm. This is a configuration
 * vulnerability (the bad value is a hard-coded constant), not a taint flow.
 *
 * Detection per language:
 *   Python (PyJWT):
 *     - `jwt.decode(token, ..., options={"verify_signature": False})`
 *     - `jwt.decode(token, ..., verify=False)`         — pre-2.0 PyJWT
 *     - `jwt.decode(token, ..., algorithms=["none"])`  — accepts unsigned tokens
 *     The same call as `decode(...)` after `from jwt import decode`, and under
 *     another name (`import jwt as pyjwt`, `from jwt import decode as read`).
 *   JavaScript / TypeScript (jsonwebtoken):
 *     - `jwt.verify(token, secret, { algorithms: ['none'] })`
 *     - `jwt.verify(token, null, ...)` / `jwt.verify(token, '', ...)` — empty key
 *     - `jwt.verify(token, secret, { verify: false })` (rare)
 *     Opt-in (`AnalyzerOptions.jsJwtDecodeUnverified`, off by default, issue
 *     #2174): claims read with jsonwebtoken `decode` or jose `decodeJwt` in a
 *     file that verifies no token (no `verify`, `jwtVerify` or other verify
 *     call), medium. Quiet for `decode(token, { complete: true })` (the
 *     header read to pick a key), client files (`'use client'`, React), a
 *     `decode` of another module, and tests.
 *   Java (auth0 java-jwt):
 *     - `JWT.require(Algorithm.none())`               — accepts `alg:none` tokens
 *   Java (jjwt 0.x):
 *     - `Jwts.parser().setSigningKey(...).parse(...)` — `parse` returns Jwt<?,?>
 *       without enforcing the signature; `parseClaimsJws()` is the safe form
 *   Go (golang-jwt/jwt, dgrijalva/jwt-go, form3tech-oss/jwt-go — the file
 *   must import one of them):
 *     - `jwt.ParseUnverified(...)` / `parser.ParseUnverified(...)` /
 *       `jwt.NewParser().ParseUnverified(...)` — claims read without any
 *       signature check
 *     - `jwt.Parse` / `jwt.ParseWithClaims` (or the same methods on a
 *       parser) whose key function is an inline `func` literal that returns
 *       `jwt.UnsafeAllowNoneSignatureType` (accepts `alg: none`), or that
 *       returns a key without ever reading the token's signing method
 *       (`t.Method`, `t.Header["alg"]`) when no `jwt.WithValidMethods(...)`
 *       option pins the algorithm. The second shape is reported at medium
 *       severity with its own message: golang-jwt still verifies the
 *       signature (the key is type-checked per method), only the algorithm
 *       is not pinned. It abstains when any parser option is not a literal
 *       `jwt.WithX(...)` call (`opts...`, a variable), and on a key function
 *       passed by name (its body is elsewhere).
 *
 * Aligned with: CWE-347, OWASP API Security Top 10 (API2:2023 broken auth),
 * Bandit B701 (jinja2_autoescape is unrelated — JWT has no direct Bandit rule
 * but PyJWT documents this as misuse).
 *
 * Issue: #86, Sprint 5.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo, ImportInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

// `verify_signature: False` inside an `options=` dict literal.
const PY_VERIFY_SIGNATURE_FALSE_RE =
  /["']verify_signature["']\s*:\s*False\b/;
// `verify=False` kwarg (pre-2.0 PyJWT).
const PY_VERIFY_KW_FALSE_RE = /\bverify\s*=\s*False\b/;
// `algorithms=['none', ...]` or `algorithms=("none",)` — case-insensitive.
const PY_ALG_NONE_RE = /\balgorithms\s*=\s*[\[\(][^\]\)]*["']none["']/i;

// JS `algorithms: [..., 'none', ...]` inside an options literal (any position).
const JS_ALG_NONE_RE = /\balgorithms\s*:\s*\[[^\]]*["']none["']/i;

/** Modules with a `decode(token, key, options=…)`: PyJWT, and `jose.jwt` of python-jose. */
const PY_JWT_MODULES = new Set(['jwt', 'jose.jwt']);

/** True when `call` is PyJWT's or python-jose's `decode`, however the file imports it. */
function isPythonJwtDecode(call: CallInfo, imports: readonly ImportInfo[]): boolean {
  if (call.receiver) {
    if (call.method_name !== 'decode') return false;
    return call.receiver === 'jwt' || imports.some(i =>
      i.alias === call.receiver && (PY_JWT_MODULES.has(i.from_package ?? i.imported_name) ||
        (i.from_package === 'jose' && i.imported_name === 'jwt')));
  }
  return imports.some(i =>
    i.imported_name === 'decode' && PY_JWT_MODULES.has(i.from_package ?? '') && (i.alias ?? 'decode') === call.method_name);
}

const JSONWEBTOKEN_PACKAGES = new Set(['jsonwebtoken']);

function jwtImportBindings(imports: readonly ImportInfo[]): Map<string, string> {
  const m = new Map<string, string>();
  for (const imp of imports) {
    if (!imp.from_package || !JSONWEBTOKEN_PACKAGES.has(imp.from_package)) continue;
    const local = imp.alias ?? (imp.imported_name !== 'default' && imp.imported_name !== '*' ? imp.imported_name : null);
    if (local) m.set(local, imp.from_package);
  }
  return m;
}

/** True when `call` is a jsonwebtoken `.verify` (any import shape). */
function isJsonWebTokenVerify(call: CallInfo, imports: readonly ImportInfo[]): boolean {
  if (call.method_name !== 'verify') return false;
  const receiver = (call.receiver ?? '').trim();
  if (receiver === 'jwt') return true;
  const binds = jwtImportBindings(imports);
  if (receiver) {
    const root = receiver.split('.')[0];
    if (binds.has(root)) return true;
    return false;
  }
  const imp = imports.find(
    (i) =>
      i.from_package &&
      JSONWEBTOKEN_PACKAGES.has(i.from_package) &&
      (i.alias ?? i.imported_name) === 'verify' &&
      (i.imported_name === 'verify' || i.alias === 'verify'),
  );
  return imp !== undefined;
}

/** True when `call` is a jsonwebtoken `decode` (any import shape), which returns the claims without a signature check. */
function isJsonWebTokenDecode(call: CallInfo, imports: readonly ImportInfo[]): boolean {
  const receiver = (call.receiver ?? '').trim();
  if (receiver) return call.method_name === 'decode' && jwtImportBindings(imports).has(receiver);
  return imports.some(
    (i) => i.from_package !== undefined && i.from_package !== null && JSONWEBTOKEN_PACKAGES.has(i.from_package) &&
      i.imported_name === 'decode' && (i.alias ?? 'decode') === call.method_name,
  );
}

/** True when `call` is jose's `decodeJwt` (named import, alias followed, or `jose.decodeJwt`). */
function isJoseDecodeJwt(call: CallInfo, imports: readonly ImportInfo[]): boolean {
  const receiver = (call.receiver ?? '').trim();
  if (receiver) {
    return call.method_name === 'decodeJwt' &&
      imports.some((i) => i.from_package === 'jose' && (i.alias ?? i.imported_name) === receiver);
  }
  return imports.some(
    (i) => i.from_package === 'jose' && i.imported_name === 'decodeJwt' && (i.alias ?? 'decodeJwt') === call.method_name,
  );
}

/** Calls that verify a token; one anywhere in the file keeps an unverified read quiet (it may read the header first). */
const VERIFY_CALL_RE = /^(?:verify|jwtVerify|compactVerify|flattenedVerify|generalVerify|verifyIdToken|verifyAccessToken|verifyToken|verifyJwt|verifyJWT)$/;
/** `{ complete: true }`: the header is read, as a step before verifying with the key it names. */
const COMPLETE_TRUE_RE = /\bcomplete\s*:\s*true\b/;
/** A file that runs in the browser, where a token is read for display and the server verifies it. */
const CLIENT_FILE_RE = /^[ \t]*['"]use client['"]|\bfrom\s+['"]react(?:-dom)?['"]|\brequire\s*\(\s*['"]react['"]\s*\)/m;

export interface JwtVerifyDisabledOptions {
  /** The opt-in JS/TS shape: claims read with `decode` / `decodeJwt` in a file that verifies no token (#2174). */
  jsDecodeUnverified?: boolean;
}

// C# (Microsoft.IdentityModel TokenValidationParameters) — signature-bypass
// shapes only. `RequireSignedTokens = false` accepts unsigned (alg=none)
// tokens; a `SignatureValidator` that just wraps the raw token in a
// `JwtSecurityToken` performs no cryptographic check (the canonical bypass).
// `ValidateIssuer/Audience/Lifetime = false` are deliberately NOT matched —
// they weaken claim checks but do not disable signature verification.
const CS_REQUIRE_SIGNED_FALSE_RE = /\bRequireSignedTokens\s*=\s*false\b/;
const CS_SIGNATURE_VALIDATOR_BYPASS_RE =
  /\bSignatureValidator\s*=\s*[^;]*=>\s*new\s+JwtSecurityToken\b/;

// Go JWT libraries whose package name is `jwt` and that share the
// `Parse` / `ParseWithClaims` / `ParseUnverified` API.
const GO_JWT_PACKAGE_RE = /^github\.com\/(?:golang-jwt\/jwt|dgrijalva\/jwt-go|form3tech-oss\/jwt-go)(?:\/v\d+)?$/;

/** Local names a Go file binds to a golang-jwt-compatible package (`jwt` unless aliased). */
function goJwtBindings(imports: readonly ImportInfo[]): Set<string> {
  const names = new Set<string>();
  for (const imp of imports) {
    const pkg = imp.from_package ?? '';
    if (!GO_JWT_PACKAGE_RE.test(pkg)) continue;
    names.add(imp.alias && imp.alias !== '_' && imp.alias !== '.' ? imp.alias : 'jwt');
  }
  return names;
}

/** True when an inline Go key function's body reads the token's algorithm. */
function goKeyFuncChecksMethod(body: string): boolean {
  return /\.\s*Method\b/.test(body) || /\bHeader\s*\[\s*"alg"\s*\]/.test(body) || /\bAlg\s*\(\s*\)/.test(body);
}

/**
 * True when an inline Go key function has a `return <key>, ...` whose first
 * value is not `nil` (string scan, no backtracking).
 */
function goKeyFuncReturnsKey(body: string): boolean {
  let from = 0;
  for (;;) {
    const at = body.indexOf('return', from);
    if (at < 0) return false;
    from = at + 6;
    const before = at > 0 ? body[at - 1] : ' ';
    const after = body[from] ?? '';
    if (/\w/.test(before) || !/\s/.test(after)) continue;
    let end = from;
    while (end < body.length && body[end] !== '\n' && body[end] !== ';' && body[end] !== '}') end++;
    const stmt = body.slice(from, end);
    const comma = stmt.indexOf(',');
    if (comma < 0) continue;
    const first = stmt.slice(0, comma).trim();
    if (first && first !== 'nil') return true;
  }
}

/** Longest inline key function the Go check reads; longer ones are skipped. */
const MAX_GO_KEYFUNC_LENGTH = 4000;

/**
 * Top-level comma-separated items of `s` (no strings with commas expected in
 * option lists; a quoted comma only makes the item look non-literal, so the
 * caller abstains).
 */
function splitArgs(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) {
      out.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = s.slice(start).trim();
  if (last) out.push(last);
  return out;
}

/**
 * True when every parser option is a literal `<jwt>.WithX(...)` call. A
 * variadic `opts...`, a variable, or any other expression may carry
 * `WithValidMethods`, so the check abstains on it.
 */
function goOptionsAreLiteral(opts: readonly string[], binds: ReadonlySet<string>): boolean {
  for (const o of opts) {
    if (o.endsWith('...')) return false;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\.With[A-Za-z0-9_]*\(/.exec(o);
    if (!m || !binds.has(m[1])) return false;
  }
  return true;
}

interface Detection {
  pattern: string;
  api: string;
  /**
   * `pinning`: the signature is still verified but the algorithm is not
   * pinned (medium). Default: verification disabled (critical).
   */
  kind?: 'pinning' | 'unverified-read';
}

export interface JwtVerifyDisabledResult {
  findings: Array<{
    line: number;
    language: string;
    pattern: string;
    api: string;
  }>;
}

export class JwtVerifyDisabledPass
  implements AnalysisPass<JwtVerifyDisabledResult>
{
  readonly name = 'jwt-verify-disabled';
  readonly category = 'security' as const;

  constructor(private readonly options: JwtVerifyDisabledOptions = {}) {}

  run(ctx: PassContext): JwtVerifyDisabledResult {
    const { graph, language } = ctx;
    const file = graph.ir.meta.file;
    const findings: JwtVerifyDisabledResult['findings'] = [];

    const emit = (line: number, det: Detection) => {
      findings.push({ line, language, pattern: det.pattern, api: det.api });
      const pinning = det.kind === 'pinning';
      const unverified = det.kind === 'unverified-read';
      ctx.addFinding({
        id: `${this.name}-${file}-${line}-${det.pattern}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-347',
        severity: pinning || unverified ? 'medium' : 'critical',
        level: pinning || unverified ? 'warning' : 'error',
        message: unverified
          ? `JWT claims read with \`${det.api}\` and never verified in this file: ` +
            '`decode` returns the payload as it came, without a signature check. ' +
            'If these claims decide who the caller is or what they may do, anyone ' +
            'can forge them.'
          : pinning
          ? `JWT signing algorithm not pinned in \`${det.api}\`: the key ` +
            'function does not check token.Method and no WithValidMethods ' +
            'option is passed. The signature is still verified, but the ' +
            'token chooses which algorithm the key is used with.'
          : `JWT signature verification disabled via \`${det.pattern}\` in ` +
            `\`${det.api}\`. Any attacker can forge a token with arbitrary ` +
            'claims (user id, roles, expiry) since the signature is not ' +
            'checked.',
        file,
        line,
        fix: unverified
          ? 'Verify the token before trusting its claims: `jwt.verify(token, key, { algorithms: ["RS256"] })` ' +
            '(jsonwebtoken) or `await jwtVerify(token, key)` (jose). Use `decode` only on a token already verified.'
          : this.fixFor(language),
        evidence: { ...det, language },
      });
    };

    const imports = graph.ir.imports ?? [];
    for (const call of graph.ir.calls) {
      for (const det of this.detect(call, language, imports)) emit(call.location.line, det);
    }

    if (this.options.jsDecodeUnverified === true && (language === 'javascript' || language === 'typescript') &&
        !isTestPath(file) && !CLIENT_FILE_RE.test(ctx.code) &&
        !graph.ir.calls.some((c) => VERIFY_CALL_RE.test(c.method_name))) {
      const seen = new Set<number>();
      for (const call of graph.ir.calls) {
        const jwtDecode = isJsonWebTokenDecode(call, imports);
        if (!jwtDecode && !isJoseDecodeJwt(call, imports)) continue;
        if (call.arguments.some((a) => COMPLETE_TRUE_RE.test(a.expression ?? ''))) continue;
        if (seen.has(call.location.line)) continue;
        seen.add(call.location.line);
        emit(call.location.line, {
          pattern: 'claims read without verification',
          api: jwtDecode ? 'jwt.decode' : 'decodeJwt',
          kind: 'unverified-read',
        });
      }
    }

    // C# TokenValidationParameters signature-bypass is an object-initializer
    // assignment, not a call — scan the source text.
    if (language === 'csharp') {
      const lines = ctx.code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (CS_REQUIRE_SIGNED_FALSE_RE.test(lines[i])) {
          emit(i + 1, { pattern: 'RequireSignedTokens = false', api: 'TokenValidationParameters' });
        } else if (CS_SIGNATURE_VALIDATOR_BYPASS_RE.test(lines[i])) {
          emit(i + 1, { pattern: 'SignatureValidator returns an unvalidated token', api: 'TokenValidationParameters' });
        }
      }
    }

    return { findings };
  }

  private detect(call: CallInfo, language: string, imports: readonly ImportInfo[]): Detection[] {
    const method = call.method_name;
    const receiver = call.receiver ?? '';
    const out: Detection[] = [];

    if (language === 'python') {
      // PyJWT: jwt.decode(token, key, options={...}, algorithms=[...], verify=...)
      if (isPythonJwtDecode(call, imports)) {
        for (const arg of call.arguments) {
          const expr = (arg.expression ?? '').trim();
          if (!expr) continue;
          if (PY_VERIFY_SIGNATURE_FALSE_RE.test(expr)) {
            out.push({ pattern: 'verify_signature: False', api: 'jwt.decode' });
          }
          if (PY_VERIFY_KW_FALSE_RE.test(expr)) {
            out.push({ pattern: 'verify=False', api: 'jwt.decode' });
          }
          if (PY_ALG_NONE_RE.test(expr)) {
            out.push({ pattern: "algorithms=['none']", api: 'jwt.decode' });
          }
        }
      }
      return out;
    }

    if (language === 'javascript' || language === 'typescript') {
      // jsonwebtoken: jwt.verify(token, secret, options)
      if (isJsonWebTokenVerify(call, imports)) {
        // Inspect option literal for algorithms:['none'] or verify:false.
        for (const arg of call.arguments) {
          const expr = (arg.expression ?? '').trim();
          if (!expr) continue;
          if (JS_ALG_NONE_RE.test(expr)) {
            out.push({ pattern: "algorithms: ['none']", api: 'jwt.verify' });
          }
          if (/\bverify\s*:\s*false\b/i.test(expr)) {
            out.push({ pattern: 'verify: false', api: 'jwt.verify' });
          }
        }
        // Empty / null key as 2nd arg.
        const keyArg = call.arguments.find((a) => a.position === 1);
        const keyExpr = (keyArg?.expression ?? keyArg?.literal ?? '').trim();
        if (keyExpr === 'null' || keyExpr === 'undefined' ||
            keyExpr === '""' || keyExpr === "''" || keyExpr === '``') {
          out.push({ pattern: `empty key (${keyExpr || 'missing'})`, api: 'jwt.verify' });
        }
      }
      return out;
    }

    if (language === 'java') {
      // auth0 java-jwt: JWT.require(Algorithm.none())
      // The argument expression text contains `Algorithm.none()`.
      if (method === 'require' &&
          (receiver === 'JWT' || receiver.endsWith('.JWT'))) {
        const arg = call.arguments.find((a) => a.position === 0);
        const expr = (arg?.expression ?? '').trim();
        if (/\bAlgorithm\s*\.\s*none\s*\(/.test(expr)) {
          out.push({ pattern: 'Algorithm.none()', api: 'JWT.require' });
        }
      }
      // jjwt 0.x: Jwts.parser()...parse(token) — unsafe (no signature check)
      // vs parseClaimsJws / parseSignedClaims which do verify.
      //
      // cognium-dev #121: the original check `receiver.includes('parser')`
      // was too loose — it matched any receiver containing the substring
      // `parser`, including local variables literally named `parser`
      // (parser-combinator code), classes whose name ends in `Parser`
      // (ANTLR, FastDateParser, etc.), and any field/getter with the
      // substring `parser`. Across a 12-repo sample of popular Java OSS
      // this produced 20 critical-severity FPs with zero true positives.
      //
      // Anchor the match to the explicit JJWT chain `Jwts.parser(` so the
      // rule only fires on receivers that syntactically reference the
      // JJWT entry point. Handles:
      //   - Jwts.parser().parse(t)
      //   - Jwts.parser().setSigningKey(k).parse(t)
      //   - io.jsonwebtoken.Jwts.parser().parse(t)  (fully-qualified)
      //   - whitespace variants `Jwts . parser ( )`
      // and rejects bare `parser.parse(...)`, `FooParser.parse(...)`, etc.
      if (method === 'parse' && /\bJwts\s*\.\s*parser\s*\(/.test(receiver)) {
        out.push({ pattern: 'parse() instead of parseClaimsJws()', api: 'Jwts.parser().parse' });
      }
      return out;
    }

    if (language === 'go') {
      const binds = goJwtBindings(imports);
      if (binds.size === 0) return out;
      const root = receiver.trim().split(/[.(]/)[0];
      // ParseUnverified on the package or on any parser value: the file imports
      // a golang-jwt-compatible package and no other Go library uses this name.
      if (method === 'ParseUnverified') {
        out.push({ pattern: 'ParseUnverified()', api: `${receiver || 'jwt'}.ParseUnverified` });
        return out;
      }
      if (method !== 'Parse' && method !== 'ParseWithClaims') return out;
      // Package call (`jwt.Parse`) or a parser built from the package
      // (`jwt.NewParser(...).Parse`). A bare `parser.Parse` is left alone:
      // `Parse` is too common a method name to anchor on the import alone.
      if (!binds.has(root)) return out;
      const keyPos = method === 'Parse' ? 1 : 2;
      const keyArg = call.arguments.find((a) => a.position === keyPos);
      const keyExpr = (keyArg?.expression ?? '').trim();
      if (!/^func\s*\(/.test(keyExpr) || keyExpr.length > MAX_GO_KEYFUNC_LENGTH) return out;
      const api = `${receiver}.${method}`;
      if (/\bUnsafeAllowNoneSignatureType\b/.test(keyExpr)) {
        out.push({ pattern: 'key function returns UnsafeAllowNoneSignatureType', api });
        return out;
      }
      if (goKeyFuncChecksMethod(keyExpr)) return out;
      // Options after the key function and on `jwt.NewParser(...)`: abstain
      // unless every one is a literal `jwt.WithX(...)` call, then report only
      // when none of them is `WithValidMethods`.
      const opts = call.arguments
        .filter((a) => a.position > keyPos)
        .map((a) => (a.expression ?? '').trim());
      const np = receiver.indexOf('NewParser(');
      if (np >= 0) {
        const open = np + 'NewParser'.length;
        const close = receiver.lastIndexOf(')');
        if (close <= open) return out;
        opts.push(...splitArgs(receiver.slice(open + 1, close)));
      }
      if (!goOptionsAreLiteral(opts, binds)) return out;
      if (opts.some((o) => /\.WithValidMethods\(/.test(o))) return out;
      // Only a key function that can hand back a key counts (not one that
      // always returns `nil, err`).
      if (!goKeyFuncReturnsKey(keyExpr)) return out;
      out.push({ pattern: 'key function does not check the signing method', api, kind: 'pinning' });
      return out;
    }

    return out;
  }

  private fixFor(language: string): string {
    if (language === 'python') {
      return (
        'Always pass `options={"verify_signature": True}` (the default in ' +
        'PyJWT 2.0+) and a concrete `algorithms=["HS256"|"RS256"]` list. ' +
        'Never accept `none`.'
      );
    }
    if (language === 'javascript' || language === 'typescript') {
      return (
        'Call `jwt.verify(token, secret, { algorithms: ["HS256" | "RS256"] })` ' +
        'with a non-empty key. Never use `algorithms: ["none"]` or pass ' +
        'null/empty as the secret.'
      );
    }
    if (language === 'java') {
      return (
        'For auth0/java-jwt: use `JWT.require(Algorithm.HMAC256(secret))` or ' +
        'an RSA algorithm. For jjwt: call `parseClaimsJws(token)` (signature ' +
        'enforced) rather than `parse(token)` (signature ignored).'
      );
    }
    if (language === 'go') {
      return (
        'Parse with `jwt.Parse` / `ParseWithClaims` (never `ParseUnverified` ' +
        'for a token you then trust), and pin the algorithm: pass ' +
        '`jwt.WithValidMethods([]string{"HS256"})` or check `t.Method` in the ' +
        'key function before returning the key. Never return ' +
        '`jwt.UnsafeAllowNoneSignatureType`.'
      );
    }
    if (language === 'csharp') {
      return (
        'Leave `RequireSignedTokens = true` and do not install a custom ' +
        '`SignatureValidator` that returns the token unverified. Configure ' +
        '`IssuerSigningKey`/`IssuerSigningKeys` and let the handler validate ' +
        'the signature.'
      );
    }
    return (
      'Enforce JWT signature verification with a concrete algorithm ' +
      '(HS256/RS256/ES256). Never accept `alg: none`.'
    );
  }
}
