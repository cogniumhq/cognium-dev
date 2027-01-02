/**
 * Pass: insecure-cookie (CWE-614, category: security)
 *
 * Pattern pass — flags cookie set operations that are missing the `Secure`
 * or `HttpOnly` flags. This is a configuration/absence vulnerability (the
 * cookie value itself does not need to be tainted), so it is detected by
 * inspecting call-site option literals rather than via taint flow.
 *
 * Detection per language:
 *   JavaScript / TypeScript:
 *     - Express `res.cookie(name, value, options)` — flag if options object
 *       (arg 2) is absent OR does not literally contain `secure: true` and
 *       `httpOnly: true`.
 *   Python:
 *     - Flask / Django / Starlette `response.set_cookie(name, value, **kw)`
 *       — flag if `secure=True` and `httponly=True` keyword args are not
 *       present in the call expression text.
 *   Java:
 *     - `new javax.servlet.http.Cookie("name", "value")` — flag the
 *       construction site unless that cookie variable (or the constructor
 *       statement, when it is not assigned) calls `.setSecure(true)` and
 *       `.setHttpOnly(true)`. A sibling cookie's setters do not count
 *       (cognium-dev#595).
 *   C#:
 *     - `new CookieOptions { Secure = false }` / `HttpOnly = false` written out.
 *     - Opt-in (`csharpCookieDefaults`, #2123): `Response.Cookies.Append(name,
 *       value)` with no options, or an inline options object that leaves a
 *       flag unset, in an ASP.NET Core file that sets no cookie policy.
 *
 * Session set-ups that switch a flag off by name (`session-cookie-switches.ts`)
 * are reported as `insecure-cookie-config` (CWE-614) and
 * `cookie-httponly-disabled` (CWE-1004), the ids the same switch has in a
 * settings file.
 *
 * Excluded (intentionally not flagged):
 *   - `res.clearCookie(...)` — clears, not sets.
 *   - Cookie session middleware initialisation (`app.use(cookieSession(...))`).
 *
 * Out of scope (call site does not have enough information):
 *   - Spread-based options: `res.cookie('a', v, { ...secureDefaults, ... })`.
 *     We flag the call (RHS is opaque) unless `secure: true` and
 *     `httpOnly: true` appear literally. Users can suppress via config.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { jsSessionCookieSwitches, pythonSessionCookieSwitches } from '../session-cookie-switches.js';
import { isTestFile } from './scan-secrets-pass.js';
import { maskComments } from './_source-text.js';

// ---------- JS / TS ----------
const COOKIE_RESPONSE_RECEIVERS = new Set([
  'res', 'response', 'reply',
]);
const SECURE_TRUE_RE   = /\bsecure\s*:\s*true\b/;
const HTTPONLY_TRUE_RE = /\bhttpOnly\s*:\s*true\b/i;

// ---------- Python ----------
const PY_SET_COOKIE_RECEIVERS = new Set([
  'response', 'resp', 'res',
]);
const PY_SECURE_TRUE_RE   = /\bsecure\s*=\s*True\b/;
const PY_HTTPONLY_TRUE_RE = /\bhttponly\s*=\s*True\b/i;

// ---------- Java ----------
// Per cookie variable, not file-wide (#595). A file that sets Secure on one
// cookie must still flag a sibling that calls setSecure(false) or never
// calls it.

// ---------- Go ----------
// `http.SetCookie(w, &http.Cookie{..., Secure: true, HttpOnly: true})` —
// the struct literal text is in the second argument's expression. Sprint 56 #182 Slice B.
const GO_SECURE_TRUE_RE   = /\bSecure\s*:\s*true\b/;
const GO_HTTPONLY_TRUE_RE = /\bHttpOnly\s*:\s*true\b/;

// ---------- Rust ----------
// `format!("Set-Cookie: sid={}; Path=/; Secure; HttpOnly", ...)` /
// `write!(buf, "Set-Cookie: ...", ...)` / `writeln!(...)`. The Rust macro
// extractor surfaces method_name='format!'/'write!'/'writeln!' but does not
// populate `arguments`, so we text-scan the file source for the macro
// invocation containing a `Set-Cookie:` header literal and verify that the
// same invocation also contains `Secure` and `HttpOnly` tokens. Sprint 56 #182 Slice C.
// Multi-line matches are supported via the `s` flag (dotall).
const RUST_SET_COOKIE_MACRO_RE =
  /(format!|write!|writeln!)\s*\(([^()]*Set-Cookie[^()]*)\)/gis;

// ---------- C# ----------
// `new CookieOptions { Secure = false, HttpOnly = false }` — flag only an
// EXPLICIT `= false` (absence defaults are often set by framework policy, so
// treating a missing flag as insecure would be an FP trap). Body is brace-free
// (`[^{}]*`) — cookie-option initializers do not nest braces.
const CS_COOKIE_OPTIONS_RE = /\bnew\s+CookieOptions\s*\{([^{}]*)\}/gs;
const CS_SECURE_FALSE_RE = /\bSecure\s*=\s*false\b/;
const CS_HTTPONLY_FALSE_RE = /\bHttpOnly\s*=\s*false\b/;

// Opt-in (`csharpCookieDefaults`, issue #2123): `Response.Cookies.Append(name,
// value)` with no options, or with an inline `new CookieOptions { … }` that
// leaves a flag unset. ASP.NET Core's `CookieOptions.Secure` and `.HttpOnly`
// are false unless set. Off by default, for the reason above: a cookie policy
// set in another file (`Program.cs`) is not seen from here.
const CS_SECURE_SET_RE = /\bSecure\s*=/;
const CS_HTTPONLY_SET_RE = /\bHttpOnly\s*=/;
/** A cookie policy in the file: the middleware then sets the flags on every `Append`. */
const CS_COOKIE_POLICY_RE = /\b(?:CookiePolicyOptions|UseCookiePolicy|CookieSecurePolicy|HttpOnlyPolicy)\b/;

/** `Response.Cookies`, `HttpContext.Response.Cookies`, `ctx.HttpContext.Response.Cookies`: dotted names ending in those two. */
function isResponseCookies(receiver: string): boolean {
  const parts = receiver.split('.');
  if (parts.length < 2 || parts[parts.length - 2] !== 'Response' || parts[parts.length - 1] !== 'Cookies') return false;
  return parts.every((p) => p.length > 0 && /^[A-Za-z_]\w*$/.test(p));
}

/**
 * The initializer of an inline options object (`new CookieOptions { … }`,
 * `new CookieOptions() { … }`, `new() { … }`; '' when it has none), or null
 * for anything else (a variable, a call, nested braces).
 */
function inlineOptionsBody(arg: string): string | null {
  if (!arg.startsWith('new')) return null;
  let rest = arg.slice(3).trimStart();
  if (rest.startsWith('CookieOptions')) rest = rest.slice('CookieOptions'.length).trimStart();
  else if (!rest.startsWith('(') && !rest.startsWith('{')) return null;
  if (rest.startsWith('(')) {
    const close = rest.indexOf(')');
    if (close < 0 || rest.slice(1, close).trim() !== '') return null;
    rest = rest.slice(close + 1).trimStart();
  }
  if (rest === '') return '';
  if (!rest.startsWith('{') || !rest.endsWith('}')) return null;
  const body = rest.slice(1, -1);
  return body.includes('{') || body.includes('}') ? null : body;
}

/** A `using Microsoft.AspNetCore…;` (or `global using`) line; the text has its comments masked. */
function usesAspNetCore(text: string): boolean {
  for (const raw of text.split('\n')) {
    let line = raw.trim();
    if (line.startsWith('global ')) line = line.slice('global '.length).trimStart();
    if (!line.startsWith('using ')) continue;
    const name = line.slice('using '.length).trim();
    if (name === 'Microsoft.AspNetCore;' || name.startsWith('Microsoft.AspNetCore.')) return true;
  }
  return false;
}

export interface InsecureCookieResult {
  insecureCookies: Array<{
    line: number;
    receiver: string;
    missingSecure: boolean;
    missingHttpOnly: boolean;
    optionsPresent: boolean;
  }>;
}

export class InsecureCookiePass implements AnalysisPass<InsecureCookieResult> {
  readonly name = 'insecure-cookie';
  readonly category = 'security' as const;

  /** `csharpCookieDefaults`: also read C# `Cookies.Append` calls that leave a flag unset (opt-in, #2123). */
  constructor(private readonly opts: { csharpCookieDefaults?: boolean } = {}) {}

  run(ctx: PassContext): InsecureCookieResult {
    const { graph, language, code } = ctx;
    const file = graph.ir.meta.file;
    const insecureCookies: InsecureCookieResult['insecureCookies'] = [];

    if (language === 'javascript' || language === 'typescript') {
      for (const call of graph.ir.calls) {
        const det = this.detectJs(call);
        if (!det) continue;
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'js');
      }
    } else if (language === 'python') {
      for (const call of graph.ir.calls) {
        const det = this.detectPython(call);
        if (!det) continue;
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'python');
      }
    } else if (language === 'java') {
      // Per-cookie text heuristic (#595): `new Cookie(...)` is secure only
      // when THAT variable calls setSecure(true) / setHttpOnly(true). A
      // sibling cookie in the same file does not clear it. Setters that
      // live in another file are still missed.
      for (const call of graph.ir.calls) {
        const det = this.detectJavaCookieCtor(call, code);
        if (!det) continue;
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'java');
      }
    } else if (language === 'go') {
      for (const call of graph.ir.calls) {
        const det = this.detectGo(call);
        if (!det) continue;
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'go');
      }
    } else if (language === 'rust') {
      const dets = this.detectRustSetCookieFormat(code);
      for (const det of dets) {
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'rust');
      }
    } else if (language === 'csharp') {
      for (const det of this.detectCSharpCookieOptions(code)) {
        insecureCookies.push(det);
        this.emit(ctx, file, det, 'csharp');
      }
      if (this.opts.csharpCookieDefaults === true && !isTestFile(file)) {
        for (const det of this.detectCSharpAppendDefaults(graph.ir.calls, code)) {
          insecureCookies.push(det);
          this.emit(ctx, file, det, 'csharp');
        }
      }
    }

    if (!isTestFile(file)) {
      const switches = language === 'javascript' || language === 'typescript' ? jsSessionCookieSwitches(code)
        : language === 'python' ? pythonSessionCookieSwitches(code) : [];
      for (const { line, flag } of switches) this.emitSwitch(ctx, file, line, flag);
    }

    return { insecureCookies };
  }

  /** The cookie of a session with a protection switched off by name. */
  private emitSwitch(ctx: PassContext, file: string, line: number, flag: 'secure' | 'httpOnly'): void {
    const secure = flag === 'secure';
    const rule = secure ? 'insecure-cookie-config' : 'cookie-httponly-disabled';
    ctx.addFinding({
      id: `${rule}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: rule,
      cwe: secure ? 'CWE-614' : 'CWE-1004',
      severity: 'medium',
      level: 'warning',
      message: secure
        ? 'The session cookie is set up without the Secure flag: the browser also sends it over plain HTTP.'
        : 'The session cookie is set up without the HttpOnly flag: a script in the page can read it.',
      file,
      line,
      fix: secure ? 'Set the flag to true for every address that is served over HTTPS.' : 'Remove the setting: the flag is on by default.',
    });
  }

  // ---------------- C# ----------------
  private detectCSharpCookieOptions(code: string): InsecureCookieResult['insecureCookies'] {
    const out: InsecureCookieResult['insecureCookies'] = [];
    const re = new RegExp(CS_COOKIE_OPTIONS_RE.source, CS_COOKIE_OPTIONS_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) {
      const body = m[1] ?? '';
      const missingSecure = CS_SECURE_FALSE_RE.test(body);
      const missingHttpOnly = CS_HTTPONLY_FALSE_RE.test(body);
      if (!missingSecure && !missingHttpOnly) continue;
      const line = code.slice(0, m.index).split('\n').length;
      out.push({ line, receiver: 'CookieOptions', missingSecure, missingHttpOnly, optionsPresent: true });
    }
    return out;
  }

  /**
   * Opt-in (#2123): `<…>Response.Cookies.Append(name, value[, options])` in a
   * file that uses ASP.NET Core and sets no cookie policy. A flag counts as
   * missing only when it is not set at all: an explicit `= false` is read by
   * `detectCSharpCookieOptions`, so the two never report the same flag.
   * Options passed as anything but an inline `new …` are not read.
   */
  private detectCSharpAppendDefaults(calls: readonly CallInfo[], code: string): InsecureCookieResult['insecureCookies'] {
    const out: InsecureCookieResult['insecureCookies'] = [];
    const text = maskComments(code);
    if (!usesAspNetCore(text) || CS_COOKIE_POLICY_RE.test(text)) return out;
    for (const call of calls) {
      if (call.method_name !== 'Append' || !isResponseCookies(call.receiver ?? '')) continue;
      const args = call.arguments.map((a) => a.expression.trim());
      if (args.length < 2 || args.length > 3) continue;
      let body = '';
      if (args.length === 3) {
        const inline = inlineOptionsBody(args[2]);
        if (inline === null) continue;
        body = inline;
      }
      const missingSecure = !CS_SECURE_SET_RE.test(body);
      const missingHttpOnly = !CS_HTTPONLY_SET_RE.test(body);
      if (!missingSecure && !missingHttpOnly) continue;
      out.push({ line: call.location.line, receiver: call.receiver ?? 'Response.Cookies', missingSecure, missingHttpOnly, optionsPresent: args.length === 3 });
    }
    return out;
  }

  // ---------------- JS / TS ----------------
  private detectJs(call: CallInfo): InsecureCookieResult['insecureCookies'][number] | null {
    if (call.method_name !== 'cookie') return null;
    const receiver = call.receiver ?? '';
    if (!COOKIE_RESPONSE_RECEIVERS.has(receiver)) return null;

    // Must look like a setter call: at least (name, value) args.
    // `res.cookie('name')` (Express getter form) takes one arg — skip.
    if (call.arguments.length < 2) return null;

    const opts = call.arguments.find((a) => a.position === 2);
    const optsExpr = (opts?.expression ?? '').trim();
    const optionsPresent = optsExpr.length > 0;

    const missingSecure   = !SECURE_TRUE_RE.test(optsExpr);
    const missingHttpOnly = !HTTPONLY_TRUE_RE.test(optsExpr);
    if (!missingSecure && !missingHttpOnly) return null;

    return {
      line: call.location.line,
      receiver,
      missingSecure,
      missingHttpOnly,
      optionsPresent,
    };
  }

  // ---------------- Python ----------------
  private detectPython(call: CallInfo): InsecureCookieResult['insecureCookies'][number] | null {
    if (call.method_name !== 'set_cookie') return null;
    const receiver = call.receiver ?? '';
    if (!PY_SET_COOKIE_RECEIVERS.has(receiver)) return null;

    // Concatenate all argument expression text — keyword args may appear in
    // any position past the leading positional args.
    const argsBlob = call.arguments.map((a) => a.expression ?? '').join(', ');

    const missingSecure   = !PY_SECURE_TRUE_RE.test(argsBlob);
    const missingHttpOnly = !PY_HTTPONLY_TRUE_RE.test(argsBlob);
    if (!missingSecure && !missingHttpOnly) return null;

    return {
      line: call.location.line,
      receiver,
      missingSecure,
      missingHttpOnly,
      optionsPresent: call.arguments.length >= 2,
    };
  }

  // ---------------- Java ----------------
  /**
   * True when this cookie construction is followed by `var.setX(true)`.
   * The variable is the name assigned on the constructor line. An
   * unassigned `new Cookie(...)` only looks at that statement, so another
   * cookie's setter cannot cover it.
   */
  /** Cookie variable assigned to this `new Cookie(...)` call site (per-cookie, #595). */
  private javaCookieVarName(code: string, call: CallInfo): string | undefined {
    const lines = code.split('\n');
    const idx = (call.location.line ?? 1) - 1;
    const line = lines[idx] ?? '';
    const sameLine =
      /\b([A-Za-z_]\w*)\s*=\s*new\s+(?:[\w.]+\.)?Cookie\b/.exec(line);
    if (sameLine?.[1]) return sameLine[1];
    // `Type name =` on one line, `new ...Cookie(...)` on the next (OWASP Benchmark FQ shape).
    if (/\bnew\s+(?:[\w.]+\.)?Cookie\s*\(/.test(line)) {
      for (let i = idx - 1; i >= Math.max(0, idx - 4); i--) {
        const prev = (lines[i] ?? '').trimEnd();
        const splitAssign = /\b([A-Za-z_]\w*)\s*=\s*$/.exec(prev);
        if (splitAssign?.[1]) return splitAssign[1];
        const prevSame =
          /\b([A-Za-z_]\w*)\s*=\s*new\s+(?:[\w.]+\.)?Cookie\b/.exec(prev);
        if (prevSame?.[1]) return prevSame[1];
      }
    }
    return undefined;
  }

  private javaCookieSetterTrue(code: string, call: CallInfo, setter: 'setSecure' | 'setHttpOnly'): boolean {
    const lines = code.split('\n');
    const line = lines[(call.location.line ?? 1) - 1] ?? '';
    const varName = this.javaCookieVarName(code, call);
    const re = varName
      ? new RegExp(`\\b${varName}\\.${setter}\\s*\\(\\s*true\\s*\\)`)
      : new RegExp(`\\.${setter}\\s*\\(\\s*true\\s*\\)`);
    return re.test(varName ? code : line);
  }

  /**
   * A cookie a test puts into the request it sends: `mockRequest.setCookies(new
   * Cookie(…))`, a method no response has, or `get("/me").cookie(new Cookie(…))`
   * in a file that uses the servlet mocks. The browser stores nothing of it.
   */
  private isJavaRequestCookie(code: string, call: CallInfo): boolean {
    const lines = code.split('\n');
    const at = call.location.line - 1;
    const upTo = `${lines[at - 1] ?? ''}\n${lines[at] ?? ''}`;
    if (/\.setCookies\(\s*new\s+(?:[\w.]+\.)?Cookie\b/.test(upTo)) return true;
    return /\.cookie\(\s*new\s+(?:[\w.]+\.)?Cookie\b/.test(upTo)
      && /\bimport\s+(?:static\s+)?(?:org\.springframework\.(?:mock|test)\.|io\.restassured\.)/.test(code);
  }

  private detectJavaCookieCtor(
    call: CallInfo,
    code: string,
  ): InsecureCookieResult['insecureCookies'][number] | null {
    // Java constructor: method_name === 'Cookie' for unqualified `new Cookie(...)`,
    // or a fully-qualified form like `javax.servlet.http.Cookie` /
    // `jakarta.servlet.http.Cookie` when the user writes
    // `new javax.servlet.http.Cookie(...)` without the import. OWASP Java
    // benchmark cases use the FQ shape exclusively (cognium-dev #118).
    const method = call.method_name ?? '';
    const isCookieCtor =
      method === 'Cookie' ||
      method.endsWith('.Cookie');
    if (!isCookieCtor) return null;
    const looksLikeCtor =
      call.is_constructor ||
      (!call.receiver && (call.receiver_type === 'Cookie' || (call.receiver_type ?? '').endsWith('.Cookie'))) ||
      (call.resolution?.target ?? '').endsWith('.<init>');
    if (!looksLikeCtor) return null;
    // Need at least (name, value).
    if (call.arguments.length < 2) return null;
    if (this.isJavaRequestCookie(code, call)) return null;

    const missingSecure   = !this.javaCookieSetterTrue(code, call, 'setSecure');
    const missingHttpOnly = !this.javaCookieSetterTrue(code, call, 'setHttpOnly');
    if (!missingSecure && !missingHttpOnly) return null;

    return {
      line: call.location.line,
      receiver: 'new Cookie',
      missingSecure,
      missingHttpOnly,
      optionsPresent: false,
    };
  }

  // ---------------- Go ----------------
  private detectGo(call: CallInfo): InsecureCookieResult['insecureCookies'][number] | null {
    // `http.SetCookie(w, &http.Cookie{...})` — Go extractor surfaces
    // method_name='SetCookie', receiver='http'. The struct-literal text
    // for the cookie is in the second argument's expression.
    if (call.method_name !== 'SetCookie') return null;
    if ((call.receiver ?? '') !== 'http') return null;
    if (call.arguments.length < 2) return null;

    const cookieArg = call.arguments.find((a) => a.position === 1);
    const cookieExpr = (cookieArg?.expression ?? '').trim();
    // Variable-form `http.SetCookie(w, cookie)` (where `cookie` is a previously
    // built variable) cannot be inspected at the call site. Skip unless the
    // expression looks like a struct literal (contains `{` and `}`). Mirrors
    // the existing JS spread-options known limitation.
    if (!cookieExpr.includes('{') || !cookieExpr.includes('}')) return null;

    const missingSecure   = !GO_SECURE_TRUE_RE.test(cookieExpr);
    const missingHttpOnly = !GO_HTTPONLY_TRUE_RE.test(cookieExpr);
    if (!missingSecure && !missingHttpOnly) return null;

    return {
      line: call.location.line,
      receiver: 'http.SetCookie',
      missingSecure,
      missingHttpOnly,
      optionsPresent: true,
    };
  }

  // ---------------- Rust ----------------
  private detectRustSetCookieFormat(code: string): InsecureCookieResult['insecureCookies'] {
    // Text-based: find `format!(...)` / `write!(...)` / `writeln!(...)` whose
    // body contains a `Set-Cookie:` header literal, then check the same body
    // for `Secure` and `HttpOnly` tokens.
    const out: InsecureCookieResult['insecureCookies'] = [];
    const re = new RegExp(RUST_SET_COOKIE_MACRO_RE.source, RUST_SET_COOKIE_MACRO_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) {
      const macro = m[1] ?? '';
      const body  = m[2] ?? '';
      const missingSecure   = !/\bSecure\b/.test(body);
      const missingHttpOnly = !/\bHttpOnly\b/.test(body);
      if (!missingSecure && !missingHttpOnly) continue;
      // 1-based line number of the macro invocation start.
      const line = code.slice(0, m.index).split('\n').length;
      out.push({
        line,
        receiver: macro,
        missingSecure,
        missingHttpOnly,
        optionsPresent: true,
      });
    }
    return out;
  }

  private emit(
    ctx: PassContext,
    file: string,
    det: InsecureCookieResult['insecureCookies'][number],
    flavor: 'js' | 'python' | 'java' | 'go' | 'rust' | 'csharp',
  ): void {
    const fix =
      flavor === 'js'
        ? 'Pass `{ secure: true, httpOnly: true, sameSite: "lax" }` as the third argument to `res.cookie()`.'
        : flavor === 'python'
          ? 'Pass `secure=True, httponly=True, samesite="Lax"` to `response.set_cookie(...)`.'
          : flavor === 'java'
            ? 'After constructing the cookie, call `cookie.setSecure(true)` and `cookie.setHttpOnly(true)` before adding it to the response.'
            : flavor === 'go'
              ? 'Set `Secure: true` and `HttpOnly: true` on the `http.Cookie` struct literal passed to `http.SetCookie`.'
              : flavor === 'csharp'
                ? 'Set `Secure = true` and `HttpOnly = true` on the `CookieOptions` (or enforce them globally via `CookiePolicyOptions`).'
                : 'Append `; Secure; HttpOnly` to the `Set-Cookie` header string.';

    const secureFlagLabel =
      flavor === 'js' ? '`secure: true`'
      : flavor === 'python' ? '`secure=True`'
      : flavor === 'java' ? '`setSecure(true)`'
      : flavor === 'go' ? '`Secure: true`'
      : flavor === 'csharp' ? '`Secure = true`'
      : '`Secure` attribute';

    if (det.missingSecure) {
      ctx.addFinding({
        id: `${this.name}-${file}-${det.line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-614',
        severity: 'medium',
        level: 'warning',
        message:
          `Cookie set without ${secureFlagLabel} — vulnerable to cleartext transmission (CWE-614).`,
        file,
        line: det.line,
        fix,
        evidence: {
          receiver: det.receiver,
          options_present: det.optionsPresent,
          missing_secure: det.missingSecure,
          missing_http_only: det.missingHttpOnly,
        },
      });
    }

    // RealVuln Phase 1: a missing HttpOnly flag is its own weakness (CWE-1004).
    if (det.missingHttpOnly) {
      ctx.addFinding({
        id: `${this.name}-httponly-${file}-${det.line}`,
        pass: this.name,
        category: this.category,
        rule_id: `${this.name}-httponly`,
        cwe: 'CWE-1004',
        severity: 'medium',
        level: 'warning',
        message: 'Cookie set without the HttpOnly flag: readable by client-side JavaScript (CWE-1004).',
        file,
        line: det.line,
        fix,
        evidence: {
          receiver: det.receiver,
          options_present: det.optionsPresent,
          missing_secure: det.missingSecure,
          missing_http_only: det.missingHttpOnly,
        },
      });
    }
  }
}
