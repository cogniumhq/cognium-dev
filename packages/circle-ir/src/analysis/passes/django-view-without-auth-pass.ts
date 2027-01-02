/**
 * Pass 144: django-view-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.djangoViewWithoutAuth`
 * (and is skipped by `disabledPasses: ['django-view-without-auth']`), so a
 * default scan does not change. Issue #2077.
 *
 * Pattern pass for Python (Django views), one file at a time. One
 * decidable shape: views in a file carry an authentication decorator, and a
 * view that changes state carries none.
 *
 *   @login_required
 *   def note_detail(request, pk): ...
 *
 *   @require_POST
 *   def note_delete(request, pk):                 # reported
 *       Note.objects.filter(pk=pk).delete()
 *
 * A view is a module-level `def` whose first parameter is `request` and that
 * no other code in the file calls (a function the file calls with `request`
 * is a helper of a view, guarded where that view is). It changes state when it
 * is decorated `@require_POST` or `@require_http_methods([...])` with `POST`,
 * `PUT`, `PATCH` or `DELETE`, or its body tests `request.method` against one
 * of them, and its body writes something (`.save(`, `.delete(`, `.create(`,
 * `.update(` but not of a `dict` literal, `get_or_create(`, `.add(`, `.remove(`,
 * `send_mail(`, …): a POST that only computes an answer, such as a preview
 * that fills `context.update({...})`, is left alone. It is guarded by a
 * decorator whose whole last name is a known authentication or role guard
 * (`login_required`, `permission_required(...)`, `user_passes_test(...)`,
 * `staff_member_required`, `superuser_required`, `otp_required`,
 * `verified_email_required`, `require_login`, …).
 *
 * A class-based view (`View`, `FormView`, `DeleteView`, …, also through a base
 * class of the file) changes state when it is a create, update or delete view,
 * or when its `post`, `put`, `patch`, `delete` or `form_valid` writes. It is
 * guarded by a mixin (`LoginRequiredMixin`, `PermissionRequiredMixin`,
 * `UserPassesTestMixin`, …), by `@method_decorator(login_required, …)`, or by
 * `login_required(X.as_view())` in the file.
 *
 * Precision (abstain rather than guess):
 *   - A class view with a base or a decorator that is not known, a `dispatch`
 *     of its own, or any use of `request.user` or the session.
 *   - The file uses `@login_not_required` or names `LoginRequiredMiddleware`
 *     (Django 5.1): every view there needs a login unless marked public.
 *   - The view checks the caller itself: `request.user.is_authenticated`,
 *     `request.user.has_perm(...)`, `request.user.is_staff`, `raise
 *     PermissionDenied`, `HttpResponseForbidden`, a `401` / `403` answer, or
 *     reads a `password` field (a sign-up or sign-in).
 *   - It has another decorator that is not known to be harmless
 *     (`csrf_exempt` included: such views are usually webhooks or token APIs).
 *   - A public name (`login`, `logout`, `signup`, `register`, `password_reset`,
 *     `webhook`, `health`, …).
 *   - Test files, migrations, and Python files that do not name `django`.
 *
 * Known limits: a login asked for in another file (`login_required(X.as_view())`
 * in `urls.py`, a middleware) is not seen. Views of the Django REST framework
 * are not judged, since their default permission is in the settings.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { djangoClassViews } from '../django-class-views.js';
import { isTestPath } from '../path-classification.js';

export interface DjangoViewWithoutAuthResult {
  findings: Array<{ line: number; view: string; guardedBy: string }>;
}

// Whole normalized names only (underscores dropped, lower case), so a decorator
// that merely shares a word with a guard (`verify_signature_format`,
// `token_refresh`, `permission_classes([AllowAny])`) is not taken for one: it
// counts as an unknown decorator, and such a view is left alone.
const AUTH_DECORATOR_RE =
  /^(?:ajax|api|json)?(?:login|permission|permissions|perm|perms|staffmember|staff|superuser|admin|role|roles|group|groups|auth|authentication|token|jwt|apikey|signin|signedin|loggedin|otp|mfa|twofactor|verifiedemail)required$|^requires?(?:login|auth|authentication|permission|permissions|perm|perms|staff|superuser|admin|role|roles|group|token|jwt|apikey|signin|mfa|otp)$|^userpassestest$|^(?:admin|staff|superuser)only$/;
const HARMLESS_DECORATOR_RE =
  /^(requirepost|requirehttpmethods|requireget|requiresafe|nevercache|cachepage|cachecontrol|varyonheaders|varyoncookie|gzippage|condition|etag|lastmodified|atomic|xframeoptionsexempt|xframeoptionsdeny|xframeoptionssameorigin|csrfprotect|ensurecsrfcookie|sensitivepostparameters|sensitivevariables|ratelimit|transactionatomic)$/;
const PUBLIC_NAME_RE =
  /^(?:login|logout|signin|sign_in|signup|sign_up|register|registration|password_reset|reset_password|forgot_password|password_recovery|activate|verify|verify_email|confirm|confirm_email|webhook|webhooks|health|healthz|ready|callback|oauth|token|refresh_token|contact|subscribe|unsubscribe|setup|install|invite_request|request_invite|accept_invite|accept_invitation)(?:_\w+)?$|(?:^|_)(?:webhook|callback|login|signup|register|health)$/;
const CHANGING = /["'](?:POST|PUT|PATCH|DELETE)["']/;
const WRITES_RE =
  /\.(?:save|delete|create|get_or_create|update_or_create|bulk_create|bulk_update|add|remove|clear|set)\s*\(|\.update\s*\((?!\s*[{*])|\bsend_mail\s*\(|\.send\s*\(/;
const SELF_CHECK_RE =
  /\buser\.(?:is_authenticated|is_anonymous|has_perm|has_perms|is_staff|is_superuser)\b|raise\s+PermissionDenied|HttpResponseForbidden|status\s*=\s*40[13]\b|["'](?:password|passwd|new_password|password1)["']/;

interface View {
  line: number;
  name: string;
  changing: boolean;
  guarded: boolean;
  helper: boolean;
  unknownDecorators: number;
  body: string;
}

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

function norm(line: string): string {
  const m = /^@([\w.]+)/.exec(line.trim());
  if (!m) return '';
  const segs = m[1].split('.');
  return segs[segs.length - 1].replace(/_/g, '').toLowerCase();
}

function viewsOf(code: string): View[] {
  const lines = code.split('\n');
  const offsets: number[] = [];
  let off = 0;
  for (const l of lines) { offsets.push(off); off += l.length + 1; }
  const decoratorStartOf = new Map<number, number>();
  for (let k = 0; k < lines.length; k++) {
    if (!lines[k].startsWith('@')) continue;
    let end = k;
    const paren = lines[k].indexOf('(');
    if (paren >= 0) end = k + (balanced(code, offsets[k] + paren).match(/\n/g)?.length ?? 0);
    decoratorStartOf.set(end, k);
  }
  const views: View[] = [];
  for (let d = 0; d < lines.length; d++) {
    const defM = /^(?:async\s+)?def\s+(\w+)\s*\(\s*request\b/.exec(lines[d]);
    if (!defM) continue;
    const block: number[] = [];
    for (let k = d - 1; k >= 0; k--) {
      const t = lines[k].trim();
      if (t === '' || t.startsWith('#')) continue;
      const start = decoratorStartOf.get(k);
      if (start === undefined) break;
      block.unshift(start);
      k = start;
    }
    let guarded = false;
    let changing = false;
    let unknown = 0;
    for (const k of block) {
      const n = norm(lines[k]);
      if (n === 'requirepost') { changing = true; continue; }
      if (n === 'requirehttpmethods') {
        const paren = lines[k].indexOf('(');
        if (paren >= 0 && CHANGING.test(balanced(code, offsets[k] + paren))) changing = true;
        continue;
      }
      if (n === '') { unknown++; continue; }
      if (HARMLESS_DECORATOR_RE.test(n)) continue;
      if (AUTH_DECORATOR_RE.test(n)) guarded = true;
      else unknown++;
    }
    const bodyLines: string[] = [];
    for (let k = d + 1; k < lines.length; k++) {
      const l = lines[k];
      if (l.trim() !== '' && !/^\s/.test(l) && !/^[)\]]/.test(l)) break;
      bodyLines.push(l);
    }
    const body = bodyLines.join('\n');
    if (/request\.method\s*(?:==|!=|in|not\s+in)\s*(?:[([]\s*)?["'](?:POST|PUT|PATCH|DELETE)["']/.test(body)) changing = true;
    if (changing && !WRITES_RE.test(`${lines[d]}\n${body}`)) changing = false;
    const calls = code.match(new RegExp(`\\b${defM[1]}\\s*\\(`, 'g'))?.length ?? 0;
    const helper = calls > 1;
    views.push({ line: d + 1, name: defM[1], changing, guarded, helper, unknownDecorators: unknown, body });
  }
  return views;
}

/** `PasswordResetView` is `password_reset`. */
function snakeCase(className: string): string {
  return className.replace(/View$/, '').replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase();
}

export class DjangoViewWithoutAuthPass implements AnalysisPass<DjangoViewWithoutAuthResult> {
  readonly name = 'django-view-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): DjangoViewWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: DjangoViewWithoutAuthResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file) || /(^|\/)migrations\//.test(file)) return { findings };
    if (!/\bdjango\b/.test(code)) return { findings };
    // Django 5.1's LoginRequiredMiddleware requires a login for every view, and
    // `@login_not_required` marks the public ones: a view with no decorator is
    // guarded there, so the file is left alone.
    if (/\blogin_not_required\b|\bLoginRequiredMiddleware\b/.test(code)) return { findings };

    const views = viewsOf(code);
    const classes = djangoClassViews(graph.ir.types, code, WRITES_RE, {
      isGuard: n => AUTH_DECORATOR_RE.test(n),
      isHarmless: n => HARMLESS_DECORATOR_RE.test(n),
    });
    const guardedBy = [...views.filter(v => v.guarded && !v.helper), ...classes.filter(c => c.guarded)][0]?.name;
    if (guardedBy === undefined) return { findings };
    const report = (line: number, view: string): void => {
      findings.push({ line, view, guardedBy });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-306',
        severity: 'high',
        level: 'error',
        message:
          `The view \`${view}\` changes state with no authentication check, while ` +
          `\`${guardedBy}\` in the same file requires one. Anyone can call this view.`,
        file,
        line,
        fix:
          `Protect this view the way \`${guardedBy}\` is (\`@login_required\`, \`LoginRequiredMixin\` or a permission check), ` +
          'or check `request.user` in it.',
        evidence: { view, guardedSibling: guardedBy, language },
      });
    };

    for (const v of views) {
      if (!v.changing || v.guarded || v.helper || v.unknownDecorators > 0) continue;
      if (PUBLIC_NAME_RE.test(v.name)) continue;
      if (SELF_CHECK_RE.test(v.body)) continue;
      report(v.line, v.name);
    }
    for (const c of classes) {
      if (!c.changing || c.guarded || c.unclear || PUBLIC_NAME_RE.test(snakeCase(c.name))) continue;
      report(c.line, c.name);
    }
    return { findings };
  }
}
