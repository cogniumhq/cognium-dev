/**
 * Pass 152: aspnet-cors-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.aspnetCorsAllowList`
 * (and is skipped by `disabledPasses: ['aspnet-cors-allow-list']`), so a
 * default scan does not change. Issue #2102.
 *
 * ASP.NET Core CORS policies that allow every origin, read from the file's
 * call list (`ir.calls`), in a file that configures CORS (`AddCors(`,
 * `UseCors(`, `CorsPolicyBuilder` or `Microsoft.AspNetCore.Cors`):
 *
 *   builder.Services.AddCors(o => o.AddPolicy("open", p => p
 *       .SetIsOriginAllowed(_ => true)          // reported, high with AllowCredentials()
 *       .AllowCredentials()));
 *   app.UseCors(p => p.AllowAnyOrigin());       // reported, medium
 *   app.UseCors(p => p.WithOrigins("*"));       // reported, medium
 *
 * Severity: high for `SetIsOriginAllowed` with a predicate that is always
 * true together with `AllowCredentials()` (in the same chain, or on the same
 * builder inside the same policy lambda): the origin of any site is echoed
 * back with credentials. `AllowAnyOrigin()` and `WithOrigins("*")` stay
 * medium even beside `AllowCredentials()`, because ASP.NET Core refuses that
 * policy when it is built.
 *
 * Precision (abstain rather than guess):
 *   - a predicate that is not the constant `true` (`origin => origin == x`, a
 *     method group), explicit origins, origins from configuration;
 *   - a policy set up inside an `if (… IsDevelopment())` block or one whose
 *     name says it is for development (`"Dev"`, `"Development"`, `"Local"`);
 *   - files that do not configure ASP.NET Core CORS, and test files.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface AspnetCorsAllowListResult {
  findings: Array<{ line: number; reason: string }>;
}

const CORS_FILE_RE = /\bAddCors\s*\(|\bUseCors\s*\(|\bCorsPolicyBuilder\b|\bMicrosoft\.AspNetCore\.Cors\b/;
const POLICY_METHODS: ReadonlySet<string> = new Set(['AddPolicy', 'AddDefaultPolicy', 'UseCors']);
const DEV_CHECK_RE = /\bIsDevelopment\s*\(\s*\)|\bIsEnvironment\s*\(\s*"Development"\s*\)/;
const NOT_DEV_RE = /!\s*[\w.]*(?:IsDevelopment|IsEnvironment)\b/;

/** A policy name (a string literal) that says it is for development: `"DevCors"`, `"AllowLocal"`, `"development"`. */
function devPolicyName(arg: string | undefined): boolean {
  if (arg === undefined || !/^"[^"]*"$/.test(arg)) return false;
  const words = arg.slice(1, -1).replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
  return /\b(?:dev|development|local|localhost)\b/.test(words);
}

const isDevCheck = (text: string): boolean => DEV_CHECK_RE.test(text) && !NOT_DEV_RE.test(text);

/** `x => true`, `(x) => true`, `_ => { return true; }`, `delegate { return true; }`. */
function alwaysTrue(expr: string): boolean {
  const s = expr.replace(/\s/g, '');
  const m = /^(?:\(?[A-Za-z_]\w*\)?=>|delegate(?:\([^)]*\))?)(.*)$/.exec(s);
  if (!m) return false;
  return m[1] === 'true' || m[1] === '{returntrue;}';
}

const squash = (s: string | null | undefined): string => (s ?? '').replace(/\s/g, '');

/** The first name of a receiver chain (`p` in `p.AllowAnyOrigin()`). */
function rootOf(receiver: string): string {
  const m = /^[A-Za-z_]\w*/.exec(receiver);
  return m ? m[0] : '';
}

export class AspnetCorsAllowListPass implements AnalysisPass<AspnetCorsAllowListResult> {
  readonly name = 'aspnet-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): AspnetCorsAllowListResult {
    const { graph, language, code } = ctx;
    const findings: AspnetCorsAllowListResult['findings'] = [];
    if (language !== 'csharp') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file) || !CORS_FILE_RE.test(code)) return { findings };
    const lines = code.split('\n');
    const calls = graph.ir.calls;
    const policies = calls.filter((c) => POLICY_METHODS.has(c.method_name));
    const credentialCalls = calls.filter((c) => c.method_name === 'AllowCredentials');
    const seen = new Set<number>();

    /** Inside an `if (… IsDevelopment())` block (any enclosing one, 60 lines up), or right under a brace-less one. */
    const inDevBlock = (line: number): boolean => {
      let depth = 0;
      for (let i = line - 2; i >= 0 && i >= line - 60; i--) {
        const text = lines[i];
        for (let k = text.length - 1; k >= 0; k--) {
          if (text[k] === '}') depth++;
          else if (text[k] === '{') depth--;
        }
        if (depth < 0) {
          if (isDevCheck(text) || (i > 0 && isDevCheck(lines[i - 1]))) return true;
          depth = 0;
        } else if (i === line - 2 && depth === 0 && /^\s*if\s*\(/.test(text) && isDevCheck(text)) return true;
      }
      return false;
    };

    /** The policy call whose lambda holds `text` (the origin call written out, whitespace removed). */
    const enclosingPolicy = (call: CallInfo, text: string): CallInfo | undefined =>
      policies.find((p) => p.location.line <= call.location.line && p.arguments.some((a) => squash(a.expression).includes(text)));

    const withCredentials = (call: CallInfo, own: string, policy: CallInfo | undefined): boolean => {
      const recv = squash(call.receiver);
      if (recv.includes('.AllowCredentials(')) return true;
      if (credentialCalls.some((c) => squash(c.receiver).startsWith(own))) return true;
      // `policy.SetIsOriginAllowed(_ => true); policy.AllowCredentials();` in the same policy lambda.
      const root = rootOf(recv);
      if (root === '' || policy === undefined) return false;
      const body = policy.arguments.map((a) => squash(a.expression)).join(',');
      return credentialCalls.some((c) => {
        const r = squash(c.receiver);
        return rootOf(r) === root && body.includes(`${r}.AllowCredentials(`);
      });
    };

    const report = (call: CallInfo, reason: string, high: boolean): void => {
      const line = call.location.line;
      if (seen.has(line)) return;
      seen.add(line);
      findings.push({ line, reason });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: high ? 'high' : 'medium',
        level: high ? 'error' : 'warning',
        message:
          `ASP.NET Core CORS policy allows every origin (${reason})` +
          (high ? ', with credentials: any site can make credentialed requests and read the answers.' : ': any site can read the responses.'),
        file,
        line,
        fix: 'Name the origins that may call this app: `policy.WithOrigins("https://app.example.com")`, or read them from configuration.',
        evidence: { reason, allowCredentials: high, language },
      });
    };

    for (const call of calls) {
      const m = call.method_name;
      if (m !== 'AllowAnyOrigin' && m !== 'SetIsOriginAllowed' && m !== 'WithOrigins') continue;
      const args = call.arguments.map((a) => a.expression.trim());
      let reason: string | null = null;
      if (m === 'AllowAnyOrigin' && args.length === 0) reason = '`AllowAnyOrigin()`';
      else if (m === 'WithOrigins' && args.includes('"*"')) reason = '`WithOrigins("*")`';
      else if (m === 'SetIsOriginAllowed' && args.length === 1 && alwaysTrue(args[0])) reason = '`SetIsOriginAllowed` with a predicate that is always true';
      if (reason === null) continue;
      const own = `${squash(call.receiver)}.${m}(${call.arguments.map((a) => squash(a.expression)).join(',')})`;
      const policy = enclosingPolicy(call, own);
      if (policy && policy.method_name !== 'UseCors' && devPolicyName(policy.arguments[0]?.expression.trim())) continue;
      if (inDevBlock(call.location.line) || (policy && inDevBlock(policy.location.line))) continue;
      const high = m === 'SetIsOriginAllowed' && withCredentials(call, own, policy);
      report(call, reason, high);
    }
    return { findings };
  }
}
