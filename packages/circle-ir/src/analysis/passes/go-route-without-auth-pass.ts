
/**
 * Pass: go-route-without-auth (CWE-306, category: security)
 *
 * Opt-in pass (OFF by default; enable via AnalyzerOptions.goRouteWithoutAuth).
 *
 * Go net/http, gin and chi. In one file, one route registration is guarded by
 * authentication middleware, and a state-changing route registration
 * (POST, PUT, PATCH, DELETE, or Handle/HandleFunc whose path looks
 * state-changing) is not. The unguarded registration is reported.
 *
 * A registration is guarded when:
 *   - a handler argument is an auth wrapper or middleware name
 *     (requireAuth, AuthRequired, AuthMiddleware, jwt, ...), or
 *   - its receiver is a group that called Use with an auth middleware, or
 *   - auth middleware is applied with Use before this registration to the
 *     same router, or to the router this route's group or alias derives from, or
 *   - it sits inside a chi Group block that calls Use with auth middleware.
 *
 * Quiet for public paths (login, logout, register, signup, health, status,
 * webhook, oauth, static) and when no registration in the file is guarded.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { maskComments } from './_source-text.js';

export interface GoRouteWithoutAuthResult {
  findings: Array<{ line: number; path: string }>;
}

// Case-insensitive. "authentication" only as a whole word or with Middleware, so a
// handler such as h.HandleAuthentication is not read as auth middleware.
const AUTH_RE = /\b(?:\w*(?:authrequired|authmiddleware|authenticationmiddleware|basicauth|jwtauth|jwtmiddleware|requireauth|authfunc|ensureloggedin|requirelogin)\w*|auth|authenticate|authorize|authentication|jwt|\w*authenticator|(?:with|check|verify|require|ensure|must|is)(?:auth|token|login|admin|user|role|session|jwt|perm|permission|bearer|apikey)\w*)\b/i;
const PUBLIC_PATH_RE = /(?:^|\/)(?:login|logout|signin|sign-in|register|signup|sign-up|forgot-password|reset-password|health|healthz|status|webhooks?|oauth|static|assets|public(?:-[^/]*)?|ping)(?:\/|$)|(?:^|\/)auth\/(?:token|refresh)(?:\/|$)/i;
const STATE_METHOD_RE = /^(?:POST|PUT|PATCH|DELETE|Post|Put|Patch|Delete)$/;

interface Route {
  line: number;
  receiver: string;
  method: string;
  path: string;
  args: string;
  index: number;
}



/**
 * A route registration is guarded by its own arguments when an auth middleware is
 * passed there: a wrapper call such as requireAuth(h), or a middleware value that
 * is not the final handler argument. A final handler merely named like auth
 * (handleRequireAuthReset, authController.Login) is not middleware.
 */
function routeArgsGuarded(args: string): boolean {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let cur = '';
  for (let i = 0; i < args.length; i++) {
    const ch = args[i];
    if (quote) {
      cur += ch;
      if (ch === '\\') { if (i + 1 < args.length) cur += args[++i]; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '\u0060') { quote = ch; cur += ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    if (ch === ')' || ch === ']' || ch === '}') depth--;
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur);
  const rest = parts.slice(1).map((x) => withoutStrings(x).trim()).filter((x) => x.length > 0);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!AUTH_RE.test(a)) continue;
    const called = /\w\s*\(/.test(a);
    if (called || i < rest.length - 1) return true;
  }
  return false;
}

function handlerArgs(args: string): string {
  // Drop inline handler bodies so StatusUnauthorized inside a handler is not auth middleware.
  const i = args.search(/\bfunc\s*\(/);
  return i < 0 ? args : args.slice(0, i) + 'func';
}

function withoutStrings(s: string): string {
  return s.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/`[^`]*`/g, '');
}

function lineOf(code: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++;
  return n;
}

function callArgs(code: string, open: number): string | null {
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < code.length && i < open + 4000; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'' || ch === '\u0060') { quote = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return code.slice(open + 1, i);
    }
  }
  return null;
}

function routes(code: string): Route[] {
  const out: Route[] = [];
  const re = /\b(\w+)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    const args = callArgs(code, open);
    if (args === null) continue;
    const pm = args.match(/^\s*"(?:(GET|POST|PUT|PATCH|DELETE)\s+)?(\/[^"]*)"/);
    const goMethod = pm?.[1];
    if (!pm) continue;
    out.push({
      line: lineOf(code, m.index),
      receiver: m[1],
      method: goMethod ?? m[2],
      path: pm[2],
      args,
      index: m.index,
    });
  }
  return out;
}

function balancedArgs(code: string, open: number): string {
  return callArgs(code, open) ?? '';
}

function guardedGroups(code: string): Set<string> {
  const groups = new Set<string>();
  const parent = new Map<string, string>();
  const decl = /\b(\w+)\s*:?=\s*([\w.]+)\.Group\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = decl.exec(code)) !== null) {
    parent.set(m[1], m[2]);
    const open = m.index + m[0].length - 1;
    if (AUTH_RE.test(withoutStrings(balancedArgs(code, open)))) groups.add(m[1]);
  }
  const use = /\b(\w+)\.Use\s*\(/g;
  while ((m = use.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    if (parent.has(m[1]) && AUTH_RE.test(withoutStrings(balancedArgs(code, open)))) groups.add(m[1]);
  }
  // Chained form: api := r.Group("/api").Use(AuthRequired())
  const chained = /\b(\w+)\s*:?=\s*[\w.]+\.Group\s*\(/g;
  while ((m = chained.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    if (callArgs(code, open) === null) continue;
    let depth = 0;
    let close = -1;
    for (let i = open; i < code.length; i++) {
      if (code[i] === '(') depth++;
      else if (code[i] === ')') { depth--; if (depth === 0) { close = i; break; } }
    }
    if (close < 0) continue;
    const tail = code.slice(close + 1);
    const um = tail.match(/^\s*\.Use\s*\(/);
    if (!um) continue;
    const useOpen = close + um[0].length;
    if (AUTH_RE.test(withoutStrings(balancedArgs(code, useOpen)))) groups.add(m[1]);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const [child, par] of parent) {
      if (!groups.has(child) && groups.has(par)) { groups.add(child); changed = true; }
    }
  }
  return groups;
}

/** First auth Use on each root router, by receiver. */
function rootAuthUse(code: string, chiBlocks: Array<{ start: number; end: number }>): Map<string, number> {
  const use = /\b(\w+)\.Use\s*\(/g;
  let m: RegExpExecArray | null;
  const roots = new Map<string, number>();
  const groups = new Set<string>();
  const decl = /\b(\w+)\s*:?=\s*[\w.]+\.Group\s*\(/g;
  let d: RegExpExecArray | null;
  while ((d = decl.exec(code)) !== null) groups.add(d[1]);
  while ((m = use.exec(code)) !== null) {
    if (groups.has(m[1])) continue;
    const useIndex = m.index;
    if (chiBlocks.some((g) => useIndex > g.start && useIndex < g.end)) continue;
    const useOpen = m.index + m[0].length - 1;
    if (!AUTH_RE.test(withoutStrings(balancedArgs(code, useOpen)))) continue;
    if (!roots.has(m[1])) roots.set(m[1], m.index);
  }
  return roots;
}

/** Routers derived from another router: groups, aliases, chi With, and chi callback parameters. */
function derivedRouters(code: string): Map<string, string[]> {
  const parents = new Map<string, string[]>();
  const link = (child: string, parent: string): void => {
    if (child === parent) return;
    const list = parents.get(child);
    if (list) { if (!list.includes(parent)) list.push(parent); }
    else parents.set(child, [parent]);
  };
  const rows = code.split("\n");
  for (const line of rows) {
    const eq = line.indexOf("=");
    if (eq >= 0) {
      const left = line.slice(0, eq).trim().replace(/:$/, "").replace(/^var\s+/, "").trim();
      let right = line.slice(eq + 1).trim();
      if (/^\w+$/.test(left) && !right.startsWith("=")) {
        right = right.replace(/;$/, "").trim();
        if (/^[\w.]+$/.test(right)) link(left, right.slice(right.lastIndexOf(".") + 1));
        else {
          const open = right.indexOf("(");
          if (open > 0) {
            const callee = right.slice(0, open).trim();
            const dot = callee.lastIndexOf(".");
            if (dot > 0 && /^(?:Group|With)$/.test(callee.slice(dot + 1))) {
              const recv = callee.slice(0, dot);
              if (/^[\w.]+$/.test(recv)) link(left, recv.slice(recv.lastIndexOf(".") + 1));
            }
          }
        }
      }
    }
    for (const method of [".Group(", ".Route("]) {
      const at = line.indexOf(method);
      if (at < 0) continue;
      let start = at;
      while (start > 0 && /\w/.test(line[start - 1])) start--;
      const recv = line.slice(start, at);
      const fn = line.indexOf("func", at + method.length);
      if (!recv || fn < 0) continue;
      const open = line.indexOf("(", fn);
      if (open < 0) continue;
      const m2 = line.slice(open + 1).trim().match(/^(\w+)\s+\*?[\w.]+/);
      if (m2) link(m2[1], recv);
    }
  }
  return parents;
}

function chiBlocksAll(code: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  const re = /\.(?:Group|Route)\s*\([^)]*func\s*\([^)]*\)\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = code.length;
    for (let i = open; i < code.length; i++) {
      if (code[i] === '{') depth++;
      else if (code[i] === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    ranges.push({ start: open, end });
  }
  return ranges;
}

/** True when the chi block (open..end) calls Use with auth middleware at its own brace depth. */
function ownDepthAuthUse(code: string, open: number, end: number): boolean {
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < end; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '\u0060') { quote = ch; continue; }
    if (ch === '{') { depth++; continue; }
    if (ch === '}') { depth--; continue; }
    if (depth !== 1 || ch !== '.') continue;
    const um = code.slice(i, i + 12).match(/^\.Use\s*\(/);
    if (!um) continue;
    const useOpen = i + um[0].length - 1;
    if (AUTH_RE.test(withoutStrings(balancedArgs(code, useOpen)))) return true;
  }
  return false;
}

function chiGroupRanges(code: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  const re = /\.(?:Group|Route)\s*\([^)]*func\s*\([^)]*\)\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = code.length;
    for (let i = open; i < code.length; i++) {
      if (code[i] === '{') depth++;
      else if (code[i] === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (ownDepthAuthUse(code, open, end)) ranges.push({ start: open, end });
  }
  return ranges;
}

function stateChanging(r: Route): boolean {
  if (STATE_METHOD_RE.test(r.method)) return true;
  if (r.method === 'HandleFunc' || r.method === 'Handle') {
    return /(?:delete|remove|update|create|admin|save|edit)/i.test(r.path);
  }
  return false;
}

export class GoRouteWithoutAuthPass implements AnalysisPass<GoRouteWithoutAuthResult> {
  readonly name = 'go-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): GoRouteWithoutAuthResult {
    const findings: GoRouteWithoutAuthResult['findings'] = [];
    if (ctx.language !== 'go') return { findings };
    if (/_test\.go$/.test(ctx.graph.ir.meta.file)) return { findings };
    const code = maskComments(ctx.code);
    const file = ctx.graph.ir.meta.file;
    const all = routes(code);
    if (all.length === 0) return { findings };
    const groups = guardedGroups(code);
    const rootUse = rootAuthUse(code, chiBlocksAll(code));
  const derived = rootUse.size > 0 ? derivedRouters(code) : new Map<string, string[]>();
    const chi = chiGroupRanges(code);
    const isGuarded = (r: Route): boolean => {
      if (routeArgsGuarded(handlerArgs(r.args))) return true;
      if (groups.has(r.receiver)) return true;
      const seen = new Set<string>();
    const queue = [r.receiver];
    while (queue.length > 0) {
      const name = queue.pop() as string;
      if (seen.has(name)) continue;
      seen.add(name);
      const at = rootUse.get(name);
      if (at !== undefined && r.index > at) return true;
      for (const parent of derived.get(name) ?? []) queue.push(parent);
    }
      if (chi.some((g) => r.index > g.start && r.index < g.end)) return true;
      return false;
    };
    if (!all.some(isGuarded)) return { findings };
    for (const r of all) {
      if (isGuarded(r)) continue;
      if (!stateChanging(r)) continue;
      if (PUBLIC_PATH_RE.test(r.path)) continue;
      findings.push({ line: r.line, path: r.path });
      ctx.addFinding({
        id: this.name + '-' + file + '-' + r.line,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-306',
        severity: 'medium',
        level: 'warning',
        message: 'Route ' + r.path + ' has no authentication middleware, while another route in the same file does.',
        file,
        line: r.line,
        fix: 'Attach the authentication middleware to this route, or mark it public on purpose.',
        evidence: { path: r.path, method: r.method, language: ctx.language },
      });
    }
    return { findings };
  }
}
