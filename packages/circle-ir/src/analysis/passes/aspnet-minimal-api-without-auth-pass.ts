/**
 * Pass 155: aspnet-minimal-api-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: runs only with AnalyzerOptions.aspnetMinimalApiWithoutAuth.
 * Reports state-changing ASP.NET Core minimal API endpoints, and read endpoints
 * under /admin, whose inline handler has no authorization, in a file where
 * another minimal endpoint or group requires authorization.
 *
 * Quiet on global authorization, protected groups, explicit AllowAnonymous,
 * public paths, authentication checks in the handler, custom filters, named
 * handlers and route groups received from another file.
 */
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isGeneratedFile, isTestFile } from './scan-secrets-pass.js';
import { isMinified } from './_source-text.js';

interface Token {
  kind: 'id' | 'str' | 'punct' | 'other';
  text: string;
  line: number;
  start: number;
}

const isStart = (c: string | undefined): boolean => c !== undefined && (/[A-Za-z_]/.test(c) || c.charCodeAt(0) > 127);
const isPart = (c: string | undefined): boolean => isStart(c) || (c !== undefined && c >= '0' && c <= '9');
const MULTI = ['??=', '===', '!==', ':=', '==', '!=', '??', '=>', '<=', '>=', '+=', '-=', '&&', '||'];
const WHITESPACE = new Set([' ', String.fromCharCode(9), String.fromCharCode(13), String.fromCharCode(10)]);

/** Cursor over C# or Go source text. */
class SourceCursor {
  i = 0;
  line = 1;
  constructor(readonly code: string) {}

  advance(): void {
    if (this.code[this.i] === '\n') this.line++;
    this.i++;
  }
}

function skipBlockComment(cur: SourceCursor): void {
  const code = cur.code;
  cur.advance(); cur.advance();
  let depth = 1;
  while (cur.i < code.length && depth > 0) {
    if (code[cur.i] === '/' && code[cur.i + 1] === '*') { cur.advance(); cur.advance(); depth++; }
    else if (code[cur.i] === '*' && code[cur.i + 1] === '/') { cur.advance(); cur.advance(); depth--; }
    else cur.advance();
  }
}

function readString(cur: SourceCursor, go: boolean, c: string, out: Token[]): boolean {
  const code = cur.code;
  const start = cur.i;
  const at = cur.line;
  // C# string prefixes: @"...", $"...", $@"...", @$"...".
  let prefixEnd = cur.i;
  let verbatim = false;
  let interpolated = false;
  if (!go && (c === '@' || c === '$')) {
    while (code[prefixEnd] === '@' || code[prefixEnd] === '$') {
      if (code[prefixEnd] === '@') verbatim = true; else interpolated = true;
      prefixEnd++;
    }
  }
  const quoteAt = prefixEnd;
  const q = code[quoteAt];
  if (q === '"' || (q === '\x60' && go && quoteAt === cur.i)) {
    cur.i = quoteAt;
    let rawCount = 0;
    if (!go && !verbatim && code.startsWith('"""', cur.i)) {
      rawCount = 3;
      while (code[cur.i + rawCount] === '"') rawCount++;
    }
    if (rawCount > 0) { for (let k = 0; k < rawCount; k++) cur.advance(); }
    else cur.advance();
    const bodyStart = cur.i;
    let bodyEnd = -1;
    while (cur.i < code.length) {
      if (rawCount > 0) {
        if (code[cur.i] === '"') {
          let count = 0;
          while (code[cur.i + count] === '"') count++;
          if (count >= rawCount) {
            bodyEnd = cur.i;
            for (let k = 0; k < count; k++) cur.advance();
            break;
          }
          for (let k = 0; k < count; k++) cur.advance();
          continue;
        }
      } else if (code[cur.i] === q) {
        if (verbatim && code[cur.i + 1] === '"') { cur.advance(); cur.advance(); continue; }
        bodyEnd = cur.i;
        cur.advance();
        break;
      } else if (code[cur.i] === '\\' && !verbatim && q !== '\x60') {
        cur.advance();
        if (cur.i >= code.length) break;
      } else if (code[cur.i] === '\n' && !verbatim && q !== '\x60') {
        break;
      }
      cur.advance();
    }
    let value = bodyEnd >= 0 ? code.slice(bodyStart, bodyEnd) : '';
    if (verbatim) value = value.split('""').join('"');
    out.push({ kind: bodyEnd >= 0 && !interpolated ? 'str' : 'other', text: value, line: at, start });
    return true;
  }

  return false;
}

function readCharacter(cur: SourceCursor, out: Token[]): void {
  const code = cur.code;
  const start = cur.i;
  const at = cur.line;
  cur.advance();
  while (cur.i < code.length && code[cur.i] !== '\n') {
    if (code[cur.i] === '\\') { cur.advance(); if (cur.i < code.length && code[cur.i] !== '\n') cur.advance(); continue; }
    if (code[cur.i] === "'") { cur.advance(); break; }
    cur.advance();
  }
  out.push({ kind: 'other', text: '', line: at, start });
  return;
}

function tokenize(code: string, go: boolean): Token[] {
  const out: Token[] = [];
  const cur = new SourceCursor(code);
  const advance = (): void => cur.advance();
  while (cur.i < code.length) {
    const c = code[cur.i]!;
    if (WHITESPACE.has(c)) {
      advance();
      continue;
    }
    const start = cur.i;
    const at = cur.line;
    if (c === '/' && code[cur.i + 1] === '/') {
      while (cur.i < code.length && code[cur.i] !== '\n') advance();
      continue;
    }
    if (c === '/' && code[cur.i + 1] === '*') {
      skipBlockComment(cur);
      continue;
    }
    if (readString(cur, go, c, out)) continue;
    if (c === "'") {
      readCharacter(cur, out);
      continue;
    }
    if (isStart(c)) {
      cur.advance();
      while (cur.i < code.length && isPart(code[cur.i])) cur.advance();
      out.push({ kind: 'id', text: code.slice(start, cur.i), line: at, start });
      continue;
    }
    if (c >= '0' && c <= '9') {
      cur.advance();
      while (cur.i < code.length && isPart(code[cur.i])) cur.advance();
      out.push({ kind: 'other', text: code.slice(start, cur.i), line: at, start });
      continue;
    }
    const multi = MULTI.find((m) => code.startsWith(m, cur.i));
    const text = multi ?? c;
    cur.i += text.length;
    out.push({ kind: 'punct', text, line: at, start });
  }
  return out;
}

interface MethodCall {
  name: string;
  argsStart: number;
  close: number;
}
interface Receiver { known: boolean; guarded: boolean; parent?: string; path: string }
interface Chain {
  start: number;
  end: number;
  root: string;
  calls: MethodCall[];
}

const MAPS = new Set(['MapGet', 'MapPost', 'MapPut', 'MapPatch', 'MapDelete', 'MapMethods', 'Map']);
const PUBLIC_SEGMENTS = new Set([
  'login', 'logout', 'signin', 'signout', 'signup', 'register', 'registration', 'token', 'refresh',
  'health', 'healthz', 'ping', 'webhook', 'webhooks', 'callback', 'oauth', 'oauth2', 'oidc',
  'forgot-password', 'reset-password', 'public',
]);
const FILTERS = new Set(['AddEndpointFilter', 'AddEndpointFilterFactory']);

export interface AspnetMinimalApiWithoutAuthResult {
  findings: Array<{ line: number; method: string; path: string }>;
}

function collectChains(t: Token[]) {
  const match = new Array<number>(t.length).fill(-1);
  const stack: number[] = [];
  for (let i = 0; i < t.length; i++) {
    const x = t[i]!;
    if (x.kind !== 'punct') continue;
    if (x.text === '(' || x.text === '[' || x.text === '{') stack.push(i);
    else if (x.text === ')' || x.text === ']' || x.text === '}') {
      const open = stack.pop();
      if (open !== undefined) { match[open] = i; match[i] = open; }
    }
  }

  const readCall = (nameAt: number): MethodCall | null => {
    const name = t[nameAt]?.text;
    if (!name || t[nameAt]?.kind !== 'id') return null;
    let open = nameAt + 1;
    if (t[open]?.text === '<' && t[open]?.kind === 'punct') {
      let k = open + 1;
      for (; k < t.length && k <= open + 20; k++) {
        if (t[k]?.text === '>' || t[k]?.text === ';' || t[k]?.text === '(') break;
      }
      if (t[k]?.text === '>') open = k + 1;
    }
    if (t[open]?.text !== '(' || t[open]?.kind !== 'punct' || match[open]! < 0) return null;
    return { name, argsStart: open + 1, close: match[open]! };
  };

  const chains: Chain[] = [];
  for (let i = 0; i < t.length; i++) {
    const x = t[i]!;
    if (x.kind !== 'id') continue;
    const prev = t[i - 1];
    if (prev?.kind === 'punct' && prev.text === '.') continue;
    if (t[i + 1]?.kind !== 'punct' || t[i + 1]?.text !== '.') continue;
    const calls: MethodCall[] = [];
    let k = i + 1;
    while (t[k]?.kind === 'punct' && t[k]?.text === '.') {
      const call = readCall(k + 1);
      if (!call) break;
      calls.push(call);
      k = call.close + 1;
    }
    if (calls.length === 0) continue;
    const chain: Chain = { start: i, end: k, root: x.text, calls };
    chains.push(chain);
    i = k - 1;
  }
  return { chains };
}

function buildReceivers(t: Token[], chains: Chain[]) {
  const hasGuardCall = (calls: MethodCall[]): boolean => calls.some((c) =>
    c.name === 'RequireAuthorization' || c.name === 'AllowAnonymous' || FILTERS.has(c.name) ||
    (c.name === 'WithMetadata' && t.slice(c.argsStart, c.close).some((x) =>
      x.kind === 'id' && (x.text === 'AuthorizeAttribute' || x.text === 'AllowAnonymousAttribute' || x.text === 'Authorize'))));

  const requires = (calls: MethodCall[]): boolean => calls.some((c) => c.name === 'RequireAuthorization');
  const assignedTo = (ch: Chain): string | null => {
    const eq = t[ch.start - 1];
    const lhs = t[ch.start - 2];
    return eq?.kind === 'punct' && eq.text === '=' && lhs?.kind === 'id' ? lhs.text : null;
  };


  const receivers = new Map<string, Receiver>();

  // Roots created or typed as WebApplication can be mapped directly.
  for (let i = 0; i < t.length; i++) {
    const x = t[i]!;
    if (x.kind !== 'id') continue;
    if (x.text === 'WebApplication' && t[i + 1]?.kind === 'id') {
      receivers.set(t[i + 1]!.text, { known: true, guarded: false, path: '' });
    }
    if (x.text === 'Build' && t[i - 1]?.text === '.' && t[i + 1]?.text === '(' && t[i + 2]?.text === ')') {
      // Walk back over the builder expression within a small bound.
      for (let k = i - 1; k >= 0 && k >= i - 40; k--) {
        const y = t[k]!;
        if (y.kind === 'punct' && (y.text === ';' || y.text === '{' || y.text === '}')) break;
        if (y.kind === 'punct' && y.text === '=' && t[k - 1]?.kind === 'id') {
          receivers.set(t[k - 1]!.text, { known: true, guarded: false, path: '' });
          break;
        }
      }
    }
    // RouteGroupBuilder parameters are inherited from callers we cannot see.
    if (x.text === 'RouteGroupBuilder' && t[i + 1]?.kind === 'id') {
      receivers.set(t[i + 1]!.text, { known: false, guarded: false, path: '' });
    }
  }

  const pathOf = (c: MethodCall): string | null => {
    const first = t[c.argsStart];
    if (first?.kind !== 'str') return null;

    return first.text;
  };

  // Variables holding a stored endpoint builder.
  for (const ch of chains) {
    const v = assignedTo(ch);
    for (let idx = 0; idx < ch.calls.length; idx++) {
      const c = ch.calls[idx]!;
      if (c.name === 'MapGroup' && v) {
        const nextIsNested = ch.calls.slice(idx + 1).some((n) => n.name === 'MapGroup');
        if (!nextIsNested) {
          const parentPath = receivers.get(ch.root)?.path ?? '';
          let path = parentPath;
          for (const n of ch.calls) if (n.name === 'MapGroup') path += '/' + (pathOf(n) ?? '');
          receivers.set(v, { known: false, guarded: hasGuardCall(ch.calls.slice(idx + 1)), parent: ch.root, path });
        }
      }
    }
  }

  // Later conventions applied to a stored group or endpoint.
  const laterGuards = new Set<string>();
  for (const ch of chains) {
    const direct = ch.calls[0];
    if (direct && !MAPS.has(direct.name) && direct.name !== 'MapGroup') {
      if (hasGuardCall(ch.calls)) laterGuards.add(ch.root);
    }
  }

  const resolve = (name: string): Receiver | undefined => {
    const seen = new Set<string>();
    let cur: string | undefined = name;
    let guarded = false;
          const initial = receivers.get(name);
    while (cur !== undefined && !seen.has(cur)) {
      seen.add(cur);
      const r = receivers.get(cur);
      if (!r) return undefined;
      guarded = guarded || r.guarded || laterGuards.has(cur);
      if (r.parent === undefined) return { ...r, guarded, path: initial?.path ?? r.path };
      cur = r.parent;
    }
    return undefined;
  };
  return { hasGuardCall, requires, assignedTo, receivers, pathOf, laterGuards, resolve };
}

const HANDLER_GUARDS = new Set(['Authorize', 'AuthorizeAttribute', 'AllowAnonymous', 'AllowAnonymousAttribute']);

function hasHandlerGuard(t: Token[], c: MethodCall): boolean {
  return t.slice(c.argsStart, c.close).some((x) => x.kind === 'id' && HANDLER_GUARDS.has(x.text));
}

export class AspnetMinimalApiWithoutAuthPass implements AnalysisPass<AspnetMinimalApiWithoutAuthResult> {
  readonly name = 'aspnet-minimal-api-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): AspnetMinimalApiWithoutAuthResult {
    const findings: AspnetMinimalApiWithoutAuthResult['findings'] = [];
    if (ctx.language !== 'csharp') return { findings };
    const code = ctx.code;
    const file = ctx.graph.ir.meta.file;
    if (!code.includes('.Map') || isTestFile(file) || isGeneratedFile(file) || isMinified(file, code)) return { findings };
    const t = tokenize(code, false);
    const ids = new Set(t.filter((x) => x.kind === 'id').map((x) => x.text));
    if (!['WebApplication', 'RouteGroupBuilder', 'WebApplicationBuilder'].some((x) => ids.has(x)) &&
        !code.includes('Microsoft.AspNetCore')) return { findings };
    if (['FallbackPolicy', 'AuthorizeFilter', 'RequireAuthenticatedUser'].some((x) => ids.has(x))) return { findings };

    // Matching brackets in linear time.
    const { chains } = collectChains(t);

    const { hasGuardCall, requires, assignedTo, receivers, pathOf, laterGuards, resolve } = buildReceivers(t, chains);

    const storedEndpoints = new Set<string>();
    for (const ch of chains) {
      const v = assignedTo(ch);
      if (v && ch.calls.some((c) => MAPS.has(c.name))) storedEndpoints.add(v);
    }
    let someProtected = false;
    for (const ch of chains) {
      if (requires(ch.calls) && (ch.calls.some((c) => MAPS.has(c.name) || c.name === 'MapGroup') ||
          receivers.has(ch.root) || storedEndpoints.has(ch.root))) someProtected = true;
      if (ch.calls.some((c) => (MAPS.has(c.name)) &&
          t.slice(c.argsStart, c.close).some((x) => x.kind === 'id' && (x.text === 'Authorize' || x.text === 'AuthorizeAttribute')))) {
        someProtected = true;
      }
    }
    if (!someProtected) return { findings };

    // Only inspect top-level mapping chains; avoid reporting aliases twice.
    for (const ch of chains) {
      for (let idx = 0; idx < ch.calls.length; idx++) {
        const c = ch.calls[idx]!;
        if (!MAPS.has(c.name)) continue;
        if (ch.calls.slice(0, idx).some((p) => p.name !== 'MapGroup')) continue;
        const recv = resolve(ch.root);
        if (!recv || !recv.known || recv.guarded) continue;
        if (hasGuardCall(ch.calls)) continue;
        if (hasHandlerGuard(t, c)) continue;
        const v = assignedTo(ch);
        if (v && laterGuards.has(v)) continue;

        const path = pathOf(c);
        if (path === null) continue;
        let full = recv.path;
        for (const p of ch.calls.slice(0, idx)) if (p.name === 'MapGroup') full += '/' + (pathOf(p) ?? '');
        full += '/' + path;
        const segments = full.split('/').map((s) => s.toLowerCase()).filter(Boolean);
        if (segments.some((s) => PUBLIC_SEGMENTS.has(s))) continue;
        if ((c.name === 'MapGet' || c.name === 'Map') && !segments.includes('admin')) continue;

        const args = t.slice(c.argsStart, c.close);
        if (!args.some((x) => x.kind === 'punct' && x.text === '=>')) continue;
        const authChecks = new Set([
          'ClaimsPrincipal', 'HttpContext', 'Unauthorized', 'Forbid', 'IsAuthenticated',
          'AuthorizationHeader', 'Authorization', 'AuthenticateAsync', 'AuthorizeAsync',
        ]);
        if (args.some((x, j) => x.kind === 'id' &&
            (authChecks.has(x.text) || (x.text === 'User' && args[j + 1]?.text === '.')))) continue;

        // Locate the method name even when generic arguments precede the parenthesis.
        let methodLine = t[ch.start]!.line;
        for (let k = c.argsStart - 2; k >= ch.start; k--) {
          if (t[k]?.kind === 'id' && t[k]?.text === c.name) { methodLine = t[k]!.line; break; }
        }
        const method = c.name.slice(3).toUpperCase();
        const cleanPath = '/' + full.split('/').filter(Boolean).join('/');
        findings.push({ line: methodLine, method, path: cleanPath });
        ctx.addFinding({
          id: this.name + '-' + file + '-' + methodLine + '-' + findings.length,
          pass: this.name,
          category: this.category,
          rule_id: this.name,
          cwe: 'CWE-306',
          severity: 'medium',
          level: 'warning',
          message: 'ASP.NET Core minimal API endpoint ' + method + ' ' + cleanPath +
            ' has no authorization, while another endpoint in this file requires it.',
          file,
          line: methodLine,
          fix: 'Add RequireAuthorization() to the endpoint or its route group, or configure an authorization fallback policy. Use AllowAnonymous() only if the endpoint is intentionally public.',
          evidence: { kind: 'missing-auth', method, path: cleanPath },
        });
      }
    }
    return { findings };
  }
}
