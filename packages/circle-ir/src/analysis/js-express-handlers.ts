/**
 * JS/TS: Express route and middleware registrations, read from source text.
 *
 * A registration is `R.<verb>(path, ...handlers)` (`get`, `post`, `put`,
 * `patch`, `delete`, `all`, `head`, `options`), `R.use(...handlers)` or
 * `R.route(path).<verb>(...handlers)`, where `R` is an Express application or
 * router:
 *
 *   - a name or `this.<name>` bound to `express()`, `express.Router()`,
 *     `Router()`, `require('express')()` or `require('express').Router()`;
 *   - in a file that imports `express`, also a name the file does not bind to
 *     some other value (a parameter, an imported `app` or `router`).
 *
 * The handlers are the arguments after the path: inline functions, and names
 * or member references (`list`, `users.list`, `this.list`), also wrapped in a
 * call (`asyncHandler(users.list)`).
 */

import type { CircleIR } from '../types/index.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { defaultExportName } from './js-default-export.js';
import { closing, functionBodies, lineOf, lineStarts } from './js-source-text.js';
import { resolveJsRelativeModule } from './js-project-modules.js';

const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'head', 'options']);

export interface ExpressRegistrations {
  /** Offsets `[start, end)` of handler arguments that are inline functions. */
  inline: Array<[number, number]>;
  /** Handlers passed by reference, compacted (`list`, `users.list`, `this.list`). */
  refs: string[];
}

/** Does the file import or require `express` for a value (not `import type`)? */
export function importsExpress(code: string): boolean {
  if (/\brequire\s*\(\s*['"]express['"]\s*\)/.test(code)) return true;
  for (const m of code.matchAll(/\bfrom\s*['"]express['"]/g)) {
    // The statement the `from` ends: not an `import type { … }`.
    const at = code.lastIndexOf('import', m.index);
    if (at >= 0 && !/^import\s+type\s/.test(code.slice(at, at + 20))) return true;
  }
  return false;
}

/** Right-hand sides that build an Express application or router. */
const EXPRESS_FACTORY = /^(?:new\s+)?(?:express(?:\s*\.\s*Router)?|Router|require\s*\(\s*['"]express['"]\s*\)(?:\s*\.\s*Router)?)\s*\(/;

/**
 * The names (and `this.<name>`s) the file binds, with whether the bound value
 * is an Express application or router.
 */
function bindings(code: string, masked: string): Map<string, boolean> {
  const out = new Map<string, boolean>();
  const re = /(?<![\w$.])(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:[^=;\n]*[^=;\n\s])?|(this\s*\.\s*[A-Za-z_$][\w$]*))\s*=(?![=>])/g;
  for (const m of masked.matchAll(re)) {
    const name = (m[1] ?? m[2]!).replace(/\s+/g, '');
    const rhs = code.slice(m.index! + m[0].length, m.index! + m[0].length + 80).trimStart();
    const express = EXPRESS_FACTORY.test(rhs);
    out.set(name, (out.get(name) ?? false) || express);
  }
  return out;
}

/** The receiver expression that ends just before offset `at` in masked text (`router.route(…)`, `this.app`). */
function receiverBefore(masked: string, at: number): string {
  let k = at;
  for (;;) {
    while (k > 0 && /\s/.test(masked[k - 1]!)) k--;
    if (masked[k - 1] === ')') {
      let depth = 0;
      let j = k - 1;
      for (; j >= 0; j--) {
        if (masked[j] === ')') depth++;
        else if (masked[j] === '(' && --depth === 0) break;
      }
      if (j < 0) break;
      k = j;
      continue;
    }
    const end = k;
    while (k > 0 && /[\w$]/.test(masked[k - 1]!)) k--;
    if (k === end) break;
    let d = k;
    while (d > 0 && /\s/.test(masked[d - 1]!)) d--;
    if (masked[d - 1] !== '.') break;
    k = masked[d - 2] === '?' ? d - 2 : d - 1;
  }
  return masked.slice(k, at).replace(/\s+/g, '');
}

/** Top-level argument ranges of the call whose `(` is at `open`. */
function argRanges(masked: string, open: number, close: number): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) { out.push([start, i]); start = i + 1; }
  }
  if (masked.slice(start, close).trim() !== '') out.push([start, close]);
  return out;
}

const INLINE_FUNCTION = /^(?:async\s+)?(?:function\b|\([^]*?\)\s*(?::[^=]*)?=>|[A-Za-z_$][\w$]*\s*=>)/;
const REFERENCE = /^(?:[A-Za-z_$][\w$.]*\s*\(\s*)*((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\)\s*)*$/;

/** The Express registrations of a JS/TS file (see the module comment). */
export function expressRegistrations(code: string, maskedCode?: string): ExpressRegistrations {
  const out: ExpressRegistrations = { inline: [], refs: [] };
  if (!/\.\s*(?:get|post|put|patch|delete|all|head|options|use)\s*\(/.test(code)) return out;
  const masked = maskedCode ?? maskLiterals(code);
  const fileImportsExpress = importsExpress(code);
  const bound = bindings(code, masked);
  const isExpress = (head: string): boolean => {
    const b = bound.get(head);
    return b === true || (b === undefined && fileImportsExpress);
  };
  for (const m of masked.matchAll(/\.\s*(get|post|put|patch|delete|all|head|options|use)\s*\(/g)) {
    const method = m[1]!;
    const recv = receiverBefore(masked, m.index!);
    const head = /^(this\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)/.exec(recv)?.[1];
    if (!head || !isExpress(head)) continue;
    // Between the head and the verb only `.route(path)` and earlier verbs of one chain.
    const middle = recv.slice(head.length);
    if (middle !== '' && !/^(?:\.(?:route|get|post|put|patch|delete|all|head|options|use)\([^]*\))+$/.test(middle)) continue;
    const open = m.index! + m[0].length - 1;
    const close = closing(masked, open);
    if (close < 0) continue;
    const args = argRanges(masked, open, close);
    // `app.get('setting')` reads a setting: a verb registers with a path and a
    // handler, except on `route(path)`, which took the path.
    const onRoute = middle.startsWith('.route(');
    const handlers = VERBS.has(method) && !onRoute ? (args.length >= 2 ? args.slice(1) : []) : args;
    for (const [s, e] of handlers) {
      const text = masked.slice(s, e).trim();
      const items = text.startsWith('[') && text.endsWith(']') ? argRanges(masked, s + masked.slice(s, e).indexOf('['), s + masked.slice(s, e).lastIndexOf(']')) : [[s, e] as [number, number]];
      for (const [is, ie] of items) {
        const t = masked.slice(is, ie).trim();
        if (INLINE_FUNCTION.test(t) || /^[A-Za-z_$][\w$.]*\s*\(\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.test(t)) {
          out.inline.push([is, ie]);
          continue;
        }
        const ref = REFERENCE.exec(t);
        if (ref) out.refs.push(ref[1]!.replace(/\s+/g, ''));
      }
    }
  }
  return out;
}

function splitTopLevelParams(list: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < list.length; i++) {
    const c = list[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      out.push(list.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(list.slice(start).trim());
  return out.filter((p) => p.length > 0);
}

/** A simple identifier parameter (not destructuring). */
function plainIdentifierParam(param: string): string | undefined {
  if (param.startsWith('{') || param.startsWith('[')) return undefined;
  const m = /^([A-Za-z_$][\w$]*)/.exec(param.trim());
  return m?.[1];
}

/** The first simple identifier parameter of a parameter list (not destructuring). */
function plainFirstParam(params: string): string | undefined {
  return plainIdentifierParam(splitTopLevelParams(params)[0] ?? '');
}

/**
 * cognium-dev#2024 / #2026 — Express error middleware is `(err, req, res, next)`;
 * the request object is the second parameter, not the error value. Express treats
 * any four-parameter handler as error middleware regardless of the error name.
 */
function aliasedExpressRequestParam(params: string): string | undefined {
  const parts = splitTopLevelParams(params);
  if (parts.length >= 4) {
    return plainIdentifierParam(parts[1] ?? '');
  }
  return plainFirstParam(params);
}

/** Optional `export` / `export default` before a top-level handler binding. */
const EXPORT_PREFIX = String.raw`(?:export\s+(?:default\s+)?)?`;

/** Advance `pos` past ASCII whitespace and line/block comments (linear time). */
function skipLeadingCommentsWhitespace(code: string, pos: number): number {
  let i = pos;
  while (i < code.length) {
    const ch = code[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }
    if (code.startsWith('//', i)) {
      const nl = code.indexOf('\n', i + 2);
      i = nl === -1 ? code.length : nl + 1;
      continue;
    }
    if (code.startsWith('/*', i)) {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    break;
  }
  return i;
}

function skipHorizontalWhitespace(code: string, pos: number): number {
  let i = pos;
  while (i < code.length && (code[i] === ' ' || code[i] === '\t' || code[i] === '\r')) i++;
  return i;
}

/** Start indices of handler declarations (`^`, or after `;`, newline, and optionally `{`). */
function handlerDeclStarts(code: string, allowBrace: boolean): number[] {
  const out: number[] = [];
  let last = -1;
  const add = (i: number): void => {
    if (i <= last) return;
    last = skipLeadingCommentsWhitespace(code, skipHorizontalWhitespace(code, i));
    out.push(last);
  };
  add(0);
  for (let i = 1; i < code.length; i++) {
    const prev = code[i - 1]!;
    if (prev === ';' || prev === '\n' || (allowBrace && prev === '{')) add(i);
  }
  return out;
}

interface NamedHandlerDecl {
  /** Offset of the declaration start. */
  at: number;
  params: string;
}

/**
 * Named handler declarations of one file, read once (#2031): looking each
 * referenced name up here replaces a scan of every declaration start per name.
 * Each list keeps the declarations in source order, so the first match is the
 * one the earlier per-name scans returned.
 */
interface NamedHandlerIndex {
  /** `function h(…)` declarations, also after `{`. */
  fn: Map<string, NamedHandlerDecl[]>;
  /** `const h = function (…)` and `const h = (…) =>` declarations. */
  expr: Map<string, Array<NamedHandlerDecl & { arrow: boolean }>>;
}

const FN_DECL = new RegExp(
  String.raw`^${EXPORT_PREFIX}(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)`,
);
const FUN_EXPR_DECL = new RegExp(
  String.raw`^${EXPORT_PREFIX}(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function(?:\s*\*)?\s*\(([^)]*)\)`,
);
const ARROW_DECL = new RegExp(
  String.raw`^${EXPORT_PREFIX}(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>`,
);

function namedHandlerIndex(code: string): NamedHandlerIndex {
  const fn = new Map<string, NamedHandlerDecl[]>();
  const expr = new Map<string, Array<NamedHandlerDecl & { arrow: boolean }>>();
  const push = <T>(map: Map<string, T[]>, name: string, value: T): void => {
    const list = map.get(name);
    if (list) list.push(value);
    else map.set(name, [value]);
  };
  for (const start of handlerDeclStarts(code, true)) {
    const m = FN_DECL.exec(code.slice(start));
    if (m) push(fn, m[1]!, { at: start, params: m[2]! });
  }
  for (const start of handlerDeclStarts(code, false)) {
    const text = code.slice(start);
    const f = FUN_EXPR_DECL.exec(text);
    if (f) {
      push(expr, f[1]!, { at: start, params: f[2]!, arrow: false });
      continue;
    }
    const a = ARROW_DECL.exec(text);
    if (a) push(expr, a[1]!, { at: start, params: a[2]!, arrow: true });
  }
  return { fn, expr };
}

function namedHandlerParamList(index: NamedHandlerIndex, localName: string): string | undefined {
  const fn = index.fn.get(localName)?.find(d => d.params);
  if (fn) return fn.params;
  return index.expr.get(localName)?.find(d => d.params)?.params;
}

export interface ExpressHandlerRequestParam {
  /** First parameter name of a registered Express handler when it is not `req` / `request` / `ctx`. */
  name: string;
  /** 1-based line of the handler's opening. */
  line: number;
  /** 1-based line of the handler body's closing brace (inclusive). */
  endLine: number;
}

/** Handler-scoped Express request alias (#2026). */
export interface ExpressHandlerRequestAlias {
  name: string;
  startLine: number;
  endLine: number;
}

function normalizeParamList(params: string): string {
  return params.replace(/\s+/g, ' ').trim();
}

const NEW_STATEMENT_LINE =
  /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function\b|class\b|const\b|let\b|var\b|import\b|app\.|router\.|[\w$]+\.(?:get|post|put|patch|delete|use)\s*\()/;

/** Single-line expression arrow body (ASI boundary); avoids super-linear `.*` + `\s*` regexes. */
function isSingleLineExpressionBody(line: string): boolean {
  if (!/^[^\S\n]*(?:[^\s;{}\n]|\/\/|\/\*)/.test(line)) return false;
  const trimmed = line.trimEnd();
  if (trimmed.length === 0) return false;
  const last = trimmed[trimmed.length - 1]!;
  return !'+,-?:&|='.includes(last);
}

/** End offset of an expression-bodied arrow (after `=>`), including multiline bodies without a semicolon. */
function expressionArrowBodyEnd(code: string, from: number): number {
  let pos = from;
  while (pos < code.length && /[^\S\n]/.test(code[pos]!)) pos++;
  let depth = 0;
  let quote: "'" | '"' | '`' | null = null;
  let sawExpr = false;
  let lineStart = pos;
  for (let i = pos; i < code.length; i++) {
    const c = code[i]!;
    if (quote) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === quote) quote = null;
      sawExpr = true;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      quote = c;
      sawExpr = true;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') {
      depth++;
      sawExpr = true;
      continue;
    }
    if (c === ')' || c === ']' || c === '}') {
      depth = Math.max(0, depth - 1);
      sawExpr = true;
      continue;
    }
    if (c === ';' && depth === 0) return i + 1;
    if (c === '\n' && depth === 0) {
      const line = code.slice(lineStart, i);
      if (!sawExpr && /^\s*$/.test(line)) {
        lineStart = i + 1;
        sawExpr = false;
        continue;
      }
      const rest = code.slice(i + 1);
      if (sawExpr && (isSingleLineExpressionBody(line) || /;\s*$/.test(line.trimEnd()))) {
        const first = /\S[^\n]*/.exec(rest)?.[0] ?? '';
        if (NEW_STATEMENT_LINE.test(first)) return i;
      }
      if (sawExpr && /;\s*$/.test(line)) return i + 1;
      lineStart = i + 1;
      sawExpr = false;
      continue;
    }
    if (!/\s/.test(c)) sawExpr = true;
  }
  return code.length;
}

/** `const h = (q, r) => expr` — no `{` body for {@link functionBodies}. */
function expressionArrowNamedHandler(
  code: string,
  index: NamedHandlerIndex,
  starts: readonly number[],
  localName: string,
  params: string,
): { startLine: number; endLine: number } | undefined {
  const norm = normalizeParamList(params);
  const decl = index.expr.get(localName)?.find(d => d.arrow && d.params && normalizeParamList(d.params) === norm);
  if (!decl) return undefined;
  const matchIndex = decl.at;
  const startLine = lineOf(starts, matchIndex);
  const afterArrow = code.indexOf('=>', matchIndex) + 2;
  const endPos = expressionArrowBodyEnd(code, afterArrow);
  const endLine = lineOf(starts, Math.max(afterArrow, endPos - 1));
  return { startLine, endLine: Math.max(startLine, endLine) };
}

const FN_DECL_BEFORE = new RegExp(String.raw`^${EXPORT_PREFIX}(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`);
const ARROW_DECL_BEFORE = new RegExp(
  String.raw`^${EXPORT_PREFIX}(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function(?:\s*\*)?\s*\(|\([^)]*\)\s*=>|\w+\s*=>)`,
);

/**
 * Function bodies by the name declared just before them (#2031), read once per
 * file: the text before each body is read one time instead of once per name.
 */
function namedHandlerBodies(
  masked: string,
  bodies: ReturnType<typeof functionBodies>,
): Map<string, Array<ReturnType<typeof functionBodies>[number]>> {
  const out = new Map<string, Array<ReturnType<typeof functionBodies>[number]>>();
  for (const b of bodies) {
    const before = masked.slice(Math.max(0, b.open - 400), b.open);
    const names = new Set<string>();
    for (const start of handlerDeclStarts(before, true)) {
      const m = FN_DECL_BEFORE.exec(before.slice(start));
      if (m) names.add(m[1]!);
    }
    for (const start of handlerDeclStarts(before, false)) {
      const m = ARROW_DECL_BEFORE.exec(before.slice(start));
      if (m) names.add(m[1]!);
    }
    for (const n of names) {
      const list = out.get(n);
      if (list) list.push(b);
      else out.set(n, [b]);
    }
  }
  return out;
}

/**
 * cognium-dev#2022 — Express handlers may name the request object anything
 * (`(q, res) => …`, `function h(q, r)`). Member reads on that name (`q.query`)
 * are the same client data as on `req`.
 */
export function expressHandlerRequestParams(code: string, maskedCode?: string): ExpressHandlerRequestParam[] {
  // Asked several times for one file, and per line of it.
  if (lastParams?.code !== code) lastParams = { code, params: readHandlerRequestParams(code, maskedCode) };
  return lastParams.params;
}

let lastParams: { code: string; params: ExpressHandlerRequestParam[] } | undefined;

function readHandlerRequestParams(code: string, maskedCode?: string): ExpressHandlerRequestParam[] {
  const masked = maskedCode ?? maskLiterals(code);
  if (!/\.\s*(?:get|post|put|patch|delete|all|head|options|use)\s*\(/.test(code)) return [];
  const starts = lineStarts(code);
  const bodies = functionBodies(masked, starts);
  const regs = expressRegistrations(code, masked);
  const out: ExpressHandlerRequestParam[] = [];
  const seen = new Set<string>();

  const add = (name: string, startLine: number, endLine: number): void => {
    if (!name || /^(?:req|request|ctx|res|response|next)$/.test(name)) return;
    const key = `${name}\0${startLine}\0${endLine}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ name, line: startLine, endLine });
  };

  for (const [s, e] of regs.inline) {
    const fn = bodies.filter((b) => b.open >= s && b.open < e).sort((a, b) => a.open - b.open)[0];
    if (!fn) continue;
    const name = aliasedExpressRequestParam(fn.params);
    if (name) add(name, fn.startLine, fn.endLine);
  }

  // One middleware is often named in every route of a file.
  const locals = new Set(regs.refs.map((ref) => ref.slice(ref.lastIndexOf('.') + 1)));
  const decls = locals.size > 0 ? namedHandlerIndex(masked) : undefined;
  let namedBodies: ReturnType<typeof namedHandlerBodies> | undefined;
  for (const local of locals) {
    const params = namedHandlerParamList(decls!, local);
    if (!params) continue;
    const name = aliasedExpressRequestParam(params);
    if (!name) continue;
    namedBodies ??= namedHandlerBodies(masked, bodies);
    const norm = normalizeParamList(params);
    const fn = namedBodies.get(local)?.find(b => normalizeParamList(b.params) === norm);
    if (fn) {
      add(name, fn.startLine, fn.endLine);
      continue;
    }
    const expr = expressionArrowNamedHandler(masked, decls!, starts, local, params);
    if (expr) add(name, expr.startLine, expr.endLine);
  }

  return out;
}

/** Registered Express handlers whose first parameter aliases `req`, with body line spans. */
export function expressHandlerRequestAliases(code: string, maskedCode?: string): ExpressHandlerRequestAlias[] {
  return expressHandlerRequestParams(code, maskedCode).map((p) => ({
    name: p.name,
    startLine: p.line,
    endLine: p.endLine,
  }));
}

/** Express handler request aliases in scope on `line` (1-based). */
export function expressHandlerAliasNamesAtLine(
  code: string,
  line: number,
  maskedCode?: string,
): ReadonlySet<string> {
  return buildExpressHandlerAliasIndex(code, maskedCode).namesAtLine(line);
}

/** Handler request aliases resolved once per file; use in per-line or per-declaration loops. */
export function buildExpressHandlerAliasIndex(
  code: string,
  maskedCode?: string,
): { namesAtLine(line: number): ReadonlySet<string> } {
  const aliases = expressHandlerRequestAliases(code, maskedCode);
  const empty = new Set<string>() as ReadonlySet<string>;
  return {
    namesAtLine(line: number): ReadonlySet<string> {
      let out: Set<string> | undefined;
      for (const a of aliases) {
        if (line < a.startLine || line > a.endLine) continue;
        (out ??= new Set()).add(a.name);
      }
      return out ?? empty;
    },
  };
}

/** @deprecated Prefer {@link expressHandlerAliasNamesAtLine}; union of all handler alias names. */
export function expressHandlerRequestParamNames(code: string, maskedCode?: string): ReadonlySet<string> {
  return new Set(expressHandlerRequestParams(code, maskedCode).map((p) => p.name));
}

/**
 * For each JS/TS file of a project, the names of its functions and methods
 * that another file registers as Express handlers through an import:
 * `router.get('/u', users.list)` with `users` imported from `./users` names
 * `list` in that file; `router.get('/u', list)` with `{ list }` imported
 * names `list`; a default import, and `const list = require('./list')`, name
 * the function the file exports as a whole.
 */
export function projectExpressHandlers(
  files: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLines: ReadonlyMap<string, readonly string[]>,
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const js = files.filter(f => f.analysis.meta.language === 'javascript' || f.analysis.meta.language === 'typescript');
  const known = new Set(js.map(f => f.file));
  const add = (file: string, name: string): void => {
    const set = out.get(file) ?? new Set<string>();
    set.add(name);
    out.set(file, set);
  };
  for (const f of js) {
    const lines = sourceLines.get(f.file);
    if (!lines) continue;
    const { refs } = expressRegistrations(lines.join('\n'));
    for (const ref of refs) {
      if (ref.startsWith('this.')) continue;
      const [head, ...rest] = ref.split('.');
      const member = rest[rest.length - 1];
      const imp = (f.analysis.imports ?? []).find(i => !i.is_type_only && (i.alias ?? i.imported_name) === head && i.from_package);
      if (!imp?.from_package) continue;
      const target = resolveJsRelativeModule(f.file, imp.from_package, known);
      if (!target || target === f.file) continue;
      if (member) add(target, member);
      else if (imp.imported_name === 'default' || imp.is_wildcard) {
        const name = defaultExportName(sourceLines.get(target) ?? []);
        if (name) add(target, name);
      } else add(target, imp.imported_name);
    }
  }
  return out;
}
