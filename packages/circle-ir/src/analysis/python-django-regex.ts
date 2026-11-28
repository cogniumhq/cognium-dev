/**
 * Django regex lookups with a pattern from the request (regex injection,
 * CWE-1333).
 *
 * A `__regex` / `__iregex` lookup hands its value to the database as a
 * regular expression, so a request value there lets the client choose the
 * pattern: a pattern that backtracks exponentially ties up the database.
 *
 *   Article.objects.filter(title__regex=request.GET['q'])
 *   Article.objects.exclude(body__iregex=pattern)        # pattern from the request
 *   Article.objects.filter(Q(**{f'{field}__{op}': value}))
 *
 * The last form is a regex lookup when the lookup name `op` can be `regex` or
 * `iregex`: it comes from the request as is, or from a module-level table
 * (`LOOKUPS[token]`, `LOOKUPS.get(token, 'exact')`) that has a `regex` or
 * `iregex` entry, directly or through a helper function (`field, op, value =
 * parse_filter(request.GET['q'])`) defined in the same file or, with a
 * `resolve` callback, in another module. `value` must come from the request
 * too.
 *
 * A query-language module is the other form: a helper whose module builds
 * `Q(**{f'{name}__{op}': value})` objects from the tokens of its input (a
 * PLY lex / yacc grammar, a hand-written tokenizer) and whose module-level
 * lookup table has a `regex` or `iregex` entry, and which returns a value
 * built from its parameter:
 *
 *   q = grammar.build(request.POST['q'])
 *   Note.objects.filter(q)
 *
 * The `Q` value it returns is a regex lookup with the client's pattern, so a
 * positional argument of `.filter` / `.exclude` / `.get` bound to that
 * result is one. When the helper's input is a parameter of the enclosing
 * function, the lookup is returned with `param` set and no request read:
 * the project step reports it at the callers that pass request data.
 *
 * The calls read are `.filter(…)`, `.exclude(…)`, `.get(…)` and `Q(…)`, with
 * keyword arguments, `**{…}` dictionaries and `**name` for a dictionary bound
 * in the same function. Values are followed through assignments, tuple
 * unpacking, subscripts, method calls on the value (`.strip()`, `.split()`),
 * `str(…)` and `x or '…'`; any other call (`re.escape(q)`, `clean(q)`) ends
 * them. A lookup name compared with `in` / `not in` / `==` before the call is
 * constrained to what it is compared with.
 *
 * Text-based, line-oriented reading of the module: no Node APIs.
 */

import type { CircleIR, TaintFlowInfo } from '../types/index.js';

/** A regex lookup with a pattern from the request: where the call is and where the pattern is read. */
export interface DjangoRegexLookup {
  sinkLine: number;
  sourceLine: number;
  /** `title__regex`, or the lookup's key as written (`f'{field}__{op}'`). */
  lookup: string;
  /** The call the lookup is an argument of: `filter`, `exclude`, `get` or `Q`. */
  method: string;
  /**
   * Set when the pattern is a parameter of the enclosing function rather than
   * a request read here (a query-language module's result): its name.
   * `sourceLine` is then the function's `def` line.
   */
  param?: string;
}

/**
 * What a helper returns, by tuple position: from its parameter, a
 * regex-capable table, or neither; `query` for a whole return value that is a
 * `Q` expression its module parses out of the parameter (see the module comment).
 */
export type HelperElement = 'param' | 'regex' | 'none' | 'unknown' | 'query';

/** Resolve a called helper (`parse_filter`, `filters.parse_filter`) to what it returns, or null. */
export type HelperResolver = (callee: string) => HelperElement[] | null;

interface Logical { line: number; indent: number; text: string }

/**
 * A value's provenance: the line its request read is on (null when not from
 * the request), and for a lookup name whether it can be `regex`. `param` is
 * the parameter of the enclosing function the value is (or is parsed from);
 * `query` marks a regex-capable `Q` expression parsed from the value.
 */
interface State { src: number | null; lookup: 'any' | 'regex' | 'none' | 'unknown'; param?: string; query?: true }

const UNKNOWN: State = { src: null, lookup: 'unknown' };
const REQUEST_BAGS: readonly string[] = [
  'GET', 'POST', 'args', 'form', 'values', 'json', 'data', 'query_params', 'get_json', 'body', 'COOKIES', 'cookies', 'headers',
];
const SINK_CALLS: ReadonlySet<string> = new Set(['filter', 'exclude', 'get', 'Q']);
const REGEX_WORDS: ReadonlySet<string> = new Set(['regex', 'iregex']);

function isIdentStart(ch: string | undefined): boolean {
  return ch !== undefined && (ch === '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'));
}
function isIdentChar(ch: string | undefined): boolean {
  return isIdentStart(ch) || (ch !== undefined && ch >= '0' && ch <= '9');
}
function isIdentifier(s: string): boolean {
  if (!isIdentStart(s[0])) return false;
  for (const ch of s) if (!isIdentChar(ch)) return false;
  return true;
}

/** Join physical lines into statements (open brackets continue a line); comments dropped. */
export function logicalLines(lines: readonly string[]): Logical[] {
  const out: Logical[] = [];
  let cur: Logical | null = null;
  let depth = 0;
  let triple = '';
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    let text = '';
    let quote = '';
    for (let k = 0; k < raw.length; k++) {
      const ch = raw[k];
      if (triple) {
        if (raw.startsWith(triple, k)) { text += triple; k += 2; triple = ''; } else text += ch;
        continue;
      }
      if (quote) {
        text += ch;
        if (ch === '\\') { text += raw[k + 1] ?? ''; k++; continue; }
        if (ch === quote) quote = '';
        continue;
      }
      if (ch === '#') break;
      if ((ch === '"' || ch === "'") && raw.startsWith(ch.repeat(3), k)) { triple = ch.repeat(3); text += triple; k += 2; continue; }
      if (ch === '"' || ch === "'") quote = ch;
      else if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      text += ch;
    }
    if (cur) cur.text += ' ' + text.trim();
    else if (text.trim() !== '') {
      let indent = 0;
      while (raw[indent] === ' ' || raw[indent] === '\t') indent++;
      cur = { line: i + 1, indent, text: text.trim() };
    }
    if (cur && depth === 0 && !triple && !cur.text.endsWith('\\')) { out.push(cur); cur = null; }
  }
  if (cur) out.push(cur);
  return out;
}

/** Split at top-level occurrences of `sep` (outside brackets and strings). */
function splitTop(text: string, sep: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote = '';
  let start = 0;
  for (let k = 0; k < text.length; k++) {
    const ch = text[k];
    if (quote) {
      if (ch === '\\') { k++; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && text.startsWith(sep, k)) {
      out.push(text.slice(start, k).trim());
      start = k + sep.length;
      k += sep.length - 1;
    }
  }
  out.push(text.slice(start).trim());
  return out.filter((p) => p !== '');
}

/** Index of the bracket closing the one opened at `open`, or -1. */
function closeOf(text: string, open: number): number {
  let depth = 0;
  let quote = '';
  for (let k = open; k < text.length; k++) {
    const ch = text[k];
    if (quote) {
      if (ch === '\\') { k++; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') { if (--depth === 0) return k; }
  }
  return -1;
}

/** A plain Python string literal's value (`'x'`, `"x"`, with `r`/`u`/`b` prefixes); null for anything else. */
function stringLiteral(text: string): string | null {
  let t = text.trim();
  while (t.length > 0 && 'rRuUbB'.includes(t[0]) && (t[1] === "'" || t[1] === '"' || 'rRuUbB'.includes(t[1]))) t = t.slice(1);
  const q = t[0];
  if ((q !== "'" && q !== '"') || t.length < 2 || t[t.length - 1] !== q) return null;
  const body = t.slice(1, -1);
  return body.includes(q) ? null : body;
}

/** An f-string's template text (`f'{a}__{b}'` → `{a}__{b}`); null when not an f-string. */
function fStringBody(text: string): string | null {
  const t = text.trim();
  let k = 0;
  let f = false;
  while (k < 2 && 'fFrR'.includes(t[k] ?? '#')) { if (t[k] === 'f' || t[k] === 'F') f = true; k++; }
  const q = t[k];
  if (!f || (q !== "'" && q !== '"') || t[t.length - 1] !== q) return null;
  return t.slice(k + 1, -1);
}

function mentions(text: string, name: string): boolean {
  let at = text.indexOf(name);
  while (at >= 0) {
    if (!isIdentChar(text[at - 1]) && text[at - 1] !== '.' && !isIdentChar(text[at + name.length])) return true;
    at = text.indexOf(name, at + 1);
  }
  return false;
}

/** Does the expression read the request (`request.GET`, `request.args`, `request.get_json()`, …)? */
function readsRequest(expr: string): boolean {
  let at = expr.indexOf('request.');
  while (at >= 0) {
    if (!isIdentChar(expr[at - 1]) && expr[at - 1] !== '.') {
      const rest = expr.slice(at + 'request.'.length);
      if (REQUEST_BAGS.some((b) => rest.startsWith(b) && !isIdentChar(rest[b.length]))) return true;
    }
    at = expr.indexOf('request.', at + 1);
  }
  return false;
}

/** Module-level dictionaries of string values: name → the values. */
function moduleTables(logical: readonly Logical[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const l of logical) {
    if (l.indent !== 0) continue;
    const eq = l.text.indexOf('=');
    if (eq <= 0 || l.text[eq + 1] === '=') continue;
    let name = l.text.slice(0, eq).trim();
    const colon = name.indexOf(':');
    if (colon > 0) name = name.slice(0, colon).trim();
    const rhs = l.text.slice(eq + 1).trim();
    if (!isIdentifier(name) || rhs[0] !== '{' || closeOf(rhs, 0) !== rhs.length - 1) continue;
    const values: string[] = [];
    for (const pair of splitTop(rhs.slice(1, -1), ',')) {
      const kv = splitTop(pair, ':');
      const v = kv.length === 2 ? stringLiteral(kv[1]) : null;
      if (v !== null) values.push(v);
    }
    out.set(name, values);
  }
  return out;
}

/** `TABLE[key]` / `TABLE.get(key[, default])` → its parts; null otherwise. */
function tableLookup(expr: string): { table: string; key: string; fallback?: string } | null {
  const e = expr.trim();
  let k = 0;
  while (isIdentChar(e[k])) k++;
  const table = e.slice(0, k);
  if (!isIdentifier(table)) return null;
  if (e[k] === '[' && closeOf(e, k) === e.length - 1) return { table, key: e.slice(k + 1, -1) };
  if (e.startsWith('.get(', k) && closeOf(e, k + 4) === e.length - 1) {
    const args = splitTop(e.slice(k + 5, -1), ',');
    if (args.length === 0 || args.length > 2) return null;
    return { table, key: args[0], ...(args[1] !== undefined ? { fallback: args[1] } : {}) };
  }
  return null;
}

/**
 * The name a value is carried by: `x`, `x.attr`, `x[i]`, `x.strip()`,
 * `x.split(' ')[1]`, `str(x)`, `x or 'default'`; null for anything else.
 */
function carrier(expr: string): string | null {
  let e = expr.trim();
  for (let guard = 0; guard < 6; guard++) {
    const or = splitTop(e, ' or ');
    if (or.length === 2 && stringLiteral(or[1]) !== null) { e = or[0]; continue; }
    if (e.startsWith('str(') && closeOf(e, 3) === e.length - 1) { e = e.slice(4, -1).trim(); continue; }
    if (e.startsWith('(') && closeOf(e, 0) === e.length - 1) { e = e.slice(1, -1).trim(); continue; }
    break;
  }
  let k = 0;
  while (isIdentChar(e[k])) k++;
  const root = e.slice(0, k);
  if (!isIdentifier(root)) return null;
  while (k < e.length) {
    if (e[k] === '.') {
      const s = ++k;
      while (isIdentChar(e[k])) k++;
      if (k === s) return null;
    } else if (e[k] === '(' || e[k] === '[') {
      // A call only as a method of the value (`x.strip()`), not `f(x)`.
      if (e[k] === '(' && e[k - 1] !== undefined && !isIdentChar(e[k - 1])) return null;
      if (e[k] === '(' && !e.slice(0, k).includes('.')) return null;
      const c = closeOf(e, k);
      if (c < 0) return null;
      k = c + 1;
    } else return null;
  }
  return root;
}

interface Scope {
  env: Map<string, State>;
  tables: ReadonlyMap<string, string[]>;
}

function tableCanBeRegex(values: readonly string[]): boolean {
  return values.some((v) => REGEX_WORDS.has(v));
}

function evalExpr(expr: string, line: number, scope: Scope): State {
  const e = expr.trim();
  const lit = stringLiteral(e);
  if (lit !== null) return { src: null, lookup: REGEX_WORDS.has(lit) ? 'regex' : 'none' };
  const t = tableLookup(e);
  if (t && scope.tables.has(t.table)) {
    const key = evalExpr(t.key, line, scope);
    if (key.src === null) return { src: null, lookup: 'none' };
    const fallback = t.fallback !== undefined ? stringLiteral(t.fallback) : null;
    const regex = tableCanBeRegex(scope.tables.get(t.table)!) || (fallback !== null && REGEX_WORDS.has(fallback));
    return { src: key.src, lookup: regex ? 'regex' : 'none' };
  }
  if (readsRequest(e)) {
    // The request read must carry into the value: `request.GET['q']`, `request.GET.get('q', '')`, `.split()` of one.
    const c = carrier(e);
    if (c === 'request') return { src: line, lookup: 'any' };
    return UNKNOWN;
  }
  const c = carrier(e);
  if (c) return scope.env.get(c) ?? UNKNOWN;
  const f = fStringBody(e);
  if (f !== null) {
    for (const [name, st] of scope.env) if (st.src !== null && mentions(f, name)) return { src: st.src, lookup: 'any' };
  }
  return UNKNOWN;
}

/** The callee of a call expression that is all of `expr` (`parse_filter(…)`, `filters.parse_filter(…)`), with its arguments. */
function callOf(expr: string): { callee: string; args: string[] } | null {
  const e = expr.trim();
  const open = e.indexOf('(');
  if (open <= 0 || closeOf(e, open) !== e.length - 1) return null;
  const callee = e.slice(0, open).trim();
  if (!callee.split('.').every(isIdentifier)) return null;
  return { callee, args: splitTop(e.slice(open + 1, -1), ',') };
}

/** The targets of an assignment statement (`a = …`, `a, b = …`, `(a, b) = …`, `a: T = …`), with the right-hand side. */
function assignment(text: string): { targets: string[]; rhs: string } | null {
  let depth = 0;
  let quote = '';
  for (let k = 0; k < text.length; k++) {
    const ch = text[k];
    if (quote) {
      if (ch === '\\') { k++; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && ch === '=' && text[k + 1] !== '=' && !'=!<>+-*/%&|^:@'.includes(text[k - 1] ?? '')) {
      let lhs = text.slice(0, k).trim();
      if (lhs.startsWith('(') && lhs.endsWith(')')) lhs = lhs.slice(1, -1);
      const targets = splitTop(lhs, ',').map((x) => {
        const colon = x.indexOf(':');
        return (colon > 0 ? x.slice(0, colon) : x).trim();
      });
      if (!targets.every(isIdentifier)) return null;
      return { targets, rhs: text.slice(k + 1).trim() };
    }
  }
  return null;
}

/** String literals a name is compared with before `line` (`op in ('a', 'b')`, `op == 'x'`); null when it is not compared. */
function comparedWith(body: readonly Logical[], name: string, line: number): string[] | null {
  let out: string[] | null = null;
  for (const l of body) {
    if (l.line >= line) break;
    const t = l.text;
    for (const op of [' not in ', ' in ', ' == ', ' != ']) {
      let at = t.indexOf(name + op);
      while (at >= 0) {
        if (!isIdentChar(t[at - 1]) && t[at - 1] !== '.') {
          out ??= [];
          const rest = t.slice(at + name.length + op.length).trim();
          const lit = stringLiteral(rest.split(/[\s:)]/)[0] ?? '');
          if (lit !== null) out.push(lit);
          else if (rest[0] === '(' || rest[0] === '[' || rest[0] === '{') {
            const c = closeOf(rest, 0);
            for (const part of splitTop(rest.slice(1, c < 0 ? undefined : c), ',')) {
              const v = stringLiteral(part);
              if (v !== null) out.push(v);
            }
          }
        }
        at = t.indexOf(name + op, at + 1);
      }
    }
  }
  return out;
}

/** The calls in a statement whose method name is one of `names`, with their argument text. */
function callsIn(text: string, names: ReadonlySet<string>): Array<{ name: string; args: string }> {
  const out: Array<{ name: string; args: string }> = [];
  for (let k = 0; k < text.length; k++) {
    if (!isIdentStart(text[k]) || isIdentChar(text[k - 1])) continue;
    let e = k;
    while (isIdentChar(text[e])) e++;
    const name = text.slice(k, e);
    if (text[e] === '(' && names.has(name) && (name === 'Q' || text[k - 1] === '.')) {
      const c = closeOf(text, e);
      if (c > e) out.push({ name, args: text.slice(e + 1, c) });
    }
    k = e - 1;
  }
  return out;
}

interface FunctionBlock { name: string; params: string[]; line: number; body: Logical[] }

function functions(logical: readonly Logical[]): FunctionBlock[] {
  const out: FunctionBlock[] = [];
  for (let i = 0; i < logical.length; i++) {
    const l = logical[i];
    let t = l.text;
    if (t.startsWith('async ')) t = t.slice(6).trim();
    if (!t.startsWith('def ')) continue;
    const open = t.indexOf('(');
    const close = open > 0 ? closeOf(t, open) : -1;
    if (close < 0) continue;
    const params = splitTop(t.slice(open + 1, close), ',')
      .map((p) => p.split('=')[0].split(':')[0].replace('*', '').replace('*', '').trim())
      .filter((p) => isIdentifier(p) && p !== 'self' && p !== 'cls');
    const body: Logical[] = [];
    for (let j = i + 1; j < logical.length && logical[j].indent > l.indent; j++) body.push(logical[j]);
    out.push({ name: t.slice(4, open).trim(), params, line: l.line, body });
  }
  return out;
}

/**
 * A value carried as is (`value`, `p[3]`, `tok.value.strip()`): a carrier
 * (see `carrier`) with no call that takes a name as its argument
 * (`re.escape(value)`, `escape_regex(tok.value)` are not).
 */
function rawValue(expr: string): boolean {
  if (carrier(expr) === null) return false;
  for (let k = expr.indexOf('('); k >= 0; k = expr.indexOf('(', k + 1)) {
    const c = closeOf(expr, k);
    const inner = expr.slice(k + 1, c < 0 ? undefined : c).replace(/(['"])(?:(?!\1)[^\\]|\\.)*\1/g, '');
    if (/[A-Za-z_]/.test(inner)) return false;
  }
  return true;
}

/**
 * Does the module build regex-capable `Q` lookups from parsed data: a
 * `Q(**{f'…__{name}': value})` whose value is not passed through a call such
 * as `re.escape`, where the lookup name `{name}` can be `regex` / `iregex`
 * because a module-level lookup table has such an entry? A literal
 * `f'…__regex'` / `f'…__iregex'` key needs no table.
 */
function buildsRegexQueries(logical: readonly Logical[], tables: ReadonlyMap<string, string[]>): boolean {
  const regexTable = [...tables.values()].some(tableCanBeRegex);
  for (const l of logical) {
    for (const call of callsIn(l.text, new Set(['Q']))) {
      for (const arg of splitTop(call.args, ',')) {
        if (!arg.startsWith('**')) continue;
        const dict = arg.slice(2).trim();
        if (dict[0] !== '{' || closeOf(dict, 0) !== dict.length - 1) continue;
        for (const pair of splitTop(dict.slice(1, -1), ',')) {
          const kv = splitTop(pair, ':');
          const f = kv.length === 2 ? fStringBody(kv[0]) : null;
          if (f === null || !rawValue(kv[1])) continue;
          const suffix = f.slice(f.lastIndexOf('__') + 2);
          if (f.includes('__') && (REGEX_WORDS.has(suffix) || (regexTable && /^\{\s*[A-Za-z_]\w*\s*\}$/.test(suffix)))) return true;
        }
      }
    }
  }
  return false;
}

/** What a helper returns by tuple position, read from its `return` statements. */
function summarise(fn: FunctionBlock, tables: ReadonlyMap<string, string[]>, buildsQueries = false): HelperElement[] | null {
  const scope: Scope = { env: new Map(), tables };
  for (const p of fn.params) scope.env.set(p, { src: fn.line, lookup: 'any' });
  let result: HelperElement[] | null = null;
  for (const l of fn.body) {
    // A parser module's entry point: one returned call that takes a parameter
    // (`return _yacc.parse(text, lexer=_lexer)`).
    const ret = l.text.startsWith('return ') ? l.text.slice(7).trim() : '';
    const parse = buildsQueries && ret ? callOf(ret) : null;
    if (parse && parse.args.some((a) => fn.params.some((p) => mentions(a, p)))) {
      result = ['query'];
      continue;
    }
    if (l.text.startsWith('return ')) {
      const parts = splitTop(l.text.slice(7).replace(/^\(|\)$/g, ''), ',');
      const elems = parts.map((part): HelperElement => {
        const st = evalExpr(part, l.line, scope);
        if (st.lookup === 'regex') return 'regex';
        if (st.lookup === 'none') return 'none';
        return st.src !== null ? 'param' : 'unknown';
      });
      const rank: Record<HelperElement, number> = { query: 4, param: 3, regex: 2, unknown: 1, none: 0 };
      result = result === null ? elems : result.map((r, k) => (rank[elems[k] ?? 'unknown'] > rank[r] ? elems[k] ?? r : r));
      continue;
    }
    bind(l, scope, () => null);
  }
  return result;
}

/** Apply one statement's assignment to the scope. */
function bind(l: Logical, scope: Scope, resolve: HelperResolver): void {
  const a = assignment(l.text);
  if (!a) return;
  const call = callOf(a.rhs);
  const summary = call ? resolve(call.callee) : null;
  if (a.targets.length === 1) {
    // `q = grammar.build(text)`: a `Q` parsed from the argument.
    if (call && summary?.length === 1 && summary[0] === 'query' && call.args[0] !== undefined) {
      const arg = evalExpr(call.args[0], l.line, scope);
      if (arg.src !== null || arg.param !== undefined) {
        scope.env.set(a.targets[0], { src: arg.src, lookup: 'none', query: true, ...(arg.param !== undefined ? { param: arg.param } : {}) });
        return;
      }
    }
    scope.env.set(a.targets[0], evalExpr(a.rhs, l.line, scope));
    return;
  }
  if (call && summary) {
    const arg = call.args[0] !== undefined ? evalExpr(call.args[0], l.line, scope) : UNKNOWN;
    a.targets.forEach((t, k) => {
      const el = summary[k] ?? 'unknown';
      if (arg.src === null || el === 'none' || el === 'unknown') scope.env.set(t, { src: null, lookup: el === 'none' ? 'none' : 'unknown' });
      else scope.env.set(t, { src: arg.src, lookup: el === 'regex' ? 'regex' : 'any' });
    });
    return;
  }
  // `a, b = request.GET['q'].split(',')`: every target carries the read.
  const whole = evalExpr(a.rhs, l.line, scope);
  for (const t of a.targets) scope.env.set(t, whole.src !== null ? { src: whole.src, lookup: 'any' } : UNKNOWN);
}

/** The key of a regex lookup in a dictionary entry, or null: `'title__regex'`, or `f'…__{op}'` with `op` able to be `regex`. */
function regexKey(key: string, l: Logical, fn: FunctionBlock, scope: Scope): boolean {
  const lit = stringLiteral(key);
  if (lit !== null) return REGEX_WORDS.has(lit.slice(lit.lastIndexOf('__') + 2)) && lit.includes('__');
  const f = fStringBody(key);
  if (f === null || !f.endsWith('}')) return false;
  const open = f.lastIndexOf('{');
  if (open < 2 || f.slice(open - 2, open) !== '__') return false;
  const name = f.slice(open + 1, -1).trim();
  if (!isIdentifier(name)) return false;
  const st = scope.env.get(name);
  if (!st || (st.lookup !== 'any' && st.lookup !== 'regex')) return false;
  if (st.lookup === 'any' && st.src === null) return false;
  const compared = comparedWith(fn.body, name, l.line);
  return compared === null || compared.some((v) => REGEX_WORDS.has(v));
}

/**
 * Regex lookups in the module whose pattern comes from the request. `resolve`
 * answers for helpers defined in other modules; helpers defined in this
 * module are read here.
 */
export function findDjangoRegexLookups(code: string, resolve?: HelperResolver): DjangoRegexLookup[] {
  if (!code.includes('regex') && !code.includes('**') && !(resolve && /\.(?:filter|exclude|get)\s*\(/.test(code))) return [];
  const logical = logicalLines(code.split('\n'));
  const tables = moduleTables(logical);
  const fns = functions(logical);
  const buildsQueries = buildsRegexQueries(logical, tables);
  const local = new Map<string, HelperElement[] | null>();
  const resolver: HelperResolver = (callee) => {
    const fn = callee.includes('.') ? undefined : fns.find((f) => f.name === callee);
    if (fn) {
      if (!local.has(callee)) { local.set(callee, null); local.set(callee, summarise(fn, tables, buildsQueries)); }
      return local.get(callee) ?? null;
    }
    return resolve ? resolve(callee) : null;
  };
  const out: DjangoRegexLookup[] = [];
  for (const fn of fns) {
    const scope: Scope = { env: new Map(), tables };
    for (const p of fn.params) scope.env.set(p, { src: null, lookup: 'unknown', param: p });
    const dicts = new Map<string, string>();
    for (const l of fn.body) {
      for (const call of callsIn(l.text, SINK_CALLS)) {
        for (const arg of splitTop(call.args, ',')) {
          // `Note.objects.filter(q)` with `q` a parsed regex-capable `Q`.
          const positional = !arg.startsWith('**') && !/^[A-Za-z_]\w*\s*=(?!=)/.test(arg) ? carrier(arg) : null;
          const q = positional !== null && positional === arg.trim() ? scope.env.get(positional) : undefined;
          if (q?.query && call.name !== 'Q' && !out.some((o) => o.sinkLine === l.line)) {
            out.push({
              sinkLine: l.line,
              sourceLine: q.src ?? fn.line,
              lookup: positional!,
              method: call.name,
              ...(q.src === null && q.param !== undefined ? { param: q.param } : {}),
            });
            continue;
          }
          const pairs: Array<{ key: string; value: string }> = [];
          if (arg.startsWith('**')) {
            const rest = arg.slice(2).trim();
            const dict = rest[0] === '{' ? rest : dicts.get(rest);
            if (dict && dict[0] === '{' && closeOf(dict, 0) === dict.length - 1) {
              for (const pair of splitTop(dict.slice(1, -1), ',')) {
                const kv = splitTop(pair, ':');
                if (kv.length === 2) pairs.push({ key: kv[0], value: kv[1] });
              }
            }
          } else {
            const eq = arg.indexOf('=');
            const name = eq > 0 ? arg.slice(0, eq).trim() : '';
            if (isIdentifier(name) && arg[eq + 1] !== '=') pairs.push({ key: `'${name}'`, value: arg.slice(eq + 1) });
          }
          for (const { key, value } of pairs) {
            if (!regexKey(key, l, fn, scope)) continue;
            const v = evalExpr(value, l.line, scope);
            if (v.src === null) continue;
            if (out.some((o) => o.sinkLine === l.line)) continue;
            out.push({ sinkLine: l.line, sourceLine: v.src, lookup: stringLiteral(key) ?? key, method: call.name });
          }
        }
      }
      const a = assignment(l.text);
      if (a && a.targets.length === 1 && a.rhs[0] === '{') dicts.set(a.targets[0], a.rhs);
      bind(l, scope, resolver);
    }
  }
  return out;
}

interface ParsedModule { fns: FunctionBlock[]; tables: Map<string, string[]>; buildsQueries: boolean }

/** Modules read for helper summaries, per project file map: every importing file shares them. */
const PARSED_MODULES = new WeakMap<ReadonlyMap<string, string>, Map<string, ParsedModule>>();

function parsedModules(files: ReadonlyMap<string, string>): Map<string, ParsedModule> {
  let m = PARSED_MODULES.get(files);
  if (!m) PARSED_MODULES.set(files, m = new Map());
  return m;
}

/**
 * The resolver for helpers imported from other modules of a project:
 * `from .filters import parse_filter`, `from app.filters import parse_filter`,
 * `from . import filters` / `import app.filters as filters` then
 * `filters.parse_filter(…)`. `files` maps each project Python file's path
 * (`/`-separated) to its source.
 */
export function projectHelperResolver(file: string, code: string, files: ReadonlyMap<string, string>): HelperResolver {
  const imports = new Map<string, { module: string; name: string | null }>();
  for (const l of logicalLines(code.split('\n'))) {
    if (l.indent !== 0) continue;
    const t = l.text;
    if (t.startsWith('from ')) {
      const imp = t.indexOf(' import ');
      if (imp < 0) continue;
      const module = t.slice(5, imp).trim();
      for (const part of splitTop(t.slice(imp + 8).replace(/^\(|\)$/g, ''), ',')) {
        const [name, alias] = part.split(' as ').map((x) => x.trim());
        if (!isIdentifier(name)) continue;
        // `from . import filters` names a module; `from .filters import parse_filter` a function.
        imports.set(alias ?? name, { module, name });
      }
    } else if (t.startsWith('import ')) {
      for (const part of splitTop(t.slice(7), ',')) {
        const [module, alias] = part.split(' as ').map((x) => x.trim());
        imports.set(alias ?? module, { module, name: null });
      }
    }
  }
  const dir = file.slice(0, file.lastIndexOf('/'));
  const moduleFile = (module: string): string | undefined => {
    let base: string;
    let rel = module;
    if (rel.startsWith('.')) {
      let up = dir;
      let k = 1;
      while (rel[k] === '.') { up = up.slice(0, up.lastIndexOf('/')); k++; }
      rel = rel.slice(k);
      base = rel ? `${up}/${rel.split('.').join('/')}` : up;
      for (const c of [`${base}.py`, `${base}/__init__.py`]) if (files.has(c)) return c;
      return undefined;
    }
    const tail = `/${module.split('.').join('/')}`;
    for (const f of files.keys()) if (f.endsWith(`${tail}.py`) || f.endsWith(`${tail}/__init__.py`)) return f;
    return undefined;
  };
  const summaries = new Map<string, HelperElement[] | null>();
  const parsed = parsedModules(files);
  return (callee) => {
    const dot = callee.lastIndexOf('.');
    const head = dot > 0 ? callee.slice(0, dot) : callee;
    const fnName = dot > 0 ? callee.slice(dot + 1) : callee;
    const imp = imports.get(head);
    if (!imp) return null;
    let target: string | undefined;
    if (dot > 0) {
      // `filters.parse_filter`: `filters` is a module, imported directly or from a package.
      target = imp.name !== null ? moduleFile(`${imp.module}${imp.module.endsWith('.') ? '' : '.'}${imp.name}`) ?? moduleFile(imp.module) : moduleFile(imp.module);
    } else {
      if (imp.name === null) return null;
      target = moduleFile(imp.module);
    }
    if (!target || target === file) return null;
    const key = `${target}#${fnName}`;
    if (summaries.has(key)) return summaries.get(key) ?? null;
    summaries.set(key, null);
    let mod = parsed.get(target);
    if (!mod) {
      const logical = logicalLines(files.get(target)!.split('\n'));
      const tables = moduleTables(logical);
      mod = { fns: functions(logical), tables, buildsQueries: buildsRegexQueries(logical, tables) };
      parsed.set(target, mod);
    }
    const fn = mod.fns.find((f) => f.name === fnName && f.body.length > 0);
    const s = fn ? summarise(fn, mod.tables, mod.buildsQueries) : null;
    summaries.set(key, s);
    return s;
  };
}

/**
 * Project step: a regex lookup whose lookup name or pattern comes from a
 * helper in another module (`field, op, value = parse_filter(request.GET['q'])`
 * with `parse_filter` imported, or a `Q` from a query-language module). Adds the `redos` sink and the flow from the request read to each
 * file's taint result, unless the file already has one on that line. A
 * lookup fed by a parameter of its function gets the sink only: the
 * cross-file phase that runs next links the callers that pass request data.
 */
export function addProjectDjangoRegexFlows(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, readonly string[]>,
): void {
  const files = new Map<string, string>();
  for (const fa of fileAnalyses) {
    if (fa.analysis.meta.language !== 'python') continue;
    const lines = sourceLinesByFile.get(fa.file);
    if (lines) files.set(fa.file.split('\\').join('/'), lines.join('\n'));
  }
  if (files.size < 2) return;
  for (const fa of fileAnalyses) {
    const path = fa.file.split('\\').join('/');
    const code = files.get(path);
    if (code === undefined || (!code.includes('regex') && !code.includes('**') && !/\.(?:filter|exclude|get)\s*\(/.test(code))) continue;
    const taint = fa.analysis.taint;
    const addSink = (r: DjangoRegexLookup): void => {
      if (taint.sinks.some((s) => s.line === r.sinkLine && s.type === 'redos')) return;
      taint.sinks.push({
        type: 'redos', cwe: 'CWE-1333', line: r.sinkLine, confidence: 0.9, method: r.method,
        location: `Django regex lookup ${r.lookup} at line ${r.sinkLine}`,
      });
    };
    for (const r of findDjangoRegexLookups(code, projectHelperResolver(path, code, files))) {
      if (taint.flows?.some((f) => f.sink_line === r.sinkLine && f.sink_type === 'redos')) continue;
      if (r.param !== undefined) { addSink(r); continue; }
      const src = taint.sources.find((s) => s.line === r.sourceLine && s.type !== 'interprocedural_param');
      if (!src) continue;
      addSink(r);
      const flow: TaintFlowInfo = {
        source_line: src.line,
        sink_line: r.sinkLine,
        source_type: src.type,
        sink_type: 'redos',
        path: [
          { variable: src.variable ?? 'pattern', line: src.line, type: 'source' },
          { variable: src.variable ?? 'pattern', line: r.sinkLine, type: 'sink' },
        ],
        confidence: (src.confidence ?? 1) * 0.9,
        sanitized: false,
      };
      taint.flows = [...(taint.flows ?? []), flow];
    }
  }
}
