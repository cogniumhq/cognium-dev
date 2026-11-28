/**
 * Express query values used as strings without a type check (CWE-1287).
 *
 * Express parses the query string with `qs`: `?x[]=a&x[]=b` gives `req.query.x`
 * an array and `?x[k]=v` an object. A string check then answers for the wrong
 * shape: `['../etc/passwd'].includes('..')` is false, so an array slips past a
 * substring deny-list, and a TypeScript `as string` cast checks nothing at
 * runtime. Two shapes are reported, each as a low-severity flow from the
 * `req.query` read:
 *
 *   1. `const f = req.query.filter as string` (or `<string>req.query.filter`,
 *      or the cast inline in a call), then the value is passed to a call or
 *      has a method called on it. The flow ends at that use.
 *   2. The value is passed to a same-file helper that applies string checks
 *      to its parameter (`.includes`, `.indexOf`, `.startsWith`, `.endsWith`,
 *      `.match`, a regex `.test`), in an `if` / ternary condition, and is used
 *      afterwards: `if (!isSafe(name)) return …; send(name)`. The flow ends at
 *      the helper call.
 *
 * Not reported: a `typeof x === 'string'` or `Array.isArray(x)` check of the
 * value (or of the `req.query` field) in the function, a `String(…)`
 * conversion, a schema parse (zod / joi / yup) whose result is used instead,
 * and `req.params` (always a string). Only a function whose first parameter
 * is named `req` / `request` and that has a second parameter is considered.
 *
 * Lines are matched in a compacted form (`compact`): runs of whitespace are
 * one space, and none is left next to punctuation, so the patterns need no
 * optional whitespace.
 */

import type { TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { functionBodies, lineStarts, openParen, trailingIdentifier, withoutReturnType } from './js-source-text.js';

export const UNTYPED_QUERY_SINK = 'improper_type_validation' as const;
const CONFIDENCE = 0.6;

const IDENT = String.raw`[A-Za-z_$][\w$]*`;
/** `<req>.query.x`, `<req>.query?.x`, `<req>.query['x']` in compacted text, for the request parameter `req`. */
function queryRead(req: string): string {
  const r = esc(req);
  return String.raw`${r}\.query(?:\?\.|\.)(${IDENT})|${r}\.query(?:\?\.)?\[['"](${IDENT})['"]\]`;
}
const STRING_CHECKS = ['includes', 'indexOf', 'lastIndexOf', 'startsWith', 'endsWith', 'match'];

/** `text` with whitespace runs as one space and none beside punctuation. */
export function compact(text: string): string {
  return text.replace(/\s+/g, ' ').replace(/ ?([.,;:()[\]{}=<>?!&|+*/%-]) ?/g, '$1').trim();
}

interface Hit {
  sourceLine: number;
  sinkLine: number;
  variable: string;
  what: string;
}

function esc(name: string): string {
  return name.replace(/[$]/g, '\\$');
}

function mentions(text: string, name: string): boolean {
  return new RegExp(String.raw`(?<![\w$.])${name.split('.').map(esc).join('\\.')}(?![\w$])`).test(text);
}

/** Top-level parameters of a parameter list (`a: Request<{}, {}>, b` → two). */
function splitParams(list: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < list.length; i++) {
    const c = list[i];
    if (c === '(' || c === '[' || c === '{' || c === '<') depth++;
    else if ((c === ')' || c === ']' || c === '}' || c === '>') && list[i - 1] !== '=') depth--;
    else if (c === ',' && depth === 0) { out.push(list.slice(start, i)); start = i + 1; }
  }
  if (list.slice(start).trim() !== '') out.push(list.slice(start));
  return out;
}

/** A parameter's name: `name`, `name: T`, `name = d`, `name?: T`, `...name`. */
function paramName(param: string): string {
  let p = param.trim();
  if (p.startsWith('...')) p = p.slice(3);
  const cut = p.search(/[?:=]/);
  return (cut >= 0 ? p.slice(0, cut) : p).trim();
}

/** A type check of `name` (`typeof name === 'string'`, `Array.isArray(name)`) in compacted `body`. */
function typeChecked(body: string, name: string): boolean {
  const n = name.split('.').map(esc).join(String.raw`\??\.`);
  return new RegExp(String.raw`typeof ?\(?${n}\)?[!=]==?['"\`](?:string|object)['"\`]|['"\`](?:string|object)['"\`][!=]==?typeof ?\(?${n}(?![\w$])|Array\.isArray\(${n}\)`).test(body);
}

/** The name a function body is bound to: `function f(…)`, `const f = (…) =>`, `const f = function (…)`. */
function functionName(head: string): string | undefined {
  let h = head.trimEnd();
  const arrow = h.endsWith('=>');
  if (arrow) h = h.slice(0, -2).trimEnd();
  h = withoutReturnType(h);
  if (h.endsWith(')')) {
    const k = openParen(h);
    if (k < 0) return undefined;
    h = h.slice(0, k).trimEnd();
  } else if (arrow) {
    const p = trailingIdentifier(h);
    if (!p) return undefined;
    h = h.slice(0, -p.length).trimEnd();
  } else {
    return undefined;
  }
  if (h.endsWith('>')) {
    const lt = h.lastIndexOf('<');
    if (lt >= 0) h = h.slice(0, lt).trimEnd();
  }
  const last = trailingIdentifier(h);
  if (last && last !== 'function' && last !== 'async') {
    const before = h.slice(0, -last.length).trimEnd();
    return before.endsWith('function') ? last : undefined;
  }
  if (last === 'function' || last === 'async') {
    h = h.slice(0, -last.length).trimEnd();
    const again = trailingIdentifier(h);
    if (again === 'async') h = h.slice(0, -again.length).trimEnd();
  }
  if (!h.endsWith('=')) return undefined;
  const decl = new RegExp(String.raw`(?:const|let|var) (${IDENT})(?::[^=]+)?=$`).exec(compact(h));
  return decl?.[1];
}

/**
 * Same-file helpers whose body applies a string check to a parameter:
 * name → parameter position → the line of that check.
 */
function stringCheckHelpers(code: string, masked: string, starts: readonly number[]): Map<string, Map<number, number>> {
  const out = new Map<string, Map<number, number>>();
  const lines = code.split('\n');
  for (const fn of functionBodies(masked, starts)) {
    const fname = functionName(masked.slice(Math.max(0, fn.open - 400), fn.open));
    if (!fname) continue;
    const params = splitParams(fn.params).map(paramName);
    const bodyLines = lines.slice(fn.startLine - 1, fn.endLine).map(compact);
    const body = bodyLines.join('\n');
    const checked = new Map<number, number>();
    params.forEach((p, i) => {
      if (!new RegExp(`^${IDENT}$`).test(p) || typeChecked(body, p)) return;
      const onParam = (t: string): boolean =>
        STRING_CHECKS.some(m => new RegExp(String.raw`(?<![\w$.])${esc(p)}(?:\?\.|\.)${m}\(`).test(t))
        || new RegExp(String.raw`\.test\(${esc(p)}\)`).test(t);
      const at = bodyLines.findIndex(onParam);
      if (at >= 0) checked.set(i, fn.startLine + at);
    });
    if (checked.size > 0) out.set(fname, checked);
  }
  return out;
}

/** Top-level arguments of the call whose `(` is at `open` (bracket depth read from `masked`). */
function argsAt(text: string, masked: string, open: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (--depth === 0) { args.push(text.slice(start, i)); return args; }
    } else if (c === ',' && depth === 1) { args.push(text.slice(start, i)); start = i + 1; }
  }
  return args;
}

/** `arg` without wrapping parentheses and a string cast: `(name as string)` → `name`. */
function uncast(arg: string): string {
  let a = arg.trim();
  for (let k = 0; k < 2; k++) {
    if (a.startsWith('(') && a.endsWith(')') && openParen(a) === 0) a = a.slice(1, -1).trim();
    if (a.endsWith(' as string')) a = a.slice(0, -' as string'.length).trim();
    if (a.startsWith('<string>')) a = a.slice('<string>'.length).trim();
  }
  return a;
}

/**
 * The first line in `from..end` where `name` is passed to a call or has a
 * method called on it (lines compacted). A conversion (`String(name)`,
 * `parseInt(name)`) counts only when `conversionsCount` is set.
 */
function usedLater(lines: readonly string[], from: number, end: number, name: string, conversionsCount = false): number | undefined {
  const n = esc(name);
  // An argument, a method receiver, or a value in an object literal passed to a call (`find({ filter: f })`).
  const asArg = new RegExp(String.raw`[(,](?:\.\.\.)?${n}(?:[,)]|\?\?|\|\|| as )|(?<![\w$.])${n}(?:\?\.|\.)${IDENT}\(|\(\{[^{}]*[{,:]${n}[,}]`);
  // Passing it to a conversion makes a string or a number of it: not a use as a string.
  const conversion = new RegExp(String.raw`(?<![\w$.])(?:String|Number|Boolean|parseInt|parseFloat|encodeURIComponent)\(${n}(?: as string)?[,)]`, 'g');
  for (let l = from; l <= end; l++) {
    const raw = lines[l - 1] ?? '';
    const t = conversionsCount ? raw : raw.replace(conversion, m => ' '.repeat(m.length));
    if (asArg.test(t)) return l;
  }
  return undefined;
}

/** `x = req.query.f` / `{ f } = req.query`: the locals a compacted line binds to query fields of `req`. */
function queryBindings(line: string, req: string): Array<{ name: string; field: string; cast: boolean }> {
  const out: Array<{ name: string; field: string; cast: boolean }> = [];
  const decl = new RegExp(String.raw`(?:const|let|var) (${IDENT})(?::string)?=(<string>)?\(?(?:${queryRead(req)})(\)? ?as string\b)?`).exec(line);
  if (decl) {
    out.push({ name: decl[1]!, field: (decl[3] ?? decl[4])!, cast: !!decl[2] || !!decl[5] });
    return out;
  }
  const destr = new RegExp(String.raw`(?:const|let|var) ?\{([^{}=]*)\}=${esc(req)}\.query(?: as ([^;]+))?;?$`).exec(line);
  if (!destr) return out;
  const cast = (destr[2] ?? '').includes(':string');
  for (const part of destr[1]!.split(',')) {
    const colon = part.indexOf(':');
    const key = (colon >= 0 ? part.slice(0, colon) : part).trim();
    let local = colon >= 0 ? part.slice(colon + 1).trim() : key;
    const eq = local.indexOf('=');
    if (eq >= 0) local = local.slice(0, eq).trim();
    if (!new RegExp(`^${IDENT}$`).test(key)) continue;
    out.push({ name: new RegExp(`^${IDENT}$`).test(local) ? local : key, field: key, cast });
  }
  return out;
}

/** A ternary `c ? a : b` on the line: a `?` that is not `?.` / `??`, with a `:` after it. */
function isTernary(text: string): boolean {
  for (let i = text.indexOf('?'); i >= 0; i = text.indexOf('?', i + 1)) {
    const next = text[i + 1];
    if (next === '.' || next === '?' || text[i - 1] === '?') continue;
    if (text.indexOf(':', i + 1) > i) return true;
  }
  return false;
}

/**
 * The CWE-1287 flows of a JS/TS file, with their sinks and the request
 * sources they start from.
 */
export function findJsUntypedQueryFlows(
  code: string,
  language: string,
): { sources: TaintSource[]; sinks: TaintSink[]; flows: TaintFlowInfo[] } {
  const empty = { sources: [], sinks: [], flows: [] };
  if (language !== 'javascript' && language !== 'typescript') return empty;
  if (!code.includes('.query')) return empty;
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  const lines = code.split('\n');
  const compacted = lines.map(compact);
  const helpers = stringCheckHelpers(code, masked, starts);
  const bodies = functionBodies(masked, starts);
  /** The request parameter of a handler: its first parameter, when it has a second one or is typed `Request…`. */
  const requestParam = (params: string): string | undefined => {
    const list = splitParams(params);
    const first = paramName(list[0] ?? '');
    if (!new RegExp(`^${IDENT}$`).test(first)) return undefined;
    return list.length >= 2 || /:\s*(?:\w+\.)?Request\b/.test(list[0] ?? '') ? first : undefined;
  };
  const hits: Hit[] = [];

  for (const fn of bodies) {
    const req = requestParam(fn.params);
    if (!req) continue;
    const body = compacted.slice(fn.startLine - 1, fn.endLine).join('\n');
    if (!body.includes(`${req}.query`)) continue;
    const QUERY_READ = queryRead(req);
    // A nested function with its own request parameter is checked on its own.
    const inner = bodies.filter(b => b.open > fn.open && b.endLine <= fn.endLine && requestParam(b.params) !== undefined);
    const own = (line: number): boolean => !inner.some(b => line >= b.startLine && line <= b.endLine);
    const checkedField = (field: string): boolean => typeChecked(body, `${req}.query.${field}`);

    // Locals bound to a query field.
    const bound = new Map<string, { field: string; line: number; cast: boolean }>();
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      for (const b of queryBindings(compacted[l - 1] ?? '', req)) bound.set(b.name, { field: b.field, line: l, cast: b.cast });
    }

    // Shape 1: a cast to string, then used.
    for (const [name, b] of bound) {
      if (!b.cast || typeChecked(body, name) || checkedField(b.field)) continue;
      const use = usedLater(compacted, b.line + 1, fn.endLine, name);
      if (use === undefined || !own(use)) continue;
      hits.push({ sourceLine: b.line, sinkLine: use, variable: name, what: `${req}.query.${b.field} cast to string` });
    }
    // Shape 1, inline: `f(req.query.x as string)`.
    const inlineCast = new RegExp(String.raw`[(,]\(?(?:${QUERY_READ})\)? as string\b`);
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      const t = compacted[l - 1] ?? '';
      const m = inlineCast.exec(t);
      if (!m) continue;
      const field = (m[1] ?? m[2])!;
      if (queryBindings(t, req).length > 0 || checkedField(field)) continue;
      hits.push({ sourceLine: l, sinkLine: l, variable: field, what: `${req}.query.${field} cast to string` });
    }

    // Shape 2: a string-check helper decides whether the value is used. The
    // flow ends at the helper's string check.
    if (helpers.size === 0) continue;
    const callRe = new RegExp(String.raw`(?<![\w$.])(${[...helpers.keys()].map(esc).join('|')})\(`, 'g');
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      const t = compacted[l - 1] ?? '';
      const mt = maskLiterals(t);
      const cond = mt.includes('if(') || isTernary(mt) || mt.startsWith('&&') || mt.startsWith('||');
      if (!cond) continue;
      for (const m of mt.matchAll(callRe)) {
        const checks = helpers.get(m[1]!) ?? new Map<number, number>();
        const args = argsAt(t, mt, m.index! + m[0].length - 1);
        for (const [i, checkLine] of checks) {
          // `isSafe(name as string)` / `isSafe(<string>name)` pass the same value.
          const arg = uncast(args[i] ?? '');
          let name: string | undefined;
          let sourceLine: number | undefined;
          let field: string | undefined;
          const direct = new RegExp(`^(?:${QUERY_READ})$`).exec(arg);
          if (direct) {
            field = (direct[1] ?? direct[2])!;
            name = `${req}.query.${field}`;
            sourceLine = l;
          } else if (bound.has(arg)) {
            const b = bound.get(arg)!;
            name = arg;
            field = b.field;
            sourceLine = b.line;
          }
          if (!name || sourceLine === undefined || field === undefined) continue;
          if (typeChecked(body, name) || checkedField(field)) continue;
          // Used again after the check, in any form: on a later line, or later
          // on this one (`if (ok(req.query.p)) res.render(req.query.p)`). A
          // conversion no longer helps: the check already passed on the array.
          const later = direct
            ? t.split(`query.${field}`).length > 2 || compacted.slice(l, fn.endLine).some(x => x.includes(`query.${field}`))
            : compacted.slice(l, fn.endLine).some(x => mentions(x, name!));
          if (!later) continue;
          hits.push({ sourceLine, sinkLine: checkLine, variable: name, what: `${req}.query.${field} checked as a string by ${m[1]}()` });
        }
      }
    }
  }

  const sources: TaintSource[] = [];
  const sinks: TaintSink[] = [];
  const flows: TaintFlowInfo[] = [];
  const seen = new Set<string>();
  for (const h of hits) {
    const key = `${h.sourceLine}:${h.sinkLine}`;
    if (seen.has(key)) continue;
    seen.add(key);
    sources.push({
      type: 'http_param',
      location: h.what,
      severity: 'low',
      line: h.sourceLine,
      confidence: CONFIDENCE,
      variable: h.variable,
    });
    if (!sinks.some(s => s.line === h.sinkLine)) {
      sinks.push({
        type: UNTYPED_QUERY_SINK,
        cwe: 'CWE-1287',
        line: h.sinkLine,
        location: `${h.what}; an array or object query value is not a string`,
        confidence: CONFIDENCE,
      });
    }
    flows.push({
      source_line: h.sourceLine,
      sink_line: h.sinkLine,
      source_type: 'http_param',
      sink_type: UNTYPED_QUERY_SINK,
      path: [
        { variable: h.variable, line: h.sourceLine, type: 'source' },
        { variable: h.variable, line: h.sinkLine, type: 'sink' },
      ],
      confidence: CONFIDENCE,
      sanitized: false,
    });
  }
  return { sources, sinks, flows };
}
