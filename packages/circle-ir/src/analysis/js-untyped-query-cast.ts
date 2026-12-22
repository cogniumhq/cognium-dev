/**
 * Shape 1b of the CWE-1287 rule in one file (see `js-untyped-query.ts`):
 * whether a compacted line uses a name as a string, whether it is passed on,
 * and the casts in a registered handler that reach a string check. Names and
 * other parameters are matched with string methods, not interpolated into a
 * RegExp.
 */

import type { FindingStep } from '../types/index.js';
import type { CastReach } from './js-untyped-query.js';

const STRING_CHECKS = ['includes', 'indexOf', 'lastIndexOf', 'startsWith', 'endsWith', 'match'] as const;
const CONVERSIONS = ['String', 'Number', 'Boolean', 'parseInt', 'parseFloat', 'encodeURIComponent'] as const;

export interface Shape1bHit {
  sourceLine: number;
  sinkLine: number;
  variable: string;
  what: string;
  reach: { line?: number; steps?: FindingStep[] };
}

function isIdentChar(c: string | undefined): boolean {
  if (c === undefined || c === '') return false;
  const ch = c.charCodeAt(0);
  return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) || c === '_' || c === '$';
}

function isIdentStart(c: string | undefined): boolean {
  if (c === undefined || c === '') return false;
  const ch = c.charCodeAt(0);
  return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || c === '_' || c === '$';
}

function isIdent(s: string): boolean {
  if (!s || !isIdentStart(s[0])) return false;
  for (let i = 1; i < s.length; i++) if (!isIdentChar(s[i])) return false;
  return true;
}

/** `(?<![\w$.])` at `start`. */
function identBoundStart(line: string, start: number): boolean {
  const prev = start === 0 ? undefined : line[start - 1];
  return !isIdentChar(prev) && prev !== '.';
}

/** End index of dotted `name` in `line` at `start`, with `?.` or `.` between parts. */
function dottedNameEnd(line: string, start: number, name: string): number | undefined {
  const parts = name.split('.');
  let i = start;
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p]!;
    if (!line.startsWith(part, i)) return undefined;
    i += part.length;
    if (p < parts.length - 1) {
      if (line.startsWith('?.', i)) i += 2;
      else if (line[i] === '.') i += 1;
      else return undefined;
    }
  }
  return i;
}

/**
 * The string check compacted `line` applies to `name` (a local, a parameter,
 * `opts.filter` or `req.query.filter`): a `STRING_CHECKS` method called on it,
 * a regex `.test` of it, or a `.startsWith` / `.endsWith` given it (which
 * turns an array into `"a,b"`). `.includes(name)` / `.indexOf(name)` are left
 * out: on an allow-list array an array argument matches nothing.
 */
export function stringUse(line: string, name: string): string | undefined {
  const first = name.split('.')[0]!;
  let from = 0;
  while (from < line.length) {
    const start = line.indexOf(first, from);
    if (start < 0) break;
    if (identBoundStart(line, start)) {
      const end = dottedNameEnd(line, start, name);
      if (end !== undefined) {
        let p = end;
        if (line.startsWith('?.', p)) p += 2;
        else if (line[p] === '.') p += 1;
        else { from = start + 1; continue; }
        for (const m of STRING_CHECKS) {
          if (line.startsWith(`${m}(`, p)) return m;
        }
      }
    }
    from = start + 1;
  }
  let best: { at: number; method: 'startsWith' | 'endsWith' } | undefined;
  for (const m of ['startsWith', 'endsWith'] as const) {
    const needle = `.${m}(`;
    from = 0;
    while (from < line.length) {
      const i = line.indexOf(needle, from);
      if (i < 0) break;
      const end = dottedNameEnd(line, i + needle.length, name);
      if (end !== undefined) {
        let p = end;
        if (line.startsWith(' as string', p)) p += ' as string'.length;
        if (line[p] === ',' || line[p] === ')') {
          if (best === undefined || i < best.at) best = { at: i, method: m };
          break;
        }
      }
      from = i + 1;
    }
  }
  if (best) return best.method;
  from = 0;
  const testNeedle = '.test(';
  while (from < line.length) {
    const i = line.indexOf(testNeedle, from);
    if (i < 0) break;
    const end = dottedNameEnd(line, i + testNeedle.length, name);
    if (end !== undefined) {
      let p = end;
      if (line.startsWith(' as string', p)) p += ' as string'.length;
      if (line[p] === ')') return 'test';
    }
    from = i + 1;
  }
  return undefined;
}

/**
 * `text` with logging calls blanked: `console.<m>(…)` and `<x>.log|info|warn|error|debug|trace(…)`,
 * the method names the console and the common logging libraries share.
 * Logging a value is not a use of it as a string.
 */
export function withoutLogCalls(text: string): string {
  let out = text;
  const re = /(?<![\w$.])(?:console\.[A-Za-z]+|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:log|info|warn|error|debug|trace))\(/g;
  for (const m of [...text.matchAll(re)].reverse()) {
    const open = m.index! + m[0].length - 1;
    let depth = 0;
    let end = -1;
    for (let i = open; i < out.length; i++) {
      if (out[i] === '(') depth++;
      else if (out[i] === ')' && --depth === 0) { end = i; break; }
    }
    if (end > open) out = out.slice(0, m.index!) + ' '.repeat(end + 1 - m.index!) + out.slice(end + 1);
  }
  return out;
}

function blankConversions(line: string, name: string): string {
  let out = line;
  for (const conv of CONVERSIONS) {
    const needle = `${conv}(`;
    let from = 0;
    while (from < out.length) {
      const i = out.indexOf(needle, from);
      if (i < 0) break;
      if (!identBoundStart(out, i)) { from = i + 1; continue; }
      const argStart = i + needle.length;
      if (!out.startsWith(name, argStart)) { from = i + 1; continue; }
      let p = argStart + name.length;
      if (out.startsWith(' as string', p)) p += ' as string'.length;
      if (out[p] === ',' || out[p] === ')') {
        out = out.slice(0, i) + ' '.repeat(p + 1 - i) + out.slice(p + 1);
        from = i + 1;
        continue;
      }
      from = i + 1;
    }
  }
  return out;
}

/** The `usedLater(..., asArg)` cases on one compacted line (name matched exactly, including dots). */
function usedAsArg(line: string, name: string): boolean {
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c !== '(' && c !== ',') continue;
    let p = i + 1;
    if (line.startsWith('...', p)) p += 3;
    if (!line.startsWith(name, p)) continue;
    p += name.length;
    if (line[p] === ',' || line[p] === ')' || line.startsWith('??', p) || line.startsWith('||', p) || line.startsWith(' as ', p)) return true;
  }
  let from = 0;
  while (from < line.length) {
    const i = line.indexOf(name, from);
    if (i < 0) break;
    if (identBoundStart(line, i)) {
      let p = i + name.length;
      if (line.startsWith('?.', p)) p += 2;
      else if (line[p] === '.') p += 1;
      else { from = i + 1; continue; }
      if (!isIdentStart(line[p])) { from = i + 1; continue; }
      p++;
      while (isIdentChar(line[p])) p++;
      if (line[p] === '(') return true;
    }
    from = i + 1;
  }
  from = 0;
  while (from < line.length) {
    const i = line.indexOf('({', from);
    if (i < 0) break;
    const close = line.indexOf('}', i + 2);
    if (close > i) {
      const start = i + 2;
      let search = start;
      while (search <= close - name.length) {
        const at = line.indexOf(name, search);
        if (at < 0 || at > close - name.length) break;
        const prev = line[at - 1];
        if ((prev === '{' || prev === ',' || prev === ':') && !line.slice(start, at - 1).includes('{') && !line.slice(start, at - 1).includes('}')) {
          const after = line[at + name.length];
          if (after === ',' || after === '}') return true;
        }
        search = at + 1;
      }
    }
    from = i + 1;
  }
  return false;
}

/** A value in an object-literal argument: `find({ name })`, `find(a, { b, name })`, `find({ q: name as string })`. */
function objectArgHas(line: string, name: string): boolean {
  let from = 0;
  while (from < line.length) {
    const open = line.indexOf('(', from);
    if (open < 0) return false;
    const brace = line.indexOf('{', open + 1);
    if (brace < 0) { from = open + 1; continue; }
    const between = line.slice(open + 1, brace);
    if (between.includes('(') || between.includes(')') || (between.length > 0 && !between.endsWith(','))) {
      from = open + 1;
      continue;
    }
    const close = line.indexOf('}', brace + 1);
    if (close < 0) { from = open + 1; continue; }
    const inner = line.slice(brace + 1, close + 1);
    let search = 0;
    let hit = false;
    while (search < inner.length) {
      const at = inner.indexOf(name, search);
      if (at < 0) break;
      if (at === 0 || inner[at - 1] === ',' || inner[at - 1] === ':') {
        const mid = at > 0 ? inner.slice(0, at - 1) : '';
        if (!mid.includes('{') && !mid.includes('}')) {
          let p = at + name.length;
          if (inner.startsWith(' as string', p)) p += ' as string'.length;
          if (inner[p] === ',' || inner[p] === '}') { hit = true; break; }
        }
      }
      search = at + 1;
    }
    if (hit) return true;
    from = open + 1;
  }
  return false;
}

/** `name` is passed to a call, or has a method called on it, in compacted `line` (not in a log call, not converted). */
export function passedOn(line: string, name: string): boolean {
  const t = withoutLogCalls(line);
  if (usedAsArg(blankConversions(t, name), name)) return true;
  return objectArgHas(t, name);
}

/** `req.query.field` / `req.query?.field` / `req.query['field']` / `req.query?.['field']` at `q`. */
function queryFieldAt(line: string, q: number, req: string): { field: string; end: number } | undefined {
  const needle = `${req}.query`;
  if (!line.startsWith(needle, q)) return undefined;
  let i = q + needle.length;
  if (line.startsWith('?.[', i) || line[i] === '[') {
    if (line.startsWith('?.', i)) i += 2;
    if (line[i] !== '[') return undefined;
    i++;
    const quote = line[i];
    if (quote !== "'" && quote !== '"') return undefined;
    i++;
    const endQ = line.indexOf(quote, i);
    if (endQ < 0) return undefined;
    const field = line.slice(i, endQ);
    if (!isIdent(field)) return undefined;
    i = endQ + 1;
    if (line[i] !== ']') return undefined;
    return { field, end: i + 1 };
  }
  if (line.startsWith('?.', i)) i += 2;
  else if (line[i] === '.') i += 1;
  else return undefined;
  if (!isIdentStart(line[i])) return undefined;
  const start = i;
  i++;
  while (isIdentChar(line[i])) i++;
  return { field: line.slice(start, i), end: i };
}

/** First `[(,:]\(?(req.query.x)\)? as string` in compacted `line`. */
function inlineQueryCast(line: string, req: string): { field: string; index: number } | undefined {
  const needle = `${req}.query`;
  let from = 0;
  while (from < line.length) {
    const q = line.indexOf(needle, from);
    if (q < 0) return undefined;
    let p = q;
    if (p > 0 && line[p - 1] === '(') p--;
    const punct = p > 0 ? line[p - 1] : undefined;
    if (punct !== '(' && punct !== ',' && punct !== ':') { from = q + 1; continue; }
    const parsed = queryFieldAt(line, q, req);
    if (!parsed) { from = q + 1; continue; }
    let i = parsed.end;
    if (line[i] === ')') i++;
    if (!line.startsWith(' as string', i)) { from = q + 1; continue; }
    i += ' as string'.length;
    if (isIdentChar(line[i])) { from = q + 1; continue; }
    return { field: parsed.field, index: p - 1 };
  }
  return undefined;
}

function helperCallOpen(masked: string, from: number, helpers: ReadonlyMap<string, ReadonlyMap<number, number>>): { name: string; open: number } | undefined {
  let best: { name: string; start: number; open: number } | undefined;
  for (const fname of helpers.keys()) {
    const needle = `${fname}(`;
    let search = from;
    while (search < masked.length) {
      const at = masked.indexOf(needle, search);
      if (at < 0) break;
      if (identBoundStart(masked, at)) {
        if (best === undefined || at < best.start) best = { name: fname, start: at, open: at + fname.length };
        break;
      }
      search = at + 1;
    }
  }
  return best;
}

/**
 * Shape 1b hits in a registered handler: a cast that reaches a string check
 * on a later line, in a same-file helper, or through `castReach`.
 */
export function collectShape1bHits(input: {
  compacted: readonly string[];
  helpers: ReadonlyMap<string, ReadonlyMap<number, number>>;
  own: (line: number) => boolean;
  checkedField: (field: string) => boolean;
  typeCheckedBody: (name: string) => boolean;
  schemaParsed: (name: string) => boolean;
  schemaParsedAt: (line: string, at: number) => boolean;
  queryBindings: (line: string) => Array<{ name: string; field: string; cast: boolean }>;
  uncast: (arg: string) => string;
  argsAt: (text: string, masked: string, open: number) => string[];
  maskLiterals: (text: string) => string;
  castReach?: CastReach;
  fnStart: number;
  fnEnd: number;
  req: string;
  bound: ReadonlyMap<string, { field: string; line: number; cast: boolean }>;
}): Shape1bHit[] {
  const {
    compacted, helpers, own, checkedField, typeCheckedBody, schemaParsed, schemaParsedAt,
    queryBindings, uncast, argsAt, maskLiterals, castReach, fnStart, fnEnd, req, bound,
  } = input;
  const reaches = (name: string, from: number, end: number): Shape1bHit['reach'] | undefined => {
    for (let l = from; l <= end; l++) {
      if (own(l) && stringUse(withoutLogCalls(compacted[l - 1] ?? ''), name)) return { line: l };
    }
    if (helpers.size > 0) {
      for (let l = from; l <= end; l++) {
        if (!own(l)) continue;
        const t = withoutLogCalls(compacted[l - 1] ?? '');
        const mt = maskLiterals(t);
        let search = 0;
        while (search < mt.length) {
          const call = helperCallOpen(mt, search, helpers);
          if (!call) break;
          const args = argsAt(t, mt, call.open);
          for (const [i, checkLine] of helpers.get(call.name) ?? []) {
            if (uncast(args[i] ?? '') === name) return { line: checkLine };
          }
          search = call.open + 1;
        }
      }
    }
    if (castReach) {
      for (let l = from; l <= end; l++) {
        if (!own(l) || !passedOn(compacted[l - 1] ?? '', name)) continue;
        const steps = castReach(l, name);
        if (steps) return { steps };
      }
    }
    return undefined;
  };
  const hits: Shape1bHit[] = [];
  for (const [name, b] of bound) {
    if (!b.cast || typeCheckedBody(name) || checkedField(b.field) || schemaParsed(name)) continue;
    const reach = reaches(name, b.line + 1, fnEnd);
    if (reach) hits.push({ sourceLine: b.line, sinkLine: b.line, variable: name, what: `${req}.query.${b.field} cast to string and used as a string`, reach });
  }
  // Inline: `svc.find({ q: req.query.q as string })`.
  for (let l = fnStart; l <= fnEnd; l++) {
    if (!own(l)) continue;
    const t = withoutLogCalls(compacted[l - 1] ?? '');
    const m = inlineQueryCast(t, req);
    if (!m) continue;
    if (queryBindings(t).length > 0 || checkedField(m.field) || schemaParsedAt(t, m.index)) continue;
    const name = `${req}.query.${m.field}`;
    const reach = reaches(name, l, l);
    if (reach) hits.push({ sourceLine: l, sinkLine: l, variable: name, what: `${name} cast to string and used as a string`, reach });
  }
  return hits;
}
