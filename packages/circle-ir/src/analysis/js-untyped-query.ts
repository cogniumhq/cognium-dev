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
 */

import type { TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { functionBodies, lineStarts } from './js-source-text.js';

export const UNTYPED_QUERY_SINK = 'improper_type_validation' as const;
const CONFIDENCE = 0.6;

const IDENT = String.raw`[A-Za-z_$][\w$]*`;
/** `req.query.x`, `req.query['x']`, `request.query?.x`. */
const QUERY_READ = String.raw`(?:req|request)\s*\.\s*query\s*(?:\?\.\s*|\.\s*)(${IDENT})|(?:req|request)\s*\.\s*query\s*(?:\?\.)?\s*\[\s*['"](${IDENT})['"]\s*\]`;
const STRING_CHECK_METHODS = String.raw`(?:includes|indexOf|lastIndexOf|startsWith|endsWith|match)`;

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
  return new RegExp(`(?<![\\w$.])${esc(name)}(?![\\w$])`).test(text);
}

/** A type check of `name` (`typeof name === 'string'`, `Array.isArray(name)`). */
function typeChecked(body: string, name: string): boolean {
  const n = name.split('.').map(esc).join(String.raw`\s*\??\.\s*`);
  return new RegExp(String.raw`typeof\s*\(?\s*${n}\s*\)?\s*[!=]==?\s*['"\`](?:string|object)['"\`]|['"\`](?:string|object)['"\`]\s*[!=]==?\s*typeof\s*\(?\s*${n}(?![\w$])|Array\s*\.\s*isArray\s*\(\s*${n}\s*\)`).test(body);
}

/**
 * Same-file helpers whose body applies a string check to a parameter:
 * name → the parameter positions it checks.
 */
function stringCheckHelpers(code: string): Map<string, number[]> {
  const out = new Map<string, number[]>();
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  const lines = code.split('\n');
  for (const fn of functionBodies(masked, starts)) {
    const head = masked.slice(Math.max(0, fn.open - 400), fn.open);
    const name = new RegExp(String.raw`(?:function\s+(${IDENT})\s*(?:<[^<>()]*>)?\s*\([^()]*\)(?:\s*:[^{}=;]+)?\s*$|(?:const|let|var)\s+(${IDENT})\s*(?::[^=;]+)?=\s*(?:async\s+)?(?:function\s*)?\(?[^()]*\)?(?:\s*:[^{}=;]+)?\s*(?:=>)?\s*$)`).exec(head);
    const fname = name?.[1] ?? name?.[2];
    if (!fname) continue;
    const params = fn.params.split(',').map(p => p.trim().replace(/^\.\.\./, '').replace(/[?:=][\s\S]*$/, '').trim());
    const body = lines.slice(fn.startLine - 1, fn.endLine).join('\n');
    const checked: number[] = [];
    params.forEach((p, i) => {
      if (!new RegExp(`^${IDENT}$`).test(p)) return;
      if (typeChecked(body, p)) return;
      const onParam = new RegExp(String.raw`(?<![\w$.])${esc(p)}\s*(?:\?\.|\.)\s*${STRING_CHECK_METHODS}\s*\(|\.\s*test\s*\(\s*${esc(p)}\s*\)`);
      if (onParam.test(body)) checked.push(i);
    });
    if (checked.length > 0) out.set(fname, checked);
  }
  return out;
}

/** Top-level arguments of the call whose `(` is at `open` in `text`. */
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

/**
 * The first line in `from..end` where `name` is passed to a call or has a
 * method called on it. A conversion (`String(name)`, `parseInt(name)`) counts
 * only when `conversionsCount` is set.
 */
function usedLater(lines: readonly string[], from: number, end: number, name: string, conversionsCount = false): number | undefined {
  const n = esc(name);
  const asArg = new RegExp(String.raw`[(,]\s*(?:\.\.\.)?${n}\s*(?:[,)]|\?\?|\|\||as\s)|(?<![\w$.])${n}\s*(?:\?\.|\.)\s*${IDENT}\s*\(`);
  // Passing it to a conversion makes a string or a number of it: not a use as a string.
  const conversion = new RegExp(String.raw`(?<![\w$.])(?:String|Number|Boolean|parseInt|parseFloat|encodeURIComponent)\s*\(\s*${n}\s*(?:as\s+string\s*)?[,)]`, 'g');
  for (let l = from; l <= end; l++) {
    const raw = lines[l - 1] ?? '';
    const t = conversionsCount ? raw : raw.replace(conversion, m => ' '.repeat(m.length));
    if (asArg.test(t)) return l;
  }
  return undefined;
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
  if (!/\b(?:req|request)\s*\.\s*query\b/.test(code)) return empty;
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  const lines = code.split('\n');
  const helpers = stringCheckHelpers(code);
  const hits: Hit[] = [];

  for (const fn of functionBodies(masked, starts)) {
    const params = fn.params.split(',').map(p => p.trim().replace(/[?:=][\s\S]*$/, '').trim());
    if (params.length < 2 || !/^(?:req|request)$/.test(params[0] ?? '')) continue;
    const body = lines.slice(fn.startLine - 1, fn.endLine).join('\n');
    // A nested handler is checked on its own.
    const inner = functionBodies(masked, starts).filter(b => b.open > fn.open && b.endLine <= fn.endLine
      && /^(?:req|request)$/.test(b.params.split(',')[0]?.trim().replace(/[?:=][\s\S]*$/, '').trim() ?? ''));
    const own = (line: number): boolean => !inner.some(b => line >= b.startLine && line <= b.endLine);

    // Locals bound to a query field: `const n = req.query.n`, `const { n } = req.query`.
    const bound = new Map<string, { field: string; line: number; cast: boolean }>();
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      const t = lines[l - 1] ?? '';
      const decl = new RegExp(String.raw`(?:const|let|var)\s+(${IDENT})\s*(?::\s*string\s*)?=\s*(<string>\s*)?\(?\s*(?:${QUERY_READ})\s*(\)?\s*as\s+string\b)?`).exec(t);
      if (decl) {
        const field = decl[3] ?? decl[4]!;
        bound.set(decl[1]!, { field, line: l, cast: !!decl[2] || !!decl[5] });
        continue;
      }
      const destr = new RegExp(String.raw`(?:const|let|var)\s*\{([^{}=]*)\}\s*=\s*(?:req|request)\s*\.\s*query\s*(as\s+[^;]+)?;?\s*$`).exec(t);
      if (destr) {
        for (const part of destr[1]!.split(',')) {
          const [key, local] = part.split(':').map(x => x.trim().replace(/\s*=[\s\S]*$/, ''));
          if (!key || !new RegExp(`^${IDENT}$`).test(key)) continue;
          const name = local && new RegExp(`^${IDENT}$`).test(local) ? local : key;
          bound.set(name, { field: key, line: l, cast: /as\s+\{[^}]*:\s*string\b/.test(destr[2] ?? '') });
        }
      }
    }

    // Shape 1: a cast to string, then used.
    for (const [name, b] of bound) {
      if (!b.cast || typeChecked(body, name) || typeChecked(body, `req.query.${b.field}`) || typeChecked(body, `request.query.${b.field}`)) continue;
      const use = usedLater(lines, b.line + 1, fn.endLine, name);
      if (use === undefined || !own(use)) continue;
      hits.push({ sourceLine: b.line, sinkLine: use, variable: name, what: `req.query.${b.field} cast to string` });
    }
    // Shape 1, inline: `f(req.query.x as string)`.
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      const t = lines[l - 1] ?? '';
      const m = new RegExp(String.raw`[(,]\s*\(?\s*(?:${QUERY_READ})\s*\)?\s*as\s+string\b`).exec(t);
      if (!m) continue;
      const field = m[1] ?? m[2]!;
      if (/^\s*(?:const|let|var)\b/.test(t) && bound.has(t.match(new RegExp(`(?:const|let|var)\\s+(${IDENT})`))?.[1] ?? '')) continue;
      if (typeChecked(body, `req.query.${field}`) || typeChecked(body, `request.query.${field}`)) continue;
      hits.push({ sourceLine: l, sinkLine: l, variable: field, what: `req.query.${field} cast to string` });
    }

    // Shape 2: a string-check helper decides whether the value is used.
    if (helpers.size === 0) continue;
    const callRe = new RegExp(String.raw`(?<![\w$.])(${[...helpers.keys()].map(esc).join('|')})\s*\(`, 'g');
    for (let l = fn.startLine; l <= fn.endLine; l++) {
      if (!own(l)) continue;
      const t = lines[l - 1] ?? '';
      const mt = maskLiterals(t);
      const cond = /\bif\s*\(|\?\s*[^:]*:/.test(mt) || /^\s*(?:&&|\|\|)/.test(mt);
      if (!cond) continue;
      for (const m of mt.matchAll(callRe)) {
        const positions = helpers.get(m[1]!) ?? [];
        const args = argsAt(t, mt, m.index! + m[0].length - 1);
        for (const i of positions) {
          // `isSafe(name as string)` / `isSafe(<string>name)` pass the same value.
          const arg = (args[i] ?? '').trim()
            .replace(/^\(\s*([\s\S]*?)\s*\)$/, '$1')
            .replace(/\s+as\s+string$/, '')
            .replace(/^<string>\s*/, '')
            .replace(/^\(\s*([\s\S]*?)\s*\)$/, '$1');
          let name: string | undefined;
          let sourceLine: number | undefined;
          let field: string | undefined;
          const direct = new RegExp(`^(?:${QUERY_READ})$`).exec(arg);
          if (direct) {
            field = direct[1] ?? direct[2]!;
            name = `req.query.${field}`;
            sourceLine = l;
          } else if (bound.has(arg)) {
            const b = bound.get(arg)!;
            name = arg;
            field = b.field;
            sourceLine = b.line;
          }
          if (!name || sourceLine === undefined || field === undefined) continue;
          if (typeChecked(body, name) || typeChecked(body, `req.query.${field}`) || typeChecked(body, `request.query.${field}`)) continue;
          // Used again after the check: on a later line, or later on this one
          // (`if (ok(req.query.p)) res.render(req.query.p)`).
          const later = name.includes('.')
            ? t.split(`query.${field}`).length > 2 || lines.slice(l, fn.endLine).some(x => x.includes(`query.${field}`))
            // After the check a conversion no longer helps: the check passed on the array.
            : usedLater(lines, l + 1, fn.endLine, name, true) !== undefined;
          if (!later) continue;
          hits.push({ sourceLine, sinkLine: l, variable: name, what: `req.query.${field} checked as a string by ${m[1]}()` });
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
