/**
 * Java: request values a handler gets or gives without a call that names them.
 *
 *  - Spring binds a `String` parameter of a mapped controller method to the
 *    request parameter of that name, also without `@RequestParam`;
 *  - `return "redirect:" + url;` of a `@Controller` sends a `Location` header;
 *  - `URL u = new URL(address); u.openStream()` opens an address that is no
 *    argument of the call.
 */

import type { CallInfo, MethodInfo, ParameterInfo, TaintSource, TypeInfo } from '../types/index.js';

const MAPPING = /^@?(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/;
const CONTROLLER = /^@?(?:Rest)?Controller\b/;
const WRITES_BODY = /^@?(?:RestController|ResponseBody)\b/;

/** A mapped method of a Spring controller. */
export function isSpringHandler(type: TypeInfo, method: MethodInfo): boolean {
  return (type.annotations ?? []).some(a => CONTROLLER.test(a)) && method.annotations.some(a => MAPPING.test(a));
}

/** A `String` parameter without an annotation: Spring reads it from the query or the form. */
export function isImplicitRequestParam(param: ParameterInfo): boolean {
  return param.annotations.length === 0 && /^(?:java\.lang\.)?String(?:\[\]|\.\.\.)?$/.test((param.type ?? '').trim());
}

const escape = (s: string): string => s.replace(/[$]/g, '\\$&');
const withoutText = (s: string): string => s.replace(/"(?:[^"\\\n]|\\.)*"/g, '""');
const mentions = (text: string, name: string): boolean => new RegExp(`(?<![\\w.])${escape(name)}(?!\\w)`).test(withoutText(text));

/** `isAllowed(url)`, `ALLOWED.contains(url)`, `url.equals(…)`: some test of the value; a test for null or for text is none. */
function isTested(rows: readonly string[], name: string): boolean {
  return rows.some(row => {
    if (!/\b(?:if|while|switch|assert)\s*\(|\?|Assert\.|\b(?:check|valid|verif|require|ensure)\w*\s*\(/i.test(row)) return false;
    const text = withoutText(row)
      .replace(new RegExp(`(?<![\\w.])${escape(name)}\\s*[!=]=\\s*null|null\\s*[!=]=\\s*${escape(name)}(?!\\w)`, 'g'), '')
      .replace(new RegExp(`(?<![\\w.])${escape(name)}\\s*\\.\\s*(?:isEmpty|isBlank)\\s*\\(\\s*\\)`, 'g'), '')
      .replace(new RegExp(`\\b(?:is(?:Not)?(?:Empty|Blank)|has(?:Text|Length)|requireNonNull)\\s*\\(\\s*${escape(name)}\\s*\\)`, 'g'), '');
    return mentions(text, name);
  });
}

/** A value of the request that a method holds in a name. */
interface Held {
  name: string;
  line: number;
}

/** The request parameters and request reads of a method, by name. */
function heldValues(type: TypeInfo, method: MethodInfo, sources: ReadonlyArray<TaintSource>): Held[] {
  const held: Held[] = [];
  const bound = isSpringHandler(type, method);
  for (const p of method.parameters) {
    const line = p.line ?? method.start_line;
    if (!/^(?:java\.lang\.)?String$/.test((p.type ?? '').trim())) continue;
    if ((bound && isImplicitRequestParam(p)) || p.annotations.some(a => /^@?(?:RequestParam|PathVariable|RequestHeader|CookieValue|MatrixVariable|QueryParam|PathParam|FormParam|HeaderParam)\b/.test(a))) {
      held.push({ name: p.name, line });
    }
  }
  for (const s of sources) {
    if (!s.type.startsWith('http_') || !s.variable || !/^[A-Za-z_]\w*$/.test(s.variable)) continue;
    if (s.line < method.start_line || s.line > method.end_line || held.some(h => h.name === s.variable)) continue;
    held.push({ name: s.variable, line: s.line });
  }
  return held;
}

/**
 * What a local holds: `u` with `URL u = new URL(url)` gives `new URL(url)`.
 * Undefined when it is set more than once.
 */
function valueOf(rows: readonly string[], name: string): { text: string; row: number } | undefined {
  let found: { text: string; row: number } | undefined;
  const set = new RegExp(`(?:^|[\\s;({])${escape(name)}\\s*=(?!=)\\s*(.*)$`);
  for (let i = 0; i < rows.length; i++) {
    const m = set.exec(rows[i]!);
    if (!m) continue;
    if (found) return undefined;
    let text = m[1]!;
    for (let j = i + 1; !text.includes(';') && j < Math.min(rows.length, i + 4); j++) text += ' ' + rows[j]!.trim();
    found = { text: text.replace(/;[^;]*$/, '').trim(), row: i };
  }
  return found;
}

const URL_MADE = /^(?:new\s+(?:java\.net\.)?UR[LI]\s*\(([^,]*)\)|(?:java\.net\.)?URI\s*\.\s*create\s*\((.*)\))(?:\s*\.\s*toURL\s*\(\s*\))?$/;
const FIXED_HOST = /^"[a-z]+:\/\/[A-Za-z0-9.:-]+[/?#]/;

/** The held value an address is, or starts with. */
function addressOf(expression: string, rows: readonly string[], held: ReadonlyArray<Held>, depth = 0): Held | undefined {
  const text = expression.trim();
  if (FIXED_HOST.test(text)) return undefined;
  const made = URL_MADE.exec(text);
  if (made) return addressOf(made[1] ?? made[2]!, rows, held, depth);
  const first = /^(?:"(?:[^"\\]|\\.)*"\s*\+\s*)?([A-Za-z_]\w*)(?:\s*\.\s*trim\s*\(\s*\))?\s*(?:$|\+)/.exec(text);
  if (!first) return undefined;
  const name = first[1]!;
  const value = held.find(h => h.name === name);
  if (value) return isTested(rows, name) ? undefined : value;
  const local = depth < 4 ? valueOf(rows, name) : undefined;
  return local && !isTested(rows, name) ? addressOf(local.text, rows, held, depth + 1) : undefined;
}

/** The request value that `expression` is on `line`, with the type of its source. */
export function heldValueAt(
  expression: string,
  line: number,
  lines: readonly string[],
  types: ReadonlyArray<TypeInfo>,
  sources: ReadonlyArray<TaintSource>,
): { name: string; line: number; type: TaintSource['type'] } | undefined {
  for (const type of types) {
    for (const method of type.methods) {
      if (line < method.start_line || line > method.end_line) continue;
      const from = addressOf(expression, lines.slice(method.start_line - 1, method.end_line), heldValues(type, method, sources));
      const source = from && sources.find(s => s.line === from.line && s.type !== 'interprocedural_param');
      if (from && source) return { ...from, type: source.type };
    }
  }
  return undefined;
}

export interface HandlerFlow {
  type: 'ssrf' | 'open_redirect' | 'xss';
  sinkLine: number;
  sourceLine: number;
  variable: string;
}

/** The redirects by view name and the opened addresses in the methods of a file. */
export function javaHandlerFlows(
  code: string,
  types: ReadonlyArray<TypeInfo>,
  calls: ReadonlyArray<CallInfo>,
  sources: ReadonlyArray<TaintSource>,
): HandlerFlow[] {
  const flows: HandlerFlow[] = [];
  const views = code.includes('"redirect:');
  const opens = calls.filter(c => (c.method_name === 'openStream' || c.method_name === 'openConnection') && c.receiver);
  if (!views && opens.length === 0) return flows;
  const lines = code.split('\n');
  for (const type of types) {
    const writesBody = (type.annotations ?? []).some(a => WRITES_BODY.test(a));
    for (const method of type.methods) {
      const held = heldValues(type, method, sources);
      if (held.length === 0) continue;
      const rows = lines.slice(method.start_line - 1, method.end_line);
      const add = (kind: HandlerFlow['type'], address: string, line: number): void => {
        const from = addressOf(address, rows, held);
        if (from) flows.push({ type: kind, sinkLine: line, sourceLine: from.line, variable: from.name });
      };
      for (const call of opens) {
        const line = call.location.line;
        if (line >= method.start_line && line <= method.end_line) add('ssrf', call.receiver!, line);
      }
      if (!views || writesBody || !isSpringHandler(type, method) || method.annotations.some(a => WRITES_BODY.test(a))) continue;
      rows.forEach((row, i) => {
        const view = /\breturn\s+(new\s+ModelAndView\s*\(\s*)?"redirect:([^"]*)"\s*\+([^;]+);/.exec(row);
        const target = view && (view[1] ? view[3]!.trim().replace(/\)$/, '') : view[3]!).trim();
        // `"redirect:/orders/" + id` stays on the site.
        if (view && target && /^(?:https?:\/\/)?$/.test(view[2]!)) add('open_redirect', target, method.start_line + i);
      });
    }
  }
  return flows;
}

/**
 * Handlers that answer with a request value and nothing else:
 * `return name;` from a `@RestController`. A browser gets such a `String` as a
 * page. A value that is set again or tested on the way is left out.
 */
export function echoesRequestValue(expression: string, name: string, rows: readonly string[]): boolean {
  return expression.trim() === name && valueOf(rows, name) === undefined && !isTested(rows, name)
    && !rows.some(r => new RegExp(`(?:^|[\\s;({])${escape(name)}\\s*\\+?=(?!=)`).test(r));
}
