/**
 * Python: a value that a template writes into the page without escaping it.
 *
 * `render_template("list.html", query=q)` is harmless until `list.html` prints
 * `{{ query|safe }}`. The view and the template are two files, so the project
 * step reads the names the templates print raw, and asks for each view that
 * hands a value over by such a name what the value holds: the view is analysed
 * once more with `Markup((q))` in place of the call. Line numbers stay.
 *
 * Read: Jinja and Django templates among the scanned files, with `|safe` at the
 * end of the output and only filters before it that keep markup. The name has to
 * be a plain one that the template itself does not set, or the variable of a
 * loop over such a one. Read in the view:
 * keyword arguments of `render_template`, and a dictionary written out in the
 * call (`render(request, "list.html", {"query": q})`).
 */

import type { TaintFlowInfo } from '../types/index.js';

export interface RawTemplate {
  path: string;
  names: ReadonlySet<string>;
}

const OUTPUT = /\{\{-?\s*([A-Za-z_]\w*)\s*((?:\|\s*\w+\s*(?:(?:\([^(){}]*\)|:"[^"{}]*")\s*)?)+)-?\}\}/g;
export const KEEPS_MARKUP: ReadonlySet<string> = new Set(['safe', 'trim', 'default', 'd', 'string', 'upper', 'lower', 'title', 'capitalize', 'capfirst']);
/** `{% for item in … %}`, `{% set name = … %}`, `{% with name = … %}`, `{% macro field(name) %}`. */
const BOUND = /\{%-?\s*(?:for|set|with|macro)\s([^%]*)/g;
const COMMENT = /\{#[^]*?#\}|<!--[^]*?-->/g;
const RENDER = /(?<![\w.])(?:flask\.)?(render_template|render|(?:\w+\.)?TemplateResponse)\s*\(/g;
const MAX_CALL = 2000;

/** The template files with the names each prints raw; empty when no file prints one. */
export function rawTemplates(files: ReadonlyArray<{ code: string; filePath: string }>): RawTemplate[] {
  const found: RawTemplate[] = [];
  for (const { code, filePath } of files) {
    if (!/\.(?:html?|j2|jinja2?)$/i.test(filePath)) continue;
    const path = filePath.replace(/\\/g, '/');
    // Kept as well: a view may mean this file and not a raw one of the same name.
    if (!/\|\s*safe\b/.test(code)) {
      found.push({ path, names: new Set() });
      continue;
    }
    const text = code.replace(COMMENT, '');
    const bound = [...text.matchAll(BOUND)].map(m => m[1]!.split(/\bin\b/)[0]!).join(' ');
    const names = new Set<string>();
    for (const [, name, chain] of text.matchAll(OUTPUT)) {
      const filters = [...chain!.matchAll(/\|\s*(\w+)/g)].map(m => m[1]!);
      if (filters[filters.length - 1] !== 'safe' || !filters.every(f => KEEPS_MARKUP.has(f))) continue;
      if (!new RegExp(`(?<!\\w)${name!}(?!\\w)`).test(bound)) { names.add(name!); continue; }
      // `{% for key, value in options.items %}`: the page gets the values of `options`.
      const set = new RegExp(`\\{%-?\\s*(for|set|with|macro)\\s[^%]*(?<!\\w)${name!}(?!\\w)[^%]*`, 'g');
      const loops = [...text.matchAll(set)].filter(b => new RegExp(`(?<!\\w)${name!}(?!\\w)`).test(b[0].split(/\sin\s/)[0]!));
      const over = loops.length === 1 ? /\sin\s+([A-Za-z_]\w*)(?:\.(?:items|values)(?:\(\))?)?\s*-?$/.exec(loops[0]![0].trimEnd())?.[1] : undefined;
      if (over && !new RegExp(`(?<!\\w)${over}(?!\\w)`).test(bound)) names.add(over);
    }
    found.push({ path, names });
  }
  return found.some(t => t.names.size > 0) ? found : [];
}

/** The view file `code` with `Markup((…))` for each render call that hands over a raw name, and the rows of those calls. */
export function rawTemplateProbe(
  code: string,
  filePath: string,
  templates: ReadonlyArray<RawTemplate>,
): { code: string; rows: ReadonlySet<number> } | undefined {
  if (!/render|TemplateResponse/.test(code)) return undefined;
  const rows = new Set<number>();
  let probe = '';
  let done = 0;
  for (const call of code.matchAll(RENDER)) {
    const start = call.index;
    if (start < done) continue;
    const from = start + call[0].length;
    const args = callArguments(code.slice(from, from + MAX_CALL));
    if (!args) continue;
    const named = args.parts.map(p => /^(?:["']([^"'\n]+\.(?:html?|j2|jinja2?))["']|name\s*=\s*["']([^"'\n]+)["'])$/.exec(p)).find(m => m);
    const template = named && templateFor(templates, named[1] ?? named[2]!, filePath);
    if (!template) continue;
    const values = args.parts.flatMap(keywordValues).filter(([name]) => template.names.has(name)).map(([, value]) => value);
    if (values.length === 0) continue;
    const text = code.slice(start, from + args.end);
    // The values on the row of the call, and as many rows as the call had.
    const joined = values.map(v => v.split('\n').map(row => row.trim()).join(' ')).join(', ');
    probe += code.slice(done, start) + `Markup((${joined}))` + '\n'.repeat(text.split('\n').length - 1);
    done = from + args.end;
    rows.add(code.slice(0, start).split('\n').length);
  }
  return rows.size > 0 ? { code: probe + code.slice(done), rows } : undefined;
}

/** The flows of the probe that end in a raw name. */
export function rawTemplateFlows(flows: ReadonlyArray<TaintFlowInfo>, rows: ReadonlySet<number>, known: ReadonlyArray<TaintFlowInfo>): TaintFlowInfo[] {
  return flows.filter(f => f.sink_type === 'xss' && rows.has(f.sink_line)
    && !known.some(k => k.sink_type === 'xss' && k.sink_line === f.sink_line));
}

/** `query=q` gives one value, `{"query": q}` one for each key. */
function keywordValues(argument: string): Array<[string, string]> {
  const keyword = /^(\w+)\s*=(?!=)([^]+)$/.exec(argument);
  if (keyword && keyword[1] !== 'context') return [[keyword[1]!, keyword[2]!]];
  const dictionary = /^\{([^]*)\}$/.exec((keyword ? keyword[2]! : argument).trim());
  if (!dictionary) return [];
  return (callArguments(`${dictionary[1]!})`)?.parts ?? []).flatMap((entry): Array<[string, string]> => {
    const pair = /^["'](\w+)["']\s*:([^]+)$/.exec(entry);
    return pair ? [[pair[1]!, pair[2]!]] : [];
  });
}

/** The template a view names: the file whose path ends in the name, the nearest one when there are more. */
function templateFor(templates: ReadonlyArray<RawTemplate>, name: string, view: string): RawTemplate | undefined {
  const matches = templates.filter(t => t.path === name || t.path.endsWith(`/${name}`));
  if (matches.length < 2) return matches[0];
  const at = view.replace(/\\/g, '/').split('/');
  const shared = (path: string): number => {
    const parts = path.split('/');
    let n = 0;
    while (n < parts.length && parts[n] === at[n]) n++;
    return n;
  };
  return matches.reduce((best, t) => (shared(t.path) > shared(best.path) ? t : best));
}

/** The arguments of a call, given the text behind its `(`, and the offset behind its `)`. */
function callArguments(text: string): { parts: string[]; end: number } | undefined {
  const parts: string[] = [];
  let depth = 0;
  let from = 0;
  const add = (to: number): void => {
    const part = text.slice(from, to).trim();
    if (part) parts.push(part);
    from = to + 1;
  };
  for (const token of text.matchAll(/"""[^]*?"""|'''[^]*?'''|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[()[\]{},]|#/g)) {
    const t = token[0];
    if (t === '#') return undefined; // A comment inside the call: rare, and joined rows would hide the rest.
    if (t === ',' && depth === 0) add(token.index);
    else if (t === '(' || t === '[' || t === '{') depth++;
    else if ((t === ')' || t === ']' || t === '}') && depth-- === 0) {
      add(token.index);
      return { parts, end: token.index + 1 };
    }
  }
  return undefined;
}
