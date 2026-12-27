/**
 * JS/TS: names a file binds to a sanitizer library that cleans HTML, SQL or a
 * file name and nothing else: an HTML sanitizer (DOMPurify, sanitize-html,
 * xss, …), the `escape` of a MySQL driver, or `sanitize-filename`. A class-less sanitizer row such as `sanitize` credits a
 * project helper by name for SQL as well; a call into one of these libraries
 * cleans only what the library is for (#1778).
 */

const HTML_ONLY = ['xss'] as const;
/** `mysql.escape('<b>')` gives `'<b>'` in quotes (#1842). */
const SQL_ONLY = ['sql_injection'] as const;

/** Module → the sink types a call into it cleans. */
const NARROW_MODULES = new Map<string, readonly string[]>([
  ...['dompurify', 'isomorphic-dompurify', 'sanitize-html', 'xss', 'xss-filters', 'insane']
    .map((m): [string, readonly string[]] => [m, HTML_ONLY]),
  ...['mysql', 'mysql2', 'mysql2/promise', 'promise-mysql', 'sqlstring']
    .map((m): [string, readonly string[]] => [m, SQL_ONLY]),
  // Drops `/ \ ? < > : * | "`, control characters and `..`; keeps `'`.
  ['sanitize-filename', ['path_traversal', 'xss']],
]);

/** Factories whose result is a DOMPurify instance (`const purify = DOMPurify(window)`). */
const DOMPURIFY_FACTORIES = new Set(['DOMPurify', 'createDOMPurify']);

const IDENT = /^[A-Za-z_$][\w$]*$/;

/** The local names an import or require binding list declares: `X`, `{ a, b: c }`, `* as X`, `X, { a as b }`. */
function boundNames(binding: string): string[] {
  const out: string[] = [];
  for (const raw of binding.replace(/[{}]/g, ',').split(',')) {
    const words = raw.split(':').pop()!.trim().split(/\s+/);
    const name = words[words.length - 1]!.replace(/^\*/, '');
    if (IDENT.test(name)) out.push(name);
  }
  return out;
}

/** The string literal `text` starts with (after spaces), without its quotes. */
function leadingString(text: string): string | undefined {
  const t = text.trimStart();
  const q = t[0];
  if (q !== "'" && q !== '"') return undefined;
  const close = t.indexOf(q, 1);
  return close < 0 ? undefined : t.slice(1, close);
}

/** The identifier `text` starts with, and the rest of `text` after it. */
function leadingIdentifier(text: string): [string, string] | undefined {
  const t = text.trimStart();
  let i = 0;
  while (i < t.length && /[\w$]/.test(t[i]!)) i++;
  const name = t.slice(0, i);
  return IDENT.test(name) ? [name, t.slice(i)] : undefined;
}

/**
 * Names bound in `lines` to a narrow sanitizer library, a DOMPurify
 * instance or a MySQL connection, each with the sink types a call into it cleans. A declaration is
 * read on its line, or on two when the first ends with `=`
 * (`const clean =` / `require('dompurify');`).
 */
export function jsNarrowLibraryNames(lines: readonly string[]): Map<string, readonly string[]> {
  const names = new Map<string, readonly string[]>([['DOMPurify', HTML_ONLY]]);
  for (let n = 0; n < lines.length; n++) {
    let t = lines[n]!.trim();
    if (t.endsWith('=') && n + 1 < lines.length) t = `${t} ${lines[n + 1]!.trim()}`;
    if (t.startsWith('import ')) {
      const from = t.lastIndexOf(' from ');
      if (from < 0) continue;
      const spec = leadingString(t.slice(from + ' from '.length));
      const covers = spec === undefined ? undefined : NARROW_MODULES.get(spec);
      if (covers) for (const n of boundNames(t.slice('import '.length, from))) names.set(n, covers);
      continue;
    }
    const decl = /^(?:const|let|var)\s/.exec(t);
    if (!decl) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const binding = t.slice(decl[0].length, eq);
    const callee = leadingIdentifier(t.slice(eq + 1).replace(/^\s*await\s/, ''));
    if (!callee) continue;
    const [name, rest] = callee;
    if (names.get(name) === SQL_ONLY && /^\.create(?:Connection|Pool)\b/.test(rest)) {
      const local = binding.split(':')[0]!.trim();
      if (IDENT.test(local)) names.set(local, SQL_ONLY);
      continue;
    }
    if (!rest.trimStart().startsWith('(')) continue;
    if (name === 'require') {
      const spec = leadingString(rest.trimStart().slice(1));
      const covers = spec === undefined ? undefined : NARROW_MODULES.get(spec);
      if (covers) for (const n of boundNames(binding)) names.set(n, covers);
    } else if (DOMPURIFY_FACTORIES.has(name)) {
      const local = binding.split(':')[0]!.trim();
      if (IDENT.test(local)) names.set(local, HTML_ONLY);
    }
  }
  return names;
}

/**
 * The sink types a call with this receiver (or, without one, this callee)
 * cleans when it is a call into a narrow library; undefined otherwise.
 */
export function jsNarrowLibraryCovers(
  names: ReadonlyMap<string, readonly string[]>,
  receiver: string | null,
  method: string,
): readonly string[] | undefined {
  if (!receiver) return names.get(method);
  const root = receiver.replace(/^(?:window|globalThis|self)\./, '').split('.')[0]!;
  return names.get(root);
}
