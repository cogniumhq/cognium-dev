/**
 * JS/TS: names a file binds to an HTML-only sanitizer library (DOMPurify,
 * sanitize-html, xss, …). A class-less sanitizer row such as `sanitize`
 * credits a project helper by name for SQL as well; a call into one of these
 * libraries cleans HTML only (#1778).
 */

const HTML_ONLY_MODULES = new Set([
  'dompurify', 'isomorphic-dompurify', 'sanitize-html', 'xss', 'xss-filters', 'insane',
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

/** Names bound in `lines` to an HTML-only sanitizer library or a DOMPurify instance. */
export function jsHtmlOnlyLibraryNames(lines: readonly string[]): Set<string> {
  const names = new Set<string>(['DOMPurify']);
  for (const line of lines) {
    const t = line.trim();
    if (t.startsWith('import ')) {
      const from = t.lastIndexOf(' from ');
      if (from < 0) continue;
      const spec = leadingString(t.slice(from + ' from '.length));
      if (spec !== undefined && HTML_ONLY_MODULES.has(spec)) for (const n of boundNames(t.slice('import '.length, from))) names.add(n);
      continue;
    }
    const decl = /^(?:const|let|var)\s/.exec(t);
    if (!decl) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const binding = t.slice(decl[0].length, eq);
    const callee = leadingIdentifier(t.slice(eq + 1));
    if (!callee) continue;
    const [name, rest] = callee;
    if (!rest.trimStart().startsWith('(')) continue;
    if (name === 'require') {
      const spec = leadingString(rest.trimStart().slice(1));
      if (spec !== undefined && HTML_ONLY_MODULES.has(spec)) for (const n of boundNames(binding)) names.add(n);
    } else if (DOMPURIFY_FACTORIES.has(name)) {
      const local = binding.split(':')[0]!.trim();
      if (IDENT.test(local)) names.add(local);
    }
  }
  return names;
}

/** Is a call with this receiver (or, without one, this callee) a call into an HTML-only library? */
export function jsCallsHtmlOnlyLibrary(names: ReadonlySet<string>, receiver: string | null, method: string): boolean {
  if (!receiver) return names.has(method);
  const root = receiver.replace(/^(?:window|globalThis|self)\./, '').split('.')[0]!;
  return names.has(root);
}
