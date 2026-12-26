/**
 * Python redirects that stay in the application:
 *
 *   redirect(url_for('items.edit', id=request.args['id']))
 *   HttpResponseRedirect(reverse('item', args=[pk]) + '?tab=' + tab)
 *
 * Flask and Django build the address of a route the application declares; what
 * is passed along fills that route's path and query.
 */

import { pythonCodeOnly, pythonNameIsOnly } from './python-imported-name.js';

const BUILDERS: ReadonlyMap<string, readonly string[]> = new Map([
  ['url_for', ['flask.url_for', 'quart.url_for']],
  ['reverse', ['django.urls.reverse', 'django.core.urlresolvers.reverse']],
  ['reverse_lazy', ['django.urls.reverse_lazy', 'django.core.urlresolvers.reverse_lazy']],
]);

/** Index just past the bracket that closes the one at `open`; strings are blanked in `code`. */
function bracketEnd(code: string, open: number): number {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if ('([{'.includes(code[i])) depth++;
    else if (')]}'.includes(code[i]) && --depth === 0) return i + 1;
  }
  return code.length;
}

/**
 * Returns a test for a redirect sink of `source`: whether every call of that
 * method on the line goes to an address built from a fixed route name.
 */
export function pythonOwnAddressRedirects(source: string): (method: string, line: number) => boolean {
  const lines = source.split('\n');
  const code = pythonCodeOnly(source);
  const starts = [0];
  for (const text of lines) starts.push(starts[starts.length - 1] + text.length + 1);

  const isOwn = (open: number): boolean => {
    const inside = code.slice(open + 1, bracketEnd(code, open) - 1);
    const build = /^\s*(?:(?:location|redirect_to|to|url)\s*=\s*)?([A-Za-z_]\w*)\s*\(/.exec(inside);
    const targets = build && BUILDERS.get(build[1]);
    if (!build || !targets) return false;
    const own = (): boolean => targets.some((target) => pythonNameIsOnly(lines, build[1], target));
    const at = open + 1 + build[0].length;
    if (!/^\s*(?:(?:endpoint|viewname)\s*=\s*)?[rbuRBU]?["']/.test(source.slice(at, at + 200))) return false;
    const end = bracketEnd(code, at - 1);
    // A fixed name, and not `'a' + x` or `'a' if y else x`: strings are blank here.
    if (!/^[ \n\t,)]*[,)]/.test(code.slice(at, end).replace(/^\s*\w+ ?=/, '').replace(/^\s*[rbu](?=\s)/i, ''))) return false;
    // What follows may only be added to the end.
    const rest = code.slice(end, open + 1 + inside.length).trimStart();
    if (rest === '' || rest.startsWith(',')) return own();
    // `url_for('index') + u` can be `//example.org`; a query or a fragment can't.
    const added = source.slice(open + 1, open + 1 + inside.length).slice(-rest.length);
    if (!/^\+\s*["'][?#]/.test(added) || /\b(?:if|or|and)\b/.test(rest)) return false;
    // `+ '?x'.replace('?x', u)` can take the marker away. The literal itself is blank here,
    // so this is a call on it and not on a value added later.
    if (/^\+\s*\.\s*replace\s*\(/.test(rest)) return false;
    return own();
  };

  return (method, line) => {
    if (!/^\w+$/.test(method) || line > lines.length) return false;
    const text = code.slice(starts[line - 1], starts[line]);
    const calls = [...text.matchAll(new RegExp(`(?<!\\w)${method}\\s*\\(`, 'g'))];
    return calls.length > 0 && calls.every((m) => isOwn(starts[line - 1] + m.index + m[0].length - 1));
  };
}
