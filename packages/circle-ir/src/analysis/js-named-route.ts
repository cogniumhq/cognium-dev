/**
 * `router.push({ name: 'Chat', params })` goes to a route the application
 * itself declares under that name; its params and query fill that route's own
 * address.
 */

import { withoutText } from './js-page-script.js';
import { jsDeclarations } from './js-scope.js';
import { balancedEnd, maskComments, skipLiteral } from './passes/_source-text.js';

const NAME_KEY_RE = /^(?:name|(["'])name\1)\s*(?::|$)/;
/** Keys that leave the target the named route. A `path`, `pathname` or `href`, a computed key, a getter and a spread do not. */
const ROUTE_KEY_RE = /^(["']?)(?:name|params|query|hash|state|replace|force|key|merge)\1\s*(?::|$)/;

/** The entries of an object literal (comments masked); empty when `text` is none, or cannot be read. */
function entriesOf(text: string): string[] {
  const t = text.trim();
  if (!t.startsWith('{') || balancedEnd(t, 0) !== t.length) return [];
  const entries: string[] = [];
  let depth = 0;
  let start = 1;
  for (let i = 1; i < t.length - 1; i++) {
    const ch = t[i];
    if (ch === '"' || ch === "'" || ch === '`') i = skipLiteral(t, i) - 1;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { entries.push(t.slice(start, i)); start = i + 1; }
  }
  if (depth !== 0) return []; // a bracket in a regular expression
  entries.push(t.slice(start, -1));
  return entries.map((e) => e.trim()).filter((e) => e !== '');
}

/** Returns a test for the first argument of a `push` / `replace` written at an offset of `source`. */
export function jsNamedRoutes(source: string): (target: string, at: number) => boolean {
  let code: string | undefined;
  let bare = '';
  let visible: ReturnType<typeof jsDeclarations> | undefined;

  /** The object a local name holds, when the name is used for nothing but going there. */
  const heldBy = (name: string, at: number): string => {
    if (code === undefined || !visible) {
      code = maskComments(source);
      bare = withoutText(code);
      visible = jsDeclarations(code);
    }
    const d = visible(name, at);
    if (!d || d.at > at) return '';
    const id = name.replace(/\$/g, '\\$&');
    const block = bare.slice(d.block + 1, d.end);
    const uses = block.match(new RegExp(`(?<![\\w$.])${id}(?![\\w$])`, 'g'))?.length ?? 0;
    const goes = block.match(new RegExp(`\\.\\s{0,10}(?:push|replace)\\(\\s{0,10}${id}\\s{0,10}\\)`, 'g'))?.length ?? 0;
    return uses === goes + 1 ? d.init : '';
  };

  return (target, at) => {
    const written = target.trim();
    const object = /^[A-Za-z_$][\w$]*$/.test(written) ? heldBy(written, at) : maskComments(written);
    const entries = entriesOf(object);
    return entries.some((e) => NAME_KEY_RE.test(e)) && entries.every((e) => ROUTE_KEY_RE.test(e));
  };
}
