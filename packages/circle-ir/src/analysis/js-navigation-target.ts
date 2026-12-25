/**
 * Which browser navigations take their target from the address bar.
 *
 * `location.href = next` is an open redirect when `next` was read from the
 * query, the hash, the referrer or `window.name`. The page's own whole address
 * (`location.reload` by hand, `url.searchParams.set(…)` on a copy of it) leads
 * back to the same site, and so does a target that starts with a fixed path.
 */

import { jsDeclarationsInForce, type JsDeclaration } from './js-scope.js';
import { balancedEnd, maskComments, skipLiteral } from './passes/_source-text.js';

/** `part`: read out of the address. `own`: the whole own address. */
type Kind = 'part' | 'own' | null;

const ADDRESS_PART_RE =
  /\blocation\s*\.\s*(?:search|hash|pathname)\b|\bURLSearchParams\b|\bdocument\s*\.\s*(?:referrer|URL)\b|\bwindow\s*\.\s*name\b/;
const OWN_ADDRESS_RE = /\blocation\s*\.\s*href\b/;
/** What takes a part out of an address or out of a `URL` made from it. */
const TAKES_PART_RE =
  /\.\s*(?:searchParams|search|hash|pathname|split|slice|substring|substr|match|matchAll|replace|replaceAll|exec|get|getAll|pop|at)\b|\[/;
/** `'?page=' + n`, `'/login?next=' + here`, `'https://example.org/' + id`: the site is fixed. */
const FIXED_SITE_RE = /^(['"`])(?:[?#]|\/[\w.~%-]|https?:\/\/[\w.-]+(?::\d+)?[/?#])/;

/** A call that gives the whole address it is given: `new URL(location.href)`, `String(url)`. */
const KEEPS_WHOLE_RE = /^(?:URL|String|encodeURI|encodeURIComponent)$/;
/** What a `URL` or a string gives of itself without taking a part out. */
const WHOLE_MEMBER_RE = /^\s*(?:\?\.|\.)\s*(?:href|origin|toString|toJSON|trim|concat)\b/;

/** The text with plain strings emptied; templates stay, because they hold expressions. */
function withoutStrings(expr: string): string {
  let out = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch !== '"' && ch !== "'") { out += ch; continue; }
    out += ch + ch;
    i = skipLiteral(expr, i) - 1;
  }
  return out;
}

/** The text without what stands in round brackets. */
function withoutBrackets(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '(') i = balancedEnd(text, i) - 1;
    else out += text[i];
  }
  return out;
}

/**
 * Returns a test for a navigation target written at an offset of `source`. A
 * name means the declaration visible there, not one of that name anywhere in
 * the file.
 */
export function jsNavigationTargets(source: string): (target: string, at: number) => boolean {
  const code = maskComments(source);
  const visible = jsDeclarationsInForce(code);
  const kinds = new Map<JsDeclaration, Kind>();

  /** `text` holds the whole address up to `end`: does it take a part out, or give it to a call that may? */
  const takesPart = (text: string, end: number): boolean =>
    TAKES_PART_RE.test(text.slice(end)) ||
    (/^\s*(?:\?\.|\.)/.test(text.slice(end)) && !WHOLE_MEMBER_RE.test(text.slice(end))) ||
    [...text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)].some((m) =>
      m.index < end && balancedEnd(text, m.index + m[0].length - 1) >= end && !KEEPS_WHOLE_RE.test(m[1]));

  /** A parameter of a function of this file, called with a value of the same name that comes out of the address: `go(url)`. */
  const givenToCall = (name: string): boolean => {
    const id = name.replace(/\$/g, '\\$');
    const list = `\\([^()]{0,200}(?<![\\w$.])${id}(?![\\w$])[^()]{0,200}\\)`;
    const functions = new RegExp(`(?<![\\w$])([A-Za-z_$][\\w$]*)\\s{0,3}(?:[=:]\\s{0,3}(?:async\\b\\s{0,3})?(?:function\\s{0,3})?(?:${list}|${id}\\s{0,3}=>)|${list}\\s{0,3}\\{)`, 'g');
    return [...code.matchAll(functions)].some((f) => {
      const calls = new RegExp(`(?<![\\w$])${f[1].replace(/\$/g, '\\$')}\\s*${list}`, 'g');
      return [...code.matchAll(calls)].some((m) => m.index !== f.index && visible(name, m.index).some((d) => kindOfDeclaration(d) === 'part'));
    });
  };

  const kindOfDeclaration = (d: JsDeclaration): Kind => {
    let known = kinds.get(d);
    if (known === undefined) {
      kinds.set(d, null); // a cycle ends here
      known = kindOf(d.init, d.at);
      kinds.set(d, known);
    }
    return known;
  };

  const kindOf = (expr: string, at: number): Kind => {
    const text = withoutStrings(expr);
    if (FIXED_SITE_RE.test(expr.trim()) && !/\?(?!\.)|\|\||&&/.test(withoutBrackets(text))) return null;
    if (ADDRESS_PART_RE.test(text)) return 'part';
    let kind: Kind = null;
    const own = OWN_ADDRESS_RE.exec(text);
    if (own) {
      if (TAKES_PART_RE.test(text) || takesPart(text, own.index + own[0].length)) return 'part';
      kind = 'own';
    }
    for (const m of text.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)) {
      const declared = visible(m[0], at);
      if (declared.length === 0 && givenToCall(m[0])) return 'part';
      for (const d of declared) {
        const known = kindOfDeclaration(d);
        if (known === 'part' || (known === 'own' && takesPart(text, m.index + m[0].length))) return 'part';
        if (known === 'own') kind = 'own';
      }
    }
    return kind;
  };

  return (target, at) => kindOf(target, at) === 'part';
}
