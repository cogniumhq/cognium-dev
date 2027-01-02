/**
 * Which browser navigations take their target from the address bar.
 *
 * `location.href = next` is an open redirect when `next` was read from the
 * query, the hash, the referrer or `window.name`. The page's own whole address
 * (`location.reload` by hand, `url.searchParams.set(…)` on a copy of it) leads
 * back to the same site, and so does a target that starts with a fixed path.
 */

import { jsDeclarationsInForce, type JsDeclaration } from './js-scope.js';
import { balancedEnd, expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';

/** `part`: read out of the address. `own`: the whole own address. */
type Kind = 'part' | 'own' | null;

const ADDRESS_PART_RE =
  /\blocation\s*\.\s*(?:search|hash|pathname)\b|\bURLSearchParams\b|\bdocument\s*\.\s*(?:referrer|URL)\b|\bwindow\s*\.\s*name\b/;
const OWN_ADDRESS_RE = /\blocation\s*\.\s*href\b/;

/**
 * RHS of a `.href = …` assignment builds a `javascript:` URL from a literal
 * prefix (#2044). URL-encoding the dynamic part does not make that safe.
 */
export function jsHrefAssignmentPinsJavascriptScheme(line: string): boolean {
  const m = line.match(/\.href\s*=\s*([^;]+)/);
  if (!m) return false;
  return /^[(\\s]*['"`]\s*javascript:/i.test(m[1]);
}
/** What takes a part out of an address or out of a `URL` made from it. */
const TAKES_PART_RE =
  /\.\s*(?:searchParams|search|hash|pathname|split|slice|substring|substr|match|matchAll|replace|replaceAll|exec|get|getAll|pop|at)\b|\[/;
/** `'?page=' + n`, `'/login?next=' + here`, `'https://example.org/' + id`: the site is fixed. */
const FIXED_SITE_RE = /^(['"`])(?:[?#]|\/[\w.~%-]|https?:\/\/[\w.-]+(?::\d+)?[/?#])/;

/** A call that gives the whole address it is given: `new URL(location.href)`, `String(url)`. */
const KEEPS_WHOLE_RE = /^(?:URL|String|encodeURI|encodeURIComponent)$/;
/** What a `URL` or a string gives of itself without taking a part out. */
const WHOLE_MEMBER_RE = /^\s*(?:\?\.|\.)\s*(?:href|origin|toString|toJSON|trim|concat)\b/;

/** `function f(a, b)`, `f = (a, b) => …`, `f(a, b) {`, `f = a => …`: the name and the parameters. */
const TAKES_VALUES_RE =
  /(?<![\w$])([A-Za-z_$][\w$]*)\s{0,3}(?:[=:]\s{0,3}(?:async\b\s{0,3})?(?:function\s{0,3})?(?:\(([^()]{0,400})\)|([A-Za-z_$][\w$]*)\s{0,3}=>)|\(([^()]{0,400})\)\s{0,3}\{)/g;
/** `function f(`, `f = function (`, `f(` at the start of a method. */
const FUNCTION_RE =
  /(?<![\w$])(?:function\s{0,3}\*?\s{0,3}([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s{0,3}[=:]\s{0,3}(?:async\s{1,3})?function\b\s{0,3}[\w$]*|(?<=[{},;\n]\s{0,40}(?:async\s|static\s)?)([A-Za-z_$][\w$]*))\s{0,3}\(/g;
const NO_FUNCTION_RE = /^(?:if|for|while|switch|catch|with|return|function)$/;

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

  /** The functions of this file by a name in their parameter list. Read once, on the first question. */
  let takers: Map<string, Array<{ name: string; at: number }>> | undefined;
  const takersOf = (name: string): Array<{ name: string; at: number }> => {
    if (!takers) {
      takers = new Map();
      for (const f of code.matchAll(TAKES_VALUES_RE)) {
        for (const word of new Set((f[2] ?? f[3] ?? f[4]).match(/(?<![\w$.])[A-Za-z_$][\w$]*/g))) {
          const known = takers.get(word);
          const taker = { name: f[1], at: f.index };
          if (known) known.push(taker); else takers.set(word, [taker]);
        }
      }
    }
    return takers.get(name) ?? [];
  };

  /** A parameter of a function of this file, called with a value of the same name that comes out of the address: `go(url)`. */
  const given = new Map<string, boolean>();
  const givenToCall = (name: string): boolean => {
    let known = given.get(name);
    if (known === undefined) {
      given.set(name, false); // a cycle ends here
      const id = name.replace(/\$/g, '\\$');
      known = takersOf(name).some((f) => {
        const calls = new RegExp(`(?<![\\w$])${f.name.replace(/\$/g, '\\$')}\\s*\\([^()]{0,200}(?<![\\w$.])${id}(?![\\w$])[^()]{0,200}\\)`, 'g');
        return [...code.matchAll(calls)].some((m) => m.index !== f.at && visible(name, m.index).some((d) => kindOfDeclaration(d) === 'part'));
      });
      given.set(name, known);
    }
    return known;
  };

  /** What the functions of this file give back, by name: `getParam` for `return m[1]`. Read once as well. */
  let answers: Map<string, Array<{ expr: string; at: number }>> | undefined;
  const answersOf = (name: string): Array<{ expr: string; at: number }> => {
    if (!answers) {
      answers = new Map();
      for (const f of code.matchAll(FUNCTION_RE)) {
        const open = balancedEnd(code, f.index + f[0].length - 1);
        const brace = /^\s*\{/.exec(code.slice(open, open + 40));
        const called = f[1] ?? f[2] ?? f[3];
        if (!brace || NO_FUNCTION_RE.test(called)) continue;
        const from = open + brace[0].length;
        const body = code.slice(from, balancedEnd(code, from - 1));
        const back = [...body.matchAll(/(?<![\w$.])return(?![\w$])/g)]
          .map((r) => ({ expr: expressionAt(code, from + r.index + 6), at: from + r.index }));
        answers.set(called, [...(answers.get(called) ?? []), ...back]);
      }
    }
    return answers.get(name) ?? [];
  };
  const answered = new Map<string, boolean>();
  const givesPart = (name: string): boolean => {
    let known = answered.get(name);
    if (known === undefined) {
      answered.set(name, false); // a cycle ends here
      known = answersOf(name).some((r) => kindOf(r.expr, r.at) === 'part');
      answered.set(name, known);
    }
    return known;
  };

  const trailingIdentifier = (text: string): string | undefined => {
    let end = text.length;
    while (end > 0 && /\s/.test(text[end - 1])) end--;
    if (end === 0) return undefined;
    let start = end;
    while (start > 0 && /[\w$]/.test(text[start - 1])) start--;
    if (start === end || !/[$A-Za-z_]/.test(text[start])) return undefined;
    return text.slice(start, end);
  };

  /** Does a named method in a `{ … }` or class body return an address-bar part? */
  const methodInScopeGivesPart = (scope: string, scopeAt: number, method: string): boolean => {
    const escaped = method.replace(/\$/g, '\\$');
    const head = new RegExp(
      `\\b${escaped}\\s*(?:\\([^()]{0,400}\\)\\s*\\{|:\\s*(?:async\\s+)?(?:function\\b\\s*)?(?:\\([^()]{0,400}\\)|[A-Za-z_$][\\w$]*)\\s*=>)`,
      'g',
    );
    for (const m of scope.matchAll(head)) {
      const brace = m.index + m[0].lastIndexOf('{');
      if (brace < m.index) continue;
      const bodyFrom = brace + 1;
      const body = scope.slice(bodyFrom, balancedEnd(scope, brace) - 1);
      if ([...body.matchAll(/(?<![\w$.])return(?![\w$])/g)].some((r) => {
        const at = scopeAt + bodyFrom + r.index + 6;
        return kindOf(expressionAt(code, at), at) === 'part';
      })) return true;
    }
    return false;
  };

  const classBodyOf = (name: string): { body: string; at: number } | undefined => {
    const escaped = name.replace(/\$/g, '\\$');
    const m = new RegExp(`\\bclass\\s+${escaped}\\b[^{]*\\{`).exec(code);
    if (!m) return undefined;
    const open = m.index + m[0].length - 1;
    const bodyFrom = open + 1;
    return { body: code.slice(bodyFrom, balancedEnd(code, open) - 1), at: bodyFrom };
  };

  /** A `.method(` call counts only when the receiver is a local value that defines that method. */
  const receiverOwnsGivingMethod = (receiver: string, method: string, callAt: number): boolean => {
    const id = trailingIdentifier(receiver);
    if (!id) return false;
    return visible(id, callAt).some((d) => {
      const init = d.init?.trim() ?? '';
      const initAt = code.indexOf(init, d.at);
      if (init.startsWith('{') && initAt >= 0) {
        const innerFrom = initAt + 1;
        const inner = code.slice(innerFrom, balancedEnd(code, initAt) - 1);
        return methodInScopeGivesPart(inner, innerFrom, method);
      }
      const fromNew = /^\s*new\s+([A-Za-z_$][\w$]*)\b/.exec(init);
      if (!fromNew) return false;
      const scoped = classBodyOf(fromNew[1]);
      return scoped !== undefined && methodInScopeGivesPart(scoped.body, scoped.at, method);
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
    // A method of an object of this file: `utils.getParam('next')`, not `_.get` on lodash.
    for (const m of text.matchAll(/\.\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      if (receiverOwnsGivingMethod(text.slice(0, m.index), m[1], at + m.index)) return 'part';
    }
    for (const m of text.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)) {
      const declared = visible(m[0], at);
      if (declared.length === 0) {
        const called = /^\s*\(/.test(text.slice(m.index + m[0].length));
        if (called ? givesPart(m[0]) : givenToCall(m[0])) return 'part';
      }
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
