/**
 * jQuery calls that are given an element and not markup:
 *
 *   $(document).on('click', f)                 // wraps what is there
 *   $('#item-' + id)                           // a selector, never read as HTML
 *   list.append($('<li></li>').text(name))     // `text` escapes, the tag is fixed
 *   box.html(document.createTextNode(name))
 *
 * `$(name)` and `list.append('<li>' + name)` parse their text as HTML and stay.
 */

import { jsDeclarations } from './js-scope.js';
import { balancedEnd, expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';

const MARKUP_METHODS = new Set(['html', 'append', 'prepend', 'before', 'after', 'replaceWith']);
const WRITES_MARKUP_RE =
  /\.\s*(?:html|append|prepend|before|after|replaceWith|wrap|wrapAll|wrapInner|appendTo|prependTo|insertAdjacentHTML|parseHTML|write|writeln)\s*\(|\.\s*(?:inner|outer)HTML\b|(?:\$|\bjQuery)\s*\(/;
/** These return the same element, or others of the page. */
const RETURNS_ELEMENT = new Set([
  'addClass', 'removeClass', 'toggleClass', 'on', 'one', 'off', 'click', 'change', 'trigger', 'each', 'hide', 'show', 'toggle',
  'empty', 'clone', 'detach', 'find', 'children', 'parent', 'closest', 'first', 'last', 'eq', 'filter', 'not', 'next', 'prev', 'siblings', 'end',
]);
/** Setters with a value, getters without one. */
const SETTERS = new Map([['text', 1], ['val', 1], ['attr', 2], ['prop', 2], ['data', 2], ['css', 2]]);
/** `document.createElement(…)` and other calls that give an element. */
const ELEMENT_CALL_RE =
  /^document\s*\.\s*(?:createElement|createElementNS|createTextNode|createDocumentFragment|getElementById|querySelector|querySelectorAll|getElementsBy\w+)\s*\(/;
/** Text put into these elements runs. */
const SCRIPT_RE = /<\s*(?:script|style|iframe)\b|\bcreateElement\w*\s*\([^()]*["'](?:script|style|iframe)["']/i;
/** An attribute that can hold script. */
const ACTIVE_ATTRIBUTE_RE = /^(?:on\w*|href|xlink:href|src|srcdoc|action|formaction|data|style|innerhtml|outerhtml)$/i;
/** The same, written in a handler or in the body of a function. */
const WRITES_ACTIVE_RE =
  /\.\s*(?:href|src|srcdoc|action|formAction|on[a-z]+)\s*(?:[-+|&?]{1,2})?=(?![=>])|\.\s*(?:attr|prop|setAttribute)\s*\(\s*(?:["'](?:on\w*|href|xlink:href|src|srcdoc|action|formaction|data|style)["']|(?!["']))/i;
/** Keys of `$('<li/>', { … })` that set a text, a class or a plain attribute. */
const PLAIN_KEY_RE =
  /^(?:text|class|id|name|title|val|value|type|role|css|width|height|alt|placeholder|for|colspan|rowspan|tabindex|disabled|checked|selected|click|change|(?:data|aria)-[\w-]+)$/i;
/** `=` and the operators that also give the name a value, but no comparison. */
const ASSIGNS = '(?:\\|\\||&&|\\?\\?|[-+*/%|&^])?=(?![=>])';

/**
 * Returns a test for a jQuery sink of `source`: whether every call of that
 * method on the line is given elements or fixed text only.
 */
export function jqueryTakesNodes(source: string): (method: string, line: number) => boolean {
  const code = maskComments(source);
  const starts = [0];
  for (let i = code.indexOf('\n'); i >= 0; i = code.indexOf('\n', i + 1)) starts.push(i + 1);
  let declared: ReturnType<typeof jsDeclarations> | undefined;
  const names = new Map<string, boolean>();
  const functions = new Map<string, boolean>();

  /** The arguments of the call whose bracket opens at `open`, each with its offset. */
  const argumentsAt = (open: number): Array<{ text: string; at: number }> => {
    const close = balancedEnd(code, open) - 1;
    const args: Array<{ text: string; at: number }> = [];
    for (let i = open + 1; i < close;) {
      const text = expressionAt(code, i);
      if (text.trim() !== '') args.push({ text: text.trim(), at: i + text.length - text.trimStart().length });
      i += text.length;
      if (code[i] === ',' || /\s/.test(code[i])) i++;
      else if (i < close) return [{ text: '', at: open }]; // not understood
    }
    return args;
  };

  const isFixedText = (text: string): boolean =>
    /^["'`]/.test(text) && skipLiteral(text, 0) === text.length && !(text[0] === '`' && text.includes('${')) && !SCRIPT_RE.test(text);

  /** jQuery takes a text for HTML only when it starts with `<`. */
  const isSelector = (text: string): boolean =>
    /^(["'`])\s*(?!\s|<|\1|\\|\$\{)/.test(text) && /^\s*(?:$|\+(?!.*(?:\?|\|\||&&)))/s.test(text.slice(skipLiteral(text, 0)));

  /**
   * The second argument of `$(…)`: where to look, or what to set on a new element.
   * jQuery calls the method a key names (`html`, `append`) and sets the rest as attributes.
   */
  const isPlainSecond = ({ text, at }: { text: string; at: number }): boolean => {
    if (!text.startsWith('{')) return text === 'this' || text === 'document' || isFixedText(text) || isElement(text, at);
    return argumentsAt(at).every((entry) => {
      const key = /^(?:([A-Za-z_$][\w$]*)|(["'])([\w-]+)\2)\s*(?::\s*|$)/.exec(entry.text);
      if (!key) return false; // a spread, a method or a computed key
      const name = key[1] ?? key[3];
      const value = entry.text.slice(key[0].length) || name;
      if (isFixedText(value)) return true;
      if (MARKUP_METHODS.has(name)) return isElement(value, entry.at + key[0].length);
      return PLAIN_KEY_RE.test(name) && !writesMarkup(value);
    });
  };

  const writesMarkup = (text: string): boolean => WRITES_MARKUP_RE.test(text) || WRITES_ACTIVE_RE.test(text);

  /** What `$(…)` may be given: a selector, fixed markup, an element or a function. */
  const isWrappable = (args: Array<{ text: string; at: number }>): boolean => {
    if (args.length === 0) return true;
    if (args.length > 1 && !(args.length === 2 && isPlainSecond(args[1]))) return false;
    const { text, at } = args[0];
    if (isFixedText(text) || /^(?:window|document(?:\.(?:body|head|documentElement|activeElement))?)$/.test(text)) return true;
    if (isSelector(text)) return true;
    return isElement(text, at);
  };

  /** `each` runs what it is given on the element: only a function written in place can be read. */
  const isSafeHandler = (method: string, args: Array<{ text: string }>): boolean =>
    method !== 'each' || args.every((a) => /^(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)/.test(a.text));

  const isSafeCall = (method: string, args: Array<{ text: string; at: number }>): boolean => {
    if (MARKUP_METHODS.has(method)) return args.length > 0 && args.every((a) => isFixedText(a.text) || isElement(a.text, a.at));
    if (args.some((a) => writesMarkup(a.text))) return false;
    if (RETURNS_ELEMENT.has(method)) return isSafeHandler(method, args);
    const least = SETTERS.get(method);
    if (least === undefined || args.length === 0) return false;
    if (args.length < least) return false;
    if (method !== 'attr' && method !== 'prop') return true;
    return isFixedText(args[0].text) && (!ACTIVE_ATTRIBUTE_RE.test(args[0].text.slice(1, -1).trim()) || isFixedText(args[1].text));
  };

  /** Is the expression at `at` an element or a jQuery object, with nothing but fixed text parsed on the way? */
  const isElement = (text: string, at: number): boolean => {
    let i: number;
    const element = ELEMENT_CALL_RE.exec(text);
    if (element) return !SCRIPT_RE.test(text) && balancedEnd(text, element[0].length - 1) === text.length;
    const start = /^(\$|jQuery)\s*\(|^([A-Za-z_$][\w$]*)(\s*\()?/.exec(text);
    if (!start) return false;
    if (start[1]) {
      const open = start[0].length - 1;
      if (!isWrappable(argumentsAt(at + open))) return false;
      i = balancedEnd(text, open);
    } else if (start[3]) {
      if (!returnsElement(start[2])) return false;
      i = balancedEnd(text, start[0].length - 1);
    } else {
      if (!isElementName(start[2], at)) return false;
      i = start[0].length;
    }
    while (i < text.length) {
      const call = /^\s*\.\s*([A-Za-z]\w*)\s*\(/.exec(text.slice(i));
      if (!call) return false;
      const open = i + call[0].length - 1;
      if (!isSafeCall(call[1], argumentsAt(at + open))) return false;
      i = balancedEnd(text, open);
    }
    return true;
  };

  /** Is the name (escaped for a pattern) a parameter, a loop variable or taken out of an object anywhere in the file? */
  const isParameter = (id: string): boolean => {
    const list = `\\([^()]{0,200}(?<![\\w$.])${id}(?![\\w$])[^()]{0,200}(?:\\([^()]{0,80}\\)[^()]{0,200})?\\)\\s*(?::[^={};()]{0,80})?`;
    return new RegExp(
      `(?<![\\w$.])(?!(?:if|while|for|switch|with)\\b)[\\w$]+\\s{0,3}${list}\\{|${list}=>|(?<![\\w$.])${id}\\s*=>|\\bfor\\s*\\([^;()]*(?<![\\w$.])${id}(?![\\w$])[^;()]*\\s(?:of|in)\\b|[{[,:]\\s*${id}\\s*[,}\\]][^;={}]{0,200}=(?![=>])`,
    ).test(code);
  };

  /** Every value the name gets in the file is an element, and it is no parameter anywhere. */
  const isElementName = (name: string, at: number): boolean => {
    let known = names.get(name);
    if (known === undefined) {
      names.set(name, false); // a cycle ends here
      const id = name.replace(/\$/g, '\\$');
      const values = [...code.matchAll(new RegExp(`(?<![\\w$.])${id}\\s*(${ASSIGNS})`, 'g'))];
      known = values.length > 0 && !isParameter(id) && values.every((m) => {
        if (m[1] !== '=') return false; // `+=`, `||=`
        const from = m.index + m[0].length;
        const value = expressionAt(code, from);
        return isElement(value.trim(), from + value.length - value.trimStart().length);
      });
      names.set(name, known);
    }
    if (!known) return false;
    declared ??= jsDeclarations(code);
    return declared(name, at) !== undefined;
  };

  /** Does a function body that starts at `at` write no markup or active attribute but fixed ones, on its own or by handing an element on? */
  const buildsPlainly = (body: string, at: number): boolean => {
    if (/\]\s*\(|["']\s*\]\s*(?:[-+|&?]{1,2})?=(?![=>])/.test(body)) return false; // `r['html'](t)`
    const plain = (a: { text: string; at: number }): boolean => isFixedText(a.text) || isElement(a.text, a.at);
    const own = new Set<string>();
    const holds = (text: string): boolean => /(?:\$|\bjQuery)\s*\(|\bcreateElement/.test(text) || (text.match(/(?<![\w$.])[A-Za-z_$][\w$]*/g) ?? []).some((n) => own.has(n));
    for (const m of body.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])/g)) {
      if (holds(expressionAt(body, m.index + m[0].length))) own.add(m[1]);
    }
    // `d[key] = t` may set `innerHTML`.
    for (const m of body.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?:\[\d+\])?\[(?!\d+\])[^\]\n]{1,80}\]\s*(?:[-+|&?]{1,2})?=(?![=>])/g)) {
      if (own.has(m[1])) return false;
    }
    for (const m of body.matchAll(/(?:(\.)\s*)?(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
      const [, dot, method] = m;
      if (/^(?:if|for|while|switch|catch|function|return|typeof)$/.test(method)) continue;
      const args = argumentsAt(at + m.index + m[0].length - 1);
      if (!dot && (method === '$' || method === 'jQuery')) {
        if (args.length > 0 && args[0].text !== 'this' && !isWrappable(args)) return false;
      } else if (dot && /^(?:appendTo|prependTo|insertBefore|insertAfter|replaceAll)$/.test(method)) {
        // The argument is where it goes: `$()` reads it, so a text is markup.
        if (!isWrappable(args)) return false;
      } else if (dot && (method === 'attr' || method === 'prop' || method === 'setAttribute')) {
        if (args.length !== 1 ? !isSafeCall('attr', args) : !plain(args[0])) return false;
      } else if (dot && (MARKUP_METHODS.has(method) || /^(?:wrap\w*|insertAdjacentHTML|parseHTML|write|writeln)$/.test(method))) {
        if (!args.every(plain)) return false;
      } else if (!dot || !/^(?:push|createElement\w*|createTextNode|(?:append|remove|replace)Child|insertBefore)$/.test(method)) {
        // Another function may fill the element it is given, and so may a method not known here.
        const known = dot !== undefined && (RETURNS_ELEMENT.has(method) || SETTERS.has(method));
        if (known ? !isSafeHandler(method, args) : args.some((a) => holds(a.text)) || holds(/(?<![\w$])[\w$]*$/.exec(body.slice(Math.max(0, m.index - 80), m.index))?.[0] ?? '')) return false;
      }
    }
    return [...body.matchAll(/\.\s*(innerHTML|outerHTML|href|src|srcdoc|action|formAction|on[a-z]+)\s*(?:[-+|&?]{1,2})?=(?![=>])/g)].every((m) => {
      const value = expressionAt(body, m.index + m[0].length).trim();
      // What a handler does is part of the body, and read with it.
      return isFixedText(value) || (m[1].startsWith('on') && /^(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)/.test(value));
    });
  };

  /** A function of this file, declared once, all of whose returns are elements. */
  const returnsElement = (name: string): boolean => {
    const known = functions.get(name);
    if (known !== undefined) return known;
    functions.set(name, false); // recursion ends here
    const id = name.replace(/\$/g, '\\$');
    const heads = [...code.matchAll(new RegExp(`(?<![\\w$.])function\\s+${id}\\s*\\(`, 'g'))];
    if (heads.length !== 1 || new RegExp(`(?<![\\w$.])${id}\\s*${ASSIGNS}`).test(code) || isParameter(id)) return false;
    const open = code.indexOf('{', balancedEnd(code, heads[0].index + heads[0][0].length - 1));
    if (open < 0) return false;
    const body = code.slice(open, balancedEnd(code, open));
    if (!buildsPlainly(body, open)) return false;
    const returns = [...body.matchAll(/(?<![\w$.])return\b(?!\s*[;}\n])/g)];
    const all = returns.length > 0 && returns.every((m) => {
      const from = open + m.index + m[0].length;
      const value = expressionAt(code, from);
      return isElement(value.trim(), from + value.length - value.trimStart().length);
    });
    functions.set(name, all);
    return all;
  };

  return (method, line) => {
    const wraps = method === '$' || method === 'jQuery';
    if (!wraps && !MARKUP_METHODS.has(method)) return false;
    const from = starts[line - 1];
    if (from === undefined) return false;
    const text = code.slice(from, starts[line] ?? code.length);
    const calls = [...text.matchAll(wraps ? /(?<![\w$.])(?:\$|jQuery)\s*\(/g : new RegExp(`\\.\\s*${method}\\s*\\(`, 'g'))];
    return calls.length > 0 && calls.every((m) => {
      const args = argumentsAt(from + m.index + m[0].length - 1);
      return wraps ? isWrappable(args) : args.every((a) => isFixedText(a.text) || isElement(a.text, a.at));
    });
  };
}
