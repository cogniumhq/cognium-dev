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

  /** What `$(…)` may be given: a selector, fixed markup, an element or a function. */
  const isWrappable = (args: Array<{ text: string; at: number }>): boolean => {
    if (args.length === 0) return true;
    const { text, at } = args[0];
    if (isFixedText(text) || text === 'document' || text === 'window') return true;
    if (isSelector(text)) return true;
    return isElement(text, at);
  };

  const isSafeCall = (method: string, args: Array<{ text: string; at: number }>): boolean => {
    if (MARKUP_METHODS.has(method)) return args.length > 0 && args.every((a) => isFixedText(a.text) || isElement(a.text, a.at));
    if (args.some((a) => WRITES_MARKUP_RE.test(a.text))) return false;
    if (RETURNS_ELEMENT.has(method)) return true;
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

  /** Every value the name gets in the file is an element, and it is no parameter anywhere. */
  const isElementName = (name: string, at: number): boolean => {
    let known = names.get(name);
    if (known === undefined) {
      names.set(name, false); // a cycle ends here
      const id = name.replace(/\$/g, '\\$');
      const parameter = new RegExp(
        `(?<![\\w$.])(?!(?:if|while|for|switch|with)\\b)[\\w$]+\\s{0,3}\\([^()]{0,200}(?<![\\w$.])${id}(?![\\w$])[^()]{0,200}\\)\\s*\\{|\\([^()]{0,200}(?<![\\w$.])${id}(?![\\w$])[^()]{0,200}\\)\\s*=>|(?<![\\w$.])${id}\\s*=>|\\bfor\\s*\\([^;()]*(?<![\\w$.])${id}\\s+(?:of|in)\\b|[{[,]\\s*${id}\\s*[,}\\]][^;={}]{0,200}=(?![=>])`,
      );
      const values = [...code.matchAll(new RegExp(`(?<![\\w$.])${id}\\s*(\\W?)=(?![=>])`, 'g'))];
      known = values.length > 0 && !parameter.test(code) && values.every((m) => {
        if (m[1].trim() !== '') return false; // `+=`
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

  /** A function of this file, declared once, all of whose returns are elements. */
  const returnsElement = (name: string): boolean => {
    const known = functions.get(name);
    if (known !== undefined) return known;
    functions.set(name, false); // recursion ends here
    const id = name.replace(/\$/g, '\\$');
    const heads = [...code.matchAll(new RegExp(`(?<![\\w$.])function\\s+${id}\\s*\\(`, 'g'))];
    if (heads.length !== 1 || new RegExp(`(?<![\\w$.])${id}\\s*=(?![=>])`).test(code)) return false;
    const open = code.indexOf('{', balancedEnd(code, heads[0].index + heads[0][0].length - 1));
    if (open < 0) return false;
    const returns = [...code.slice(open, balancedEnd(code, open)).matchAll(/(?<![\w$.])return\b(?!\s*[;}\n])/g)];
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
