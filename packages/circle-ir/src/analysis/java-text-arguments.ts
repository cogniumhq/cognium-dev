/**
 * Java: the values an argument hands on in its text (#2129).
 *
 * In `run(String.format("ls %s", n))` the helper gets the text of `n`. The JDK
 * calls that hand a text on are read through; what stands inside any other call
 * is left out, since that call may check, escape or count it.
 */

/** Calls on a type whose arguments go into the result. */
const STATIC_CALL_RE =
  /(?<![\w.])(?:(?:java\.(?:lang|util|text)\.)?(?:String\s*\.\s*(?:format|valueOf|copyValueOf|join)|Objects\s*\.\s*(?:requireNonNull|requireNonNullElse|toString)|MessageFormat\s*\.\s*format)|new\s+(?:String|StringBuilder|StringBuffer))\s*$/;
/** Calls on a text whose arguments go into the result: `"ls %s".formatted(n)`, `new StringBuilder("ls ").append(n)`. */
const MEMBER_CALL_RE = /\.\s*(?:formatted|concat|append)\s*$/;
/** Calls that give back the text they are called on, or a part of it. */
const SAME_TEXT_RE = /\.\s*(?:toString|trim|strip|stripLeading|stripTrailing|toLowerCase|toUpperCase|substring|intern|repeat)\s*$/;
/** The name of a call, and the names it is called on. */
const CALLEE_RE = /[\w$.]$/;
/** A call, an index or a cast stands in front of the parenthesis, not an operator. */
const CALLED_RE = /[\w$>]\s*$/;
const KEYWORD_RE = /(?<![\w$.])(?:return|instanceof|case|assert|throw|yield)\s*$/;
/** `%d`, `%5.2f`: specifiers that print numbers, dates and truth values, and `%n`, `%%`. */
const SPECIFIER_RE = /%(?:\d{1,9}\$)?[-#+ 0,(<]{0,7}\d{0,9}(?:\.\d{1,9})?([a-zA-Z%])/g;
const NUMBER_SPECIFIERS = 'doxXeEfgGaAbBtTn%';

/** How far in front of a parenthesis the name of the call, and a format before `.formatted`, are looked for. */
const NAME_LIMIT = 80;
const FORMAT_LIMIT = 300;

/** Strings and characters blanked at the same length. */
function maskTexts(expression: string): string {
  return expression.replace(/"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, m => ' '.repeat(m.length));
}

/** Does the call take a format, written out, that prints no text at all? */
function printsNumbersOnly(called: string, expression: string, open: number, close: number): boolean {
  let format: string | undefined;
  if (/\bString\s*\.\s*format\s*$/.test(called)) {
    format = /^\s*(?:Locale\s*\.\s*\w+\s*,\s*|null\s*,\s*)?"((?:[^"\\\n]|\\.)*)"\s*,/.exec(expression.slice(open + 1, close))?.[1];
  } else if (/\.\s*formatted\s*$/.test(called)) {
    format = /"((?:[^"\\\n]|\\.)*)"\s*\.\s*formatted\s*$/.exec(expression.slice(Math.max(0, open - FORMAT_LIMIT), open))?.[1];
  }
  if (format === undefined) return false;
  return [...format.matchAll(SPECIFIER_RE)].every(m => NUMBER_SPECIFIERS.includes(m[1]));
}

/**
 * The code of `expression` whose names go into its text, or null when it holds
 * no JDK call that hands a text on.
 */
export function javaTextArgumentCode(expression: string): string | null {
  const code = maskTexts(expression);
  const out = code.split('');
  const opens: number[] = [];
  /** The ranges blanked so far: where each ends, and where it starts. */
  const blanked = new Map<number, number>();
  let found = false;
  for (let i = 0; i < code.length; i++) {
    if (code[i] === '(') opens.push(i);
    if (code[i] !== ')') continue;
    const open = opens.pop();
    if (open === undefined) return null;
    const before = code.slice(Math.max(0, open - NAME_LIMIT), open);
    if (STATIC_CALL_RE.test(before) || MEMBER_CALL_RE.test(before)) {
      if (!printsNumbersOnly(before, expression, open, i)) {
        found = true;
        continue;
      }
    } else if (!CALLED_RE.test(before) || KEYWORD_RE.test(before)) {
      continue;
    }
    let from = open;
    if (!SAME_TEXT_RE.test(before)) while (from > 0 && CALLEE_RE.test(code[from - 1])) from--;
    for (let k = i; k >= from; k--) {
      const start = blanked.get(k);
      if (start !== undefined) k = start;
      out[k] = ' ';
    }
    blanked.set(i, from);
  }
  return found && opens.length === 0 ? out.join('') : null;
}
