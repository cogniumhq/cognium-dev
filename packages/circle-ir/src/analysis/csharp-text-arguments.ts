/**
 * C#: the values an argument hands on in its text (#2148).
 *
 * In `Run($"-c {q}")`, `Run("-c " + q.Trim())` and `Run(string.Format("-c {0}", q))`
 * the method gets the text of `q`. What stands inside any other call is left
 * out, since that call may check, escape or count it; so is what is only
 * compared, or read as a number.
 */

/** Calls on a type whose arguments go into the result. */
const STATIC_CALL_RE =
  /(?<![\w.])(?:(?:System\s*\.\s*)?[Ss]tring\s*\.\s*(?:Format|Concat|Join|Copy)|(?:System\s*\.\s*)?Convert\s*\.\s*ToString|(?:System\s*\.\s*)?Uri\s*\.\s*UnescapeDataString|(?:System\s*\.\s*(?:Net|Web)\s*\.\s*)?(?:WebUtility|HttpUtility)\s*\.\s*(?:UrlDecode|HtmlDecode)|new\s+(?:System\s*\.\s*Text\s*\.\s*)?(?:StringBuilder|string|String))\s*$/;
/** Calls on a text whose arguments go into the result: `new StringBuilder("ls ").Append(q)`. */
const MEMBER_CALL_RE = /\.\s*(?:Append|AppendLine|AppendFormat|Insert)\s*$/;
/** Calls that give back the text they are called on, or a part of it. */
const SAME_TEXT_RE = /\.\s*(?:ToString|Trim|TrimStart|TrimEnd|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Substring|Normalize|PadLeft|PadRight)\s*$/;
/** A call, an index or a cast stands in front of the parenthesis, not an operator. */
const CALLED_RE = /[\w>]\s*$/;
const KEYWORD_RE = /(?<![\w.])(?:return|await|is|as|in|throw|when|not|and|or)\s*$/;
/** `{n:D4}`, `{price:0.00}`: only numbers and dates take such a format. */
const NUMBER_FORMAT_RE = /^(?:[BbCcDdEeFfGgNnPpRrXx]\d{0,9}|[0#][0#.,%]{0,20})$/;
/** `q.Length`, `ids.Count`: what is said about a value and not the value. */
const NO_TEXT_MEMBER_RE = /\w[\w.?!\s]{0,200}\.\s*(?:Length|LongLength|Count|HasValue|Ticks)\b(?!\s*\()/g;
const COMPARES_RE = /[=!<>]=|&&|\|\||=>|!(?=\s*[\w(])|\bis\b/;

/** How far in front of a parenthesis the name of the call is looked for. */
const NAME_LIMIT = 120;
/** Texts in the holes of texts are read this deep. */
const MAX_DEPTH = 6;

/**
 * The index behind the text that starts at `at`, and the code in the holes of
 * an interpolated one. Undefined when no text starts there, null when it
 * cannot be read.
 */
function readText(source: string, at: number, depth: number): { end: number; holes: string } | null | undefined {
  const head = /^(?:\$@|@\$|\$+|@)?("{3,}|")/.exec(source.slice(at, at + 12));
  if (!head) return undefined;
  if (depth > MAX_DEPTH) return null;
  const quote = head[1]!;
  const isInterpolated = head[0].includes('$');
  const isVerbatim = head[0].includes('@');
  let holes = '';
  let i = at + head[0].length;
  while (i < source.length) {
    if (source.startsWith(quote, i)) {
      if (isVerbatim && source[i + 1] === '"') { i += 2; continue; }
      return { end: i + quote.length, holes };
    }
    if (source[i] === '\\' && !isVerbatim && quote === '"') { i += 2; continue; }
    if (!isInterpolated || source[i] !== '{') { i++; continue; }
    if (source[i + 1] === '{') { i += 2; continue; }
    const hole = readHole(source, i + 1, depth);
    if (!hole) return null;
    holes += ` ${hole.code} +`;
    i = hole.end;
  }
  return null;
}

/** The code of a hole from `at` to its `}`, without its width and its format. */
function readHole(source: string, at: number, textDepth: number): { end: number; code: string } | null {
  let depth = 0;
  let code = '';
  let isCode = true;
  let format: string | undefined;
  for (let i = at; i < source.length; i++) {
    const c = source[i]!;
    if (isCode && /["$@]/.test(c)) {
      const text = readText(source, i, textDepth + 1);
      if (text === null) return null;
      if (text) { code += ` (${text.holes} 0)`; i = text.end - 1; continue; }
    }
    if (c === '}' && depth === 0) {
      return { end: i + 1, code: format !== undefined && NUMBER_FORMAT_RE.test(format) ? '0' : `(${code})` };
    }
    if (format !== undefined) { format += c; continue; }
    if (isCode && /[([{]/.test(c)) depth++;
    if (isCode && /[)\]}]/.test(c)) depth--;
    if (depth === 0 && c === ':') { format = ''; isCode = false; continue; }
    if (depth === 0 && c === ',') isCode = false;
    if (isCode) code += c;
  }
  return null;
}

/** The expression with its texts blanked, and with the code in the holes of its interpolated texts in their place. */
function withoutTexts(expression: string): string | null {
  let out = '';
  for (let i = 0; i < expression.length;) {
    const c = expression[i]!;
    if (/["$@]/.test(c)) {
      const text = readText(expression, i, 0);
      if (text === null) return null;
      if (text) { out += `(${text.holes} 0)`; i = text.end; continue; }
    }
    const character = c === "'" ? /^'(?:[^'\\]|\\.[^']{0,8})'/.exec(expression.slice(i, i + 12)) : null;
    if (character) { out += '0'; i += character[0].length; continue; }
    out += c;
    i++;
  }
  return out;
}

/** `flag ? a : b`: the condition picks a text and is none. */
function withoutConditions(code: string): string {
  const out = code.split('');
  const starts = [0];
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '(' || c === ',' || c === '[') { if (c === ',') starts[starts.length - 1] = i + 1; else starts.push(i + 1); }
    else if (c === ')' || c === ']') { if (starts.length > 1) starts.pop(); }
    else if (c === '?' && code[i + 1] === '?') i++;
    else if (c === '?' && !/[.[]/.test(code[i + 1] ?? '')) {
      for (let k = starts[starts.length - 1]!; k <= i; k++) out[k] = ' ';
      starts[starts.length - 1] = i + 1;
    }
  }
  return out.join('');
}

/**
 * The code of `expression` whose names go into its text, or null when that
 * cannot be told.
 */
export function csharpTextArgumentCode(expression: string): string | null {
  const bare = withoutTexts(expression);
  if (bare === null || /[{}]/.test(bare)) return null;
  const code = withoutConditions(bare);
  const out = code.split('');
  const opens: number[] = [];
  /** The ranges blanked so far: where each ends, and where it starts. */
  const blanked = new Map<number, number>();
  const blank = (from: number, to: number): void => {
    for (let k = to; k >= from; k--) {
      const start = blanked.get(k);
      if (start !== undefined) k = start;
      out[k] = ' ';
    }
    blanked.set(to, from);
  };
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[') opens.push(i);
    if (c !== ')' && c !== ']') continue;
    const open = opens.pop();
    if (open === undefined || (code[open] === '(') !== (c === ')')) return null;
    // The value is the one at the index, not the index.
    if (c === ']') { blank(open, i); continue; }
    const before = code.slice(Math.max(0, open - NAME_LIMIT), open);
    if (STATIC_CALL_RE.test(before) || MEMBER_CALL_RE.test(before)) continue;
    if (!CALLED_RE.test(before) || KEYWORD_RE.test(before)) continue;
    let from = open;
    if (!SAME_TEXT_RE.test(before)) while (from > 0 && /[\w.?!>)\]]/.test(code[from - 1]!)) from = blanked.get(from - 1) ?? from - 1;
    blank(from, i);
  }
  if (opens.length > 0) return null;
  const text = out.join('').replace(NO_TEXT_MEMBER_RE, m => ' '.repeat(m.length));
  return COMPARES_RE.test(text) ? null : text;
}

/** Does the code of a text read a value of the request in its place? */
export function csharpReadsRequest(code: string): boolean {
  return /(?<![\w])Request\s*\.\s*(?:Query|Form|Headers|Cookies|QueryString|RouteValues|Params)\b/.test(code);
}
