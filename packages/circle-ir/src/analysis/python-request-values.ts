/**
 * Python: whether an expression in a function holds a value of the request, by
 * what the text of that function shows: it names `request`, or a name the
 * function binds to something that does.
 */

import { pythonCodeOnly } from './python-imported-name.js';

type Range = readonly [from: number, to: number];

const TOKEN_RE = /\w+|:=|[=!<>]=|(?:\*\*|\/\/|<<|>>|[-+*/%&|^@])=?|[^\s\w]|\n/g;
const AUGMENTED_RE = /^(?:\*\*|\/\/|<<|>>|[-+*/%&|^@])=$/;
const WORD_RE = /^[A-Za-z_]\w*$/;
const HEADERS: ReadonlySet<string> = new Set(['if', 'elif', 'else', 'while', 'for', 'with', 'try', 'except', 'finally', 'async', 'def', 'class']);

/** Of the request, but not chosen freely by who sends it. */
const NOT_A_VALUE: ReadonlySet<string> = new Set(['host', 'blueprint', 'blueprints', 'endpoint', 'method', 'url_rule', 'view_args']);
/** `t.lower()` and `args.get('t')` still hold what `t` and `args` hold; `tenant.slug` is a field of a record. */
const KEEPS_VALUE: ReadonlySet<string> = new Set([
  'get', 'getlist', 'pop', 'copy', 'to_dict', 'items', 'values', 'lower', 'upper', 'title', 'capitalize', 'casefold', 'strip', 'lstrip', 'rstrip',
  'replace', 'format', 'split', 'rsplit', 'partition', 'rpartition', 'splitlines', 'join', 'encode', 'decode', 'removeprefix', 'removesuffix',
]);
/** Calls that give back what they are given. What any other returns, `Org.query.get(id)`, is not the request's. */
const PASSES_ANYWHERE = ['quote', 'quote_plus', 'unquote', 'unquote_plus', 'escape', 'secure_filename'];
const PASSES_METHODS: ReadonlySet<string> = new Set([...PASSES_ANYWHERE, 'format', 'join', 'replace']);
const PASSES_FUNCTIONS: ReadonlySet<string> = new Set([
  ...PASSES_ANYWHERE, 'str', 'dict', 'enumerate', 'filter', 'iter', 'list', 'map', 'max', 'min', 'next', 'reversed', 'set', 'sorted', 'tuple', 'zip',
]);
/** Words before a bracket that is no call. */
const KEYWORDS: ReadonlySet<string> = new Set(['and', 'as', 'await', 'else', 'for', 'if', 'in', 'is', 'lambda', 'not', 'or', 'return', 'yield']);

/** The code with strings blanked, but with what stands in the braces of an f-string. */
function withFStrings(source: string, code: string): string {
  const out: string[] = [];
  let from = 0;
  for (const m of code.matchAll(/(?<!\w)(?:f|rf|fr)(?=\s)/gi)) {
    const at = m.index + m[0].length;
    const quote = source[at];
    if (at < from || (quote !== '"' && quote !== "'")) continue;
    const mark = source.startsWith(quote.repeat(3), at) ? quote.repeat(3) : quote;
    const close = source.indexOf(mark, at + mark.length);
    const end = close < 0 ? source.length : close;
    for (const part of source.slice(at, end).matchAll(/\{([^{}]*)\}/g)) {
      const start = at + part.index + 1;
      out.push(code.slice(from, start), pythonCodeOnly(part[1]).replace(/\n/g, ' '));
      from = start + part[1].length;
    }
  }
  out.push(code.slice(from));
  return out.join('');
}

/**
 * Returns a reader of the file: `inFunction(def, given)` for the function whose
 * `def` is at that offset, `given` being its parameters that hold a request
 * value, and from that a test for a range of the source.
 */
export function pythonRequestValues(source: string, code: string): (def: number, given: ReadonlySet<string>) => (range: Range) => boolean {
  const tokens = [...withFStrings(source, code).matchAll(TOKEN_RE)].map((m) => ({ text: m[0], at: m.index }));
  const textAt = (i: number): string => tokens[i]?.text ?? '';
  /** For each opening bracket, the token that closes it. */
  const closing = new Map<number, number>();
  const calls = new Map<string, number[]>();
  const openAt: number[] = [];
  tokens.forEach(({ text }, i) => {
    if ('([{'.includes(text)) {
      openAt.push(i);
      if (text === '(' && WORD_RE.test(textAt(i - 1)) && textAt(i - 2) !== 'def') {
        const list = calls.get(textAt(i - 1));
        if (list) list.push(i);
        else calls.set(textAt(i - 1), [i]);
      }
    } else if (')]}'.includes(text)) {
      const open = openAt.pop();
      if (open !== undefined) closing.set(open, i);
    }
  });

  /** First token at or after an offset. */
  const tokenAt = (at: number): number => {
    let low = 0;
    let high = tokens.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (tokens[middle].at < at) low = middle + 1;
      else high = middle;
    }
    return low;
  };

  /** The tokens of a range that are in no bracket opened inside it; stops at one that closes an outer bracket. */
  function* topLevel(from: number, to: number): Generator<number> {
    for (let i = from; i < to; i++) {
      if (')]}'.includes(textAt(i))) return;
      yield i;
      if (closing.has(i)) i = closing.get(i) ?? i;
    }
  }

  const splitAt = (from: number, to: number, separator: string): Range[] => {
    const parts: Range[] = [];
    let start = from;
    for (const i of topLevel(from, to)) {
      if (textAt(i) !== separator) continue;
      parts.push([start, i]);
      start = i + 1;
    }
    if (start < to) parts.push([start, to]);
    return parts;
  };

  /** `f(…)` and `names[…]`, and not a bracket around a value or a list. */
  const isAfterValue = (open: number): boolean =>
    ')]}'.includes(textAt(open - 1)) || (WORD_RE.test(textAt(open - 1)) && !KEYWORDS.has(textAt(open - 1)));
  const passes = (open: number): boolean =>
    textAt(open) === '(' && (textAt(open - 2) === '.' ? PASSES_METHODS : PASSES_FUNCTIONS).has(textAt(open - 1));

  /** `t.slug` after `t`, a field of a record; and not `t.lower()`. */
  const isRecord = (i: number): boolean =>
    textAt(i + 1) === '.' && !(KEEPS_VALUE.has(textAt(i + 2)) && textAt(i + 3) === '(');

  /** What `REGIONS.get(key, other)` gives back for a key that is not there; `session.get(Org, id)` is a lookup. */
  const fallback = (open: number): Range | undefined => {
    if (textAt(open) !== '(' || textAt(open - 2) !== '.' || !['get', 'pop'].includes(textAt(open - 1))) return undefined;
    const close = closing.get(open) ?? open + 1;
    if (isRecord(close)) return undefined;
    const [key, ...rest] = splitAt(open + 1, close, ',');
    // A class, `Org` or `models.Org`.
    if (key && /^[A-Z]\w*[a-z]/.test(textAt(key[1] - 1))) return undefined;
    return rest.find(([at]) => textAt(at + 1) !== '=' || textAt(at) === 'default');
  };

  const holds = ([from, to]: Range, known: ReadonlySet<string>): boolean => {
    for (let i = from; i < to; i++) {
      const text = textAt(i);
      if (text === 'if') {
        // The condition of `a if c else b` is no part of the value.
        // That of a comprehension, without an `else`, goes on to its end.
        for (const j of topLevel(i + 1, to)) { i = closing.get(j) ?? j; if (textAt(j) === 'else') break; }
        continue;
      }
      if ('(['.includes(text) && i > from && isAfterValue(i) && !passes(i)) {
        const other = fallback(i);
        if (other && holds(other, known)) return true;
        i = closing.get(i) ?? i;
        continue;
      }
      if (text === 'lambda') {
        for (const j of topLevel(i + 1, to)) { if (textAt(j) === ',') break; i = closing.get(j) ?? j; }
        continue;
      }
      if (!WORD_RE.test(text) || (textAt(i + 1) === '=' && i + 1 < to)) continue;
      if (text === 'request') {
        if (textAt(i + 1) !== '.' || !NOT_A_VALUE.has(textAt(i + 2))) return true;
      } else if (known.has(text) && textAt(i - 1) !== '.') {
        if (!isRecord(i)) return true;
      }
    }
    return false;
  };

  interface Binding { names: string[]; value: Range }

  /** The names an assignment target binds: `a`, `(a, *b)`, `kw['t']`, and not `a.b`. */
  const namesIn = ([from, to]: Range): string[] => {
    const names: string[] = [];
    for (let i = from; i < to; i++) {
      const text = textAt(i);
      if (text === '[' && i > from && (WORD_RE.test(textAt(i - 1)) || ')]'.includes(textAt(i - 1)))) i = closing.get(i) ?? i;
      else if (WORD_RE.test(text) && textAt(i - 1) !== '.' && !'.('.includes(textAt(i + 1) || ' ')) names.push(text);
    }
    return names;
  };

  const bindTarget = (target: Range, value: Range, out: Binding[]): void => {
    const inner = (range: Range): Range => '(['.includes(textAt(range[0])) && closing.get(range[0]) === range[1] - 1 ? [range[0] + 1, range[1] - 1] : range;
    const targets = splitAt(...inner(target), ',');
    const values = splitAt(...inner(value), ',');
    if (targets.length > 1 && targets.length === values.length && ![...targets, ...values].some(([at]) => textAt(at) === '*')) {
      targets.forEach((part, i) => bindTarget(part, values[i], out));
    } else out.push({ names: namesIn(target), value });
  };

  const bindStatement = (from: number, to: number, out: Binding[]): void => {
    const first = textAt(from);
    let start = from;
    if (HEADERS.has(first)) {
      // `if x: t = y` on one line.
      for (const i of topLevel(from, to)) if (textAt(i) === ':') { start = i + 1; break; }
      if (start === from) return;
      if (start < to) bindStatement(start, to, out);
      return;
    }
    const equals = [...topLevel(from, to)].filter((i) => textAt(i) === '=' || AUGMENTED_RE.test(textAt(i)));
    if (equals.length === 0) return;
    const value: Range = [equals[equals.length - 1] + 1, to];
    // `t: str = …`
    if (textAt(from + 1) === ':') out.push({ names: [first], value });
    else for (const end of equals) { bindTarget([start, end], value, out); start = end + 1; }
  };

  /** Where a function ends: before the next row that is not indented deeper than its `def`. */
  const endOf = (def: number, indent: number): number => {
    let i = def;
    while (i < tokens.length && textAt(i) !== '(') i++;
    for (i = (closing.get(i) ?? i) + 1; i < tokens.length; i++) {
      if (closing.has(i)) i = closing.get(i) ?? i;
      if (textAt(i) !== '\n' || textAt(i - 1) === '\\') continue;
      const next = tokens[i + 1];
      if (next && next.text !== '\n' && next.at - tokens[i].at - 1 <= indent) return i;
    }
    return tokens.length;
  };

  const bindingsIn = (from: number, to: number): Binding[] => {
    const out: Binding[] = [];
    let start = from;
    for (let i = from; i <= to; i++) {
      if (i < to && closing.has(i)) { i = closing.get(i) ?? i; continue; }
      if (i < to && textAt(i) !== ';' && (textAt(i) !== '\n' || textAt(i - 1) === '\\')) continue;
      if (start < i) bindStatement(start, i, out);
      start = i + 1;
    }
    for (let i = from; i < to; i++) {
      const text = textAt(i);
      if (text === ':=') {
        let end = i + 1;
        for (const j of topLevel(i + 1, to)) { if (',:\n'.includes(textAt(j))) break; end = j + 1; if (closing.has(j)) end = (closing.get(j) ?? j) + 1; }
        out.push({ names: [textAt(i - 1)], value: [i + 1, end] });
      } else if (text === 'for') {
        let within = -1;
        let end = i + 1;
        for (const j of topLevel(i + 1, to)) {
          const at = textAt(j);
          if (within < 0) { if (at === 'in') within = j; else if (at === '\n') break; else continue; }
          else if ([':', '\n', 'if', 'for', 'async'].includes(at)) break;
          end = closing.has(j) ? (closing.get(j) ?? j) + 1 : j + 1;
        }
        if (within > 0) out.push({ names: namesIn([i + 1, within]), value: [within + 1, end] });
      } else if (text === 'def' && i > from + 1 && textAt(i + 2) === '(') {
        // A function in the function: its parameters hold what the calls give them.
        const params = splitAt(i + 3, closing.get(i + 2) ?? i + 3, ',');
        for (const call of calls.get(textAt(i + 1)) ?? []) {
          if (call < from || call >= to) continue;
          splitAt(call + 1, closing.get(call) ?? call + 1, ',').forEach((arg, n) => {
            const isNamed = textAt(arg[0] + 1) === '=';
            const name = isNamed ? textAt(arg[0]) : textAt(params[n]?.[0] ?? -1);
            if (WORD_RE.test(name)) out.push({ names: [name], value: isNamed ? [arg[0] + 2, arg[1]] : arg });
          });
        }
      }
    }
    return out;
  };

  const functions = new Map<number, ReadonlySet<string>>();
  return (def, given) => {
    let known = functions.get(def);
    if (!known) {
      const names = new Set(given);
      if (def >= 0) {
        const from = tokenAt(def);
        const row = tokens[from]?.at ?? 0;
        let open = bindingsIn(from, endOf(from, row - (code.lastIndexOf('\n', row - 1) + 1)));
        for (let size = -1; size !== names.size;) {
          size = names.size;
          open = open.filter((binding) => {
            if (!holds(binding.value, names)) return true;
            binding.names.forEach((name) => names.add(name));
            return false;
          });
        }
      }
      functions.set(def, (known = names));
    }
    const all = known;
    return ([from, to]) => holds([tokenAt(from), tokenAt(to)], all);
  };
}
