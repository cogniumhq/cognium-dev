/**
 * Python: does an argument of a sink only tell something about a value, and
 * hold none of its text (#2158)?
 *
 *   cur.execute("… LIMIT " + str(len(name)))
 *   os.system("ls " + ("-l" if name == "a" else "-a"))
 *   open(PATHS[name])
 *
 * Each mention of the name is judged by what stands around it: a call like
 * `len`, a method like `isdigit`, a comparison, the test of a conditional
 * expression, or the key of a fixed map. An unknown function may give its
 * argument back, so a mention in one counts as the text.
 */

import type { CallInfo, TaintSink, TaintSource } from '../types/index.js';

/** Calls that give a number, a truth value, a type or a digest, whatever the argument is. */
const TELLING_CALLS: ReadonlySet<string> = new Set([
  'len', 'bool', 'type', 'isinstance', 'hasattr', 'callable', 'any', 'all', 'hash', 'id',
  'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha3_256', 'sha3_512', 'blake2b', 'blake2s', 'crc32',
]);
/** The same, as methods of the value. Not `find`: `root.find('name').text` reads an element of a document. */
const TELLING_METHODS: ReadonlySet<string> = new Set([
  'startswith', 'endswith', 'rfind', 'index', 'rindex', 'count', 'isalnum', 'isalpha', 'isascii', 'isdecimal', 'isdigit',
  'isidentifier', 'islower', 'isnumeric', 'isspace', 'isupper', '__len__',
]);
const COMPARES = /[=!<>]=|[<>]|(?<![\w.])(?:not|in|is)(?!\w)/;
/** What an expression needs to have for a value in it to be only told about. */
const MAY_TELL = new RegExp(`\\b(?:${[...TELLING_CALLS].join('|')})\\(|\\.(?:${[...TELLING_METHODS].join('|')}|get)\\(|[=!<>]=|[<>[]|\\b(?:if|in|is|not)\\b`);
const KEYWORDS: ReadonlySet<string> = new Set(['if', 'else', 'in', 'not', 'and', 'or', 'is', 'for', 'lambda', 'async', 'await', 'yield']);
/** A longer expression is not read: the answer is then "holds the text". */
const LONGEST = 10_000;
const OPENS = '([{';
const CLOSES = ')]}';

/**
 * Where the text that starts with the quote at `at` ends (after the closing
 * quote), and whether it is an f-string: its holes may use the same quote.
 */
function endOfText(source: string, at: number): { quote: string; end: number; holes: boolean } {
  const quote = source.startsWith(source[at]!.repeat(3), at) ? source[at]!.repeat(3) : source[at]!;
  const holes = /(?<![\p{L}\p{N}_])(?:f|fr|rf)$/iu.test(source.slice(Math.max(0, at - 3), at));
  let i = at + quote.length;
  while (i < source.length && !source.startsWith(quote, i)) {
    if (source[i] === '\\' || (holes && source.startsWith('{{', i))) i += 2;
    else {
      const close = holes && source[i] === '{' ? endOfHole(source, i, source.length) : -1;
      i = close > 0 ? close + 1 : i + 1;
    }
  }
  return { quote, end: Math.min(source.length, i + quote.length), holes };
}

/** Index of the `}` that closes the hole at `open` of an f-string, or -1. */
function endOfHole(source: string, open: number, end: number): number {
  let depth = 0;
  for (let i = open; i < end; i++) {
    if (source[i] === "'" || source[i] === '"') { i = endOfText(source, i).end - 1; continue; }
    if (OPENS.includes(source[i]!)) depth++;
    else if (CLOSES.includes(source[i]!) && --depth === 0) return i;
  }
  return -1;
}

/** The expression in a hole without `!r` and `:>10`; the holes in a format (`:>{width}`) stay. */
function holeExpression(hole: string): string {
  let depth = 0;
  for (let i = 0; i < hole.length; i++) {
    if (OPENS.includes(hole[i]!)) depth++;
    else if (CLOSES.includes(hole[i]!)) depth--;
    else if (depth === 0 && (hole[i] === ':' || (hole[i] === '!' && hole[i + 1] !== '='))) return hole.slice(0, i) + holesOnly(hole.slice(i));
  }
  return hole;
}

/** `:>{width}` with nothing but its holes, in place. */
function holesOnly(format: string): string {
  let out = '';
  for (let i = 0; i < format.length; i++) {
    const close = format[i] === '{' ? endOfHole(format, i, format.length) : -1;
    if (close < 0) { out += ' '; continue; }
    out += format.slice(i, close + 1);
    i = close;
  }
  return out;
}

/** The code of an expression, in place: texts and comments are blank, the holes of an f-string stay with their braces. */
function codeOnly(source: string): string {
  let out = '';
  for (let i = 0; i < source.length;) {
    const c = source[i]!;
    if (c === '#') {
      const end = source.indexOf('\n', i);
      const stop = end < 0 ? source.length : end;
      out += ' '.repeat(stop - i);
      i = stop;
    } else if (c === "'" || c === '"') {
      const { quote, end, holes } = endOfText(source, i);
      let text = quote;
      for (let j = i + quote.length; j < end;) {
        const close = holes && source[j] === '{' && source[j + 1] !== '{' ? endOfHole(source, j, end) : -1;
        if (close > 0) {
          const hole = codeOnly(source.slice(j + 1, close));
          text += `{${holeExpression(hole).padEnd(hole.length)}}`;
          j = close + 1;
        } else {
          const step = holes && source.startsWith('{{', j) ? 2 : 1;
          text += ' '.repeat(Math.min(step, end - j));
          j += step;
        }
      }
      out += text.slice(0, end - i).padEnd(end - i);
      i = end;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

interface ReadExpression {
  code: string;
  /** Opening bracket to closing bracket. */
  closeOf: ReadonlyMap<number, number>;
  /** Names, with their place and the bracket around them (-1: none). */
  names: ReadonlyMap<string, readonly (readonly [at: number, open: number])[]>;
  /** Bracket to the bracket around it. */
  outer: ReadonlyMap<number, number>;
  /** What is known of a value in a bracket, by the bracket; negative for one behind the first comma. */
  known: Map<number, boolean>;
}

function readExpression(source: string): ReadExpression {
  const code = codeOnly(source);
  const closeOf = new Map<number, number>();
  const outer = new Map<number, number>();
  const names = new Map<string, [number, number][]>();
  const open: number[] = [];
  for (const token of code.matchAll(/[\p{L}_][\p{L}\p{N}_]*|[([{)\]}]/gu)) {
    const text = token[0];
    if (text.length === 1 && OPENS.includes(text)) {
      outer.set(token.index, open.at(-1) ?? -1);
      open.push(token.index);
    } else if (text.length === 1 && CLOSES.includes(text)) {
      const from = open.pop();
      if (from !== undefined) closeOf.set(from, token.index);
    } else {
      const places = names.get(text) ?? [];
      places.push([token.index, open.at(-1) ?? -1]);
      names.set(text, places);
    }
  }
  return { code, closeOf, names, outer, known: new Map() };
}

/** The dotted name that ends right before `at`: `hashlib.md5`; `}` for a map written in place. */
function calledBefore(code: string, at: number): string {
  let from = at;
  while (from > 0 && /[\p{L}\p{N}_.]/u.test(code[from - 1]!)) from--;
  const name = code.slice(from, at);
  return code[from - 1] === '}' ? `}${name}` : name;
}

/** Where `.strip()[0].x` after a value ends, and whether a method in it only tells something. */
function endOfChain({ code, closeOf }: ReadExpression, from: number): { end: number; told: boolean } {
  let end = from;
  let told = false;
  for (;;) {
    const member = /^\s*\.\s*([\p{L}_][\p{L}\p{N}_]*)/u.exec(code.slice(end, end + 200));
    if (member) {
      end += member[0].length;
      told ||= code[end] === '(' && TELLING_METHODS.has(member[1]!);
    }
    const close = code[end] === '(' || code[end] === '[' ? closeOf.get(end) : undefined;
    if (close !== undefined) end = close + 1;
    else if (!member) return { end, told };
  }
}

/** Is the name at `at` a value, and not `.name` or the `name=` of an argument? */
function isValue(code: string, at: number, name: string): boolean {
  return !/\.\s*$/.test(code.slice(Math.max(0, at - 20), at)) && !/^\s*=(?!=)/.test(code.slice(at + name.length, at + name.length + 20));
}

/** Reads the arguments of the sinks of one file. */
export class PythonToldAbout {
  private readonly read = new Map<string, ReadExpression>();
  private maps: ReadonlySet<string> | undefined;

  constructor(private readonly source: string) {}

  /** Is the name in the expression, and does no mention of it hold its text? */
  holdsNoText(expression: string, name: string): boolean {
    if (expression.length > LONGEST || !expression.includes(name)) return false;
    let read = this.read.get(expression);
    if (!read) this.read.set(expression, read = readExpression(expression));
    const { code } = read;
    const mentions = (read.names.get(name) ?? []).filter(place => isValue(code, place[0], name));
    return mentions.length > 0 && mentions.every(([at, open]) => this.tells(read, at, at + name.length, open));
  }

  /** The expression with the values it only tells something about left blank: `str(len(n)) + m` gives `str(len( )) + m`. */
  withoutTold(expression: string): string {
    if (expression.length > LONGEST || !MAY_TELL.test(expression)) return expression;
    const read = readExpression(expression);
    let out = expression;
    for (const [name, places] of read.names) {
      if (KEYWORDS.has(name)) continue;
      for (const [at, open] of places) {
        if (read.code[at + name.length] === '(' || !isValue(read.code, at, name) || !this.tells(read, at, at + name.length, open)) continue;
        const end = endOfChain(read, at + name.length).end;
        out = out.slice(0, at) + ' '.repeat(end - at) + out.slice(end);
      }
    }
    return out;
  }

  /** Is the mention from `from` to `to`, in the bracket `open`, turned into something without its text? */
  private tells(read: ReadExpression, from: number, to: number, open: number): boolean {
    const { code, closeOf, outer, known } = read;
    const passed: number[] = [];
    let answer: boolean | undefined;
    while (answer === undefined) {
      // What is read from it: `.strip().isdigit()`.
      const { end, told } = endOfChain(read, to);
      const part = told || this.partAround(read, from, end, open);
      if (part || part === undefined || open < 0) { answer = part === true; break; }
      // From here on the answer is that of the bracket.
      const first = !code.slice(open + 1, from).includes(',');
      const key = first ? open + 1 : -open - 1;
      answer = known.get(key);
      passed.push(key);
      const called = calledBefore(code, open);
      const close = closeOf.get(open);
      answer ??= this.bracketTells(code[open]!, called, first) || (close === undefined ? false : undefined);
      from = open - called.replace('}', '').length;
      to = (close ?? open) + 1;
      open = outer.get(open) ?? -1;
    }
    for (const key of passed) known.set(key, answer);
    return answer;
  }

  /** `len(…)`, `PATHS[…]`, `PATHS.get(…)` */
  private bracketTells(bracket: string, called: string, first: boolean): true | undefined {
    const told = bracket === '(' ? TELLING_CALLS.has(called.slice(called.lastIndexOf('.') + 1)) || (first && called.endsWith('.get') && this.isFixedMap(called.slice(0, -4)))
      : bracket === '[' && first && this.isFixedMap(called);
    return told || undefined;
  }

  /**
   * Is the operand from `from` to `to` part of a comparison, or of the test of
   * `a if test else b`? Undefined when the code around it cannot be told
   * (`for`, `lambda`).
   */
  private partAround(read: ReadExpression, from: number, to: number, open: number): boolean | undefined {
    const { code, closeOf } = read;
    const limit = open < 0 ? code.length : closeOf.get(open) ?? code.length;
    let part = '';
    let at = 0;
    for (let i = open + 1; i < limit; i++) {
      if (i === from) { at = part.length; part += 'X'; i = to - 1; continue; }
      const close = OPENS.includes(code[i]!) ? closeOf.get(i) : undefined;
      if (close !== undefined) { part += ' () '; i = close; continue; }
      if (code[i] === ',') {
        if (i > from) break;
        part = '';
      } else part += code[i];
    }
    if (/(?<![\w.])(?:for|lambda|await|yield)(?!\w)|:=/.test(part)) return undefined;
    const test = part.search(/(?<![\w.])if(?!\w)/);
    const other = test < 0 ? -1 : part.slice(test).search(/(?<![\w.])else(?!\w)/);
    if (other > 0) {
      if (at > test && at < test + other) return true;
      part = at < test ? part.slice(0, test) : part.slice(test + other + 4);
      at = at < test ? at : at - (test + other + 4);
      if (/(?<![\w.])if(?!\w)/.test(part)) return undefined;
    }
    // `n == "a" and n`: one operand of `and` / `or` at a time.
    let start = 0;
    for (const word of part.matchAll(/(?<![\w.])(?:and|or)(?!\w)/g)) {
      if (word.index > at) { part = part.slice(0, word.index); break; }
      start = word.index + word[0].length;
    }
    return COMPARES.test(part.slice(start));
  }

  /** A map written in place, one that the module fills with its own values (`paths = {…}`), or a constant (`PATHS`). */
  isFixedMap(name: string): boolean {
    if (name === '}') return true;
    if (!this.maps) {
      const bound = new Set(this.source.match(/(?<![\w.])[A-Z][A-Z\d_]+(?=\s{0,4}(?:\[|\.get\())/g) ?? []);
      for (const [, name] of this.source.matchAll(/^([\p{L}_][\p{L}\p{N}_]*)[ \t]*(?::[^=\n]*)?=[ \t]*(?:[{[(]|dict\()/gmu)) bound.add(name!);
      // One that gets other entries later is not fixed.
      const changed = new Set([...this.source.matchAll(/^[ \t]+([\p{L}_][\p{L}\p{N}_]*)(?:\[[^\]\n]*\]\s*=(?!=)|\.(?:update|append|setdefault|extend|insert)\()/gmu)].map(m => m[1]!));
      this.maps = new Set([...bound].filter(b => !changed.has(b)));
    }
    return this.maps.has(name);
  }
}

/**
 * As `holdsNoText`, for an argument of a call on the line of a sink. The calls inside the argument of a
 * sink are listed on its line too: the `name` of `len(name)` counts as what it
 * is in `"ls " + str(len(name))`. Not when the sink itself stands in there.
 */
export function toldAboutAtSink(
  reader: PythonToldAbout | undefined, name: string, arg: CallInfo['arguments'][number], call: CallInfo, callsOnLine: readonly CallInfo[], sink: TaintSink,
): boolean {
  if (!reader) return false;
  let around = arg.expression ?? '';
  // `requests.get(PATHS.get(name))`: the look-up has the name of the sink.
  if (call.method_name === 'get' && arg.position === 0 && call.receiver && reader.isFixedMap(call.receiver)) return true;
  if (!sink.method || call.method_name === sink.method) return reader.holdsNoText(around, name);
  const own = `${call.method_name}(`;
  for (const other of callsOnLine) {
    if (other === call) continue;
    for (const { expression } of other.arguments) {
      if (expression && expression.length > around.length && expression.includes(own) && expression.includes(around)
        && !expression.includes(`${sink.method}(`)) around = expression;
    }
  }
  return reader.holdsNoText(around, name);
}

/** Is a request value read in the call of the sink (`open(PATHS[request.args["n"]])`) only told about there? */
export function toldAboutInline(
  reader: PythonToldAbout | undefined, source: TaintSource, sink: TaintSink, callsOnLine: readonly CallInfo[] = [],
): boolean {
  if (!reader) return false;
  const owner = /^([\p{L}_][\p{L}\p{N}_]*)\s*[.[(]/u.exec(source.location ?? '')?.[1];
  // `requests.get(PATHS.get(request.args.get("n")))`: the read and the look-up have the name of the sink.
  const own = callsOnLine.filter(c => sink.method !== undefined && c.method_name === sink.method
    && c.receiver?.split(/[.[(]/)[0] !== owner && !(c.receiver && reader.isFixedMap(c.receiver)));
  if (owner === undefined || own.length !== 1) return false;
  const reading = own[0]!.arguments.filter(a => new RegExp(`(?<![\\p{L}\\p{N}_.])${owner}(?![\\p{L}\\p{N}_])`, 'u').test(a.expression ?? ''));
  return reading.length > 0 && reading.every(a => reader.holdsNoText(a.expression ?? '', owner));
}

/** The reader for a file, if it is Python. */
export function pythonToldAbout(language: string | undefined, code: string | undefined): PythonToldAbout | undefined {
  return language === 'python' && code !== undefined ? new PythonToldAbout(code) : undefined;
}
