/**
 * Python: does a name still hold text of the request where it is handed to a
 * helper of the file?
 *
 *   data = request.get_json()
 *   host = data.get('host', 'localhost')
 *   ping(host)
 *
 * Followed are the values that keep the text: a field or element, a method
 * that changes the text (`strip`, `lower`), a longer text made of it. A
 * number, a comparison, a look-up with the value as key, or the result of an
 * unknown function is another value. So is one that a check rejects before the
 * call (`if host not in KNOWN: abort(404)`).
 */

import { pythonLogicalLine, pythonMentionedNames, pythonMentions } from './python-derived-names.js';
import { PythonRejectGuards, type GuardedLines } from './python-reject-guards.js';

/** Calls whose result holds the text of an argument. */
const KEEPS_ARGUMENT: ReadonlySet<string> = new Set([
  'str', 'bytes', 'loads', 'format', 'join', 'unquote', 'unquote_plus', 'b64decode', 'urlsafe_b64decode', 'dict', 'list', 'cast',
]);
/** Methods that tell something about a text and do not give it back. */
const TELLS_ABOUT: ReadonlySet<string> = new Set([
  'startswith', 'endswith', 'find', 'rfind', 'index', 'rindex', 'count', 'keys', 'isalnum', 'isalpha', 'isascii', 'isdecimal', 'isdigit',
  'isidentifier', 'islower', 'isnumeric', 'isspace', 'isupper',
]);
const ASSIGNS = /^\s*([\p{L}_][\p{L}\p{N}_]*)\s*(?::[^=]*)?(\+?=)(?!=)(.*)$/u;
const COMPARES = /[=!<>]=|[<>]|(?<![\w.])(?:not|in|is)(?!\w)/;
/** A test whose failure means that the text is not one of the expected ones. */
const TESTS_TEXT = /\bnot\s+in\b|\bis(?:alnum|alpha|decimal|digit|identifier|numeric)\s*\(|\b(?:full)?match\s*\(|(?:valid|allow|safe|check|verify)\w{0,40}\(/i;

/** `int(x)`, `len(x)`, `UUID(x)`. */
const IS_NUMBER = /^\s*(?:int|float|bool|len|(?:uuid\s*\.\s*)?UUID)\s*\(/;
/** `'a'`, `None`. */
const FIXED_TEXT = /^\s*(?:'[^']*'|"[^"]*"|None)\s*(?:#.*)?$/;
/** `data['host']`, `data.get('host'`: name, quote, key. */
const FIELD_READ = /(?<![\p{L}\p{N}_])([\p{L}_][\p{L}\p{N}_]*)(?:\[|\.get\()\s{0,8}(['"])([^'"]{0,200})\2/gu;
/** `.name` and `name=` in a call. */
const FIELD_OR_KEYWORD = /(?<=[\p{L}\p{N}_)\]}'"])\s*\.\s*[\p{L}_][\p{L}\p{N}_]*(?!\s*\()|(?<=[(,]\s{0,40})[\p{L}_][\p{L}\p{N}_]*\s*=(?!=)/gu;
/** `'host' in data`: about the keys, unless a field follows (`'x' in data['host']`). */
const KEY_TEST = /(['"])[^'"]{0,200}\1\s{1,8}(?:not\s{1,8})?in\s{1,8}[\p{L}_][\p{L}\p{N}_]*(?![\p{L}\p{N}_.[(])/gu;

/** Index of the bracket that closes the one at `open`, or the end of the text. */
function closing(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(' || text[i] === '[' || text[i] === '{') depth++;
    else if ((text[i] === ')' || text[i] === ']' || text[i] === '}') && --depth === 0) return i;
  }
  return text.length;
}

/** The name that ends right before `at` (`json.loads` gives `loads`), and where it starts. */
function nameBefore(text: string, at: number): { name: string; start: number } {
  let start = at;
  while (start > 0 && /[\p{L}\p{N}_]/u.test(text[start - 1]!)) start--;
  return { name: text.slice(start, at), start };
}

/** `text` without the parts that do not end up in its value: arguments of other functions, keys, receivers of a test. */
function valueParts(text: string): string {
  let out = text;
  const blank = (from: number, to: number): void => { out = out.slice(0, from) + ' '.repeat(Math.max(0, to - from)) + out.slice(to); };
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '(' && text[i] !== '[') continue;
    const { name, start } = nameBefore(text, i);
    const before = text[i - 1] ?? '';
    if (text[i] === '[') {
      if (name !== '' || before === ']' || before === ')' || before === '}') blank(i, closing(text, i));
    } else if (TELLS_ABOUT.has(name)) {
      let from = start;
      while (from > 0 && /[\p{L}\p{N}_.]/u.test(text[from - 1]!)) from--;
      blank(from, closing(text, i));
    } else if (name !== '' && !KEEPS_ARGUMENT.has(name)) blank(i, closing(text, i));
  }
  return out;
}

/** Does the value of the expression hold the text of one of the names? */
function holdsText(expression: string, names: ReadonlySet<string>, sanitizers: readonly string[]): boolean {
  // `a if test else b`: the test is no part of the value.
  const test = expression.indexOf(' if ');
  const other = expression.indexOf(' else ', test);
  if (test > 0 && other > 0) {
    return holdsText(expression.slice(0, test), names, sanitizers) || holdsText(expression.slice(other + 6), names, sanitizers);
  }
  // Quoted text is no code; the holes of an f-string are.
  const code = expression.replace(/([rRbBuUfF]{0,2})("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g, (all: string, prefix: string, body: string) =>
    /f/i.test(prefix) ? all : `''${' '.repeat(Math.max(0, prefix.length + body.length - 2))}`);
  if (/^\s*[fF]?["']/.test(code) ? false : COMPARES.test(code)) return false;
  // `user.name` and `f(name=x)` do not read a `name`.
  return pythonMentions(valueParts(code).replace(FIELD_OR_KEYWORD, ' '), names, sanitizers);
}

/** The conditions an `or` / `and` joins in a row; quoted text and a comment do not count. */
function joined(word: 'or' | 'and', row: string): string[] {
  return row.replace(/"[^"]*"|'[^']*'/g, "''").replace(/#.*/, '').split(word === 'or' ? /\bor\b/ : /\band\b/);
}

/** A row, and what the name holds from there on. */
type Held = readonly [row: number, origin: ReadonlySet<string> | undefined];

/** The last change of a name above the row `at`. */
function lastBefore(at: number, changes: readonly Held[] | undefined): Held | undefined {
  let last: Held | undefined;
  for (const change of changes ?? []) if (change[0] < at) last = change;
  return last;
}

/** Tells for a function (first and last row) whether a name holds request text at a row. */
export class PythonDerivedArguments {
  private readonly lines: readonly string[];
  private guards: GuardedLines[] | undefined;
  private readonly functions = new Map<number, { next: number; names: Map<string, Held[]> }>();

  constructor(private readonly code: string, private readonly sanitizersAt: (line: number) => readonly string[]) {
    this.lines = code.split('\n');
  }

  /** `seeds`: the names bound from the request in the function, with the row. */
  holds(from: number, at: number, seeds: ReadonlyMap<string, number>, name: string): boolean {
    const names = this.originsBefore(from, at, seeds);
    const origin = lastBefore(at, names.get(name))?.[1];
    return origin !== undefined && !this.isChecked(origin, from, at);
  }

  /**
   * Is the name, which held request text, known not to hold it any more? Not
   * when it was given the result of a function that says nothing about it.
   */
  isCleaned(from: number, at: number, seeds: ReadonlyMap<string, number>, name: string): boolean {
    const names = this.originsBefore(from, at, seeds);
    const last = lastBefore(at, names.get(name));
    if (!last) return false;
    if (last[1]) return this.isChecked(last[1], from, at);
    const { text, last: end } = pythonLogicalLine(this.lines, last[0]);
    const value = text.match(ASSIGNS)?.[3] ?? '';
    const sanitizers: string[] = [];
    for (let l = last[0]; l <= end; l++) sanitizers.push(...this.sanitizersAt(l));
    return IS_NUMBER.test(value) || (pythonMentions(value, new Set([name]), []) && !pythonMentions(value, new Set([name]), sanitizers));
  }

  /** As `holds`, for an expression: `f"ls {host}"`, `"ls " + host.strip()`. */
  holdsIn(from: number, at: number, seeds: ReadonlyMap<string, number>, expression: string): boolean {
    const held = new Set<string>();
    const names = this.originsBefore(from, at, seeds);
    for (const name of pythonMentionedNames(expression, new Set(names.keys()), [])) {
      let origin: ReadonlySet<string> | undefined;
      for (const [row, made] of names.get(name) ?? []) if (row < at) origin = made;
      if (origin && !this.isChecked(origin, from, at)) held.add(name);
    }
    return held.size > 0 && holdsText(expression, held, this.sanitizersAt(at));
  }

  /**
   * What each name holds, row by row: the names its text was made of, or
   * `undefined` where it holds another value. A function is read once, and
   * further down only when a later call asks.
   */
  private originsBefore(from: number, at: number, seeds: ReadonlyMap<string, number>): ReadonlyMap<string, readonly Held[]> {
    let read = this.functions.get(from);
    if (!read) this.functions.set(from, read = { next: from, names: new Map() });
    const { names } = read;
    const set = (name: string, row: number, origin: ReadonlySet<string> | undefined): void => {
      const changes = names.get(name);
      if (changes) changes.push([row, origin]);
      else if (origin) names.set(name, [[row, origin]]);
    };
    while (read.next < at) {
      const line = read.next;
      const { text, last } = pythonLogicalLine(this.lines, line);
      const assign = ASSIGNS.exec(text);
      const target = assign?.[1];
      let isSeed = false;
      // Also a parameter, which its own row binds.
      for (const [seed, row] of seeds) {
        if (row < line || row > last) continue;
        isSeed ||= seed === target;
        // `page = int(request.args.get('page'))`, `get('page', type=int)`: a number.
        const isNumber = seed === target && /^\s*(?:int|float|bool|len)\s*\(|\btype\s*=\s*(?:int|float)\b/.test(assign![3]!);
        set(seed, line, isNumber ? undefined : new Set([seed]));
      }
      if (target !== undefined && !isSeed) {
        const sanitizers: string[] = [];
        for (let l = line; l <= last; l++) sanitizers.push(...this.sanitizersAt(l));
        const held = new Map<string, ReadonlySet<string>>();
        for (const [name, changes] of names) {
          const origin = changes.at(-1)?.[1];
          if (origin) held.set(name, origin);
        }
        if (holdsText(assign![3]!, new Set(held.keys()), sanitizers)) {
          const origin = new Set([target]);
          for (const n of pythonMentionedNames(assign![3]!, new Set(held.keys()), [])) for (const o of held.get(n)!) origin.add(o);
          set(target, line, origin);
        } else if (assign![2] === '=' && !this.isInBranch(line, from)) set(target, line, undefined);
      }
      read.next = last + 1;
    }
    return names;
  }

  /** Is the row further in than the first row of the body? */
  private isInBranch(line: number, from: number): boolean {
    const indent = (l: number): number => this.lines[l - 1]!.length - this.lines[l - 1]!.trimStart().length;
    let first = from + 1;
    while (first < line && indent(first) <= indent(from)) first++;
    return indent(line) > indent(first);
  }

  /**
   * Does the test look at the value itself? One about another field
   * (`data['mode'] not in MODES`) or about the keys (`'host' not in data`)
   * says nothing about the field that was taken.
   */
  private tests(text: string, names: ReadonlySet<string>, from: number, at: number): boolean {
    const taken = new Set<string>();
    for (const row of this.lines.slice(from, at)) {
      const target = ASSIGNS.exec(row)?.[1];
      if (target === undefined || !names.has(target)) continue;
      for (const [, name, , key] of row.matchAll(FIELD_READ)) if (name !== target) taken.add(`${name} ${key}`);
    }
    const others = text
      .replace(FIELD_READ, (all: string, name: string, _quote: string, key: string) => (names.has(name) && !taken.has(`${name} ${key}`) ? 'field(' : all))
      .replace(KEY_TEST, 'key');
    return pythonMentions(others, names, []);
  }

  /**
   * Can the call at row `at` be reached past the guard without its test? So in
   * `if STRICT and host not in KNOWN: abort(404)`, and for a guard that stands
   * in an `if` of its own. `if host:` around it, or `host and …`, skips it for
   * no value only.
   */
  private maySkip(guard: GuardedLines, names: ReadonlySet<string>, from: number, at: number): boolean {
    const isThere = (condition: string): boolean => {
      const name = /^(?:if\s+)?([\p{L}_][\p{L}\p{N}_]*)(?:\s+is\s+not\s+None)?$/u.exec(condition.trim().replace(/:$/, '').trimEnd())?.[1];
      return name !== undefined && names.has(name);
    };
    if (joined('and', guard.name).some(condition => !TESTS_TEXT.test(condition) && !isThere(condition))) return true;
    const indent = (row: string): number => row.length - row.trimStart().length;
    let own = indent(guard.name);
    for (let l = this.lines.lastIndexOf(guard.name, guard.lines[0]! - 2); l > from; l--) {
      const head = this.lines[l - 1]!;
      if (head.trim() === '' || indent(head) >= own) continue;
      own = indent(head);
      if (/^\s*(?:with|for|try|async)\b/.test(head) || isThere(head)) continue;
      // The call stands in the same block: then what is further out holds for both.
      if (this.lines.slice(l, at).every(row => row.trim() === '' || indent(row) > own)) return false;
      if (/^\s*(?:if|elif|else|while|except|case)\b/.test(head)) return true;
    }
    return false;
  }

  private isChecked(names: ReadonlySet<string>, from: number, at: number): boolean {
    this.guards ??= new PythonRejectGuards(this.code).linesBelow(
      text => /^\s*if\b/.test(text) && TESTS_TEXT.test(text) ? text : undefined, false);
    if (this.guards.some(g => g.lines[0]! > from && g.lines.includes(at) && this.tests(g.name, names, from, at)
      && !this.maySkip(g, names, from, at))) return true;
    for (let l = from + 1; l < at; l++) {
      const row = this.lines[l - 1]!;
      // `assert host in KNOWN`.
      const asserted = /^\s*assert\s+([\p{L}_][\p{L}\p{N}_]*)\s+in\s/u.exec(row)?.[1];
      if (asserted && names.has(asserted) && joined('or', row).length === 1) return true;
      // `if host not in KNOWN:` with `host = 'a'` below.
      const swapped = /^\s*if\s+([\p{L}_][\p{L}\p{N}_]*)\s+not\s+in\s.*:\s*$/u.exec(row)?.[1];
      const instead = l + 1 < at ? ASSIGNS.exec(this.lines[l]!) : null;
      if (swapped && names.has(swapped) && joined('and', row).length === 1 && instead?.[1] === swapped && instead[2] === '=' && FIXED_TEXT.test(instead[3]!)) return true;
    }
    // `if host in KNOWN:` around the call.
    let indent = this.lines[at - 1]!.length - this.lines[at - 1]!.trimStart().length;
    for (let l = at - 1; l > from; l--) {
      const row = this.lines[l - 1]!;
      const own = row.length - row.trimStart().length;
      if (row.trim() === '' || own >= indent) continue;
      indent = own;
      // Also `if host == 'a' or host == 'b':`; not `or DEBUG`.
      const holds = joined('or', row).every(condition => {
        const tested = /^\s*(?:(?:el)?if\s+)?([\p{L}_][\p{L}\p{N}_]*)\s+(?:in\s|==\s*')/u.exec(condition)?.[1];
        return tested !== undefined && names.has(tested);
      });
      if (holds) return true;
      if (/^\s*(?:el)?if\s+(?!not\b)/.test(row) && !/\b(?:not|or)\b/.test(row) && TESTS_TEXT.test(row) && this.tests(row, names, from, at)) return true;
    }
    return false;
  }
}
