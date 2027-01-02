/**
 * Go: credit for a value that is checked before it is used (#2121).
 *
 *     if !re.MatchString(v) { return }        // re: `^[a-z]+$`
 *     if _, ok := allowed[v]; !ok { return }
 *     if !slices.Contains(names, v) { return }
 *     if v != "a" && v != "b" { return }
 *     if _, err := uuid.Parse(v); err != nil { return }
 *     switch v { case "a", "b": default: return }
 *
 * Below such a check, and inside the block of the same check written the other
 * way round (`if re.MatchString(v) { … }`), `v` holds one of the program's own
 * values, a number, an id, or a word of harmless characters.
 *
 * The credit is given to the lines of the block that follows. It ends where `v`
 * is assigned again, and leaves out a statement that reads another local value.
 * A pattern counts only when it is anchored at both ends and lists its
 * characters; which sinks it clears depends on them.
 */
import type { SinkType, TaintSanitizer } from '../types/index.js';

/**
 * What a word of letters, digits, `_` and `-` does no harm in. Not an escape
 * (`external_taint_escape`): a credit for that one anywhere between the source
 * and the call drops it, whatever the value.
 */
const ALL: readonly SinkType[] = [
  'sql_injection', 'nosql_injection', 'command_injection', 'path_traversal', 'xss', 'ldap_injection', 'xpath_injection', 'ssrf', 'open_redirect',
  'code_injection', 'log_injection', 'crlf', 'format_string', 'trust_boundary',
];
/** With `.`, `/` or `:` it can be a path or an address. */
const TEXT_ONLY: readonly SinkType[] = ALL.filter(t => t !== 'path_traversal' && t !== 'ssrf' && t !== 'open_redirect');

/** `word`: made of harmless characters, yet the sender's own text, such as the name of a program or a host. */
type Kind = 'fixed' | 'word' | 'text';
interface Fact { name: string; kind: Kind }
const RANK: Readonly<Record<Kind, number>> = { text: 0, word: 1, fixed: 2 };

const NAME = '[A-Za-z_]\\w*';
const TEXT = '"(?:[^"\\\\\\n]|\\\\.)*"|`[^`]*`';

/** `code` with comments and the insides of its string and rune literals blanked, at the same length. */
function maskGo(code: string): string {
  const out = code.split('');
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k++) if (out[k] !== '\n') out[k] = ' ';
  };
  const end = (close: string, from: number): number => {
    const at = code.indexOf(close, from);
    return at < 0 ? code.length : at;
  };
  for (let i = 0; i < code.length;) {
    const c = code[i]!;
    if (c === '/' && (code[i + 1] === '/' || code[i + 1] === '*')) {
      const to = code[i + 1] === '/' ? end('\n', i) : end('*/', i + 2) + 2;
      blank(i, Math.min(to, code.length));
      i = to;
    } else if (c === '`') {
      const to = end('`', i + 1);
      blank(i + 1, to);
      i = to + 1;
    } else if (c === '"' || c === '\'') {
      let to = i + 1;
      while (to < code.length && code[to] !== c && code[to] !== '\n') to += code[to] === '\\' ? 2 : 1;
      blank(i + 1, Math.min(to, code.length));
      i = to + 1;
    } else i++;
  }
  return out.join('');
}

/** The index of the bracket that closes the one at `open`, or -1. */
function closing(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return i;
  }
  return -1;
}

/** `text` cut at `separator` outside brackets and literals. */
function cut(text: string, separator: string): string[] {
  const masked = maskGo(text);
  const parts: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth === 0 && masked.startsWith(separator, i)) {
      parts.push(text.slice(from, i).trim());
      from = i + separator.length;
      i = from - 1;
    }
  }
  parts.push(text.slice(from).trim());
  return parts;
}

/** `(a || b)` without the brackets around the whole. */
function bare(text: string): string {
  let t = text.trim();
  while (t.startsWith('(') && closing(maskGo(t), 0) === t.length - 1) t = t.slice(1, -1).trim();
  return t;
}

const CLASS_ESCAPES: Readonly<Record<string, string>> = { w: 'aA0_', d: '0' };

/** The characters a class or a single part of a pattern admits, letters as `a`/`A`, digits as `0`; null when it cannot be told. */
function patternCharacters(body: string): Set<string> | null {
  const found = new Set<string>();
  const sign = (c: string): string => (/[a-z]/.test(c) ? 'a' : /[A-Z]/.test(c) ? 'A' : /\d/.test(c) ? '0' : c);
  /** The character at `i`, or the class it stands for, and the index after it. */
  const unit = (i: number): { text: string; next: number } | null => {
    if (body[i] !== '\\') return { text: body[i]!, next: i + 1 };
    const e = body[i + 1];
    if (e === undefined || (/\w/.test(e) && !CLASS_ESCAPES[e])) return null;
    return { text: CLASS_ESCAPES[e] ?? e, next: i + 2 };
  };
  let depth = 0;
  for (let i = 0; i < body.length;) {
    const c = body[i]!;
    if (c === '(') {
      if (body[i + 1] === '?' && body[i + 2] !== ':') return null;
      depth++;
      i += body[i + 1] === '?' ? 3 : 1;
    } else if (c === ')') { depth--; i++; }
    else if (c === '|') { if (depth === 0) return null; i++; }
    else if (/[*+?]/.test(c)) i++;
    else if (c === '{') {
      const end = body.indexOf('}', i);
      if (end < 0) return null;
      i = end + 1;
    } else if (/[.^$]/.test(c)) return null;
    else if (c === '[') {
      i++;
      if (body[i] === '^' || body[i] === '[') return null;
      for (let first = true; first || body[i] !== ']'; first = false) {
        if (i >= body.length || body.startsWith('[:', i)) return null;
        const one = unit(i);
        if (!one) return null;
        i = one.next;
        if (body[i] === '-' && body[i + 1] !== ']' && body[i + 1] !== undefined) {
          const last = unit(i + 1);
          if (!last || one.text.length !== 1 || last.text.length !== 1 || !/\w/.test(one.text) || sign(one.text) !== sign(last.text)) return null;
          i = last.next;
        }
        for (const k of one.text) found.add(sign(k));
      }
      i++;
    } else {
      const one = unit(i);
      if (!one) return null;
      for (const k of one.text) found.add(sign(k));
      i = one.next;
    }
  }
  return found;
}

/** What a text is that `pattern` matches, or null when that says too little. */
function kindOfPattern(pattern: string): Kind | null {
  const whole = /^(?:\(\?i\))?(?:\^|\\A)([^]*)(?:\$|\\z)$/.exec(pattern);
  // `^a$` ends in an anchor, `^a\$` in a dollar sign.
  if (!whole || /(?:^|[^\\])(?:\\\\)*\\$/.test(whole[1]!) || whole[1] === '') return null;
  const body = whole[1]!;
  if (/^(?:\((?:\?:)?[\w-]+(?:\|[\w-]+)*\)|[\w-]+)$/.test(body)) return 'fixed';
  const characters = patternCharacters(body);
  if (!characters || characters.size === 0) return null;
  const rest = [...characters].filter(c => !/[aA0_-]/.test(c));
  if (rest.length === 0) return 'word';
  return rest.every(c => './:@+,=%~'.includes(c)) ? 'text' : null;
}

const PARSES_TO_FIXED = /^(?:strconv\.(?:Atoi|Parse(?:Int|Uint|Float|Bool))|uuid\.(?:Parse|Validate|FromString)|netip\.ParseAddr)$/;
/** Names that say a map or list holds what is allowed, as for the older map check. */
const LIST_NAME = /allow|accept|whitelist|permit|valid|approv|support|known/i;

/** Calls that read a list and keep no hold of it. */
const READS_LIST = /(?:^|[^\w.])(?:len|(?:slices|maps)\.(?!Insert|Copy|Collect|Concat|Clone|Grow|Clip)\w+)\s*$/;

/** Tells which maps and lists of a file are filled, in part, by the sender. */
export class GoListContents {
  private readonly masked: string;
  private senders: Set<string> | undefined;
  private places: Map<string, number[]> | undefined;
  private starts: Set<number> | undefined;
  private readonly answers = new Map<string, boolean>();

  constructor(private readonly code: string, private readonly inputLines: ReadonlySet<number>, masked?: string) {
    this.masked = masked ?? maskGo(code);
  }

  /** Is `name` written with a value read from the request: `allowed[u] = true`, `known = append(known, u)`? */
  takesInput(name: string): boolean {
    let answer = this.answers.get(name);
    if (answer === undefined) {
      answer = false;
      for (const at of this.placesOf(name)) {
        const end = this.afterIndex(at + name.length);
        if (!/^[ \t]*(?:\+\+|[-+|&]?:?=(?!=))/.test(this.masked.slice(end, end + 40))) continue;
        if (this.mentionsSender(at)) { answer = true; break; }
      }
      this.answers.set(name, answer);
    }
    return answer;
  }

  /**
   * Can all that is in `name`, which is declared with its contents written out,
   * be read there? Not when it is given another key, or handed to something
   * that may add one.
   */
  isWrittenOut(name: string): boolean {
    let declared = false;
    for (const at of this.placesOf(name)) {
      const from = at + name.length;
      const end = this.afterIndex(from);
      const after = this.masked.slice(end, end + 40);
      const before = this.masked.slice(Math.max(0, at - 60), at);
      if (end > from) {
        if (/^[ \t]*(?:\+\+|[-+|&]?=(?!=))/.test(after) && !new RegExp(`^\\[\\s*(?:${TEXT})\\s*\\]$`).test(this.code.slice(from, end))) return false;
      } else if (!declared && /^(?:[ \t]+[\w.*[\]{}]+)?[ \t]*:?=(?!=)/.test(after)) declared = true;
      else if (!/\brange\s+$/.test(before) && !/^\s*:(?!=)/.test(after) && !(/\(\s*$/.test(before) && READS_LIST.test(before.replace(/\(\s*$/, '')))) return false;
    }
    return true;
  }

  /** Where `name` stands, other than as a field or method. */
  placesOf(name: string): readonly number[] {
    if (!this.places) {
      this.places = new Map();
      for (const m of this.masked.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
        const list = this.places.get(m[0]);
        if (list) list.push(m.index); else this.places.set(m[0], [m.index]);
      }
    }
    return this.places.get(name) ?? [];
  }

  /** The indexes at which the lines that read the request start. */
  private inputStarts(): ReadonlySet<number> {
    if (!this.starts) {
      this.starts = new Set();
      for (let line = 1, at = 0; at >= 0; line++) {
        const start = line === 1 ? 0 : at + 1;
        if (this.inputLines.has(line)) this.starts.add(start);
        at = this.masked.indexOf('\n', start);
      }
    }
    return this.starts;
  }

  /** Behind the `[…]` that follows, if one does. */
  private afterIndex(at: number): number {
    if (this.masked[at] !== '[') return at;
    const close = closing(this.masked, at);
    return close < 0 ? at : close + 1;
  }

  /** Does the line at `index` read the request, or name a value that came from it? */
  private mentionsSender(index: number): boolean {
    const start = this.masked.lastIndexOf('\n', index) + 1;
    const end = this.masked.indexOf('\n', index);
    if (this.inputStarts().has(start)) return true;
    const names = this.fromSender();
    return [...this.masked.slice(start, end < 0 ? undefined : end).matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].some(m => names.has(m[0]));
  }

  /** The names of the file that hold a value of the request, or one made of it. */
  private fromSender(): ReadonlySet<string> {
    if (this.senders) return this.senders;
    const names = this.senders = new Set<string>();
    const rows = this.masked.split('\n').map(row => {
      const at = row.search(/(?<![=!<>]):?=(?!=)/);
      const words = (text: string): string[] => [...text.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].map(m => m[0]);
      const left = at < 0 ? '' : row.slice(0, at);
      return { target: /[[(.]/.test(left) ? [] : words(left).filter(n => !LANGUAGE_WORDS.has(n) && n !== '_' && n !== 'err' && n !== 'ok'), read: at < 0 ? [] : words(row.slice(at)), row };
    });
    for (const line of this.inputLines) {
      const at = rows[line - 1];
      if (!at) continue;
      for (const n of at.target) names.add(n);
      for (const m of at.row.matchAll(/&([A-Za-z_]\w*)/g)) names.add(m[1]!);
    }
    for (let before = -1, round = 0; names.size > before && round < 5; round++) {
      before = names.size;
      for (const r of rows) if (r.target.length > 0 && r.read.some(n => names.has(n))) for (const n of r.target) names.add(n);
    }
    return names;
  }
}

class ValueGuards {
  private readonly masked: string;
  private readonly lists: GoListContents;
  /** The places where a checked value is read, and what the check says of it. */
  private readonly credits = new Map<number, Fact & { from: number }>();
  private readonly declarations = new Map<string, string | null>();
  /** For each index the `{` of the block it stands in, or -1; for each `{` its `}`. */
  private readonly blockAt: Int32Array;
  private readonly closeOf = new Map<number, number>();

  constructor(private readonly code: string, private readonly inputLines: ReadonlySet<number>) {
    this.masked = maskGo(code);
    this.lists = new GoListContents(code, inputLines, this.masked);
    this.blockAt = new Int32Array(this.masked.length + 1).fill(-1);
  }

  find(): TaintSanitizer[] {
    if (!/\b(?:if|switch)\b/.test(this.masked)) return [];
    const open: number[] = [];
    for (let i = 0; i < this.masked.length; i++) {
      if (this.masked[i] === '}' && open.length > 0) this.closeOf.set(open.pop()!, i);
      this.blockAt[i] = open[open.length - 1] ?? -1;
      if (this.masked[i] === '{') open.push(i);
    }
    for (const m of this.masked.matchAll(/\bif\b/g)) this.readIf(m.index);
    for (const m of this.masked.matchAll(/\bswitch\b/g)) this.readSwitch(m.index);
    return this.credits.size > 0 ? this.sanitizers() : [];
  }

  // ---- What a condition proves ----------------------------------------------

  /** The literal that `name` is declared with in this file, when it is declared once. */
  private declared(name: string): string | null {
    if (!this.declarations.has(name)) {
      // Where the value starts, for each place that gives the name one.
      const starts: number[] = [];
      for (const at of this.lists.placesOf(name)) {
        const gives = /^(?:[ \t]+[\w.*[\]{}]+)?[ \t]*(?::=|=(?!=))[ \t]*/.exec(this.masked.slice(at + name.length, at + name.length + 400));
        if (gives) starts.push(at + name.length + gives[0].length);
      }
      let value: string | null = null;
      if (starts.length === 1) {
        const from = starts[0]!;
        let to = from;
        for (let depth = 0; to < this.masked.length && (depth > 0 || this.masked[to] !== '\n'); to++) {
          if (/[([{]/.test(this.masked[to]!)) depth++;
          else if (/[)\]}]/.test(this.masked[to]!)) depth--;
        }
        value = this.code.slice(from, to).trim();
      }
      this.declarations.set(name, value);
    }
    return this.declarations.get(name)!;
  }

  /** The kind of text `expression`, a compiled pattern or the text of one, matches. */
  private pattern(expression: string): Kind | null {
    const text = new RegExp(`^${NAME}$`).test(expression) ? this.declared(expression) ?? '' : expression;
    const literal = new RegExp(`^(?:regexp\\.MustCompile\\(\\s*)?(${TEXT})\\s*\\)?$`).exec(text)?.[1];
    if (!literal) return null;
    if (literal.startsWith('`')) return kindOfPattern(literal.slice(1, -1));
    return kindOfPattern(literal.slice(1, -1).replace(/\\(.)/g, '$1'));
  }

  /** Does `list` name a map or a list of the program's own values? */
  private isOwnList(list: string): boolean {
    if (new RegExp(`^${NAME}$`).test(list)) {
      const value = this.declared(list);
      if (value === null || !/[{]/.test(value)) return LIST_NAME.test(list) && !this.lists.takesInput(list);
      return this.isOwnList(value) && this.lists.isWrittenOut(list);
    }
    const literal = /^(?:map\[string\][^{]*|\[(?:\d+|\.\.\.)?\]string\s*)(\{[^]*\})$/.exec(list)?.[1];
    if (!literal) return false;
    // Keys and values that are written out: no name but the constants of the language.
    return [...maskGo(literal).matchAll(/[A-Za-z_]\w*/g)].every(m => /^(?:true|false|nil|struct)$/.test(m[0]));
  }

  /** What a call or look-up that yields true (or no error) proves. */
  private proofOfCall(expression: string): Fact | null {
    const look = new RegExp(`^([^]+)\\[\\s*(${NAME})\\s*\\]$`).exec(expression);
    if (look) return this.isOwnList(look[1]!) ? { name: look[2]!, kind: 'fixed' } : null;
    if (!expression.endsWith(')')) return null;
    const masked = maskGo(expression);
    let open = -1;
    for (let i = masked.indexOf('('); i >= 0; i = masked.indexOf('(', i + 1)) {
      const end = closing(masked, i);
      if (end === masked.length - 1) { open = i; break; }
      if (end < 0) return null;
      i = end;
    }
    if (open < 0) return null;
    const callee = expression.slice(0, open).trim();
    const args = cut(expression.slice(open + 1, -1), ',').filter(a => a !== '');
    const named = (i: number): string | undefined => new RegExp(`^(?:\\[\\]byte\\(\\s*)?(${NAME})\\s*\\)?$`).exec(args[i] ?? '')?.[1];
    const fact = (name: string | undefined, kind: Kind | null): Fact | null => (name && kind ? { name, kind } : null);
    if (callee === 'slices.Contains') return fact(named(1), this.isOwnList(args[0] ?? '') ? 'fixed' : null);
    if (callee === 'regexp.MatchString') return fact(named(1), this.pattern(args[0] ?? ''));
    if (PARSES_TO_FIXED.test(callee)) return fact(named(0), 'fixed');
    const matcher = /^([^]+)\.Match(?:String)?$/.exec(callee)?.[1];
    return matcher ? fact(named(0), this.pattern(matcher)) : null;
  }

  /** `v == "a"` (or `!=`): the name that is compared with a literal. */
  private static compared(term: string, operator: '==' | '!='): { name: string; literal: string } | null {
    const m = new RegExp(`^(?:(${NAME})\\s*${operator}\\s*(${TEXT})|(${TEXT})\\s*${operator}\\s*(${NAME}))$`).exec(bare(term));
    return m ? { name: (m[1] ?? m[4])!, literal: (m[2] ?? m[3])! } : null;
  }

  private static oneOfLiterals(terms: readonly string[], operator: '==' | '!='): Fact | null {
    const all = terms.map(t => ValueGuards.compared(t, operator));
    const name = all[0]?.name;
    return name && all.every(c => c?.name === name) ? { name, kind: 'fixed' } : null;
  }

  /** What holds when `expression` is true. `bound` is the statement before it: `_, ok := allowed[v]`. */
  private whenTrue(expression: string, bound: string): Fact | null {
    const e = bare(expression);
    const fixed = ValueGuards.oneOfLiterals(cut(e, '||'), '==');
    if (fixed) return fixed;
    if (e.startsWith('!')) return this.whenFalse(e.slice(1), bound);
    const sign = bound.search(/:?=/);
    const names = bound.slice(0, Math.max(0, sign)).split(',').map(n => n.trim());
    const call = sign > 0 && names.every(n => /^\w+$/.test(n)) ? bound.slice(sign).replace(/^:?=/, '').trim() : '';
    if (new RegExp(`^${NAME}$`).test(e) && call) {
      // `_, ok := allowed[v]`, `ok, _ := regexp.MatchString(p, v)`, `ok := re.MatchString(v)`.
      const at = /\]$/.test(call) && names.length === 2 ? 1 : 0;
      return names[at] === e ? this.proofOfCall(call) : null;
    }
    const error = new RegExp(`^(${NAME})\\s*==\\s*nil$`).exec(e)?.[1];
    if (error && call) {
      const proof = names[names.length - 1] === error ? this.proofOfCall(call) : null;
      return proof && PARSES_TO_FIXED.test(call.slice(0, call.indexOf('('))) ? proof : null;
    }
    return this.proofOfCall(e);
  }

  /** What holds when `expression` is false. */
  private whenFalse(expression: string, bound: string): Fact | null {
    const e = bare(expression);
    const fixed = ValueGuards.oneOfLiterals(cut(e, '&&'), '!=');
    if (fixed) return fixed;
    if (e.startsWith('!')) return this.whenTrue(e.slice(1), bound);
    const error = new RegExp(`^(${NAME})\\s*!=\\s*nil$`).exec(e)?.[1];
    if (error) return this.whenTrue(`${error} == nil`, bound);
    const address = new RegExp(`^net\\.ParseIP\\(\\s*(${NAME})\\s*\\)\\s*==\\s*nil$`).exec(e)?.[1];
    if (address) return { name: address, kind: 'text' };
    // `v != "" && !re.MatchString(v)`: empty, or matched.
    const terms = cut(e, '&&');
    const others = terms.filter(t => !/^(?:\w+\s*!=\s*""|len\(\s*\w+\s*\)\s*(?:>|!=)\s*0)$/.test(t));
    return terms.length > 1 && others.length === 1 ? this.whenFalse(others[0]!, bound) : null;
  }

  // ---- Where it holds -------------------------------------------------------

  /** Does the block that ends at `close` always leave? Read from its last statement. */
  private leaves(open: number, close: number): boolean {
    let end = close;
    while (end > open + 1 && /\s/.test(this.masked[end - 1]!)) end--;
    let start = end;
    for (let depth = 0; start > open + 1; start--) {
      const c = this.masked[start - 1]!;
      if (/[)\]}]/.test(c)) depth++;
      else if (/[([{]/.test(c)) depth--;
      else if (depth === 0 && (c === '\n' || c === ';')) break;
    }
    return /^\s*(?:return\b|continue\b|break\b|goto\b|panic\(|os\.Exit\(|log\.(?:Fatal|Panic)\w*\()/.test(this.masked.slice(start, Math.min(end, start + 200)));
  }

  /** The end of the block that holds `index`. */
  private blockEnd(index: number): number {
    return this.closeOf.get(this.blockAt[index]!) ?? this.masked.length;
  }

  /** Is the name at `at` given a value there, or its address taken? */
  private isWritten(name: string, at: number): boolean {
    const after = this.masked.slice(at + name.length, at + name.length + 200);
    if (/^(?:\s*,\s*[\w.]+)*\s*(?::=|[-+*/%&|^]?=(?!=))/.test(after)) return true;
    return /(?<!&)&\s*$/.test(this.masked.slice(Math.max(0, at - 9), at)) && !/^\s*\./.test(after);
  }

  /** Credit `fact` between `from` and `to`, up to where its value may change. */
  private give(fact: Fact | null, from: number, to: number): void {
    if (!fact) return;
    const uses: number[] = [];
    let end = to;
    // Not the line that the check itself stands on.
    const line = this.masked.indexOf('\n', from);
    if (line < 0) return;
    const places = this.lists.placesOf(fact.name);
    let low = 0;
    for (let high = places.length; low < high;) {
      const middle = (low + high) >> 1;
      if (places[middle]! < from) low = middle + 1; else high = middle;
    }
    for (let k = low; k < places.length && places[k]! < to; k++) {
      const at = places[k]!;
      if (!this.isWritten(fact.name, at)) { uses.push(at); continue; }
      end = at;
      // Written in a loop: the next round may bring the new value to its start.
      for (let block = this.blockAt[at]!; block >= from; block = this.blockAt[block]!) {
        const start = this.masked.lastIndexOf('\n', block) + 1;
        if (/^\s*(?:\w+:\s*)?for\b/.test(this.masked.slice(start, block))) end = start;
      }
      break;
    }
    for (const at of uses) {
      const known = this.credits.get(at);
      if (at > line && at < end && (!known || RANK[known.kind] < RANK[fact.kind])) this.credits.set(at, { ...fact, from: line });
    }
  }

  private readIf(at: number): void {
    const open = this.blockAfter(at + 2);
    const close = this.closeOf.get(open);
    if (close === undefined) return;
    const header = cut(this.code.slice(at + 2, open), ';');
    const condition = header[header.length - 1]!;
    const bound = header.length > 1 ? header[0]! : this.statementBefore(at);
    const facts = cut(bare(condition), '||').map(t => this.whenFalse(t, bound));
    const isElse = /\belse\s*$/.test(this.masked.slice(Math.max(0, at - 9), at));
    const other = /^\s*else\b\s*(\{)?/.exec(this.masked.slice(close + 1));
    if (!other && !isElse && this.leaves(open, close)) {
      for (const fact of facts) this.give(fact, close + 1, this.blockEnd(close + 1));
    }
    if (other?.[1]) {
      const start = close + 1 + other[0].length;
      for (const fact of facts) this.give(fact, start, this.closeOf.get(start - 1) ?? start);
    }
    const whole = this.whenTrue(condition, bound);
    const held = whole ? [whole] : cut(bare(condition), '&&').map(t => this.whenTrue(t, bound));
    for (const fact of held) this.give(fact, open + 1, close);
  }

  private readSwitch(at: number): void {
    const open = this.blockAfter(at + 6);
    const close = this.closeOf.get(open);
    const name = new RegExp(`^\\s*(${NAME})\\s*$`).exec(this.masked.slice(at + 6, Math.max(at + 6, open)))?.[1];
    if (close === undefined || !name) return;
    const clauses: { literal: boolean; isDefault: boolean; from: number; to: number }[] = [];
    let depth = 0;
    for (let i = open + 1; i < close; i++) {
      if (/[([{]/.test(this.masked[i]!)) depth++;
      else if (/[)\]}]/.test(this.masked[i]!)) depth--;
      const head = depth === 0 && /\W/.test(this.masked[i - 1]!) ? /^(?:case\b([^:]*)|default\s*):/.exec(this.masked.slice(i, i + 2000)) : null;
      if (!head) continue;
      if (clauses.length > 0) clauses[clauses.length - 1]!.to = i;
      const values = head[1] === undefined ? '' : this.code.slice(i + 4, i + head[0].length - 1);
      clauses.push({
        isDefault: head[1] === undefined, from: i + head[0].length, to: close,
        literal: head[1] !== undefined && cut(values, ',').every(v => new RegExp(`^(?:${TEXT})$`).test(v)),
      });
      i += head[0].length - 1;
    }
    const falls = clauses.some(c => /\bfallthrough\b/.test(this.masked.slice(c.from, c.to)));
    if (falls) return;
    for (const c of clauses) if (c.literal) this.give({ name, kind: 'fixed' }, c.from, c.to);
    const rest = clauses.find(c => c.isDefault);
    // A `break` leaves the switch only.
    const ends = rest !== undefined && this.leaves(rest.from - 1, rest.to) && !/\bbreak\b/.test(this.masked.slice(rest.from, rest.to));
    if (ends && clauses.every(c => c.isDefault || c.literal)) this.give({ name, kind: 'fixed' }, close + 1, this.blockEnd(close + 1));
  }

  /** The `{` that opens the block of an `if` or `switch`. */
  private blockAfter(from: number): number {
    let depth = 0;
    for (let i = from; i < this.masked.length; i++) {
      const c = this.masked[i]!;
      if (c === '(' || c === '[') depth++;
      else if (c === ')' || c === ']') depth--;
      else if (c === '{' && depth === 0) {
        // `interface{}` or a literal such as `[]string{…}` in the header.
        if (!/(?:\]\s*\w+|\binterface|\bstruct)$/.test(this.masked.slice(Math.max(from, i - 60), i))) return i;
        i = closing(this.masked, i);
        if (i < 0) return -1;
      } else if (c === '\n' && depth === 0) return -1;
    }
    return -1;
  }

  /** The statement on the line above the one that holds `at`. */
  private statementBefore(at: number): string {
    const start = this.masked.lastIndexOf('\n', at - 1);
    if (start < 0 || this.masked.slice(start, at).trim() !== '') return '';
    return this.code.slice(this.masked.lastIndexOf('\n', start - 1) + 1, start).trim();
  }

  // ---- The lines it is given to ---------------------------------------------

  private sanitizers(): TaintSanitizer[] {
    const starts = [0];
    for (let i = this.code.indexOf('\n'); i >= 0; i = this.code.indexOf('\n', i + 1)) starts.push(i + 1);
    const packages = importedPackages(this.code);
    const lineOf = (index: number): number => {
      let low = 0;
      let high = starts.length - 1;
      while (low < high) {
        const middle = (low + high + 1) >> 1;
        if (starts[middle]! <= index) low = middle; else high = middle - 1;
      }
      return low;
    };
    const byLine = new Map<number, Map<string, Kind>>();
    const firstLines = this.statementLines(starts);
    for (const [at, fact] of this.credits) {
      const line = lineOf(at);
      const first = firstLines[line]!;
      for (const l of starts[first]! > fact.from ? new Set([line, first]) : [line]) {
        const names = byLine.get(l) ?? new Map<string, Kind>();
        byLine.set(l, names);
        const known = names.get(fact.name);
        if (known === undefined || RANK[fact.kind] > RANK[known]) names.set(fact.name, fact.kind);
      }
    }
    const out: TaintSanitizer[] = [];
    for (const [line, names] of byLine) {
      const statement = this.statementAt(line, starts);
      if (this.readsInput(line, statement.masked)) continue;
      const types = sinksCleared(statement.code, statement.masked, names, packages);
      if (types.length > 0) out.push({ type: 'go_value_guard', method: 'guard', line: line + 1, sanitizes: [...types] });
    }
    return out;
  }

  /** Does the statement at `line` take in a value of its own: `d := r.FormValue(v)`? */
  private readsInput(line: number, statement: string): boolean {
    for (let l = line + 1, last = line + statement.trimEnd().split('\n').length; l <= last; l++) if (this.inputLines.has(l)) return true;
    return false;
  }

  /** For each line the one on which its statement starts, when that is in round or square brackets. */
  private statementLines(starts: readonly number[]): number[] {
    const first: number[] = [];
    const open: (number | '{')[] = [];
    for (let line = 0; line < starts.length; line++) {
      let start = line;
      for (let k = open.length - 1; k >= 0 && open[k] !== '{'; k--) start = open[k] as number;
      first.push(start);
      for (let i = starts[line]!; i < (starts[line + 1] ?? this.masked.length); i++) {
        const c = this.masked[i]!;
        if (c === '(' || c === '[') open.push(line);
        else if (c === '{') open.push('{');
        else if (c === ')' || c === ']' || c === '}') open.pop();
      }
    }
    return first;
  }

  /** The line, and the ones below it that its brackets reach to. */
  private statementAt(line: number, starts: readonly number[]): { code: string; masked: string } {
    let end = line;
    for (let depth = 0; end < starts.length && end < line + 40; end++) {
      for (const c of this.masked.slice(starts[end], starts[end + 1] ?? this.masked.length)) {
        if (c === '(' || c === '[') depth++;
        else if (c === ')' || c === ']') depth--;
      }
      if (depth <= 0) break;
    }
    const from = starts[line]!;
    const to = starts[end + 1] ?? this.masked.length;
    return { code: this.code.slice(from, to), masked: this.masked.slice(from, to) };
  }
}

/** The names that the packages of the file are called by. */
function importedPackages(code: string): Set<string> {
  const names = new Set<string>();
  let inBlock = false;
  for (const row of code.split('\n')) {
    const line = row.trim();
    if (/^(?:func|type|var|const)\b/.test(line)) break;
    const isImport = line.startsWith('import');
    if (isImport && line.includes('(')) inBlock = true;
    if (!isImport && !inBlock) continue;
    for (const m of line.matchAll(/(?:\b(\w+) )?"([\w./-]+)"/g)) {
      const own = m[1] !== undefined && m[1] !== 'import' ? m[1] : undefined;
      names.add(own ?? m[2]!.replace(/\/v\d+$/, '').split('/').pop()!);
    }
    if (line.includes(')')) inBlock = false;
  }
  return names;
}

const LANGUAGE_WORDS = new Set(['if', 'else', 'for', 'range', 'return', 'switch', 'case', 'default', 'go', 'defer', 'var', 'const', 'func', 'true', 'false',
  'nil', 'string', 'byte', 'rune', 'int', 'int64', 'bool', 'any', 'error', 'map', 'struct', 'interface', 'append', 'len', 'make', 'new']);

/** Their functions return what they are given, or nothing of anyone's. */
const TEXT_PACKAGES = new Set(['fmt', 'strings', 'strconv', 'bytes', 'path', 'filepath', 'url', 'html', 'template', 'context', 'time', 'errors', 'exec', 'http', 'regexp']);

/** Is `index` outside all brackets but those of a closure or block? */
function isOutermost(masked: string, index: number): boolean {
  let depth = 0;
  for (let i = index - 1; i >= 0 && depth >= 0; i--) {
    if (masked[i] === ')' || masked[i] === ']' || masked[i] === '}') depth++;
    else if (masked[i] === '{' && depth === 0) return true;
    else if (masked[i] === '(' || masked[i] === '[' || masked[i] === '{') depth--;
  }
  return depth >= 0;
}

/** The sinks that a statement is no way into when it reads checked `names` only. */
function sinksCleared(code: string, masked: string, names: ReadonlyMap<string, Kind>, packages: ReadonlySet<string>): readonly SinkType[] {
  const bound = /^[^=({]*?(?::=|(?<![=!<>])=(?!=))/.exec(masked)?.[0].length ?? 0;
  // `if _, err := db.Exec(…); err != nil`: made by the statement itself.
  const made = new Set(masked.slice(0, bound).endsWith(':=') ? masked.slice(0, bound).match(/\w+/g) : []);
  const read: string[] = [];
  for (const m of masked.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
    const name = m[0];
    const after = masked.slice(m.index + name.length);
    if (names.has(name)) { if (m.index >= bound) read.push(name); continue; }
    if (m.index < bound || made.has(name) || LANGUAGE_WORDS.has(name) || (packages.has(name) && (TEXT_PACKAGES.has(name) || isOutermost(masked, m.index) || !/^\.\w+\(/.test(after)))) continue;
    // `Field: v`, and the call that the statement is: `db.Query(…)`. What
    // another call inside it returns is another value: `r.FormValue("d")`.
    if (/^\s*:(?!=)/.test(after) || (/^(?:\.\w+)*\(/.test(after) && isOutermost(masked, m.index))) continue;
    // `w`, `r`, `ctx` handed on, and a constant.
    if (/^(?:w|rw|r|req|ctx|c|[A-Z]\w*)$/.test(name) && /^\s*(?:[,)]|\.(?:Context\(\)|Request\b))/.test(after)) continue;
    return [];
  }
  if (read.length === 0) return [];
  const kinds = read.map(n => names.get(n)!);
  if (kinds.every(k => k === 'fixed')) return ALL;
  // What comes from a check of the characters can still name a program, a host, or a file.
  const assigns = bound > 0;
  const own = read.filter(n => names.get(n) !== 'fixed').join('|');
  const isText = kinds.includes('text');
  // A value made here is used further down, where this cannot be seen.
  if (assigns && isText) return [];
  let types = isText ? TEXT_ONLY : ALL;
  if (new RegExp(`(?:\\bCommand(?:Context)?\\(\\s*(?:\\w+\\s*,\\s*)?|"[-/][cC]"\\s*,\\s*)(?:${own})\\b`).test(code)) types = types.filter(t => t !== 'command_injection');
  if (new RegExp(`://"\\s*\\+\\s*(?:${own})\\b|://%[sv]`).test(code)) types = types.filter(t => t !== 'ssrf' && t !== 'open_redirect');
  return types;
}

/**
 * Credit for the lines below a check that leaves the block when a value is not
 * an expected one. `inputLines`: the lines on which a value of the sender is
 * read.
 */
export function findGoValueGuardSanitizers(code: string, inputLines: ReadonlySet<number>): TaintSanitizer[] {
  return new ValueGuards(code, inputLines).find();
}
