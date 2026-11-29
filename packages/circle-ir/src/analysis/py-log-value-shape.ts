/**
 * Python log-injection value-shape rules.
 *
 * A request value reaches a logging call through an expression that does not
 * carry the value's text:
 *
 *   - `len(x)` is an integer, whatever `x` holds.
 *   - `json.dumps(x)` is JSON text: every control character, newline and
 *     carriage return included, is escaped (`\n` becomes the two characters
 *     backslash and `n`), so it cannot start a forged log record.
 *   - for a `**kwargs` dict: `kwargs.keys()`, `list(kwargs)`, `sorted(kwargs)`
 *     and a `for key in kwargs` loop variable are the field names the view's
 *     schema declares, not request values.
 *
 * These are value-shape facts, not sanitizer credit for any particular call
 * on any other sink: `json.dumps(x)` is still attacker text for a SQL query.
 * The rules apply to `log_injection` (CWE-117) only.
 *
 * Pure text functions over one source line. They never claim a line they
 * cannot read: a variable that does not appear on the line, a call whose
 * parentheses do not balance, or any occurrence of the variable outside the
 * recognised shapes leaves the flow in place.
 *
 * No regular expressions with nested quantifiers: the scanners are hand
 * written so the regex-lint baseline does not move.
 */

const IDENT_CHAR = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c > '\x7f');

/** Index of the `)` that closes the `(` at `open`, skipping quoted text; -1 when unbalanced. */
function matchingParen(text: string, open: number): number {
  let depth = 0;
  let quote = '';
  for (let i = open; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Replace each plain (non f-string) string literal with `""` so a word inside
 * ordinary text (`"kwargs: %d"`) is not read as the variable. f-string text is
 * kept: its replacement fields are code.
 */
export function stripPlainStringLiterals(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c !== '"' && c !== "'") {
      out += c;
      i++;
      continue;
    }
    let p = out.length;
    let prefix = '';
    while (p > 0 && IDENT_CHAR(out[p - 1]) && prefix.length < 3) {
      prefix = out[p - 1]! + prefix;
      p--;
    }
    let j = i + 1;
    while (j < text.length && text[j] !== c) {
      if (text[j] === '\\') j++;
      j++;
    }
    if (j >= text.length) {
      out += text.slice(i);
      break;
    }
    const isF = prefix.toLowerCase().includes('f');
    out += isF ? text.slice(i, j + 1) : `${c}${c}`;
    i = j + 1;
  }
  return out;
}

/** Number of occurrences of `name` as a bare identifier (not `obj.name`, not part of a longer name). */
export function countIdentifier(text: string, name: string): number {
  if (!name) return 0;
  let n = 0;
  let from = 0;
  for (;;) {
    const at = text.indexOf(name, from);
    if (at < 0) break;
    from = at + name.length;
    if (IDENT_CHAR(text[at - 1]) || IDENT_CHAR(text[at + name.length])) continue;
    let b = at - 1;
    while (b >= 0 && text[b] === ' ') b--;
    if (b >= 0 && text[b] === '.') continue;
    n++;
  }
  return n;
}

/**
 * Remove every call `callee(<args>)` whose callee is at an identifier
 * boundary (and not an attribute of something else unless `callee` is dotted)
 * and whose argument text satisfies `accept`.
 */
function maskCalls(text: string, callee: string, accept: (args: string) => boolean): string {
  let out = text;
  let from = 0;
  for (let guard = 0; guard < 16; guard++) {
    const at = out.indexOf(callee, from);
    if (at < 0) break;
    from = at + callee.length;
    if (IDENT_CHAR(out[at - 1]) || (out[at - 1] === '.' && !callee.includes('.'))) continue;
    let o = at + callee.length;
    while (out[o] === ' ') o++;
    if (out[o] !== '(') continue;
    const close = matchingParen(out, o);
    if (close < 0) continue;
    if (!accept(out.slice(o + 1, close))) continue;
    out = `${out.slice(0, at)} 0 ${out.slice(close + 1)}`;
    from = at + 3;
  }
  return out;
}

const KEY_WRAPPERS = ['list', 'sorted', 'set', 'tuple', 'frozenset'];

/**
 * True when every occurrence of `variable` on the log call's source line is
 * inside a value-shape expression (and it occurs at least once).
 *
 * `dictVars` are the `**kwargs`-style dicts: `variable` is one of them or a
 * name bound to their keys.
 */
export function logLineUsesOnlyValueShape(line: string, variable: string, dictVars: ReadonlySet<string>): boolean {
  const text = stripPlainStringLiterals(line);
  const before = countIdentifier(text, variable);
  if (before === 0) return false;
  let m = maskCalls(text, 'len', () => true);
  m = maskCalls(m, 'json.dumps', () => true);
  if (dictVars.has(variable)) {
    const keysCall = `${variable}.keys()`;
    for (const w of KEY_WRAPPERS) {
      m = maskCalls(m, w, args => {
        const a = args.replace(/\s/g, '');
        return a === variable || a === keysCall;
      });
    }
    // `kwargs.keys()` on its own (`', '.join(kwargs.keys())`, `for k in kwargs.keys()`).
    for (let guard = 0; guard < 16; guard++) {
      const at = m.indexOf(`${variable}.keys`);
      if (at < 0) break;
      if (IDENT_CHAR(m[at - 1]) || m[at - 1] === '.') break;
      let o = at + variable.length + 5;
      while (m[o] === ' ') o++;
      if (m[o] !== '(') break;
      const close = matchingParen(m, o);
      if (close < 0) break;
      m = `${m.slice(0, at)} 0 ${m.slice(close + 1)}`;
    }
  }
  return countIdentifier(m, variable) === 0;
}

/**
 * True when `variable` is the loop variable that iterates the keys of one of
 * `dictVars`: `for key in kwargs:`, `for key in kwargs.keys():` or the first
 * target of `for key, v in kwargs.items():`. `lines` are the function's lines
 * above the log call, nearest last; a later rebinding of the name voids it.
 */
export function isKeyLoopVariable(linesAbove: readonly string[], variable: string, dictVars: ReadonlySet<string>): boolean {
  for (let i = linesAbove.length - 1; i >= 0; i--) {
    const t = linesAbove[i]!.trim();
    if (t.startsWith('for ')) {
      const rest = t.slice(4);
      const inAt = rest.indexOf(' in ');
      const colon = rest.lastIndexOf(':');
      if (inAt < 0 || colon < inAt) continue;
      const targets = rest.slice(0, inAt).split(',').map(x => x.trim());
      if (!targets.includes(variable)) continue;
      const iter = rest.slice(inAt + 4, colon).replace(/\s/g, '');
      for (const d of dictVars) {
        if (targets.length === 1 && (iter === d || iter === `${d}.keys()`)) return true;
        if (targets.length === 2 && targets[0] === variable && iter === `${d}.items()`) return true;
      }
      return false;
    }
    if (t.startsWith(`${variable} =`) || t.startsWith(`${variable}=`)) return false;
  }
  return false;
}
