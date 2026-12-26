/**
 * Every value a Python name is given in a piece of code, for a rule that must
 * see all of them. The code is read with strings and comments blanked
 * (`pythonCodeOnly`), so offsets are those of the source.
 */
import { balancedEnd } from './passes/_source-text.js';

/** Ways to set a name that are not read here. */
const BINDER_RE =
  /\bfor\b([^:=]*?)\bin\b|\bas\s+(\([^()]*\)|\w+)|\b(?:def|class)\s+(\w+)|\bimport\s+(\([^()]*\)|[^\n]*)|\b(?:global|nonlocal|del)\s+([^\n]*)|\b(\w+)\s*:=/g;
const WORD_RE = /(?<![\w.])[A-Za-z_]\w*/g;

/**
 * The offsets of the values a name is set to in `code`, by name: none for a
 * name that is never set there, and undefined for one that is also bound in a
 * way that is not read here: unpacking, a loop, `with … as`, `:=`, an import,
 * `del`, `global`, a function or class of that name, a statement on the row of
 * its `if`.
 */
export function pythonNameValues(code: string): (name: string) => number[] | undefined {
  const values = new Map<string, number[]>();
  const unread = new Set<string>();
  for (const m of code.matchAll(BINDER_RE)) {
    for (const bound of m.slice(1)) for (const word of bound?.match(WORD_RE) ?? []) unread.add(word);
  }

  let start = 0;
  let equals: number[] = [];
  const statement = (end: number): void => {
    // `name =` and `name: T =` in a statement of their own; not `q, z = …`,
    // `(q) = …`, `if x: q = …`, `q += …`, `q.x = …`, `a = q = …`.
    const own = equals.length === 1 ? /^\s*(\w+)\s*(?::[^=]*)?$/.exec(code.slice(start, equals[0]))?.[1] : undefined;
    equals.forEach((at, i) => {
      for (const word of code.slice(i === 0 ? start : equals[i - 1] + 1, at).match(WORD_RE) ?? []) if (word !== own) unread.add(word);
    });
    if (own) {
      const known = values.get(own);
      if (known) known.push(equals[0] + 1); else values.set(own, [equals[0] + 1]);
    }
    start = end + 1;
    equals = [];
  };
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === '(' || ch === '[' || ch === '{') i = balancedEnd(code, i) - 1;
    else if (ch === '\\' && code[i + 1] === '\n') i++;
    else if (ch === '\n' || ch === ';') statement(i);
    else if (ch === '=' && code[i + 1] === '=') i++;
    else if (ch === '=' && !/[!<>:]/.test(code[i - 1] ?? '')) equals.push(i);
    else if (/[<>]/.test(ch) && ch === code[i + 1] && code[i + 2] === '=') equals.push((i += 2)); // `q <<= 1`
  }
  statement(code.length);
  return name => (unread.has(name) ? undefined : values.get(name) ?? []);
}
