/**
 * Java and Go: is the text of a query written out in the code?
 *
 * `jdbcTemplate.query(SQL_BY_ID, new Object[] {id}, (rs, n) -> …)` with
 * `static final String SQL_BY_ID = "… WHERE id = ?"` cannot be changed by a
 * value, whatever its other arguments hold. The text counts as fixed when each
 * part of it is a string literal or a name that the file shows to hold one: a
 * constant, or a variable of the same method that is set once. A name of
 * another file, a parameter and a name that is set again are not proven.
 *
 * Java: a part that can only be a number counts too: a variable declared as one
 * (`int id`, `Optional<Integer> id` with `id.get()`) and a text that the method
 * refuses unless it is digits (`if (!id.matches("\\d+")) return …`).
 */

import type { CallInfo, MethodInfo, TypeInfo } from '../types/index.js';

export type FixedQueryText = (call: Pick<CallInfo, 'arguments' | 'location'>, position: number) => boolean;

const SPACE = /[ \t\r\n]*/y;
const JAVA_LITERAL = /"""[^]*?"""|"(?:[^"\\\n]|\\.)*"/y;
const GO_LITERAL = /`[^`]*`|"(?:[^"\\\n]|\\.)*"/y;
const NAME = /[A-Za-z_]\w*(?![\w.([])/y;
/** `(conn) -> conn.prepareStatement(<text>)`, Spring's PreparedStatementCreator. */
const PREPARING_LAMBDA = /^\(?\s*(?:(?:final\s+)?Connection\s+)?(\w+)(?:\s*\))?\s*->\s*\1\s*\.\s*prepareStatement\s*\(([^]*)\)$/;

const JAVA_LITERALS = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g;
const JAVA_NUMBER_READ = /[A-Za-z_]\w*(?:\.(?:get|orElseThrow|getAsInt|getAsLong)\(\))?(?![\w.([])/y;
const JAVA_NUMBER_TYPE = /^(?:int|long|short|byte|double|float|boolean|Integer|Long|Short|Byte|Double|Float|Boolean)$/;
const JAVA_OPTIONAL_NUMBER = /^(?:Optional<(?:Integer|Long|Short|Boolean)>|Optional(?:Int|Long))$/;

/** What follows a name that is set. */
const JAVA_SET = /^\s*(\+?=)(?!=)/;
const GO_SET = /^(?:[ \t]+string)?[ \t]*(\+=|:=|=(?!=))/;

/** Deepest chain of constants made of constants that is followed. */
const MAX_DEPTH = 5;

const matchAt = (pattern: RegExp, text: string, at: number): string | undefined => {
  pattern.lastIndex = at;
  return pattern.exec(text)?.[0];
};

export function fixedQueryText(
  code: string,
  types: ReadonlyArray<TypeInfo>,
  language: 'java' | 'go',
): FixedQueryText {
  const literal = language === 'java' ? JAVA_LITERAL : GO_LITERAL;
  const starts = [0];
  for (let i = code.indexOf('\n'); i >= 0; i = code.indexOf('\n', i + 1)) starts.push(i + 1);
  const methods = types.flatMap(t => t.methods ?? []);
  const spanOf = (m: MethodInfo): [number, number] => [starts[m.start_line - 1] ?? 0, starts[m.end_line] ?? code.length];
  const memo = new Map<string, boolean>();

  /**
   * Where the text at `at` ends when it is made of literals and fixed names
   * only, joined with `+`; -1 when it is not.
   */
  function fixedUntil(text: string, at: number, method: MethodInfo | undefined, depth: number, limit: number): number {
    for (;;) {
      at += matchAt(SPACE, text, at)!.length;
      const part = matchAt(literal, text, at);
      if (part !== undefined) {
        at += part.length;
      } else {
        const number = language === 'java' ? numberAt(text, at, method, limit) : undefined;
        const name = number ?? matchAt(NAME, text, at);
        if (name === undefined) return -1;
        if (number === undefined && !isFixedName(name, method, depth + 1)) return -1;
        at += name.length;
      }
      const next = at + matchAt(SPACE, text, at)!.length;
      if (text[next] !== '+') return at;
      at = next + 1;
    }
  }

  /** The operand at `at` when it can only be a number in the statement at offset `limit` of the file. */
  function numberAt(text: string, at: number, method: MethodInfo | undefined, limit: number): string | undefined {
    const operand = matchAt(JAVA_NUMBER_READ, text, at);
    const name = operand && /^\w+/.exec(operand)![0];
    if (!name || !method) return undefined;
    const from = spanOf(method)[0];
    const own = code.slice(from, limit);
    // Each place in the method that gives the name a type: a parameter, a local, one of a lambda.
    const types = [...own.matchAll(new RegExp(`([\\w.]+(?:<[\\w<>., ]*>)?)\\s+${name}\\s*(?=[=;,):])`, 'g'))]
      .map(m => m[1]!).filter(t => t !== 'return');
    if (types.length === 0) return undefined;
    if (operand !== name) return types.every(t => JAVA_OPTIONAL_NUMBER.test(t)) ? operand : undefined;
    if (types.every(t => JAVA_NUMBER_TYPE.test(t))) return operand;
    return types.length === 1 && isDigitsBefore(own, name) ? operand : undefined;
  }

  /** Whether each way through `own` to its end has refused a `name` that is not made of digits. */
  function isDigitsBefore(own: string, name: string): boolean {
    const guard = new RegExp(`\\bif\\s*\\(\\s*!\\s*${name}\\s*\\.\\s*matches\\s*\\(\\s*"\\^?(?:\\\\\\\\d|\\[0-9\\])(?:\\+|\\{\\d+(?:,\\d*)?\\})\\$?"\\s*\\)\\s*\\)\\s*(?:\\{\\s*)?(?:return|throw)\\b`, 'g');
    const found = [...own.matchAll(guard)].pop();
    if (!found) return false;
    const rest = own.slice(found.index + found[0].length);
    if (new RegExp(`(?<![\\w.])${name}\\s*\\+?=(?!=)`).test(rest)) return false;
    // The guard stands in the same block as the call, or in one around it.
    let depth = found[0].includes('{') ? 1 : 0;
    for (const c of rest.replace(JAVA_LITERALS, '')) {
      if (c === '{') depth++;
      else if (c === '}' && --depth < 0) return false;
    }
    return true;
  }

  const isFixedValue = (at: number, method: MethodInfo | undefined, depth: number): boolean => {
    const end = fixedUntil(code, at, method, depth, at);
    // The value ends with its statement: `"a" + b` is followed to the end, `"a".formatted(b)` is not fixed.
    return end >= 0 && /^[ \t]*(?:;|\/\/|\r?\n|\)|$)/.test(code.slice(end, end + 80))
      && (language === 'go' || /^\s*;/.test(code.slice(end, end + 80)));
  };

  function isFixedName(name: string, method: MethodInfo | undefined, depth: number): boolean {
    if (depth > MAX_DEPTH) return false;
    const key = `${method?.start_line ?? 0}:${name}`;
    const known = memo.get(key);
    if (known !== undefined) return known;
    memo.set(key, false); // A name made of itself.
    const result = decide(name, method, depth);
    memo.set(key, result);
    return result;
  }

  function decide(name: string, method: MethodInfo | undefined, depth: number): boolean {
    if ((method?.parameters ?? []).some(p => p.name === name)) return false;
    // `this.sql = …`: a method sets the field.
    const setAsField = language === 'java' && new RegExp(`\\.\\s{0,20}${name}\\s{0,20}\\+?=(?!=)`).test(code);
    const inside: Assignment[] = [];
    const outside: Assignment[] = [];
    let elsewhere = setAsField;
    const own = method && spanOf(method);
    for (const a of assignmentsOf(name)) {
      if (own && a.at >= own[0] && a.at < own[1]) inside.push(a);
      else if (methods.some(m => { const [from, to] = spanOf(m); return a.at >= from && a.at < to; })) elsewhere = true;
      else outside.push(a);
    }
    if (inside.length > 0) {
      return inside.length === 1 && inside[0]!.declares && isFixedValue(inside[0]!.value, method, depth);
    }
    return outside.length > 0 && outside.every(a =>
      (a.constant || (a.isPrivate && !elsewhere && outside.length === 1)) && isFixedValue(a.value, undefined, depth));
  }

  interface Assignment {
    at: number;
    /** Where the assigned value starts. */
    value: number;
    declares: boolean;
    constant: boolean;
    isPrivate: boolean;
  }

  function assignmentsOf(name: string): Assignment[] {
    const found: Assignment[] = [];
    const uses = new RegExp(`(?<![\\w.])${name}(?!\\w)`, 'g');
    for (const m of code.matchAll(uses)) {
      const at = m.index;
      const line = code.lastIndexOf('\n', at) + 1;
      const before = code.slice(line, at);
      const after = code.slice(at + name.length, at + name.length + 200);
      const set = after.match(language === 'java' ? JAVA_SET : GO_SET);
      // Set together with others or through a pointer: `sql, args := …`, `Read(&sql)`.
      const other = language === 'go' && (/&\s*$/.test(before) || /^\s*,[^\n]*?:?=(?!=)/.test(after));
      if (!set && !other) continue;
      const value = at + name.length + (set?.[0].length ?? 0);
      if (language === 'java') {
        const declares = set![1] === '=' && /\bString\s*$/.test(before);
        found.push({
          at, value, declares,
          constant: declares && /\bfinal\b/.test(before),
          isPrivate: declares && /\bprivate\b/.test(before),
        });
      } else {
        const constant = !!set && set[1] === '=' && (/^\s*const\s+$/.test(before) || (/^\s*$/.test(before) && inConstBlock(line)));
        found.push({ at, value, declares: !other && (constant || set?.[1] === ':='), constant, isPrivate: false });
      }
    }
    return found;
  }

  /** Whether the row at `line` stands in a Go `const ( … )`: only rows of its kind lie between the two. */
  let constBlocks: Array<[number, number]> | undefined;
  function inConstBlock(line: number): boolean {
    if (!constBlocks) {
      constBlocks = [];
      const tokens = /`[^`]*`|"(?:[^"\\\n]|\\.)*"|\/\/[^\n]*|\bconst\s*\(|[()]/g;
      let open = -1;
      let depth = 0;
      for (const t of code.matchAll(tokens)) {
        if (open < 0) {
          if (t[0].startsWith('const')) { open = t.index; depth = 1; }
        } else if (t[0] === '(') {
          depth++;
        } else if (t[0] === ')' && --depth === 0) {
          constBlocks.push([open, t.index]);
          open = -1;
        }
      }
    }
    return constBlocks.some(([from, to]) => line > from && line < to);
  }

  return (call, position) => {
    const argument = call.arguments.find(a => a.position === position)?.expression?.trim();
    if (!argument) return false;
    const text = (language === 'java' ? PREPARING_LAMBDA.exec(argument)?.[2] : undefined) ?? argument;
    const method = methods
      .filter(m => m.start_line <= call.location.line && call.location.line <= m.end_line)
      .sort((a, b) => b.start_line - a.start_line)[0];
    const limit = starts[call.location.line - 1] ?? code.length;
    // `mapper.updateRole(id)`: a number alone is a value of a query kept elsewhere, not its text.
    if (language === 'java' && numberAt(text, 0, method, limit) === text) return false;
    const end = fixedUntil(text, 0, method, 0, limit);
    return end >= 0 && text.slice(end).trim() === '';
  };
}
