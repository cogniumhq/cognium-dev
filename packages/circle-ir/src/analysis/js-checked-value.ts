/**
 * JS/TS values a handler refuses unless they are on a list or have a fixed
 * form:
 *
 *   if (!files.includes(`${pkg}/${name}`)) return res.status(404).end();
 *   if (!NAME_RE.test(name)) { … throw …; }
 *
 * Below such a check, in the same block, the value is one the program knows.
 */

import { jsDeclarations } from './js-scope.js';
import { balancedEnd, expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';

interface Check { name: string; from: number; to: number; at: number }

const NAME_RE = /(?<![\w$.])[A-Za-z_$][\w$]*/g;
/** Reads the request, wherever the name comes from. */
const REQUEST_RE = /\b(?:req|request|ctx|context|event|params|query|body|searchParams|location|process)\b/;
const KEYWORDS = new Set(['await', 'new', 'typeof', 'void', 'as', 'this', 'true', 'false', 'null', 'undefined', 'in', 'instanceof']);

/** The parts of a template that are code, joined; other strings are emptied. */
function codeOf(expr: string): string {
  let out = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch !== '"' && ch !== "'" && ch !== '`') { out += ch; continue; }
    const end = skipLiteral(expr, i);
    out += ' "" ';
    if (ch === '`') {
      for (let j = i + 1; j < end; j++) {
        if (expr[j] === '\\') { j++; continue; }
        if (expr[j] !== '$' || expr[j + 1] !== '{') continue;
        const close = balancedEnd(expr, j + 1);
        out += `(${codeOf(expr.slice(j + 2, close - 1))})`;
        j = close - 1;
      }
    }
    i = end - 1;
  }
  return out;
}

/**
 * A regular expression whose whole match is made of letters, digits, `_`, `-`,
 * `.` and `:`: no path separator, no space, no shell character.
 */
export function matchesPlainWordsOnly(literal: string): boolean {
  const m = /^\/\^(.*)\$\/([a-z]*)$/.exec(literal.trim());
  if (!m || m[2].includes('m') || !/^[\w[\]{}()|?+*,:.\\-]+$/.test(m[1])) return false;
  if (/\\[^wd.\-]/.test(m[1])) return false;
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < m[1].length; i++) {
    const ch = m[1][i];
    if (ch === '\\') { i++; continue; }
    if (inClass) {
      if (ch === ']') inClass = false;
      // A range that is not letters or digits (`[+-z]`) takes in what lies between.
      else if (m[1][i + 1] === '-' && m[1][i + 2] !== ']' && !/^(?:[a-z]-[a-z]|[A-Z]-[A-Z]|\d-\d)$/.test(m[1].slice(i, i + 3))) return false;
      else if (m[1][i + 1] === '-' && m[1][i + 2] !== ']') i += 2;
    } else if (ch === '[') inClass = true;
    else if (ch === '(') depth++;
    else if (ch === ')') depth--;
    else if (ch === '.' || (ch === '|' && depth === 0)) return false;
  }
  // `..` alone is the folder above.
  return !inClass && depth === 0 && !new RegExp(`^${m[1]}$`, m[2].replace(/[gy]/g, '')).test('..');
}

interface Names {
  /** Parameters, destructured and loop names, with where they are introduced: nothing here says what they hold. */
  introduced: Map<string, number[]>;
  /** Names set again after their declaration. */
  reassigned: Set<string>;
}

function namesOf(code: string): Names {
  const introduced = new Map<string, number[]>();
  const add = (text: string, at: number): void => {
    for (const m of text.matchAll(/[A-Za-z_$][\w$]*/g)) introduced.set(m[0], [...(introduced.get(m[0]) ?? []), at]);
  };
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(code, i) - 1; continue; }
    if (ch !== '(') continue;
    if (/\b(?:if|while|switch)$/.test(code.slice(Math.max(0, i - 10), i).trimEnd())) continue;
    const end = balancedEnd(code, i);
    const after = code.slice(end, end + 200).trimStart();
    if (/^(?:=>|\{)/.test(after) || /^:[^;{}=]{0,150}(?:=>|\{)/.test(after)) add(code.slice(i + 1, end - 1), i);
  }
  for (let i = code.indexOf('=>'); i >= 0; i = code.indexOf('=>', i + 2)) {
    let from = code[i - 1] === ' ' ? i - 1 : i;
    const to = from;
    while (from > 0 && /[\w$]/.test(code[from - 1])) from--;
    if (from < to) add(code.slice(from, to), from);
  }
  for (const m of code.matchAll(/\b(?:const|let|var) ?[{[]([^=;]*)=/g)) add(m[1], m.index);
  for (const m of code.matchAll(/\bfor (?:await )?\((?:const|let|var) ([^;=)]*)/g)) add(m[1], m.index);
  const reassigned = new Set<string>();
  for (const m of code.matchAll(/\b(?:let|var) ([A-Za-z_$][\w$]*)(?=[;:,\n])/g)) reassigned.add(m[1]);
  for (const m of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*) ?(?:[-+*/%|&^?]{1,3})?=(?![=>])/g)) {
    if (!/\b(?:const|let|var)\s+$/.test(code.slice(Math.max(0, m.index - 12), m.index))) reassigned.add(m[1]);
  }
  // `[name] = …;` and `({ name } = …);` set names again too.
  for (const m of code.matchAll(/[\]}] ?=(?![=>])/g)) {
    const from = openedAt(code, m.index);
    if (from < 0 || /(?:[\w$)\]]|\?\.)$/.test(code.slice(Math.max(0, from - 2), from))) continue;
    if (/\b(?:const|let|var)\s+$/.test(code.slice(Math.max(0, from - 12), from))) continue;
    for (const n of code.slice(from, m.index).matchAll(/[A-Za-z_$][\w$]*/g)) reassigned.add(n[0]);
  }
  return { introduced, reassigned };
}

/** The bracket that the one at `close` closes, looking back a few rows; -1 when there is none. */
function openedAt(code: string, close: number): number {
  let depth = 0;
  for (let i = close; i >= 0 && i > close - 400; i--) {
    if (/[)\]}]/.test(code[i])) depth++;
    else if (/[([{]/.test(code[i]) && --depth === 0) return i;
  }
  return -1;
}

/**
 * Where a statement starts that runs only sometimes, without braces to say so:
 * after `if (…)`, a loop's head, `else` and `do`.
 */
function branchStarts(code: string): Set<number> {
  const starts = new Set<number>();
  for (const m of code.matchAll(/(?<![\w$.])(?:(?:if|while|for(?: await)?) ?(\()|(?:else|do)\b)/g)) {
    let at = m.index + m[0].length;
    if (m[1]) at = balancedEnd(code, at - 1);
    while (/\s/.test(code[at] ?? '')) at++;
    starts.add(at);
  }
  return starts;
}

/** Does control never pass the statement that starts at `at`? */
function leaves(code: string, at: number): number {
  let i = at;
  while (/\s/.test(code[i] ?? '')) i++;
  if (/^(?:return|throw|continue)\b/.test(code.slice(i, i + 9))) return i + expressionAt(code, i).length;
  if (code[i] !== '{') return -1;
  const end = balancedEnd(code, i);
  let depth = 0;
  for (let j = i + 1; j < end - 1; j++) {
    const ch = code[j];
    if (ch === '"' || ch === "'" || ch === '`') { j = skipLiteral(code, j) - 1; continue; }
    if (ch === '{' || ch === '(' || ch === '[') depth++;
    else if (ch === '}' || ch === ')' || ch === ']') depth--;
    else if (depth === 0 && /^(?:return|throw|continue)\b/.test(code.slice(j, j + 9)) && /(?:^|[\s;{}])$/.test(code.slice(j - 1, j))) {
      // `if (debug) return` leaves only sometimes.
      return /\)\s*$|\belse\s*$/.test(code.slice(i + 1, j)) ? -1 : end;
    }
  }
  return -1;
}

/** The `||` operands of a condition. */
function alternatives(condition: string): string[] {
  const parts: string[] = [];
  let from = 0;
  for (let i = 0; i < condition.length; i++) {
    const ch = condition[i];
    if (ch === '"' || ch === "'" || ch === '`') i = skipLiteral(condition, i) - 1;
    else if (ch === '(' || ch === '[' || ch === '{') i = balancedEnd(condition, i) - 1;
    else if (ch === '&' || ch === '?') return []; // more than one thing has to hold
    else if (ch === '|' && condition[i + 1] === '|') { parts.push(condition.slice(from, i)); from = i + 2; i++; }
  }
  parts.push(condition.slice(from));
  return parts.map((p) => p.trim());
}

/** Where the bracket opens that closes at the end of `expr`, or 0. */
function lastCall(expr: string): number {
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(expr, i) - 1; continue; }
    if (ch !== '(' && ch !== '[' && ch !== '{') continue;
    const end = balancedEnd(expr, i);
    if (end === expr.length) return ch === '(' && expr.endsWith(')') ? i : 0;
    i = end - 1;
  }
  return 0;
}

/** The end of the block around `at`, or of the `case` it stands in. */
function blockEnd(code: string, at: number): number {
  let depth = 0;
  for (let i = at; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') i = skipLiteral(code, i) - 1;
    else if (ch === '{') depth++;
    else if (ch === '}' && --depth < 0) return i;
    else if (depth === 0 && (ch === 'c' || ch === 'd') && /^(?:case\b[^:\n]*|default\s*):/.test(code.slice(i, i + 200)) && /[\s;}]/.test(code[i - 1] ?? ' ')) return i;
  }
  return code.length;
}

/** `store.names` of `store.names.includes(…)`: the name at `at` with its properties, without a method called on it. */
function pathAt(text: string, at: number): string {
  const path = /^[\w$]+(?:\.[\w$]+)*/.exec(text.slice(at, at + 200))?.[0] ?? '';
  return text[at + path.length] === '(' && path.includes('.') ? path.slice(0, path.lastIndexOf('.')) : path;
}

/** `"abc".includes(name)` looks for a part of a text, not for an entry of a list. */
const IS_TEXT_RE = /^["'`]|\b(?:join|toString|stringify|readFile(?:Sync)?|trim|concat|toLowerCase|toUpperCase)\(/;

/**
 * Returns a test for an expression written at an offset of `source`: is it
 * built only from checked values and from values the program sets itself?
 */
export function jsCheckedValues(source: string): (expr: string, at: number) => boolean {
  const code = maskComments(source);
  const ifs = [...code.matchAll(/\bif ?\(/g)];
  if (!/\.(?:includes|has|test)\(/.test(code)) return () => false;
  const visible = jsDeclarations(code);
  const { introduced, reassigned } = namesOf(code);
  const checks: Check[] = [];

  /**
   * Is something the program does not know put into the collection `name`
   * anywhere: `uploads.set(req.body.id, …)`, `this.names.push(name)`?
   */
  const filled = new Map<string, boolean>();
  const takesUnknown = (name: string): boolean => {
    let unknown = filled.get(name);
    if (unknown === undefined) {
      filled.set(name, false); // a cycle ends here
      const id = name.replace(/[$.]/g, '\\$&');
      unknown = [...code.matchAll(new RegExp(`(?<![\\w$.])${id}(?:\\.[\\w$]+){0,2} ?(?:\\.(?:add|set|push|unshift|splice|fill)(\\()|\\[[^\\]\\n]{0,200}\\] ?=(?![=>]))`, 'g'))].some((m) => {
        const end = m.index + m[0].length;
        const value = m[1] ? code.slice(end, balancedEnd(code, end - 1) - 1) : `${m[0].slice(name.length)}${expressionAt(code, end)}`;
        return !known(value.replace(/=$/, ''), m.index, -1, new Set(), 1);
      });
      if (!unknown && name.includes('.')) {
        unknown = [...code.matchAll(new RegExp(`(?<![\\w$.])${id} ?=(?![=>])`, 'g'))].some((m) => REQUEST_RE.test(expressionAt(code, m.index + m[0].length)));
      }
      filled.set(name, unknown);
    }
    return unknown;
  };

  /** `used` collects the checked names an accepted expression rests on. */
  const known = (expr: string, at: number, sinkAt: number, used: Set<string>, depth = 0): boolean => {
    if (depth > 8) return false;
    const text = codeOf(expr);
    for (const m of text.matchAll(NAME_RE)) {
      const name = m[0];
      const path = pathAt(text, m.index);
      if (path !== name && takesUnknown(path)) return false;
      if (KEYWORDS.has(name)) continue;
      const d = visible(name, at);
      const check = checks.find((c) => c.name === name && c.from <= sinkAt && sinkAt <= c.to && visible(name, c.at) === d
        && !introduced.get(name)?.some((i) => c.from <= i && i <= sinkAt)); // the same name again, further in
      if (check) { used.add(name); continue; }
      // A parameter elsewhere in the file is another value than the one declared here.
      if (introduced.get(name)?.some((i) => !d || (d.at < i && i <= at))) return false;
      if (reassigned.has(name) || REQUEST_RE.test(name) || takesUnknown(name)) return false;
      if (d && !known(d.init, d.at, sinkAt, used, depth + 1)) return false;
    }
    return true;
  };

  const branches = branchStarts(code);
  for (const m of ifs) {
    if (branches.has(m.index)) continue;
    const open = m.index + m[0].length - 1;
    const close = balancedEnd(code, open);
    const after = leaves(code, close);
    if (after < 0) continue;
    const to = blockEnd(code, after);
    for (const part of alternatives(code.slice(open + 1, close - 1))) {
      const open = lastCall(part);
      const method = /\.(includes|has|test)$/.exec(part.slice(0, open))?.[1];
      if (!method || !part.startsWith('!')) continue;
      const receiver = part.slice(1, open - method.length - 1).trim();
      const argument = part.slice(open + 1, -1).trim();
      if (method !== 'test' && /[=<>&|?]/.test(receiver)) continue; // more than one call in it
      let names: string[] = [];
      if (/^[A-Za-z_$][\w$]*$/.test(argument)) names = [argument];
      else if (method !== 'test' && /^`(?:\$\{[A-Za-z_$][\w$]*\}|[\w./:-])+`$/.test(argument)) {
        names = [...argument.matchAll(/\$\{([\w$]+)\}/g)].map((n) => n[1]);
      }
      if (names.length === 0) continue;
      if (method === 'test') {
        const literal = receiver.startsWith('/') ? receiver : visible(receiver, m.index)?.init.trim() ?? '';
        if (introduced.has(receiver) || reassigned.has(receiver) || !matchesPlainWordsOnly(literal)) continue;
      } else if (method === 'includes' && IS_TEXT_RE.test(/^[\w$]+$/.test(receiver) ? visible(receiver, m.index)?.init.trim() ?? '' : receiver)) continue;
      else if (!known(receiver, m.index, -1, new Set())) continue;
      // A name set again is a different value from the one that was checked.
      for (const name of names) if (!reassigned.has(name)) checks.push({ name, from: after, to, at: m.index });
    }
  }
  if (checks.length === 0) return () => false;
  return (expr, at) => {
    const used = new Set<string>();
    return known(expr, at, at, used) && used.size > 0;
  };
}
