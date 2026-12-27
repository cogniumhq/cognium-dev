/**
 * Helpers for pattern passes that read the source text: identifier words,
 * comment masking, balanced spans and expression ends. Strings are kept, and
 * every function keeps offsets, so a match maps back to its line.
 */

/** `dbPassword_v2` / `DB_PASSWORD` → `['db', 'password', 'v2']`, lower-cased. */
export function identifierWords(name: string): string[] {
  const words: string[] = [];
  let word = '';
  for (let i = 0; i < name.length; i++) {
    const ch = name[i];
    const upper = ch >= 'A' && ch <= 'Z';
    const lower = ch >= 'a' && ch <= 'z';
    const digit = ch >= '0' && ch <= '9';
    // A capital starts a word after a small letter or digit, and before a small letter (`HTMLPage`).
    const prev = name[i - 1] ?? '';
    const next = name[i + 1] ?? '';
    const starts = upper && (!(prev >= 'A' && prev <= 'Z') || (next >= 'a' && next <= 'z'));
    if (word !== '' && (starts || !(upper || lower || digit))) {
      words.push(word);
      word = '';
    }
    if (upper || lower || digit) word += ch.toLowerCase();
  }
  if (word !== '') words.push(word);
  return words;
}

/** `*.min.js`, `*-min.js`: the usual name of build output, but `rate-min.js` is a minimum. */
const MINIFIED_NAME_RE = /[.-]min\.[cm]?js$/i;

/** Is more than half of the text on rows longer than `width`? */
function mostlyOnLongRows(code: string, width: number): boolean {
  let start = 0;
  let long = 0;
  for (let i = 0; i <= code.length; i++) {
    if (i === code.length || code[i] === '\n') {
      if (i - start > width) long += i - start;
      start = i + 1;
    }
  }
  return long * 2 > code.length;
}

/** What a person writes with spaces and a minifier without: ` = `, ` => `, `key: `, `) {`. */
const SPACED_RE = / (?:=|=>|[!=]==?|\+|&&|\|\|) |\w: |\) \{/;

/** Some minifiers break a row at every statement. Hardly any of those rows is indented or spaced, as rows of written code are. */
function rowsWithoutIndent(code: string): boolean {
  const rows = code.split('\n').filter((row) => row !== '');
  return rows.length >= 20 && code.length > rows.length * 60
    && rows.filter((row) => /^\s+[^\s*]/.test(row)).length * 50 < rows.length
    && rows.filter((row) => SPACED_RE.test(row)).length * 5 < rows.length;
}

const DASH_MIN_RE = /-min\.[cm]?js$/i;
const ROUTE_ROW_RE = /(?<![\w$.])(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use)\s*\(/;
const REQUEST_READ_RE = /(?<![\w$.])(?:req|request)\.(?:query|params|body)\b/;

/**
 * A route table someone wrote without spaces, one route a row. Only for `*-min.js`, where "min" can be a
 * word of the name (`rate-min.js`): a bundler writes the same rows, and `*.min.js` is what it calls them (#1886).
 */
function isCompactRouteTable(file: string, code: string): boolean {
  if (!DASH_MIN_RE.test(file)) return false;
  const rows = code.split('\n').filter((row) => row.trim() !== '');
  return rows.filter((row) => ROUTE_ROW_RE.test(row)).length * 2 >= rows.length && REQUEST_READ_RE.test(code);
}

/** Build output for certain: named as minified, and written in long rows or in rows no one indented. */
export function isMinifiedBuild(file: string, code: string): boolean {
  if (!MINIFIED_NAME_RE.test(file)) return false;
  if (mostlyOnLongRows(code, 200)) return true;
  return rowsWithoutIndent(code) && !isCompactRouteTable(file, code);
}

/** Build output: named `*.min.js` / `*-min.js`, or with one very long line. */
export function isMinified(file: string, code: string): boolean {
  if (MINIFIED_NAME_RE.test(file)) return true;
  return code.length >= 5000 && mostlyOnLongRows(code, 1000);
}

/** Index just past the string or template literal that starts at `i`; a template's `${…}` parts are balanced. */
export function skipLiteral(code: string, i: number): number {
  const q = code[i];
  for (let j = i + 1; j < code.length; j++) {
    if (code[j] === '\\') { j++; continue; }
    if (code[j] === q) return j + 1;
    if (q !== '`' && code[j] === '\n') return j;
    if (q === '`' && code[j] === '$' && code[j + 1] === '{') j = balancedEnd(code, j + 1) - 1;
  }
  return code.length;
}

/** Index just past the bracket that closes the one at `open` (`(`, `[` or `{`), or the end of the text. */
export function balancedEnd(code: string, open: number): number {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(code, i) - 1; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if ((ch === ')' || ch === ']' || ch === '}') && --depth === 0) return i + 1;
  }
  return code.length;
}

/** The source with `//` and block comments replaced by spaces (newlines kept). */
export function maskComments(code: string): string {
  const out: string[] = [];
  let from = 0;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(code, i) - 1; continue; }
    if (ch !== '/') continue;
    let end = -1;
    if (code[i + 1] === '/') { end = code.indexOf('\n', i); if (end < 0) end = code.length; }
    else if (code[i + 1] === '*') { end = code.indexOf('*/', i + 2); end = end < 0 ? code.length : end + 2; }
    if (end < 0) continue;
    out.push(code.slice(from, i), code.slice(i, end).replace(/[^\n]/g, ' '));
    from = end;
    i = end - 1;
  }
  out.push(code.slice(from));
  return out.join('');
}

/**
 * The expression that starts at `from`: up to a `;` or `,` at its own depth, a
 * bracket that closes around it, or a line end where the next line does not
 * continue it.
 */
export function expressionAt(code: string, from: number): string {
  for (let i = from; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(code, i) - 1; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { i = balancedEnd(code, i) - 1; continue; }
    if (ch === ')' || ch === ']' || ch === '}' || ch === ';' || ch === ',') return code.slice(from, i);
    if (ch !== '\n') continue;
    const before = code.slice(from, i).trimEnd();
    if (before === '' || /[-+*/%=<>&|?:.(]$/.test(before)) continue;
    if (/^\s*(?:[-+*/%&|?:.]|=[^>])/.test(code.slice(i, i + 200))) continue;
    return code.slice(from, i);
  }
  return code.slice(from);
}
