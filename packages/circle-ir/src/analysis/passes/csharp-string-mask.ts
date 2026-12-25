/**
 * C# string-literal masking for identifier token scans (cognium-dev#1718).
 *
 * The sink-argument scan in `taint-propagation-pass.ts` tokenises the raw
 * argument text and trusts an identifier match as a use of that variable. The
 * text of a C# literal is not code, so `path` in
 * `$"""SELECT a FROM {_table} WHERE path = @path"""` is not a use of the
 * `path` parameter, while `path` in `$"… WHERE path = '{path}'"` is.
 *
 * Every C# literal form is handled: regular `"…"` (backslash escapes),
 * verbatim `@"…"` (`""` escapes), raw `"""…"""` (any run of three or more
 * quotes), each with an optional interpolation prefix (`$`, `$@`, `@$`, and
 * `$$…` for raw strings, where a hole opens with as many braces as there are
 * dollars), and char literals. Interpolation holes are kept, masked again
 * recursively so a literal nested in a hole is blanked too.
 */

interface ScannedLiteral {
  /** Index just past the literal. */
  end: number;
  /** Source text of each interpolation hole, in order. */
  holes: string[];
}

const CHAR_LITERAL = /^'(?:\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{1,4}|[^\n])|[^'\\\n])'/;

/**
 * Literals nested deeper than this inside interpolation holes are left as
 * opaque text: no stack overflow on adversarial input, and the over-kept
 * tokens can only add a match, never hide one.
 */
const MAX_NESTING = 64;

/** Index just past the run of `$` / `@` prefix characters starting at `i`. */
function prefixRunEnd(s: string, i: number): number {
  let j = i;
  while (s[j] === '$' || s[j] === '@') j++;
  return j;
}

/** Replace literal text with spaces, keeping the code inside interpolation holes. */
export function maskCSharpStringLiteralsForTokenScan(expr: string): string {
  return maskAt(expr, 0);
}

function maskAt(expr: string, depth: number): string {
  if (depth > MAX_NESTING) return expr;
  let out = '';
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (ch === '"' || ch === '$' || ch === '@') {
      const lit = scanStringLiteral(expr, i, depth);
      if (lit) {
        out += ' ' + lit.holes.map((h) => maskAt(h, depth + 1)).join(' ') + ' ';
        i = lit.end;
        continue;
      }
      // Not a literal: skip the whole prefix run so a long `$$$…` stays linear.
      const end = ch === '"' ? i + 1 : prefixRunEnd(expr, i);
      out += expr.slice(i, end);
      i = end;
      continue;
    } else if (ch === "'") {
      const m = CHAR_LITERAL.exec(expr.slice(i, i + 12));
      if (m) {
        out += ' ';
        i += m[0].length;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out;
}

/** The literal starting at `start` (prefix included), or null when none starts there. */
function scanStringLiteral(s: string, start: number, depth: number): ScannedLiteral | null {
  if (depth > MAX_NESTING) return null;
  let i = start;
  let dollars = 0;
  let verbatim = false;
  while (s[i] === '$' || s[i] === '@') {
    if (s[i] === '$') dollars++;
    else if (verbatim) return null;
    else verbatim = true;
    i++;
  }
  if (s[i] !== '"') return null;
  let quotes = 0;
  while (s[i + quotes] === '"') quotes++;
  if (!verbatim && quotes >= 3) return scanRaw(s, i + quotes, quotes, dollars, depth);
  if (!verbatim && quotes === 2) return { end: i + 2, holes: [] };
  return scanQuoted(s, i + 1, verbatim, dollars > 0, depth);
}

/** Regular or verbatim body starting after the opening quote. */
function scanQuoted(
  s: string,
  from: number,
  verbatim: boolean,
  interpolated: boolean,
  depth: number,
): ScannedLiteral {
  const holes: string[] = [];
  let i = from;
  while (i < s.length) {
    const c = s[i];
    if (verbatim) {
      if (c === '"') {
        if (s[i + 1] === '"') { i += 2; continue; }
        return { end: i + 1, holes };
      }
    } else {
      if (c === '\\') { i += 2; continue; }
      if (c === '"') return { end: i + 1, holes };
      if (c === '\n') return { end: i, holes };
    }
    if (interpolated && c === '{') {
      if (s[i + 1] === '{') { i += 2; continue; }
      const hole = scanHole(s, i + 1, 1, depth);
      holes.push(hole.text);
      i = hole.end;
      continue;
    }
    if (interpolated && c === '}' && s[i + 1] === '}') { i += 2; continue; }
    i++;
  }
  return { end: s.length, holes };
}

/** Raw body starting after `quotes` opening quotes; `dollars` braces open a hole. */
function scanRaw(s: string, from: number, quotes: number, dollars: number, depth: number): ScannedLiteral {
  const holes: string[] = [];
  let i = from;
  while (i < s.length) {
    const c = s[i];
    if (c === '"') {
      let run = 0;
      while (s[i + run] === '"') run++;
      if (run >= quotes) return { end: i + run, holes };
      i += run;
      continue;
    }
    if (dollars > 0 && c === '{') {
      let run = 0;
      while (s[i + run] === '{') run++;
      if (run >= dollars) {
        const hole = scanHole(s, i + run, dollars, depth);
        holes.push(hole.text);
        i = hole.end;
      } else {
        i += run;
      }
      continue;
    }
    i++;
  }
  return { end: s.length, holes };
}

/** Hole body from `from` to the `}` run that closes it at brace depth 0. */
function scanHole(
  s: string,
  from: number,
  closeBraces: number,
  nesting: number,
): { text: string; end: number } {
  let depth = 0;
  let i = from;
  while (i < s.length) {
    const c = s[i];
    if (c === '"' || c === '$' || c === '@') {
      const lit = scanStringLiteral(s, i, nesting + 1);
      if (lit) { i = lit.end; continue; }
      i = c === '"' ? i + 1 : prefixRunEnd(s, i);
      continue;
    } else if (c === "'") {
      const m = CHAR_LITERAL.exec(s.slice(i, i + 12));
      if (m) { i += m[0].length; continue; }
    } else if (c === '{') {
      depth++;
    } else if (c === '}') {
      if (depth === 0) return { text: s.slice(from, i), end: i + closeBraces };
      depth--;
    }
    i++;
  }
  return { text: s.slice(from), end: s.length };
}
