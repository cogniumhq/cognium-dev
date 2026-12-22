/**
 * Extra McCabe decision points that the CFG does not model as blocks:
 * short-circuit boolean operators, ternary / conditional expressions,
 * nullish coalescing, Python comprehension `if`, and Rust `?`.
 *
 * Statement-level branches (`if`, loops, `case`) stay on the CFG path so
 * they are not counted twice.
 */

const COUNTED_LANGUAGES = new Set([
  'java',
  'javascript',
  'typescript',
  'tsx',
  'go',
  'python',
  'rust',
  'html',
  'vue',
]);

// The metrics pass calls this once per method with the same file text;
// split it once instead of once per method.
let cachedCode: string | null = null;
let cachedLines: string[] = [];

function splitLines(code: string): string[] {
  if (code !== cachedCode) {
    cachedCode = code;
    cachedLines = code.split('\n');
  }
  return cachedLines;
}

export function countExtraDecisions(
  code: string,
  language: string,
  startLine: number,
  endLine: number,
): number {
  if (!COUNTED_LANGUAGES.has(language)) return 0;
  const lines = splitLines(code);
  const from = Math.max(0, startLine - 1);
  const to = Math.min(lines.length, endLine);
  if (from >= to) return 0;
  const slice = lines.slice(from, to).join('\n');
  const lang = language === 'html' || language === 'vue' || language === 'tsx'
    ? 'javascript'
    : language;
  return scanDecisions(slice, lang);
}

function scanDecisions(source: string, language: string): number {
  let count = 0;
  let i = 0;
  const n = source.length;

  const hashComment = language === 'python';
  const slashComment = language !== 'python';

  while (i < n) {
    const c = source[i];
    const next = i + 1 < n ? source[i + 1] : '';

    if (hashComment && c === '#') {
      while (i < n && source[i] !== '\n') i++;
      continue;
    }
    if (slashComment && c === '/' && next === '/') {
      i += 2;
      while (i < n && source[i] !== '\n') i++;
      continue;
    }
    if (slashComment && c === '/' && next === '*') {
      i += 2;
      while (i + 1 < n && !(source[i] === '*' && source[i + 1] === '/')) i++;
      i = Math.min(n, i + 2);
      continue;
    }
    if (language === 'python' && (source.startsWith('"""', i) || source.startsWith("'''", i))) {
      const quote = source.slice(i, i + 3);
      i += 3;
      const end = source.indexOf(quote, i);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (c === '"' || c === "'" || (c === '`' && (language === 'javascript' || language === 'typescript'))) {
      i = skipString(source, i, c);
      continue;
    }

    if (language === 'python') {
      if (isKeywordAt(source, i, 'and') || isKeywordAt(source, i, 'or')) {
        count++;
        i += source.startsWith('and', i) ? 3 : 2;
        continue;
      }
      if (isKeywordAt(source, i, 'if') && !isStatementIf(source, i)) {
        count++;
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (c === '&' && next === '&') {
      count++;
      i += 2;
      continue;
    }
    if (c === '|' && next === '|') {
      // Rust: `||` after an operator, `(`, `,`, `=`, `move` or `return`
      // opens a zero-argument closure (`spawn(|| …)`), not a logical OR.
      if (language !== 'rust' || followsOperand(source, i)) count++;
      i += 2;
      continue;
    }
    if ((language === 'javascript' || language === 'typescript') && c === '?' && next === '?') {
      count++;
      i += 2;
      continue;
    }
    if (c === '?' && language !== 'go' && language !== 'python') {
      if (next === '.' || next === '[') {
        i += 2;
        continue;
      }
      // TypeScript optional property / parameter: `foo?: T`
      let j = i + 1;
      while (j < n && (source[j] === ' ' || source[j] === '\t')) j++;
      if (source[j] === ':') {
        i++;
        continue;
      }
      if (language === 'rust') {
        // `?` try operator follows an expression; skip `?Sized`.
        const prev = previousNonSpace(source, i);
        if (prev === ')' || prev === ']' || prev === '>' || isIdentChar(prev)) {
          count++;
        }
        i++;
        continue;
      }
      // Java generic wildcard (`List<?>`, `Map<String, ? extends T>`).
      if (language === 'java' && isJavaWildcard(source, i)) {
        i++;
        continue;
      }
      // Ternary `?:` — require a following token that is not `:`.
      count++;
      i++;
      continue;
    }

    i++;
  }

  return count;
}

function skipString(source: string, start: number, quote: string): number {
  let i = start + 1;
  while (i < source.length) {
    if (source[i] === '\\') {
      i += 2;
      continue;
    }
    if (source[i] === quote) return i + 1;
    i++;
  }
  return source.length;
}

function isKeywordAt(source: string, i: number, word: string): boolean {
  if (!source.startsWith(word, i)) return false;
  const before = i === 0 ? '' : source[i - 1];
  const after = i + word.length < source.length ? source[i + word.length] : '';
  return !isIdentChar(before) && !isIdentChar(after);
}

function isIdentChar(c: string): boolean {
  return c !== '' && /[A-Za-z0-9_]/.test(c);
}

function isStatementIf(source: string, i: number): boolean {
  let j = i - 1;
  while (j >= 0 && (source[j] === ' ' || source[j] === '\t')) j--;
  return j < 0 || source[j] === '\n';
}

/** A `?` directly inside generic brackets: after `<` / `,`, or before `>` / `,` / `extends` / `super`. */
function isJavaWildcard(source: string, i: number): boolean {
  const prev = previousNonSpace(source, i);
  if (prev === '<' || prev === ',') return true;
  let j = i + 1;
  while (j < source.length && /\s/.test(source[j])) j++;
  if (source[j] === '>' || source[j] === ',') return true;
  return isKeywordAt(source, j, 'extends') || isKeywordAt(source, j, 'super');
}

/** True when the token before `i` ends an operand, so `||` is a binary operator. */
function followsOperand(source: string, i: number): boolean {
  const prev = previousNonSpace(source, i);
  if (prev === ')' || prev === ']' || prev === '?') return true;
  if (!isIdentChar(prev)) return false;
  let j = i - 1;
  while (j >= 0 && /\s/.test(source[j])) j--;
  let k = j;
  while (k >= 0 && isIdentChar(source[k])) k--;
  const word = source.slice(k + 1, j + 1);
  return word !== 'move' && word !== 'return';
}

function previousNonSpace(source: string, i: number): string {
  let j = i - 1;
  while (j >= 0 && (source[j] === ' ' || source[j] === '\t' || source[j] === '\n')) j--;
  return j >= 0 ? source[j] : '';
}
