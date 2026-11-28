/**
 * JS/TS source-text helpers shared by the line-scanning detectors: line
 * offsets, bracket matching on literal-masked text, and the spans of function
 * bodies (anonymous callbacks included, which `TypeInfo.methods` does not
 * list).
 */

/** 1-based line of `offset` in a text whose line starts are `starts`. */
export function lineOf(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= offset) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

export function lineStarts(code: string): number[] {
  const starts = [0];
  for (let i = 0; i < code.length; i++) if (code[i] === '\n') starts.push(i + 1);
  return starts;
}

/** Index of the bracket closing the one at `open` in literal-masked text, or -1. */
export function closing(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (--depth === 0) return i; }
  }
  return -1;
}

/** A function body: its line span, the offset of its `{`, and its parameter list text. */
export interface FunctionBody {
  startLine: number;
  endLine: number;
  open: number;
  params: string;
}

/**
 * The function bodies in `masked` (literal-masked code): a `{` after `=>`, or
 * after the `)` of a parameter list (optionally followed by a TypeScript
 * return type) that follows `function`, a function or method name.
 * Control-flow blocks (`if (…) {`) are not bodies.
 */
export function functionBodies(masked: string, starts: readonly number[]): FunctionBody[] {
  const out: FunctionBody[] = [];
  for (let i = 0; i < masked.length; i++) {
    if (masked[i] !== '{') continue;
    let before = masked.slice(Math.max(0, i - 400), i).replace(/\s+$/, '');
    let params: string | undefined;
    if (before.endsWith('=>')) {
      before = before.slice(0, -2).replace(/\s+$/, '');
      // `(a, b): T =>` — drop a return type after the parameter list.
      before = before.replace(/\)\s*:\s*[^(){}=;]+$/, ')');
      if (before.endsWith(')')) {
        const k = openParen(before);
        params = k >= 0 ? before.slice(k + 1, -1) : undefined;
      } else {
        params = /([A-Za-z_$][\w$]*)$/.exec(before)?.[1];
      }
    } else {
      before = before.replace(/\)\s*:\s*[^(){}=;]+$/, ')');
      if (before.endsWith(')')) {
        const k = openParen(before);
        const head = before.slice(0, Math.max(0, k)).replace(/\s+$/, '');
        const word = /([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?$/.exec(head)?.[1];
        if (k >= 0 && word && !/^(?:if|for|while|switch|catch|with|return|typeof|await)$/.test(word)) {
          params = before.slice(k + 1, -1);
        }
      }
    }
    if (params === undefined) continue;
    const end = closing(masked, i);
    if (end > i) out.push({ startLine: lineOf(starts, i), endLine: lineOf(starts, end), open: i, params });
  }
  return out;
}

/** Index of the `(` matching the `)` that ends `text`, or -1. */
function openParen(text: string): number {
  let depth = 0;
  for (let k = text.length - 1; k >= 0; k--) {
    if (text[k] === ')') depth++;
    else if (text[k] === '(' && --depth === 0) return k;
  }
  return -1;
}

/** Line spans of `functionBodies`. */
export function functionSpans(masked: string, starts: readonly number[]): Array<[number, number]> {
  return functionBodies(masked, starts).map(b => [b.startLine, b.endLine]);
}
