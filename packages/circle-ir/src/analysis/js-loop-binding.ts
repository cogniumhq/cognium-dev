/**
 * JS/TS: tell whether a definition the data-flow graph records is a name a
 * `for (… of …)` / `for (… in …)` header binds, from the text of its line
 * (#1771). Line-based passes that read "a definition on this line" as "this
 * line stores a value" use it to tell a loop binding from an assignment.
 */

export interface JsLoopBinding {
  /** Column just past the header's closing `)`, or undefined when the header does not close on this line. */
  headerEnd: number | undefined;
  /** `for (const …)` / `for (let …)`: the name is gone after the loop. */
  blockScoped: boolean;
}

/**
 * The loop binding at `column` on `lineText`, or undefined when the name there
 * is not on the left of a `for (… of|in …)` header on this line.
 */
export function jsLoopBindingAt(lineText: string, column: number | undefined): JsLoopBinding | undefined {
  if (column === undefined || column < 0 || column >= lineText.length) return undefined;
  const open = forHeaderOpenBefore(lineText, column);
  if (open < 0) return undefined;
  const left = lineText.slice(open + 1, column);
  if (/\b(?:of|in)\b/.test(left) || left.includes('(') || left.includes(';')) return undefined;
  const headerEnd = closingParen(lineText, open);
  if (headerEnd !== undefined && column >= headerEnd) return undefined;
  if (!/\b(?:of|in)\b/.test(lineText.slice(column, headerEnd ?? lineText.length))) return undefined;
  return { headerEnd, blockScoped: /^\s*(?:const|let)\b/.test(left) };
}

/** Index of the `(` of the last `for (` / `for await (` that starts before `column`, or -1. */
function forHeaderOpenBefore(text: string, column: number): number {
  let found = -1;
  const re = /\bfor\s*(?:await\s*)?\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const open = m.index + m[0].length - 1;
    if (open >= column) break;
    found = open;
  }
  return found;
}

/** Column just past the `)` that closes the `(` at `open`, skipping string literals; undefined if not on this line. */
export function closingParen(text: string, open: number): number | undefined {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === '`') {
      const end = text.indexOf(c, i + 1);
      if (end < 0) return undefined;
      i = end;
    } else if (c === '(') {
      depth++;
    } else if (c === ')') {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return undefined;
}
