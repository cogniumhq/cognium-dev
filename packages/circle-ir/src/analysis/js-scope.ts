/** Which JS/TS declaration a name means at a place in the source text. */

import { expressionAt, skipLiteral } from './passes/_source-text.js';

export interface JsDeclaration {
  name: string;
  at: number;
  init: string;
  /** The block (its opening brace, or -1 for the file) and where it ends. */
  block: number;
  end: number;
}

const DECLARATION_RE = /\b(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?![=>])/g;

/** Does the brace at `open` start a function body (and not an `if`, a loop or an object)? */
function opensFunction(code: string, open: number): boolean {
  const before = code.slice(Math.max(0, open - 400), open).trimEnd();
  if (before.endsWith('=>')) return true;
  if (!before.endsWith(')')) return false;
  let depth = 0;
  for (let i = before.length - 1; i >= 0; i--) {
    if (before[i] === ')') depth++;
    else if (before[i] === '(' && --depth === 0) {
      const word = /\b(?:if|for|while|switch|catch|with)$/.test(before.slice(Math.max(0, i - 60), i).trimEnd());
      return !word;
    }
  }
  return true;
}

function declarations(code: string): JsDeclaration[] {
  const found: JsDeclaration[] = [];
  const starts = [...code.matchAll(DECLARATION_RE)];
  if (starts.length === 0) return found;
  const open: number[] = [];
  const ends = new Map<number, number>([[-1, code.length]]);
  let next = 0;
  for (let i = 0; i <= code.length; i++) {
    while (next < starts.length && starts[next].index <= i) {
      const m = starts[next++];
      let block = open.length - 1;
      if (m[1] === 'var') while (block >= 0 && !opensFunction(code, open[block])) block--;
      found.push({ name: m[2], at: m.index, init: expressionAt(code, m.index + m[0].length), block: open[block] ?? -1, end: code.length });
    }
    const ch = code[i];
    // Declarations inside a template's `${…}` belong to the block around it.
    if (ch === '"' || ch === "'" || ch === '`') i = skipLiteral(code, i) - 1;
    else if (ch === '{') open.push(i);
    else if (ch === '}' && open.length > 0) ends.set(open.pop()!, i);
  }
  for (const d of found) d.end = ends.get(d.block) ?? code.length;
  return found;
}

/**
 * The declarations a name can mean at an offset of `code` (comments masked): the
 * innermost block's, the one in force there first. A `var` can be declared again
 * on another branch.
 */
export function jsDeclarationsInForce(code: string): (name: string, at: number) => JsDeclaration[] {
  const byName = new Map<string, JsDeclaration[]>();
  for (const d of declarations(code)) byName.set(d.name, [...(byName.get(d.name) ?? []), d]);
  return (name, at) => {
    let best: JsDeclaration | undefined;
    for (const d of byName.get(name) ?? []) {
      if (d.block >= at || d.end < at || d.at === at) continue;
      // The innermost block wins; in one block the last one before the use.
      if (!best || d.block > best.block || (d.block === best.block && (d.at < at || best.at > at))) best = d;
    }
    if (!best) return [];
    const { block } = best;
    return [best, ...byName.get(name)!.filter((d) => d !== best && d.block === block && d.at !== at)];
  };
}

/** The declaration a name means at an offset of `code` (comments masked), if the file has one with a value. */
export function jsDeclarations(code: string): (name: string, at: number) => JsDeclaration | undefined {
  const inForce = jsDeclarationsInForce(code);
  return (name, at) => inForce(name, at)[0];
}
