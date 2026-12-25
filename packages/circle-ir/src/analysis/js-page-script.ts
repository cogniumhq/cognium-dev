/**
 * JavaScript that runs in a page: which of its calls and assignments are not
 * the sink their name suggests.
 */

import { expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';

/** The script reads or changes the page it runs in. */
const USES_PAGE_RE =
  /(?:^|[^\w$.])(?:window\s*\.\s*)?document\s*\.\s*(?:getElementById|querySelector(?:All)?|getElementsBy\w+|createElement|addEventListener|body|forms|cookie)\b/;
/**
 * Loads a package or uses a server runtime, reads or answers a request, or hands code
 * to a browser it drives (`page.evaluate(() => document.body)`).
 */
const RUNS_ELSEWHERE_RE =
  /\brequire\s*\(|\bimport\s*\(|\bmodule\s*\.\s*exports\b|\bexport\s+default\b|\b(?:process|Deno|Bun|global)\s*\.|\bnew\s+Response\s*\(|\breq(?:uest)?\s*\.\s*(?:query|body|params)\b|\.\s*(?:evaluate\w*|\$\$?eval|waitForFunction|executeScript|executeAsyncScript|addInitScript)\s*\(/;
/** `document` is a name of this file: a parsed text, not the page. */
const OWN_DOCUMENT_RE = /\b(?:const|let|var|function|class)\s+document\b|(?<![\w$.])document\s*(?:=(?![=>])|=>)|\bfunction\b[^()]{0,80}\([^()]{0,200}(?<![\w$.])document\b|[({,]\s*document\s*[,})]/;
/** An import, with the module it names. */
const IMPORT_RE = /\b(?:from|import)\s*["']([^"'\n]+)["']/g;

/** The code with comments and the text of string and template literals blanked. */
function withoutText(code: string): string {
  const out: string[] = [];
  let from = 0;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch !== '"' && ch !== "'" && ch !== '`') continue;
    const end = skipLiteral(code, i);
    out.push(code.slice(from, i), code.slice(i, end).replace(/[^\n]/g, ' '));
    from = end;
    i = end - 1;
  }
  out.push(code.slice(from));
  return out.join('');
}

/**
 * A plain script of a page: it works on `document`, loads no package and shows
 * no server runtime. A request it makes leaves from the visitor's browser, so
 * it cannot reach what only the server can.
 */
export function isPageScript(source: string): boolean {
  if (!/\bdocument\b/.test(source)) return false;
  const code = maskComments(source);
  for (const m of code.matchAll(IMPORT_RE)) if (!/^(?:\.{0,2}\/|https?:)/.test(m[1])) return false;
  const bare = withoutText(code);
  return USES_PAGE_RE.test(bare) && !RUNS_ELSEWHERE_RE.test(bare) && !OWN_DOCUMENT_RE.test(bare);
}

/** `$(function () { … })`, `jQuery(() => { … })`: code to run when the page is ready, not a selector or markup. */
export function isReadyHandler(source: string, callAt: number): boolean {
  const call = /^(?:\$|jQuery)\s*\(\s*/.exec(source.slice(callAt, callAt + 200));
  if (!call) return false;
  const arg = expressionAt(source, callAt + call[0].length).trim();
  if (/^(?:async\s+)?function\b/.test(arg)) return arg.endsWith('}');
  return /^(?:async\s+)?(?:\([^()]*\)|[\w$]+)\s*=>/.test(arg);
}

/**
 * `location.href = link.getAttribute("href")`: the page goes where a click on
 * its own link goes. Any other attribute (`data-url`) stays: only `href`
 * already means "navigate here".
 */
export function followsOwnLink(line: string): boolean {
  const at = /\blocation(?:\.href)? ?= ?/.exec(line);
  if (!at) return false;
  const value = line.slice(at.index + at[0].length).split(';')[0].trim();
  const read = /\.getAttribute\((?:"href"|'href')\)$/.exec(value);
  return read !== null && /^[\w$.?]+$/.test(value.slice(0, read.index));
}
