/**
 * JavaScript that runs in a page: which of its calls and assignments are not
 * the sink their name suggests.
 */

import { balancedEnd, expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';

/** The script reads or changes the page it runs in. */
const USES_PAGE_RE =
  /(?:^|[^\w$.])(?:window\s*\.\s*)?document\s*\.\s*(?:getElementById|querySelector(?:All)?|getElementsBy\w+|createElement|addEventListener|body|forms|cookie)\b/;
/**
 * Signs of code that also runs, or only runs, somewhere else: it loads or offers a
 * package, uses a server runtime, reads or answers a request, asks whether there
 * is a page at all, or hands code to a browser it drives (`page.evaluate(() => document.body)`).
 */
const RUNS_ELSEWHERE_RE = new RegExp([
  /\brequire\s*\(|\bimport\s*\(|\bmodule\s*\.\s*exports\b|(?<![\w$.])exports\s*[.[]|\bexport\s+default\b/,
  /\bexport\s+(?:async\s+)?(?:function|const|let|var)\s+(?:load|loader|actions?|handler|middleware|getServerSideProps|getStaticProps|getInitialProps|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/,
  /\b(?:process|Deno|Bun|global|Buffer)\s*\.|\b__(?:dirname|filename)\b|\bcreateServer\s*\(/,
  /\bnew\s+Response\s*\(|\brespondWith\s*\(|\b(?:queryStringParameters|pathParameters|getServerSideProps)\b/,
  /\b(?:req|request|rq|ctx|context)\s*(?:\?\.|\.)\s*(?:query|body|params|headers|url|originalUrl|nextUrl|path|cookies|request|req)\b/,
  /\b(?:app|router|server|fastify|http|https)\s*\.\s*(?:get|post|put|patch|delete|all|use|route|listen|on)\s*\(/,
  /\.\s*on\s*\(\s*['"]request['"]/,
  /\btypeof\s{0,3}(?:\(\s{0,3})?(?:document|window|globalThis|self)\b|\bglobalThis\b/,
  /\btry\s*\{\s*document(?:\.\w+)?\s*;/,
  /\btry\s*\{[^}]{0,400};\s*document(?:\.\w+)?\s*;/,
  /\.\s*(?:evaluate\w*|\$\$?eval|waitForFunction|executeScript|executeAsyncScript|addInitScript)\s*\(/,
  /\.\s*execute(?:Async)?\s*\(\s*(?:async\b|function\b|\()/,
].map((r) => r.source).join('|'));
/** `"use server"` at the start of a file or a function. */
const SERVER_DIRECTIVE_RE = /(?:^|[;{\n])\s{0,40}(["'])use server\1/;
/** `document` is a name of this file: a parsed text, not the page. */
const OWN_DOCUMENT_RE = /\bwindow\s*\.\s*document\s*=(?![=>])|\b(?:const|let|var|function|class)\s+document\b|(?<![\w$.])document\s*(?:=(?![=>])|=>)|\bfunction\b[^()]{0,80}\([^()]{0,200}(?<![\w$.])document\b|[({,]\s*document\s*[,})]/;
/** An import, with the module it names. */
const IMPORT_RE = /\b(?:from|import)\s*["']([^"'\n]+)["']/g;

/** The code with comments and the text of string and template literals blanked. Code in `${…}` stays. */
export function withoutText(code: string): string {
  const out: string[] = [];
  const blank = (from: number, to: number): void => { out.push(code.slice(from, to).replace(/[^\n]/g, ' ')); };
  let from = 0;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch !== '"' && ch !== "'" && ch !== '`') continue;
    out.push(code.slice(from, i));
    const end = skipLiteral(code, i);
    from = i;
    for (let k = ch === '`' ? i + 1 : end; k < end; k++) {
      if (code[k] === '\\') { k++; continue; }
      if (code[k] !== '$' || code[k + 1] !== '{') continue;
      const close = Math.min(balancedEnd(code, k + 1), end);
      blank(from, k + 2);
      out.push(withoutText(code.slice(k + 2, close)));
      from = close;
      k = close - 1;
    }
    blank(from, end);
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
  if (SERVER_DIRECTIVE_RE.test(code)) return false;
  const bare = withoutText(code);
  return USES_PAGE_RE.test(bare) && !RUNS_ELSEWHERE_RE.test(bare) && !OWN_DOCUMENT_RE.test(bare);
}

/** `$(function () { … })`, `jQuery(() => { … })`: code to run when the page is ready, not a selector or markup. */
export function isReadyHandler(source: string, callAt: number): boolean {
  const call = /^(?:\$|jQuery)\s*\(\s*/.exec(source.slice(callAt, callAt + 200));
  if (!call) return false;
  const arg = expressionAt(source, callAt + call[0].length).trim();
  const written = /^(?:async\s+)?function\b[^(]{0,80}\(/.exec(arg);
  if (written) {
    const body = arg.indexOf('{', balancedEnd(arg, written[0].length - 1));
    return body > 0 && balancedEnd(arg, body) === arg.length;
  }
  return /^(?:async\s+)?(?:\([^()]*\)|[\w$]+)\s*=>/.test(arg);
}

/** The script itself writes where a link goes, or reads links out of a text. */
const WRITES_LINK_RE =
  /(?<!\blocation\s{0,3})\.\s{0,3}href\s{0,3}(?:[+|&?]{0,2}=)(?!=)|\[\s{0,3}["']href["']\s{0,3}\]\s{0,3}=(?!=)|\.\s{0,3}setAttribute(?:NS)?\s{0,3}\(\s{0,3}(?!["'`](?!href\b))|\.\s{0,3}(?:attr|prop)\s{0,3}\(\s{0,3}(?:["']href["']\s{0,3},|\{|[A-Za-z_$])|\bparseFromString\b|\bcreateContextualFragment\b/;

/**
 * `location.href = link.getAttribute("href")`: the page goes where a click on
 * its own link goes. Any other attribute (`data-url`) stays: only `href`
 * already means "navigate here". So does a line with a second assignment, and
 * a script that writes the address of a link itself.
 */
export function followsOwnLink(line: string, source: string): boolean {
  const all = [...line.matchAll(/\blocation(?:\s{0,3}\.\s{0,3}href)?\s{0,3}=(?!=)\s{0,3}/g)];
  if (all.length !== 1) return false;
  const value = line.slice(all[0].index + all[0][0].length).split(';')[0].trim();
  const read = /\.getAttribute\((?:"href"|'href')\)$/.exec(value);
  return read !== null && /^[\w$.?]+$/.test(value.slice(0, read.index)) && !WRITES_LINK_RE.test(source);
}

/** The script itself says what a video, a picture or a sound shows, or makes elements out of a text. */
const WRITES_MEDIA_RE =
  /\.\s{0,3}src\s{0,3}(?:[+|&?]{0,2}=)(?!=)|\[\s{0,3}["']src["']\s{0,3}\]\s{0,3}=(?!=)|[{,]\s{0,9}["']?src["']?\s{0,3}[:,}]|\.\s{0,3}setAttribute(?:NS)?\s{0,3}\(\s{0,3}(?!["'`](?!src\b))|\.\s{0,3}(?:attr|prop)\s{0,3}\(\s{0,3}(?:["']src["']\s{0,3},|\{|[A-Za-z_$])|\b(?:parseFromString|createContextualFragment|innerHTML|outerHTML|insertAdjacentHTML|write|writeln)\b/;
/** Elements whose `src` is a file to show. A page in an `iframe` is not one. */
const MEDIA_RE = /^(?:video|audio|source|img|track)(?![\w-])/;

/** Does every element the selector finds show a file: `video`, `.player > video source`? */
const findsMedia = (selector: string): boolean => selector.split(',').every(one => MEDIA_RE.test(one.trim().split(/[\s>+~]+/).pop() ?? ''));

/**
 * `link.href = video.querySelector("source")?.getAttribute("src") || ""`: the
 * link leads to a file the page already shows (#2103). Any other attribute, an
 * element found in another way, and a script that sets a `src` stay. Returns
 * the test for a line of `source`.
 */
export function linksToOwnMedia(source: string): (line: string) => boolean {
  /** Names set once, each to an element that shows a file. Read when first asked for. */
  let media: Set<string> | undefined;
  const mediaNames = (): Set<string> => {
    const given = new Map<string, boolean>();
    for (const m of source.matchAll(/(?<![\w$.])([\w$]{1,80})\s{0,3}=(?![=>])\s{0,3}/g)) {
      const from = m.index + m[0].length;
      const found = /^[\w$]{1,80}\.querySelector\((?:"([^"]{1,200})"|'([^']{1,200})')\)\s{0,9}(?:;|\n|$)/.exec(source.slice(from, from + 400));
      given.set(m[1]!, !given.has(m[1]!) && found !== null && findsMedia((found[1] ?? found[2])!));
    }
    return new Set([...given].filter(([, is]) => is).map(([name]) => name));
  };
  let writes: boolean | undefined;
  return line => {
    const all = [...line.matchAll(/[\w$]\.href\s{0,3}=(?!=)\s{0,3}/g)];
    if (all.length !== 1 || /\blocation\s{0,3}\.\s{0,3}href\b/.test(line)) return false;
    const value = line.slice(all[0]!.index + all[0]![0].length).split(';')[0]!.trim().replace(/\s{0,9}(?:\|\||\?\?)\s{0,9}(?:""|''|"#"|'#'|null)$/, '');
    const read = /^([\w$]{1,80})(?:(?:\?\.|\.)querySelector\((?:"([^"]{1,200})"|'([^']{1,200})')\))?(?:\?\.|\.)getAttribute\((?:"src"|'src')\)$/.exec(value);
    if (!read || (writes ??= WRITES_MEDIA_RE.test(source))) return false;
    const selector = read[2] ?? read[3];
    return selector !== undefined ? findsMedia(selector) : (media ??= mediaNames()).has(read[1]!);
  };
}
