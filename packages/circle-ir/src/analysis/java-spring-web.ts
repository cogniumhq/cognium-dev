/**
 * Java Spring: what a file shows about a web handler whose mapping annotation
 * it does not know, and the redirects a handler writes through the `Location`
 * header.
 */

import type { CallInfo, MethodInfo, TaintSink } from '../types/index.js';
import { isSiteOwnAddress } from './java-redirect-address.js';

const WEB_PARAM = /^@?(?:RequestParam|PathVariable|RequestHeader|CookieValue|MatrixVariable)\b/;

/**
 * A method with a parameter such as `@RequestParam String name` is called by
 * the web framework, also when its mapping is an annotation of the project
 * (`@ApiGet("/x")`), which one file cannot look into.
 */
export function bindsRequestParameter(method: MethodInfo): boolean {
  return method.parameters.some(p => p.annotations.some(a => WEB_PARAM.test(a)));
}

/** `String.format(TEMPLATE, x)` where the method or a constant of the file sets `TEMPLATE` to text with a tag. */
export function formatsMarkup(expression: string, code: string): boolean {
  const format = /\bString\s*\.\s*format\s*\(\s*(?:Locale\.\w+\s*,\s*)?([A-Za-z_]\w*)\s*,|(?<![\w.])([A-Za-z_]\w*)\s*\.\s*formatted\s*\(/.exec(expression);
  const name = format?.[1] ?? format?.[2];
  return name !== undefined && new RegExp(`\\bString\\s+${name}\\s*=\\s*"(?:[^"\\\\\\n]|\\\\.)*<[A-Za-z]`).test(code);
}

const LOOP = /\bfor\s*\(\s*(?:final\s+)?[\w.]+(?:<[^:]*>)?(?:\[\])?\s+(\w+)\s*:([^{]+)\)/;
const COPY = /^\s*(?:final\s+)?(?:String|var)\s+(\w+)\s*=\s*(\w+)(?:\.(?:getKey|getValue|trim|toString)\(\))*\s*;/;
const APPEND = /^\s*(?:\}\s*)?(\w+)\s*\.\s*append\s*\((.*)\)\s*;\s*$/;
const ESCAPES = /escape|encode|sanitize|clean/i;

/**
 * The `StringBuilder`s of a method that get markup with a value of the request
 * in it, in a loop over its values too, and the name the value comes from.
 * `carriers` are the names known to hold one. `rows` is the method's text.
 */
export function buildersWithMarkup(
  rows: readonly string[],
  carriers: ReadonlySet<string>,
  looksLikeHtml: (expression: string) => boolean,
): Map<string, { from: string; row: number }> {
  const found = new Map<string, { from: string; row: number }>();
  if (!rows.some(r => r.includes('.append('))) return found;
  const code = rows.join('\n');
  /** Name → the carrier it is read from. */
  const known = new Map([...carriers].map(c => [c, c]));
  const readIn = (expression: string): string | undefined => {
    for (const word of expression.replace(/"(?:[^"\\]|\\.)*"/g, '""').matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
      const from = known.get(word[0]);
      if (from !== undefined) return from;
    }
    return undefined;
  };
  rows.forEach((row, i) => {
    const loop = LOOP.exec(row);
    const looped = loop && readIn(loop[2]!);
    if (looped) known.set(loop[1]!, looped);
    const copy = COPY.exec(row);
    const copied = copy && known.get(copy[2]!);
    if (copied) known.set(copy[1]!, copied);
    const append = APPEND.exec(row);
    if (!append || found.has(append[1]!) || ESCAPES.test(append[2]!)) return;
    const from = readIn(append[2]!);
    if (from && (looksLikeHtml(append[2]!) || formatsMarkup(append[2]!, code))) found.set(append[1]!, { from, row: i });
  });
  return found;
}

const LOCATION_NAME = /^(?:"location"|(?:\w+\.)*LOCATION)$/i;
const ADDS_HEADER = new Set(['header', 'headers', 'add', 'set', 'put', 'addHeader', 'setHeader']);
/** A status that makes a browser follow the header. With `201 Created` it only names the new object. */
const REDIRECT_STATUS = /\b(?:FOUND|SEE_OTHER|MOVED_PERMANENTLY|MOVED_TEMPORARILY|SC_MOVED_\w+|SC_FOUND|SC_SEE_OTHER|(?:SC_)?(?:TEMPORARY|PERMANENT)_REDIRECT|30[12378])\b/;

/** `DESTINATIONS.get(key)`: an address of the program, picked by a key. */
const TABLE_READ = /^[A-Z][A-Z0-9_]*\s*\.\s*get(?:OrDefault)?\s*\(/;

/** `headers.put("Location", new ArrayList<>())`: the address is added later. */
const NEW_LIST = /^new\s+\w+(?:\s*<[^<>]*>)?\s*\(\s*\)$/;

/**
 * Whether the text up to the call leaves only an address of a constant list:
 * the call stands in `if (ALLOWED.contains(url)) {` or behind
 * `if (!ALLOWED.contains(url)) return …;`.
 */
function isListed(before: string, address: string): boolean {
  // `url` in `url` and in `URI.create(url)`.
  const name = address.split(/\W+/).filter(Boolean).pop();
  if (!name || !/^[A-Za-z_]/.test(name)) return false;
  const check = new RegExp(`\\bif\\s*\\(\\s*(!?)\\s*[A-Z][A-Z0-9_]*\\s*\\.\\s*contains\\s*\\(\\s*${name}\\s*\\)\\s*\\)\\s*(\\{?)\\s*(return\\b|throw\\b)?`, 'g');
  for (const m of before.matchAll(check)) {
    if (m[1] === '!' && !m[3]) continue;
    // Behind a refusal the block of the `if` may close, the one around it may not.
    let depth = m[1] === '!' && m[2] ? 1 : 0;
    let open = true;
    for (const c of before.slice(m.index + m[0].length).replace(/"(?:[^"\\\n]|\\.)*"/g, '')) {
      if (c === '{') depth++;
      else if (c === '}' && --depth < 0) { open = false; break; }
    }
    if (open && (m[1] === '!' || m[2] === '{')) return true;
  }
  return false;
}

/**
 * The places where a handler puts a value into the `Location` header of a
 * redirect: `headers.setLocation(URI.create(url))`,
 * `ResponseEntity.status(302).header("Location", url)`,
 * `headers.get(LOCATION).add(url)`. The method has to name a 3xx status, and an
 * address that starts on the own site or on a fixed host is left out.
 */
export function javaLocationHeaderSinks(
  code: string,
  calls: ReadonlyArray<CallInfo>,
  methods: ReadonlyArray<MethodInfo>,
): TaintSink[] {
  if (!/location/i.test(code) || !REDIRECT_STATUS.test(code)) return [];
  const lines = code.split('\n');
  /** `"Location"`, `HttpHeaders.LOCATION`, or a constant of the file that holds it. */
  const isLocation = (text: string): boolean => LOCATION_NAME.test(text)
    || (/^[A-Za-z_]\w*$/.test(text) && new RegExp(`\\bfinal\\s+String\\s+${text}\\s*=\\s*"location"\\s*;`, 'i').test(code));

  const sinks: TaintSink[] = [];
  for (const call of calls) {
    const args = call.arguments.map(a => (a.expression ?? a.literal ?? '').trim());
    const receiver = (call.receiver ?? '').trim();
    let position = -1;
    if ((call.method_name === 'setLocation' || (call.method_name === 'location' && /\bstatus\s*\(/.test(receiver))) && args.length === 1) {
      position = 0;
    } else if (ADDS_HEADER.has(call.method_name) && args.length === 2 && isLocation(args[0]!)) {
      position = 1;
    } else if (call.method_name === 'add' && args.length === 1) {
      const list = /\.\s*get\s*\(([^()]+)\)$/.exec(receiver);
      if (list && isLocation(list[1]!.trim())) position = 0;
    }
    if (position < 0 || isSiteOwnAddress(args[position]!) || TABLE_READ.test(args[position]!) || NEW_LIST.test(args[position]!)) continue;
    const line = call.location.line;
    const method = methods
      .filter(m => m.start_line <= line && line <= m.end_line)
      .sort((a, b) => b.start_line - a.start_line)[0];
    if (!method || !REDIRECT_STATUS.test(lines.slice(method.start_line - 1, method.end_line).join('\n'))) continue;
    if (isListed(lines.slice(method.start_line - 1, line).join('\n'), args[position]!)) continue;
    sinks.push({
      type: 'open_redirect',
      cwe: 'CWE-601',
      line,
      location: `Location header set by ${call.method_name}() on line ${line}`,
      method: call.method_name,
      confidence: 0.9,
      argPositions: [position],
      ...(call.location.column === undefined ? {} : { callColumn: call.location.column }),
    });
  }
  return sinks;
}
