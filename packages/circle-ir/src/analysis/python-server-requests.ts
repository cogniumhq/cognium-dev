/**
 * Python: request values and page output of web servers whose request is not an
 * object named `request`, or that name its parts in their own way.
 *
 * - `http.server` (standard library): in a class made from
 *   `BaseHTTPRequestHandler` (or `SimpleHTTPRequestHandler`,
 *   `CGIHTTPRequestHandler`, or a class of the file made from one) the request is
 *   the object itself: `self.path`, `self.headers`, `self.rfile`,
 *   `self.requestline`; the page is what `self.wfile.write` gets.
 * - Tornado: `self.get_argument(…)` and its variants, `self.get_cookie(…)`,
 *   `self.request.arguments` / `.body` / `.uri` / `.query` / `.path` / `.files`;
 *   the page is `self.write`.
 * - aiohttp: `request.query`, `await request.post()`, `.text()`, `.read()`.
 * - Bottle: `request.forms`, `.query`, `.params`, `.get_cookie(…)`.
 * - Falcon: `req.get_param(…)`, `.params`, `.media`, `.get_header(…)`,
 *   `.cookies`, `.stream` in an `on_get(self, req, resp)` responder.
 *
 * `self.path` in any other class is a field of that class, often the path of a
 * file, so everything read from `self` counts only inside a handler class.
 */

import type { MethodInfo, SourceType, TypeInfo } from '../types/index.js';

export interface RequestRead {
  pattern: RegExp;
  type: SourceType;
}

/** `import http.server`, `from http.server import …`, `from http import server`, and the Python 2 modules. */
const importsStdlibServer = (code: string): boolean =>
  [...code.matchAll(/^[ \t]*(?:from|import)[ \t]([^\n]*)/gm)].some(([, what]) =>
    /\bhttp\.server\b|^[ \t]*(?:BaseHTTPServer|SimpleHTTPServer|CGIHTTPServer)\b/.test(what!) || (/^[ \t]*http[ \t]+import\b/.test(what!) && /\bserver\b/.test(what!)));
const STDLIB_HANDLERS: ReadonlySet<string> = new Set(['BaseHTTPRequestHandler', 'SimpleHTTPRequestHandler', 'CGIHTTPRequestHandler']);
const TORNADO_IMPORT_RE = /^[ \t]*(?:from|import)[ \t]+tornado\b/m;
const TORNADO_HANDLERS: ReadonlySet<string> = new Set(['RequestHandler', 'WebSocketHandler', 'StaticFileHandler']);
/** Read by no other library through `self`; a handler made from a base class of the project has them too. */
const TORNADO_ARGUMENT_RE = /\bself\.get_(?:query_|body_)?arguments?\s*\(/;

const STDLIB_READS: readonly RequestRead[] = [
  { pattern: /\bself\.path\b(?!\s*=(?!=))/, type: 'http_param' },
  { pattern: /\bself\.requestline\b/, type: 'http_param' },
  { pattern: /\bself\.rfile\b/, type: 'http_body' },
  { pattern: /\bself\.headers\b/, type: 'http_header' },
];
const TORNADO_READS: readonly RequestRead[] = [
  { pattern: TORNADO_ARGUMENT_RE, type: 'http_param' },
  { pattern: /\bself\.request\.(?:arguments|query_arguments|body_arguments|query|uri|path)\b/, type: 'http_param' },
  { pattern: /\bself\.request\.(?:body|files)\b/, type: 'http_body' },
  { pattern: /\bself\.get_cookie\s*\(/, type: 'http_cookie' },
];
const AIOHTTP_READS: readonly RequestRead[] = [
  { pattern: /\brequest\.query\b/, type: 'http_param' },
  { pattern: /\bawait\s+(?:self\.)?request\.(?:post|text|read|multipart)\s*\(/, type: 'http_body' },
];
const BOTTLE_READS: readonly RequestRead[] = [
  { pattern: /\brequest\.(?:query|forms|params)\b/, type: 'http_param' },
  { pattern: /\brequest\.body\b/, type: 'http_body' },
  { pattern: /\brequest\.get_cookie\s*\((?![^()]*\bsecret\b)/, type: 'http_cookie' },
];
const FALCON_READS: readonly RequestRead[] = [
  { pattern: /\breq\.(?:get_param(?:_as_list)?\s*\(|params\b|query_string\b)/, type: 'http_param' },
  { pattern: /\breq\.(?:media\b|get_media\s*\(|bounded_stream\b|stream\b)/, type: 'http_body' },
  { pattern: /\breq\.(?:get_header\s*\(|headers\b)/, type: 'http_header' },
  { pattern: /\breq\.(?:cookies\b|get_cookie_values\s*\()/, type: 'http_cookie' },
];
const FALCON_RESPONDER_RE = /^[ \t]*(?:async[ \t]+)?def[ \t]+on_(?:get|post|put|patch|delete|head)\w*[ \t]*\([ \t]*self[ \t]*,[ \t]*req\b/m;
const NONE: readonly RequestRead[] = [];

type HandlerKind = 'stdlib' | 'tornado';

interface HandlerClass {
  name: string;
  kind: HandlerKind;
  /** 0-based rows, both inclusive. */
  from: number;
  to: number;
}

const indentOf = (row: string): number => row.length - row.trimStart().length;

/** Classes of the file that answer requests by themselves. */
export function pythonHandlerClasses(code: string): HandlerClass[] {
  const stdlib = importsStdlibServer(code);
  const tornado = TORNADO_IMPORT_RE.test(code) || TORNADO_ARGUMENT_RE.test(code);
  if (!stdlib && !tornado) return [];
  const rows = code.split('\n');
  const found: HandlerClass[] = [];
  const kinds = new Map<string, HandlerKind>();
  rows.forEach((row, from) => {
    const head = /^\s*class\s+(\w+)\s*\(([^()]*)\)\s*:/.exec(row);
    if (!head) return;
    let to = from;
    const indent = indentOf(row);
    for (let i = from + 1; i < rows.length; i++) {
      if (rows[i]!.trim() === '') continue;
      if (indentOf(rows[i]!) <= indent && !/^\s*(?:#|\)|["'])/.test(rows[i]!)) break;
      to = i;
    }
    const bases = head[2]!.split(',').map(b => b.trim());
    let kind = bases.map(b => kinds.get(b)).find(k => k);
    for (const base of kind ? [] : bases.map(b => b.split('.').pop()!)) {
      if (stdlib && STDLIB_HANDLERS.has(base)) kind = 'stdlib';
      else if (tornado && TORNADO_HANDLERS.has(base)) kind = 'tornado';
    }
    if (!kind && tornado && TORNADO_ARGUMENT_RE.test(rows.slice(from, to + 1).join('\n'))) kind = 'tornado';
    if (!kind) return;
    kinds.set(head[1]!, kind);
    found.push({ name: head[1]!, kind, from, to });
  });
  return found;
}

/** For a 0-based row of the file: what reads the request there, besides the usual `request.<part>`. */
export function pythonServerReads(code: string): (row: number) => readonly RequestRead[] {
  const classes = pythonHandlerClasses(code);
  const everywhere: RequestRead[] = [];
  if (/^[ \t]*(?:from|import)[ \t]+aiohttp\b/m.test(code)) everywhere.push(...AIOHTTP_READS);
  if (/^[ \t]*(?:from|import)[ \t]+bottle\b/m.test(code)) everywhere.push(...BOTTLE_READS);
  if (FALCON_RESPONDER_RE.test(code)) everywhere.push(...FALCON_READS);
  if (classes.length === 0 && everywhere.length === 0) return () => NONE;
  return row => {
    const own = classes.find(c => row > c.from && row <= c.to);
    if (!own) return everywhere;
    return [...(own.kind === 'stdlib' ? STDLIB_READS : TORNADO_READS), ...everywhere];
  };
}

/** A method of a class that answers requests: the server calls `do_GET`, `get`, …. */
export function isPythonHandlerMethod(type: TypeInfo | undefined, method: MethodInfo): boolean {
  if (!type) return false;
  const bases = [type.extends ?? '', ...(type.implements ?? [])].map(b => b.split('.').pop()!.trim());
  if (/^do_[A-Z]+$/.test(method.name)) return bases.some(b => STDLIB_HANDLERS.has(b) || /RequestHandler$/.test(b));
  return /^(?:get|post|put|patch|delete|head|options|prepare|on_message|open)$/.test(method.name) && bases.some(b => TORNADO_HANDLERS.has(b));
}

// ---------------------------------------------------------------- output

export interface ServerOutput {
  /** 1-based row of the call. */
  line: number;
  type: 'xss' | 'open_redirect';
  method: string;
  /** The argument that is written. */
  position: number;
}

const OTHER_CONTENT_RE = /content[-_]type["']?\s*[,=:]\s*[brf]?["'](?!text\/html|application\/xhtml)[\w.+-]+\/[\w.+-]+/i;
const PAGE_CONTENT_RE = /text\/html|application\/xhtml|<(?:!doctype\s+html|html|body|div|table|h[1-6]|script|p|a|ul|li|span|br)\b/i;

/**
 * Calls that write a page or an address the browser follows. `self.wfile.write`
 * and Tornado's `self.write` send a page unless the function names another
 * content type; an aiohttp `Response` is one only when it says so.
 */
export function pythonServerOutputs(
  code: string,
  calls: ReadonlyArray<{ method_name: string; receiver?: string | null; location: { line: number }; arguments: ReadonlyArray<{ position: number; expression?: string }> }>,
): ServerOutput[] {
  const classes = pythonHandlerClasses(code);
  const pages = /^[ \t]*from[ \t]+(?:aiohttp|fastapi|starlette|sanic)\b|^[ \t]*import[ \t]+aiohttp\b/m.test(code);
  if (classes.length === 0 && !pages) return [];
  const rows = code.split('\n');
  const out: ServerOutput[] = [];
  for (const call of calls) {
    const line = call.location.line;
    const receiver = (call.receiver ?? '').trim();
    const args = call.arguments.map(a => (a.expression ?? '').trim());
    const own = classes.find(c => line - 1 > c.from && line - 1 <= c.to);
    if (own && ((own.kind === 'stdlib' && receiver === 'self.wfile' && call.method_name === 'write')
      || (own.kind === 'tornado' && receiver === 'self' && (call.method_name === 'write' || call.method_name === 'finish')))) {
      // A dictionary is sent as JSON; so is a text made by `json.dumps`.
      if (/^(?:\{|dict\(|(?:\w+\.)?dumps\()/.test(args[0] ?? '')) continue;
      const body = functionAround(rows, line - 1);
      if (OTHER_CONTENT_RE.test(body) && !PAGE_CONTENT_RE.test(body)) continue;
      out.push({ line, type: 'xss', method: call.method_name, position: 0 });
      continue;
    }
    if (own?.kind === 'stdlib' && receiver === 'self' && call.method_name === 'send_header' && /^["']location["']$/i.test(args[0] ?? '')) {
      out.push({ line, type: 'open_redirect', method: call.method_name, position: 1 });
      continue;
    }
    if (!pages) continue;
    if (call.method_name === 'HTMLResponse' || (call.method_name === 'html' && /^(?:sanic\.)?response$|^$/.test(receiver) && /^[ \t]*from[ \t]+sanic(?:\.response)?[ \t]+import\b/m.test(code))) {
      const at = args.findIndex(a => /^(?:content|body)\s*=(?!=)/.test(a));
      out.push({ line, type: 'xss', method: call.method_name, position: at < 0 ? 0 : at });
    } else if (call.method_name === 'Response' && args.some(a => /^content_type\s*=\s*["']text\/html/.test(a))) {
      const at = args.findIndex(a => /^(?:text|body|content)\s*=(?!=)/.test(a));
      if (at >= 0) out.push({ line, type: 'xss', method: call.method_name, position: at });
    }
  }
  return out;
}

/** The text of the function that holds the 0-based `row`. */
function functionAround(rows: readonly string[], row: number): string {
  let from = row;
  let indent = indentOf(rows[row]!);
  while (from > 0) {
    from--;
    const text = rows[from]!;
    if (text.trim() === '' || indentOf(text) >= indent) continue;
    indent = indentOf(text);
    if (/^\s*(?:async\s+)?def\s/.test(text)) break;
  }
  let to = row;
  for (let i = from + 1; i < rows.length; i++) {
    if (rows[i]!.trim() === '') continue;
    if (indentOf(rows[i]!) <= indent) break;
    to = Math.max(to, i);
  }
  return rows.slice(from, to + 1).join('\n');
}
