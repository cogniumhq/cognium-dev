/**
 * Functions that read an HTTP request and whose registration is not in the
 * scan (cognium-dev#1982): a scan of the `routes/` folder or of changed files,
 * or routes loaded by name. No route names them, and `require-entry-path`
 * dropped every flow inside them as unreachable.
 *
 * - JS/TS: the function contains a taint source that is a part of a request,
 *   read from a parameter of it or of a function inside it. The usual shape is
 *   a factory without parameters that returns the handler, and the IR lists
 *   only the factory, so the parameters are read from the text. The answer to
 *   a call the function makes (`(await fetch(u)).headers`) is no request.
 *   The file must export something and no scanned file may import it. With the
 *   importer in the scan, the route rules see whether the function is
 *   registered; without an export, nothing outside can register it. Tests and
 *   `export * from` files do not count as importers: they register nothing.
 *   Not seen: an import through a path alias and a dynamic `import()`.
 * - Go: a parameter has the request context type of a web framework, or the
 *   function returns a handler of one. The `net/http` signature is in the
 *   classifier already.
 *
 * Files under test and library paths are left out, as in the classifier.
 *
 * Kept apart from `entry-point-detection.ts` for the reason given in
 * `jenkins-lifecycle-entries.ts`: a Tier-1 method there also seeds its
 * parameters as taint sources. This module says only that the function can be
 * reached.
 */

import type { CircleIR, MethodInfo, SourceType, TaintSource, TypeInfo } from '../types/index.js';
import { pathLooksLikeLibraryOrTest } from './entry-point-detection.js';
import { closing } from './js-source-text.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';

const JSTS: ReadonlySet<string> = new Set(['javascript', 'typescript', 'tsx', 'jsx']);

/** The source types that are a part of an HTTP request. */
const REQUEST_SOURCES: ReadonlySet<SourceType> = new Set<SourceType>([
  'http_param', 'http_body', 'http_header', 'http_cookie', 'http_path', 'http_query',
]);

/** `*gin.Context`, `echo.Context`, `*fiber.Ctx`, `*fasthttp.RequestCtx`, with a `/v2` import too. */
const GO_REQUEST_CONTEXT = /^\*?(?:gin\.Context|echo\.Context|fiber\.Ctx|fasthttp\.RequestCtx)$/;

const GO_HANDLER = /^(?:gin\.HandlerFunc|echo\.HandlerFunc|fiber\.Handler|fasthttp\.RequestHandler)$/;

export interface RequestReader {
  file: string;
  type: TypeInfo;
  method: MethodInfo;
}

/** An export that binds a value: `export …` other than a type, `module.exports`, `exports.x`. */
const EXPORT = /^\s*export\b(?! (?:type|interface)\b)|\bexports(?: ?=(?!=)|[.[])/;

const NAME = /^[A-Za-z_$]/;
const TOKENS = /[A-Za-z_$][\w$]*|\?\.|\.{3}|\S/g;

/** The parts of a request, as members of it and as names destructured from it. */
const PARTS: ReadonlySet<string> = new Set([
  'query', 'param', 'params', 'body', 'header', 'headers', 'cookies', 'signedCookies', 'file', 'files', 'url',
  'originalUrl', 'path', 'hostname', 'get', 'request', 'req', 'nextUrl', 'json', 'formData', 'text',
]);
const RESPONSES: ReadonlySet<string> = new Set(['res', 'resp', 'response', 'reply']);

/**
 * The names a line reads a request part from: `req` in `req.query.q` and in
 * `const { body } = req`, `params` in `params.id`. Names of a response are left out.
 */
function requestNames(line: string): Set<string> {
  const names = new Set<string>();
  const tokens = line.match(TOKENS) ?? [];
  const member = (t: string | undefined): boolean => t === '.' || t === '?.';
  tokens.forEach((token, i) => {
    if (!NAME.test(token) || member(tokens[i - 1]) || RESPONSES.has(token.toLowerCase())) return;
    const next = tokens[i + 1];
    const reads = member(next) && PARTS.has(tokens[i + 2] ?? '');
    const isPart = PARTS.has(token) && (member(next) || next === '[');
    const isWhole = tokens[i - 1] === '=' && (next === undefined || next === ';');
    if (reads || isPart || isWhole) names.add(token);
  });
  return names;
}

const skipBack = (text: string, at: number): number => {
  while (at > 0 && /\s/.test(text[at - 1]!)) at--;
  return at;
};
const wordBefore = (text: string, at: number): string => {
  let from = at;
  while (from > 0 && /[\w$]/.test(text[from - 1]!)) from--;
  return text.slice(from, at);
};

const NO_FUNCTION: ReadonlySet<string> = new Set(['if', 'for', 'while', 'switch', 'catch', 'with']);
/** Longest parameter list and return type that are read. */
const MAX_SPAN = 600;

/**
 * Whether the name at `at` is a parameter of a function, a destructured one
 * included. Not of a callback given to a member call (`.then(r => …)`): it gets
 * what that call hands it. `text` has its literals and comments masked.
 */
function isParameter(text: string, at: number, name: string): boolean {
  let start = at;
  const after = text.slice(at + name.length, at + name.length + MAX_SPAN).trimStart();
  if (!after.startsWith('=>')) {
    const before = skipBack(text, at);
    const previous = text[before - 1];
    if (previous === undefined || !'({[,:.'.includes(previous)) return false;
    let depth = 0;
    let inPattern = false;
    for (start = at - 1; ; start--) {
      const c = text[start];
      if (c === undefined || c === ';' || at - start > MAX_SPAN) return false;
      if (c === ')' || c === ']' || c === '}') depth++;
      else if (c === '(' || c === '[' || c === '{') {
        if (depth > 0) depth--;
        else if (c === '(') break;
        else inPattern = true;
      }
    }
    if (previous === ':' && !inPattern) return false; // A type.
    const end = closing(text, start);
    if (end < 0) return false;
    const rest = text.slice(end + 1, end + 1 + MAX_SPAN).trimStart();
    const arrow = rest.indexOf('=>');
    const typed = rest.startsWith(':') && arrow > 0 && !/[;{]/.test(rest.slice(0, arrow));
    const body = rest.startsWith('{') && !NO_FUNCTION.has(wordBefore(text, skipBack(text, start)));
    if (arrow !== 0 && !typed && !body) return false;
  }
  let head = skipBack(text, start);
  for (const word of ['async', 'function']) {
    if (wordBefore(text, head) === word) head = skipBack(text, head - word.length);
  }
  if (text[head - 1] !== '(') return true;
  const called = skipBack(text, head - 1);
  const callee = wordBefore(text, called);
  return callee === '' || text[skipBack(text, called - callee.length) - 1] !== '.';
}

/**
 * Whether the request read of `source` starts at a parameter of `method` or of a
 * function inside it. The source of a call over several lines is on the first
 * one; its location holds the argument that reads the request.
 */
function readsParameter(method: MethodInfo, source: TaintSource, lines: ReadonlyArray<string>, masked: ReadonlyArray<string>): boolean {
  const { line, location } = source;
  const names = new Set([...requestNames(lines[line - 1] ?? ''), ...requestNames(location ?? '')]);
  if (names.size === 0) return false;
  if ((method.parameters ?? []).some(p => names.has(p.name))) return true;
  const text = masked.slice(method.start_line - 1, line).join('\n');
  for (const m of text.matchAll(/[A-Za-z_$][\w$]*/g)) {
    if (names.has(m[0]) && isParameter(text, m.index, m[0])) return true;
  }
  return false;
}

export function findRequestReaders(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, ReadonlyArray<string>>,
): RequestReader[] {
  const readers: RequestReader[] = [];
  let imported: ReadonlySet<string> | undefined;
  for (const { file, analysis } of fileAnalyses) {
    if (pathLooksLikeLibraryOrTest(file)) continue;
    const language = (analysis.meta.language ?? '').toLowerCase();
    let reads: (method: MethodInfo) => boolean;
    if (JSTS.has(language)) {
      const sources = (analysis.taint?.sources ?? []).filter(s => REQUEST_SOURCES.has(s.type));
      const lines = sourceLinesByFile.get(file);
      if (sources.length === 0 || !lines?.some(l => EXPORT.test(l))) continue;
      const masked = maskLiterals(lines.join('\n')).split('\n');
      imported ??= importedModules(fileAnalyses);
      if (imported.has(moduleOf(file))) continue;
      reads = m => sources.some(s => s.line >= m.start_line && s.line <= m.end_line && readsParameter(m, s, lines, masked));
    } else if (language === 'go') {
      reads = m => GO_HANDLER.test((m.return_type ?? '').trim())
        || (m.parameters ?? []).some(p => GO_REQUEST_CONTEXT.test((p.type ?? '').replace(/\s+/g, '')));
    } else {
      continue;
    }
    for (const type of analysis.types ?? []) {
      for (const method of type.methods ?? []) if (reads(method)) readers.push({ file, type, method });
    }
  }
  return readers;
}

/** A JS/TS file without its extension and without `/index`, the way an import names it. */
const moduleOf = (path: string): string =>
  path.replace(/\\/g, '/').replace(/\.[cm]?[jt]sx?$/, '').replace(/\/index$/, '');

/** The modules a scanned JS/TS file imports by relative path. */
function importedModules(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
): Set<string> {
  const modules = new Set<string>();
  for (const { file, analysis } of fileAnalyses) {
    if (!JSTS.has((analysis.meta.language ?? '').toLowerCase()) || pathLooksLikeLibraryOrTest(file)) continue;
    for (const imp of analysis.imports ?? []) {
      if (!imp.from_package?.startsWith('.') || imp.is_type_only || (imp.is_wildcard && imp.alias === null)) continue;
      const segments = file.replace(/\\/g, '/').split('/').slice(0, -1);
      for (const segment of imp.from_package.split('/')) {
        if (segment === '..') segments.pop();
        else if (segment && segment !== '.') segments.push(segment);
      }
      modules.add(moduleOf(segments.join('/')));
    }
  }
  return modules;
}
