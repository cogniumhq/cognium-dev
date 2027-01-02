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
 *   function returns a handler of one. The two-parameter `net/http` signature
 *   is in the classifier already; here a function with more parameters counts
 *   that takes both the response writer and the request, as the handlers of
 *   httprouter and of a project's own wrapper do. So does a function that takes
 *   a context and the request and reads the request itself, the shape of a
 *   handler that returns its response
 *   (`func(ctx context.Context, r *http.Request) Response`, #2097). One that
 *   takes the request without either is as likely a helper.
 * - Java: a parameter the web framework fills from the request
 *   (`@RequestParam String id`), and a method or class with an annotation of the project that is made of a mapping one
 *   (`@interface ApiGet` under `@RequestMapping`).
 *
 * Files under test and library paths are left out, as in the classifier.
 *
 * Kept apart from `entry-point-detection.ts` for the reason given in
 * `jenkins-lifecycle-entries.ts`: a Tier-1 method there also seeds its
 * parameters as taint sources. This module says only that the function can be
 * reached.
 */

import type { CircleIR, MethodInfo, SourceType, TaintSource, TypeInfo } from '../types/index.js';
import { annotationName, javaAnnotationMakesEntry, pathLooksLikeLibraryOrTest } from './entry-point-detection.js';
import { closing } from './js-source-text.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';

const JSTS: ReadonlySet<string> = new Set(['javascript', 'typescript', 'tsx', 'jsx']);

/** The source types that are a part of an HTTP request. */
const REQUEST_SOURCES: ReadonlySet<SourceType> = new Set<SourceType>([
  'http_param', 'http_body', 'http_header', 'http_cookie', 'http_path', 'http_query',
]);

/** `*gin.Context`, `echo.Context`, `*fiber.Ctx`, `*fasthttp.RequestCtx`, with a `/v2` import too. */
const GO_REQUEST_CONTEXT = /^\*?(?:gin\.Context|echo\.Context|fiber\.Ctx|fasthttp\.RequestCtx)$/;

const GO_RESPONSE_WRITER = /^http\.ResponseWriter$/;
const GO_CONTEXT = /^context\.Context$/;
const GO_HTTP_REQUEST = /^\*http\.Request$/;

const GO_HANDLER = /^(?:gin\.HandlerFunc|echo\.HandlerFunc|fiber\.Handler|fasthttp\.RequestHandler)$/;

export interface RequestReader {
  file: string;
  type: TypeInfo;
  method: MethodInfo;
}

/** Parameter annotations of Spring MVC, JAX-RS and Micronaut that bind a part of the request. */
const JAVA_REQUEST_BINDINGS: ReadonlySet<string> = new Set([
  'RequestParam', 'RequestBody', 'RequestPart', 'RequestHeader', 'PathVariable', 'CookieValue', 'ModelAttribute', 'MatrixVariable',
  'QueryParam', 'PathParam', 'FormParam', 'HeaderParam', 'CookieParam', 'MatrixParam', 'BeanParam', 'QueryValue',
]);

/** An export that binds a value: `export …` other than a type, `module.exports`, `exports.x`. */
const EXPORT = /^\s*export\b(?! (?:type|interface)\b)|\bexports(?: ?=(?!=)|[.[])/;

const NAME = /^[A-Za-z_$]/;
const TOKENS = /[A-Za-z_$][\w$]*|\?\.|\.{3}|\S/g;

/** The parts of a request, as members of it and as names destructured from it. */
const PARTS: ReadonlySet<string> = new Set([
  'query', 'param', 'params', 'body', 'header', 'headers', 'cookies', 'signedCookies', 'file', 'files', 'url',
  'originalUrl', 'path', 'hostname', 'get', 'request', 'req', 'nextUrl', 'json', 'formData', 'text',
]);
/** `res`, `reply`, `apiResponse`. */
const RESPONSE_NAME = /^(?:res|reply)$|resp(?:onse)?$/i;
const RESPONSE_TYPE = /^\??\s*:\s*\w*Response\b/;

/**
 * The tokens of `code` without the arguments of a call whose answer is read:
 * `(await fetch(opts.url)).headers` reads the answer, not `opts`.
 */
function readTokens(code: string): string[] {
  const tokens: string[] = code.match(TOKENS) ?? [];
  const kept: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    kept.push(tokens[i]!);
    if (tokens[i] !== '(' || tokens[i + 1] !== 'await') continue;
    let depth = 1;
    let args = -1;
    let end = i + 1;
    for (; end < tokens.length && depth > 0; end++) {
      if (tokens[end] === '(' && depth++ === 1) args = end;
      else if (tokens[end] === ')') depth--;
    }
    if (depth > 0) continue;
    // `end` is behind the `)` of the group.
    if (args < 0 || (tokens[end] !== '.' && tokens[end] !== '?.')) continue;
    kept.push(...tokens.slice(i + 1, args + 1), ')', ')');
    i = end - 1;
  }
  return kept;
}

/**
 * The names `code` reads a request part from: `req` in `req.query.q` and in
 * `const { body } = req`, `params` in `params.id`. Names of a response are left out.
 */
function requestNames(code: string): Set<string> {
  const names = new Set<string>();
  const tokens = readTokens(code);
  const member = (t: string | undefined): boolean => t === '.' || t === '?.';
  tokens.forEach((token, i) => {
    if (!NAME.test(token) || member(tokens[i - 1]) || RESPONSE_NAME.test(token)) return;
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
  if (RESPONSE_TYPE.test(after)) return false;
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
    const list = text.slice(start, start + 2 * MAX_SPAN);
    const end = closing(list, 0);
    if (end < 0) return false;
    const rest = text.slice(start + end + 1, start + end + 1 + MAX_SPAN).trimStart();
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
 * The names `source` reads the request from. A location `<expression> in <method>`
 * holds the expression that is read, also when it stands on a later line of the
 * call. Other locations are cut short, so the line is read too.
 */
function namesOfSource(source: TaintSource, namesOfLine: (line: number) => ReadonlySet<string>): ReadonlySet<string> {
  const { line, location } = source;
  const at = location.lastIndexOf(' in ');
  if (at > 0 && /^[\w$]+$/.test(location.slice(at + 4))) return requestNames(location.slice(0, at));
  return new Set([...requestNames(location), ...namesOfLine(line)]);
}

/** A request source, and the last line up to it where a name it reads is a parameter. */
interface RequestRead {
  line: number;
  names: ReadonlySet<string>;
  parameterLine: number;
}

/** The request reads of a JS/TS file. The text is read once for all of them. */
function requestReads(sources: ReadonlyArray<TaintSource>, lines: ReadonlyArray<string>): RequestRead[] {
  const byLine = new Map<number, ReadonlySet<string>>();
  const namesOfLine = (line: number): ReadonlySet<string> => {
    let names = byLine.get(line);
    if (!names) byLine.set(line, names = requestNames(lines[line - 1] ?? ''));
    return names;
  };
  const reads = sources.map(s => ({ line: s.line, names: namesOfSource(s, namesOfLine), parameterLine: 0 }))
    .filter(r => r.names.size > 0)
    .sort((a, b) => a.line - b.line);
  if (reads.length === 0) return reads;

  const wanted = new Set(reads.flatMap(r => [...r.names]));
  const text = maskLiterals(lines.join('\n'));
  const lastLine = new Map<string, number>();
  let next = 0;
  const settle = (before: number): void => {
    for (; next < reads.length && reads[next]!.line < before; next++) {
      const read = reads[next]!;
      for (const name of read.names) read.parameterLine = Math.max(read.parameterLine, lastLine.get(name) ?? 0);
    }
  };
  let line = 1;
  for (const m of text.matchAll(/\n|[A-Za-z_$][\w$]*/g)) {
    if (m[0] === '\n') settle(++line);
    else if (wanted.has(m[0]) && lastLine.get(m[0]) !== line && isParameter(text, m.index, m[0])) lastLine.set(m[0], line);
  }
  settle(Infinity);
  return reads;
}

const goParameterTypes = (method: MethodInfo): string[] => (method.parameters ?? []).map(p => (p.type ?? '').replace(/\s+/g, ''));

/** Whether a Go function takes the response writer and the request, at any position. */
function goTakesWriterAndRequest(method: MethodInfo): boolean {
  const types = goParameterTypes(method);
  return types.some(t => GO_RESPONSE_WRITER.test(t)) && types.some(t => GO_HTTP_REQUEST.test(t));
}

/** Whether a Go function takes a context and the request, and a request source is on one of its lines. */
function goTakesContextAndReadsRequest(method: MethodInfo, sourceLines: ReadonlyArray<number>): boolean {
  const types = goParameterTypes(method);
  return types.some(t => GO_CONTEXT.test(t)) && types.some(t => GO_HTTP_REQUEST.test(t))
    && sourceLines.some(line => line >= method.start_line && line <= method.end_line);
}

function javaReadsRequest(method: MethodInfo): boolean {
  return (method.parameters ?? []).some(p => (p.annotations ?? []).some(a => JAVA_REQUEST_BINDINGS.has(annotationName(a))));
}

/** Annotations written directly above `@interface Name`, with other modifiers between them. */
const ANNOTATION_USE = /^\s*@(?!interface\b)([\w.]+)/;
const ANNOTATION_DECLARATION = /@interface\s+(\w+)/;

/**
 * The project's own annotations that make a method, or every method of a class,
 * an entry point because they carry an annotation that does. The IR has no
 * annotation declarations, so the text is read.
 */
function composedEntryAnnotations(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, ReadonlyArray<string>>,
): { method: ReadonlySet<string>; type: ReadonlySet<string> } {
  const carriedBy = new Map<string, string[]>();
  for (const { file, analysis } of fileAnalyses) {
    if ((analysis.meta.language ?? '').toLowerCase() !== 'java') continue;
    let above: string[] = [];
    for (const line of sourceLinesByFile.get(file) ?? []) {
      const use = ANNOTATION_USE.exec(line);
      if (use) above.push(annotationName(use[1]!));
      const declared = ANNOTATION_DECLARATION.exec(line);
      if (declared) carriedBy.set(declared[1]!, above);
      // A row that ends a declaration or opens a body ends the annotations above it.
      if (declared || /[;{}]\s*$/.test(line) && !/\}\s*\)\s*$/.test(line)) above = [];
    }
  }
  const method = new Set<string>();
  const type = new Set<string>();
  // Repeated for an annotation made of another one of the project.
  for (let size = -1; size < method.size + type.size;) {
    size = method.size + type.size;
    for (const [name, carried] of carriedBy) {
      for (const a of carried) {
        if (method.has(a) || javaAnnotationMakesEntry(a, 'method')) method.add(name);
        if (type.has(a) || javaAnnotationMakesEntry(a, 'type')) type.add(name);
      }
    }
  }
  return { method, type };
}

export function findRequestReaders(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, ReadonlyArray<string>>,
): RequestReader[] {
  const readers: RequestReader[] = [];
  let imported: ReadonlySet<string> | undefined;
  let composed: ReturnType<typeof composedEntryAnnotations> | undefined;
  for (const { file, analysis } of fileAnalyses) {
    if (pathLooksLikeLibraryOrTest(file)) continue;
    const language = (analysis.meta.language ?? '').toLowerCase();
    let reads: (method: MethodInfo, type: TypeInfo) => boolean;
    if (JSTS.has(language)) {
      const sources = (analysis.taint?.sources ?? []).filter(s => REQUEST_SOURCES.has(s.type));
      const lines = sourceLinesByFile.get(file);
      if (sources.length === 0 || !lines?.some(l => EXPORT.test(l))) continue;
      imported ??= importedModules(fileAnalyses);
      if (imported.has(moduleOf(file))) continue;
      const found = requestReads(sources, lines);
      reads = m => found.some(r => r.line >= m.start_line && r.line <= m.end_line
        && (r.parameterLine >= m.start_line || (m.parameters ?? []).some(p => r.names.has(p.name))));
    } else if (language === 'go') {
      const lines = (analysis.taint?.sources ?? []).filter(s => REQUEST_SOURCES.has(s.type)).map(s => s.line);
      reads = m => goTakesContextAndReadsRequest(m, lines)
        || GO_HANDLER.test((m.return_type ?? '').trim())
        || goTakesWriterAndRequest(m)
        || goParameterTypes(m).some(t => GO_REQUEST_CONTEXT.test(t));
    } else if (language === 'java') {
      const own = composed ??= composedEntryAnnotations(fileAnalyses, sourceLinesByFile);
      reads = (m, t) => javaReadsRequest(m)
        || (m.annotations ?? []).some(a => own.method.has(annotationName(a)))
        || (t.annotations ?? []).some(a => own.type.has(annotationName(a)));
    } else {
      continue;
    }
    for (const type of [...(analysis.types ?? []), ...(analysis.partial_types ?? [])]) {
      for (const method of type.methods ?? []) if (reads(method, type)) readers.push({ file, type, method });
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
