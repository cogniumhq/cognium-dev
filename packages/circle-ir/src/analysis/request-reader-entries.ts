/**
 * Functions that read an HTTP request and whose registration is not in the
 * scan (cognium-dev#1982): a scan of the `routes/` folder or of changed files,
 * or routes loaded by name. No route names them, and `require-entry-path`
 * dropped every flow inside them as unreachable.
 *
 * - JS/TS: the function contains a taint source that is a part of a request.
 *   The parameters cannot tell: the usual shape is a factory without
 *   parameters that returns the handler, and the IR lists only the factory.
 *   Its file must export something and no scanned file may import it. With the
 *   importer in the scan, the route rules see whether the function is
 *   registered; without an export, nothing outside can register it. Tests and
 *   `export * from` files do not count as importers: they register nothing.
 * - Go: a parameter has the request context type of a web framework. The
 *   `net/http` signature is in the classifier already.
 *
 * Files under test and library paths are left out, as in the classifier.
 *
 * Kept apart from `entry-point-detection.ts` for the reason given in
 * `jenkins-lifecycle-entries.ts`: a Tier-1 method there also seeds its
 * parameters as taint sources. This module says only that the function can be
 * reached.
 */

import type { CircleIR, MethodInfo, SourceType, TypeInfo } from '../types/index.js';
import { pathLooksLikeLibraryOrTest } from './entry-point-detection.js';

const JSTS: ReadonlySet<string> = new Set(['javascript', 'typescript', 'tsx', 'jsx']);

/** The source types that are a part of an HTTP request. */
const REQUEST_SOURCES: ReadonlySet<SourceType> = new Set<SourceType>([
  'http_param', 'http_body', 'http_header', 'http_cookie', 'http_path', 'http_query',
]);

/** `*gin.Context`, `echo.Context`, `*fiber.Ctx`, `*fasthttp.RequestCtx`, with a `/v2` import too. */
const GO_REQUEST_CONTEXT = /^\*?(?:gin\.Context|echo\.Context|fiber\.Ctx|fasthttp\.RequestCtx)$/;

export interface RequestReader {
  file: string;
  type: TypeInfo;
  method: MethodInfo;
}

const EXPORT = /\bexports?\b/;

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
      const lines = (analysis.taint?.sources ?? []).filter(s => REQUEST_SOURCES.has(s.type)).map(s => s.line);
      if (lines.length === 0 || !sourceLinesByFile.get(file)?.some(l => EXPORT.test(l))) continue;
      imported ??= importedModules(fileAnalyses);
      if (imported.has(moduleOf(file))) continue;
      reads = m => lines.some(line => line >= m.start_line && line <= m.end_line);
    } else if (language === 'go') {
      reads = m => (m.parameters ?? []).some(p => GO_REQUEST_CONTEXT.test((p.type ?? '').replace(/\s+/g, '')));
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
