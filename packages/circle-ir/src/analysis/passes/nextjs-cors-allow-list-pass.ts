/**
 * Pass 153: nextjs-cors-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.nextjsCorsAllowList`
 * (and is skipped by `disabledPasses: ['nextjs-cors-allow-list']`), so a
 * default scan does not change. Issue #2105.
 *
 * Next.js CORS settings that allow every origin, in the two shapes the default
 * `cors-wildcard-origin` does not read (its call form, `headers.set(…, '*')`,
 * is left to it, so nothing is reported twice):
 *
 *   // next.config.js
 *   async headers() {
 *     return [{ source: '/api/:path*', headers: [
 *       { key: 'Access-Control-Allow-Origin', value: '*' },        // reported
 *     ] }];
 *   }
 *
 *   // app/api/notes/route.ts, middleware.ts, pages/api/…, or a file importing next/server
 *   return new Response(null, { headers: { 'Access-Control-Allow-Origin': '*' } });   // reported
 *
 * Medium: browsers refuse a credentialed read from `*`, so any site can read
 * the responses, but not with the user's cookies.
 *
 * Read from the string literals of the file, with comments masked, so a quote
 * in a comment, a regular expression or another string does not flip what
 * counts as code. Quiet for named origins, a value from a variable or the
 * environment, other files and tests.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';
import { maskComments, skipLiteral } from './_source-text.js';

export interface NextjsCorsAllowListResult {
  findings: Array<{ line: number; shape: 'config' | 'response' }>;
}

const CONFIG_FILE_RE = /(?:^|\/)next\.config\.(?:js|mjs|cjs|ts|mts)$/;
const ROUTE_FILE_RE = /(?:^|\/)app\/(?:[^/]+\/)*route\.(?:m?[jt]s|[jt]sx)$|(?:^|\/)(?:src\/)?middleware\.(?:m?[jt]s)$|(?:^|\/)pages\/api\//;
const NEXT_SERVER_RE = /['"]next\/server['"]/;
const ACAO = 'access-control-allow-origin';

interface Literal { start: number; end: number; value: string }

/** Every string literal of the (comment-masked) text, once, in order. Templates with `${…}` are skipped. */
function literals(code: string): Literal[] {
  const out: Literal[] = [];
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch !== '"' && ch !== "'" && ch !== '`') continue;
    const end = skipLiteral(code, i);
    const value = code.slice(i + 1, Math.max(i + 1, end - 1));
    if (!(ch === '`' && value.includes('${'))) out.push({ start: i, end, value });
    i = end - 1;
  }
  return out;
}

/** `text` ends with `name:` (the name bare or quoted), spaces allowed around the colon. */
function endsWithKey(text: string, name: string): boolean {
  const t = text.trimEnd();
  if (!t.endsWith(':')) return false;
  const k = t.slice(0, -1).trimEnd();
  const bare = k.endsWith(name) && !/[\w$]/.test(k[k.length - name.length - 1] ?? '');
  return bare || k.endsWith(`'${name}'`) || k.endsWith(`"${name}"`);
}

/** The next character after `from` that is not a space. */
function nextChar(code: string, from: number): { ch: string; at: number } {
  let i = from;
  while (i < code.length && /\s/.test(code[i])) i++;
  return { ch: code[i] ?? '', at: i };
}

export class NextjsCorsAllowListPass implements AnalysisPass<NextjsCorsAllowListResult> {
  readonly name = 'nextjs-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): NextjsCorsAllowListResult {
    const { graph, language } = ctx;
    const findings: NextjsCorsAllowListResult['findings'] = [];
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    const file = graph.ir.meta.file.replace(/\\/g, '/');
    if (isTestPath(file)) return { findings };
    const config = CONFIG_FILE_RE.test(file);
    if (!config && !ROUTE_FILE_RE.test(file) && !NEXT_SERVER_RE.test(ctx.code)) return { findings };
    const code = maskComments(ctx.code);
    const lits = literals(code);

    // Line numbers counted as the scan goes, once.
    let lineAt = 0;
    let line = 1;
    const lineOf = (index: number): number => {
      for (; lineAt < index; lineAt++) if (code.charCodeAt(lineAt) === 10) line++;
      return line;
    };

    const report = (at: number, shape: 'config' | 'response'): void => {
      const l = lineOf(at);
      if (findings.some((f) => f.line === l)) return;
      findings.push({ line: l, shape });
      ctx.addFinding({
        id: `${this.name}-${file}-${l}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: 'medium',
        level: 'warning',
        message:
          (shape === 'config'
            ? 'A `headers()` entry in the Next.js config sets `Access-Control-Allow-Origin: *`'
            : 'A Next.js response sets `Access-Control-Allow-Origin: *`') +
          ': any site can read these responses.',
        file: graph.ir.meta.file,
        line: l,
        fix: 'Answer with the origins that may call this app, for example from an allow-list in the environment, and add `Vary: Origin`.',
        evidence: { shape, language },
      });
    };

    for (let k = 0; k < lits.length; k++) {
      const lit = lits[k];
      if (lit.value.toLowerCase() !== ACAO) continue;
      const after = nextChar(code, lit.end);
      if (after.ch === ':') {
        // `'Access-Control-Allow-Origin': '*'` as an object property.
        const v = lits[k + 1];
        if (v && nextChar(code, after.at + 1).at === v.start && v.value === '*') report(lit.start, 'response');
        continue;
      }
      if (!config) continue;
      // `{ key: 'Access-Control-Allow-Origin', value: '*' }`, either order, within the entry's braces.
      const open = code.lastIndexOf('{', lit.start);
      const close = code.indexOf('}', lit.end);
      if (open < 0 || close < 0) continue;
      if (!endsWithKey(code.slice(open + 1, lit.start), 'key')) continue;
      let star = false;
      for (let j = Math.max(0, k - 4); j <= Math.min(lits.length - 1, k + 4) && !star; j++) {
        const v = lits[j];
        star = j !== k && v.start > open && v.end <= close && v.value === '*' &&
          endsWithKey(code.slice(Math.max(open + 1, v.start - 16), v.start), 'value');
      }
      if (star) report(lit.start, 'config');
    }
    return { findings };
  }
}
