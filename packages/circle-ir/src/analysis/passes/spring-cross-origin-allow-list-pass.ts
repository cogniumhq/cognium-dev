/**
 * Pass 150: spring-cross-origin-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.springCrossOriginAllowList`
 * (and is skipped by `disabledPasses: ['spring-cross-origin-allow-list']`), so a
 * default scan does not change. Issue #2090.
 *
 * Pattern pass for Java Spring, read from the syntax tree's types (class and
 * method annotations) and call list, not from text:
 *
 *   @CrossOrigin                                   // reported: Spring then allows every origin
 *   @CrossOrigin(origins = "*")                    // reported
 *   @CrossOrigin(originPatterns = "*", allowCredentials = "true")   // reported, high
 *   registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true);  // reported, high
 *   config.setAllowedOrigins(List.of("*"));        // reported (CorsConfiguration)
 *   @CrossOrigin(origins = "https://app.example.com")               // quiet
 *
 * Reported: a `@CrossOrigin` with no `origins` / `value` / `originPatterns`
 * (its default is every origin), or one of them holding `"*"`; a global
 * mapping (`addMapping(...).allowedOrigins("*")` / `.allowedOriginPatterns("*")`)
 * or a `CorsConfiguration` setter (`setAllowedOrigins`, `addAllowedOrigin`,
 * `setAllowedOriginPatterns`, `addAllowedOriginPattern`) given `"*"`. High when
 * an origin pattern `"*"` comes with credentials (`allowCredentials = "true"`,
 * `.allowCredentials(true)` in the same chain, `setAllowCredentials(true)` on
 * the same `CorsConfiguration` variable): the browser then sends
 * cookies from any site. (`origins = "*"` with credentials is refused by
 * Spring itself, so it stays medium.)
 *
 * Quiet (abstain rather than guess): explicit origins, a value it cannot read
 * (a constant, a `${...}` property placeholder), test files. Known limits:
 * Kotlin and properties files are not read; a project annotation that carries
 * `@CrossOrigin` as a meta-annotation is not followed.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface SpringCrossOriginAllowListResult {
  findings: Array<{ line: number; reason: string }>;
}

/** A string literal `"*"`, alone or as an element of `{…}` / `List.of(…)` / `Arrays.asList(…)`. */
const STAR_RE = /(?:^|[{(,])\s*"\*"\s*(?=$|[,})])/;
const SETTERS: ReadonlySet<string> = new Set(['setAllowedOrigins', 'addAllowedOrigin', 'setAllowedOriginPatterns', 'addAllowedOriginPattern']);
const REGISTRY_METHODS: ReadonlySet<string> = new Set(['allowedOrigins', 'allowedOriginPatterns']);

/** `name = value` pairs of an annotation's arguments, split at top-level commas; a bare value is `value`. */
function annotationArgs(annotation: string): Map<string, string> | null {
  const open = annotation.indexOf('(');
  const args = new Map<string, string>();
  if (open < 0) return args;
  const inner = annotation.slice(open + 1, annotation.lastIndexOf(')'));
  const parts: string[] = [];
  let depth = 0, cur = '', inStr = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inStr) { cur += ch; if (ch === '\\') { cur += inner[++i] ?? ''; } else if (ch === '"') inStr = false; continue; }
    if (ch === '"') { inStr = true; cur += ch; continue; }
    if (ch === '{' || ch === '(') depth++;
    else if (ch === '}' || ch === ')') depth--;
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim() !== '') parts.push(cur);
  for (const p of parts) {
    const m = /^\s*([A-Za-z_]\w*)\s*=([\s\S]*)$/.exec(p);
    if (m) args.set(m[1], m[2].trim());
    else if (parts.length === 1) args.set('value', p.trim());
    else return null;
  }
  return args;
}

function holdsStar(value: string | undefined): boolean {
  return value !== undefined && STAR_RE.test(value.trim());
}

export class SpringCrossOriginAllowListPass implements AnalysisPass<SpringCrossOriginAllowListResult> {
  readonly name = 'spring-cross-origin-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): SpringCrossOriginAllowListResult {
    const { graph, language, code } = ctx;
    const findings: SpringCrossOriginAllowListResult['findings'] = [];
    if (language !== 'java') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    const lines = code.split('\n');

    const report = (line: number, reason: string, credentials: boolean): void => {
      if (findings.some((f) => f.line === line)) return;
      findings.push({ line, reason });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: credentials ? 'error' : 'warning',
        message:
          `Spring CORS allows every origin (${reason})` +
          (credentials ? ', with credentials: any site can make credentialed requests and read the answers.' : ': any site can read the responses.'),
        file,
        line,
        fix: 'Name the origins that may call this app: `@CrossOrigin(origins = "https://app.example.com")`, or `allowedOrigins("https://app.example.com")`.',
        evidence: { reason, allowCredentials: credentials, language },
      });
    };

    /** The line of the `@CrossOrigin` at or after `from` (1-based), within a few lines. */
    const annotationLine = (from: number): number => {
      for (let i = Math.max(0, from - 1); i < Math.min(lines.length, from + 20); i++) if (/@CrossOrigin\b/.test(lines[i])) return i + 1;
      return from;
    };

    const readAnnotation = (annotations: string[], startLine: number): void => {
      const a = annotations.find((x) => /^CrossOrigin\b/.test(x));
      if (a === undefined) return;
      const args = annotationArgs(a);
      if (args === null) return;
      const origins = args.get('origins') ?? args.get('value');
      const patterns = args.get('originPatterns');
      const credentials = /^"true"$/i.test(args.get('allowCredentials') ?? '');
      let reason: string | null = null;
      let high = false;
      if (origins === undefined && patterns === undefined) reason = '`@CrossOrigin` with no origins: its default is every origin';
      else if (holdsStar(patterns)) { reason = '`@CrossOrigin` originPatterns "*"'; high = credentials; }
      else if (holdsStar(origins)) reason = '`@CrossOrigin` origins "*"';
      if (reason !== null) report(annotationLine(startLine), reason, high);
    };

    for (const t of graph.ir.types) {
      readAnnotation(t.annotations, t.start_line);
      for (const m of t.methods) readAnnotation(m.annotations, m.start_line);
    }

    for (const call of graph.ir.calls) {
      const args = call.arguments.map((a) => a.expression).join(', ');
      if (!holdsStar(args)) continue;
      const line = call.location.line;
      if (REGISTRY_METHODS.has(call.method_name) && (call.receiver ?? '').includes('addMapping(')) {
        const pattern = call.method_name === 'allowedOriginPatterns';
        const chain = `${call.receiver}.${call.method_name}(`;
        const credentials = pattern && graph.ir.calls.some(
          (c) => c.method_name === 'allowCredentials' && (c.receiver ?? '').startsWith(chain) && c.arguments.some((x) => x.expression.trim() === 'true'),
        );
        report(line, `${call.method_name}("*") on a CORS mapping`, credentials);
      } else if (SETTERS.has(call.method_name) && /\borg\.springframework\.web\.cors\b/.test(code)) {
        // A pattern "*" with `setAllowCredentials(true)` on the same object: every origin, with cookies.
        const pattern = call.method_name.includes('Pattern');
        const credentials = pattern && graph.ir.calls.some(
          (c) => c.method_name === 'setAllowCredentials' && c.receiver === call.receiver && c.arguments.some((x) => x.expression.trim() === 'true'),
        );
        report(line, `CorsConfiguration.${call.method_name} with "*"`, credentials);
      }
    }
    return { findings };
  }
}
