/**
 * Pass: express-cors-allow-list (CWE-942, category: security)
 *
 * Opt-in pass (OFF by default; enable via AnalyzerOptions.expressCorsAllowList).
 *
 * JavaScript / TypeScript. Reports a call to the cors package that does not
 * restrict origins to an allow-list:
 *   - cors() or cors({}) : the default sends Access-Control-Allow-Origin: *
 *   - cors({ origin: true }) : reflects the request origin
 *   - cors({ origin: '*' }) : allows any origin
 *
 * Quiet when origin is a string other than '*', an array of origins, false,
 * or a function. Quiet when the file does not load the cors package.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { maskComments } from './_source-text.js';

export interface ExpressCorsAllowListResult {
  findings: Array<{ line: number; shape: string }>;
}

function loadsCorsPackage(code: string): boolean {
  return /require\(\s*['"]cors['"]\s*\)/.test(code) || /from\s+['"]cors['"]/.test(code) || /import\s+['"]cors['"]/.test(code);
}

function lineOf(code: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++;
  return n;
}

function callArgs(code: string, open: number): string | null {
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < code.length && i < open + 4000; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') { quote = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return code.slice(open + 1, i);
    }
  }
  return null;
}

function classify(args: string): string | null {
  const a = args.trim();
  if (a === '') return 'cors()';
  if (!a.startsWith('{')) return null;
  if (/^\{\s*\}$/.test(a)) return 'cors({})';
  // An origin that cannot be read is not a missing origin.
  if (a.includes('...')) return null;
  if (/[{,]\s*origin\s*(,|})/.test(a)) return null;
  if (/['"]origin['"]\s*:/.test(a) || /\[\s*['"]origin['"]\s*\]/.test(a)) return null;
  const m = a.match(/\borigin\s*:\s*([^,}\n]+)/);
  if (!m) {
    if (/\borigin\b/.test(a)) return null;
    return 'cors() without origin';
  }
  const v = m[1].trim();
  if (v === 'true') return 'origin: true';
  if (v === "'*'" || v === '"*"' || v === '`*`') return "origin: '*'";
  return null;
}

function insideString(code: string, index: number): boolean {
  let quote: string | null = null;
  for (let i = 0; i < index; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch;
  }
  return quote !== null;
}

export class ExpressCorsAllowListPass implements AnalysisPass<ExpressCorsAllowListResult> {
  readonly name = 'express-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): ExpressCorsAllowListResult {
    const { language } = ctx;
    const code = maskComments(ctx.code);
    const findings: ExpressCorsAllowListResult['findings'] = [];
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    if (!loadsCorsPackage(code)) return { findings };
    const file = ctx.graph.ir.meta.file;
    const re = /(^|[^\w$.])cors\s*\(/g;
    let m: RegExpExecArray | null;
    const seen = new Set<number>();
    while ((m = re.exec(code)) !== null) {
      if (insideString(code, m.index + (m[1] ? m[1].length : 0))) continue;
      const open = m.index + m[0].length - 1;
      const args = callArgs(code, open);
      if (args === null) continue;
      const shape = classify(args);
      if (!shape) continue;
      const line = lineOf(code, open);
      if (seen.has(line)) continue;
      seen.add(line);
      findings.push({ line, shape });
      ctx.addFinding({
        id: this.name + '-' + file + '-' + line,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: 'medium',
        level: 'warning',
        message: 'cors() is set up without an origin allow-list (' + shape + '). Any site may be able to read responses.',
        file,
        line,
        fix: 'Pass an explicit origin allow-list, for example cors({ origin: ["https://app.example"] }).',
        evidence: { shape, language },
      });
    }
    return { findings };
  }
}
