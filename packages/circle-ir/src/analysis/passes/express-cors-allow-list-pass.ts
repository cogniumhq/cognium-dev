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
import { maskComments, skipLiteral } from './_source-text.js';

export interface ExpressCorsAllowListResult {
  findings: Array<{ line: number; shape: string }>;
}

function loadsCorsPackage(code: string): boolean {
  return /require\(\s*['"]cors['"]\s*\)/.test(code) || /from\s+['"]cors['"]/.test(code) || /import\s+['"]cors['"]/.test(code);
}

function callArgsWithEnd(code: string, open: number): { args: string; close: number } | null {
  let depth = 0;
  for (let i = open; i < code.length && i < open + 4000; i++) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipLiteral(code, i) - 1;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return { args: code.slice(open + 1, i), close: i };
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

function collectStringSpans(code: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const end = skipLiteral(code, i);
      spans.push([i, end]);
      i = end - 1;
    }
  }
  return spans;
}

function isDeclaration(code: string, nameStart: number, closeParen: number): boolean {
  const before = code.slice(Math.max(0, nameStart - 32), nameStart).trimEnd();
  if (/(?:^|[^\w$])function(?:\s*\*)?$/.test(before)) return true;
  const after = code.slice(closeParen + 1, closeParen + 80).trimStart();
  if (after.startsWith('{')) return true;
  if (after.startsWith(':')) {
    const brace = after.indexOf('{');
    if (brace > 0 && !/[=;(\n]/.test(after.slice(1, brace))) return true;
  }
  return false;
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
    const spans = collectStringSpans(code);
    let spanIdx = 0;
    let curLine = 1;
    let curPos = 0;
    const lineAt = (index: number): number => {
      for (let i = curPos; i < index; i++) {
        if (code.charCodeAt(i) === 10) curLine++;
      }
      curPos = index;
      return curLine;
    };
    const re = /(^|[^\w$.])cors\s*\(/g;
    let m: RegExpExecArray | null;
    const seen = new Set<number>();
    while ((m = re.exec(code)) !== null) {
      const nameStart = m.index + (m[1] ? m[1].length : 0);
      while (spanIdx < spans.length && spans[spanIdx][1] <= nameStart) spanIdx++;
      if (spanIdx < spans.length && spans[spanIdx][0] <= nameStart && nameStart < spans[spanIdx][1]) continue;
      const open = m.index + m[0].length - 1;
      const parsed = callArgsWithEnd(code, open);
      if (!parsed) continue;
      if (isDeclaration(code, nameStart, parsed.close)) continue;
      const shape = classify(parsed.args);
      if (!shape) continue;
      const line = lineAt(open);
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

