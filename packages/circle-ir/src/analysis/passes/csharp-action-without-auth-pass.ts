
/**
 * Pass: csharp-action-without-auth (CWE-306, category: security)
 *
 * Opt-in pass (OFF by default; enable via AnalyzerOptions.csharpActionWithoutAuth).
 *
 * C# ASP.NET MVC / Web API. In one class, a public action has [Authorize]
 * (on the method), and another public action in the same class has neither
 * [Authorize] nor [AllowAnonymous]. The unguarded action is reported when it
 * is state-changing: [HttpPost], [HttpPut], [HttpPatch], [HttpDelete], or a
 * name that starts with Delete, Remove, Update, Create, Save, Edit, Admin,
 * Grant or Revoke.
 *
 * Quiet when the class itself has [Authorize], when the class has
 * [AllowAnonymous], when the unguarded action is [AllowAnonymous], when the
 * action name is public by convention (Login, Logout, Register, SignUp,
 * Health, Status), and when the file uses a global authorization filter
 * (AuthorizeFilter, FallbackPolicy, RequireAuthenticatedUser).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { maskComments } from './_source-text.js';

export interface CsharpActionWithoutAuthResult {
  findings: Array<{ line: number; method: string }>;
}

const PUBLIC_NAME_RE = /^(?:Login|Logout|LogOff|Register|SignUp|Signup|Health|Status|Ping)$/i;
const STATE_ATTR_RE = /\[\s*(?:HttpPost|HttpPut|HttpPatch|HttpDelete)\b/;
const STATE_NAME_RE = /^(?:Delete|Remove|Update|Create|Save|Edit|Admin|Grant|Revoke)/i;
const GLOBAL_AUTH_RE = /\b(?:AuthorizeFilter|FallbackPolicy|RequireAuthenticatedUser)\b/;

interface Action {
  name: string;
  line: number;
  attrs: string;
  isPublic: boolean;
}

function lineOf(code: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++;
  return n;
}

function classBodies(code: string): Array<{ start: number; open: number; end: number; header: string }> {
  const out: Array<{ start: number; open: number; end: number; header: string }> = [];
  const re = /\bclass\s+\w+[^{;]*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = code.length;
    for (let i = open; i < code.length; i++) {
      if (code[i] === '{') depth++;
      else if (code[i] === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    // Attributes may sit above the class, before modifiers such as public.
    let attrStart = m.index;
    const before = code.slice(0, m.index);
    const attrMatch = before.match(/(?:\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)+(?:(?:public|internal|private|protected|static|sealed|abstract|partial)\s+)*$/);
    if (attrMatch) attrStart = m.index - attrMatch[0].length;
    out.push({ start: attrStart, open, end, header: code.slice(attrStart, open) });
  }
  return out;
}

function actionsIn(code: string, open: number, end: number): Action[] {
  const body = code.slice(open + 1, end);
  const actions: Action[] = [];
  const re = /(^|\n)([ \t]*(?:\[(?:[^\[\]]|\[[^\]]*\])*\][ \t]*(?:\r?\n[ \t]*)?)*)([ \t]*(?:public|private|protected|internal)[^\n;{}]*\([^;{}]*\)\s*(?:\{|=>))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    const sig = m[3];
    if (!/\bpublic\b/.test(sig)) continue;
    if (/\b(?:class|interface|struct)\b/.test(sig)) continue;
    const nameM = sig.match(/\b(\w+)\s*\(/);
    if (nameM && new RegExp('\\bclass\\s+' + nameM[1] + '\\b').test(code)) continue;
    if (!nameM) continue;
    const abs = open + 1 + m.index + m[1].length;
    actions.push({
      name: nameM[1],
      line: lineOf(code, abs + sig.search(/\S/)),
      attrs: m[2],
      isPublic: true,
    });
  }
  return actions;
}

export class CsharpActionWithoutAuthPass implements AnalysisPass<CsharpActionWithoutAuthResult> {
  readonly name = 'csharp-action-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): CsharpActionWithoutAuthResult {
    const findings: CsharpActionWithoutAuthResult['findings'] = [];
    if (ctx.language !== 'csharp') return { findings };
    const code = maskComments(ctx.code);
    if (!/(?:\[|,)\s*Authorize\b/.test(code)) return { findings };
    if (GLOBAL_AUTH_RE.test(code)) return { findings };
    const file = ctx.graph.ir.meta.file;
    for (const cls of classBodies(code)) {
      if (/(?:\[|,)\s*Authorize\b/.test(cls.header) || /(?:\[|,)\s*AllowAnonymous\b/.test(cls.header)) continue;
      const nested = classBodies(code).filter((c) => c.open > cls.open && c.end < cls.end);
      const actions = actionsIn(code, cls.open, cls.end).filter((a) => !nested.some((n) => a.line >= lineOf(code, n.start) && a.line <= lineOf(code, n.end)));
      const guarded = actions.some((a) => /(?:\[|,)\s*Authorize\b/.test(a.attrs));
      if (!guarded) continue;
      for (const a of actions) {
        if (/(?:\[|,)\s*Authorize\b/.test(a.attrs) || /(?:\[|,)\s*AllowAnonymous\b/.test(a.attrs)) continue;
        if (PUBLIC_NAME_RE.test(a.name)) continue;
        const state = STATE_ATTR_RE.test(a.attrs) || STATE_NAME_RE.test(a.name);
        if (!state) continue;
        findings.push({ line: a.line, method: a.name });
        ctx.addFinding({
          id: this.name + '-' + file + '-' + a.line,
          pass: this.name,
          category: this.category,
          rule_id: this.name,
          cwe: 'CWE-306',
          severity: 'medium',
          level: 'warning',
          message: 'Action ' + a.name + ' has no [Authorize], while another action in the same class does.',
          file,
          line: a.line,
          fix: 'Add [Authorize] to this action, or [AllowAnonymous] if it is meant to be public.',
          evidence: { method: a.name, language: ctx.language },
        });
      }
    }
    return { findings };
  }
}
