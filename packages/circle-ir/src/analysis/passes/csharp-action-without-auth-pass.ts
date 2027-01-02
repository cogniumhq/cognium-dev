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
 * Grant or Revoke (unless marked [HttpGet], [HttpHead], or [NonAction]).
 *
 * Quiet when the class itself has [Authorize], when the class has
 * [AllowAnonymous], when the unguarded action is [AllowAnonymous], when the
 * action name is public by convention (Login, SignIn, Logout, Register,
 * SignUp, ForgotPassword, ResetPassword, Health, Status, Ping, with optional
 * Async suffix), when the action is a generated stub (NotImplementedException
 * or OpenAPITools example ObjectResult), and when the file uses a global
 * authorization filter (AuthorizeFilter, FallbackPolicy,
 * RequireAuthenticatedUser).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { maskComments } from './_source-text.js';

export interface CsharpActionWithoutAuthResult {
  findings: Array<{ line: number; method: string }>;
}

const AUTHORIZE_ATTR_RE = /[\[,]\s*(?:[\w.]+\.)?Authorize\w*/;
const ALLOW_ANON_ATTR_RE = /[\[,]\s*(?:[\w.]+\.)?AllowAnonymous\w*/;
const PUBLIC_NAME_RE = /^(?:Login|Logout|LogOff|Register|SignUp|Signup|SignIn|Signin|ForgotPassword|ResetPassword|Health|Status|Ping)(?:Async)?$/i;
const STATE_ATTR_RE = /\[\s*(?:[\w.]+\.)?(?:HttpPost|HttpPut|HttpPatch|HttpDelete)\b/;
const READ_OR_NON_ACTION_ATTR_RE = /\[\s*(?:[\w.]+\.)?(?:HttpGet|HttpHead|NonAction)\b/;
const STATE_NAME_RE = /^(?:Delete|Remove|Update|Create|Save|Edit|Admin|Grant|Revoke)/i;
const GLOBAL_AUTH_RE = /\b(?:AuthorizeFilter|FallbackPolicy|RequireAuthenticatedUser)\b/;
const STUB_BODY_RE = /\bNotImplementedException\b|\bnew\s+ObjectResult\s*\(\s*example\s*\)/;

interface Action {
  name: string;
  pos: number;
  attrs: string;
  body: string;
}

interface ClassInfo {
  start: number;
  open: number;
  end: number;
  header: string;
  name: string;
}

const CLASS_MODIFIERS = new Set([
  'public', 'internal', 'private', 'protected', 'static', 'sealed', 'abstract', 'partial',
]);

/** Walk backward from `pos` over whitespace, optional modifiers, and `[...]` attribute blocks. */
function precedingAttributesStart(code: string, pos: number, skipClassModifiers: boolean): { attrStart: number; attrEnd: number } {
  let i = pos;
  const skipWs = () => {
    while (i > 0 && (code[i - 1] === ' ' || code[i - 1] === '\t' || code[i - 1] === '\n' || code[i - 1] === '\r')) i--;
  };
  skipWs();
  if (skipClassModifiers) {
    while (i > 0) {
      const wEnd = i;
      while (i > 0 && /[A-Za-z_]/.test(code[i - 1])) i--;
      const word = code.slice(i, wEnd);
      if (CLASS_MODIFIERS.has(word)) {
        skipWs();
        continue;
      }
      i = wEnd;
      break;
    }
  }
  const attrEnd = i;
  let attrStart = i;
  while (i > 0 && code[i - 1] === ']') {
    let depth = 0;
    let j = i - 1;
    while (j >= 0) {
      if (code[j] === ']') depth++;
      else if (code[j] === '[') {
        depth--;
        if (depth === 0) break;
      }
      j--;
    }
    if (j < 0 || depth !== 0) break;
    attrStart = j;
    i = j;
    skipWs();
  }
  return { attrStart, attrEnd };
}

function findMatchingBrace(code: string, open: number, limit: number): number {
  let depth = 0;
  for (let i = open; i < limit; i++) {
    const ch = code[i];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return limit;
}

function buildLineCounter(code: string): (index: number) => number {
  const nl: number[] = [];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) nl.push(i);
  }
  return (index: number): number => {
    let lo = 0;
    let hi = nl.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (nl[mid] < index) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };
}

function classBodies(code: string): ClassInfo[] {
  const out: ClassInfo[] = [];
  const re = /\bclass\s+(\w+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    // Find opening '{' before any ';'
    let open = -1;
    for (let i = m.index + m[0].length; i < code.length; i++) {
      const ch = code[i];
      if (ch === ';') break;
      if (ch === '{') { open = i; break; }
    }
    if (open < 0) continue;
    const end = findMatchingBrace(code, open, code.length);
    const { attrStart } = precedingAttributesStart(code, m.index, true);
    out.push({ start: attrStart, open, end, header: code.slice(attrStart, open), name: m[1] });
  }
  return out;
}

function actionsIn(code: string, open: number, end: number, classNames: Set<string>): Action[] {
  const body = code.slice(open + 1, end);
  const actions: Action[] = [];
  const re = /\bpublic\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    // Allow whitespace and same-line [Attribute] blocks before 'public', not arbitrary code.
    const { attrStart, attrEnd } = precedingAttributesStart(body, m.index, false);
    const lineStart = body.lastIndexOf('\n', Math.min(m.index, attrStart)) + 1;
    const leadBeforeAttrs = body.slice(lineStart, attrStart).trim();
    if (leadBeforeAttrs !== '') continue;
    const between = body.slice(attrEnd, m.index).trim();
    if (between !== '') continue;
    // Scan forward to '(' then matching ')' then '{' or '=>'
    let paren = -1;
    for (let i = m.index + 6; i < body.length; i++) {
      const ch = body[i];
      if (ch === ';' || ch === '{' || ch === '}' || ch === '\n') break;
      if (ch === '(') { paren = i; break; }
    }
    if (paren < 0) continue;
    const beforeParen = body.slice(m.index, paren);
    if (/\b(?:class|interface|struct|record|enum|delegate)\b/.test(beforeParen)) continue;
    const nameM = beforeParen.match(/\b(\w+)\s*$/);
    if (!nameM) continue;
    if (classNames.has(nameM[1])) continue;
    // Find matching ')'
    let pDepth = 0;
    let closeParen = -1;
    for (let i = paren; i < body.length; i++) {
      const ch = body[i];
      if (ch === ';' || ch === '{' || ch === '}') break;
      if (ch === '(') pDepth++;
      else if (ch === ')') {
        pDepth--;
        if (pDepth === 0) { closeParen = i; break; }
      }
    }
    if (closeParen < 0) continue;
    let j = closeParen + 1;
    while (j < body.length && (body[j] === ' ' || body[j] === '\t' || body[j] === '\r' || body[j] === '\n')) j++;
    let methodBody: string;
    if (body[j] === '{') {
      const mEnd = findMatchingBrace(body, j, body.length);
      methodBody = body.slice(j, mEnd + 1);
    } else if (body[j] === '=' && body[j + 1] === '>') {
      const semi = body.indexOf(';', j + 2);
      methodBody = body.slice(j, semi < 0 ? body.length : semi + 1);
    } else {
      continue;
    }
    const attrs = body.slice(attrStart, attrEnd);
    const reportPos = attrs.length > 0 ? attrStart : m.index;
    actions.push({
      name: nameM[1],
      pos: open + 1 + reportPos,
      attrs,
      body: methodBody,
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
    if (!AUTHORIZE_ATTR_RE.test(code)) return { findings };
    if (GLOBAL_AUTH_RE.test(code)) return { findings };
    const file = ctx.graph.ir.meta.file;
    const classes = classBodies(code);
    const classNames = new Set(classes.map((c) => c.name));
    const lineOf = buildLineCounter(code);
    for (const cls of classes) {
      if (AUTHORIZE_ATTR_RE.test(cls.header) || ALLOW_ANON_ATTR_RE.test(cls.header)) continue;
      const rawActions = actionsIn(code, cls.open, cls.end, classNames);
      if (!rawActions.some((a) => AUTHORIZE_ATTR_RE.test(a.attrs))) continue;
      const nested = classes.filter((c) => c.open > cls.open && c.end < cls.end);
      const actions = nested.length === 0
        ? rawActions
        : rawActions.filter((a) => !nested.some((n) => a.pos >= n.start && a.pos <= n.end));
      if (!actions.some((a) => AUTHORIZE_ATTR_RE.test(a.attrs))) continue;
      for (const a of actions) {
        if (AUTHORIZE_ATTR_RE.test(a.attrs) || ALLOW_ANON_ATTR_RE.test(a.attrs)) continue;
        if (READ_OR_NON_ACTION_ATTR_RE.test(a.attrs)) continue;
        if (PUBLIC_NAME_RE.test(a.name)) continue;
        if (STUB_BODY_RE.test(a.body)) continue;
        const state = STATE_ATTR_RE.test(a.attrs) || STATE_NAME_RE.test(a.name);
        if (!state) continue;
        const line = lineOf(a.pos);
        findings.push({ line, method: a.name });
        ctx.addFinding({
          id: this.name + '-' + file + '-' + line,
          pass: this.name,
          category: this.category,
          rule_id: this.name,
          cwe: 'CWE-306',
          severity: 'medium',
          level: 'warning',
          message: 'Action ' + a.name + ' has no [Authorize], while another action in the same class does.',
          file,
          line,
          fix: 'Add [Authorize] to this action, or [AllowAnonymous] if it is meant to be public.',
          evidence: { method: a.name, language: ctx.language },
        });
      }
    }
    return { findings };
  }
}

