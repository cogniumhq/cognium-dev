/**
 * Pass: jwt-missing-expiry (CWE-613, category: security)
 *
 * A signed token (JWT) that is issued without an expiry. Whoever gets hold of
 * it can use it for good; there is no moment at which it stops working.
 *
 * Detection per language:
 *   JavaScript / TypeScript (jsonwebtoken):
 *     - `jwt.sign({ id }, secret)`: no `expiresIn` option and no `exp` claim
 *   Java (jjwt):
 *     - `Jwts.builder()….compact()` without `setExpiration` / `expiration`
 *
 * The rule needs to see that the expiry is missing. It stays silent when the
 * options or the claims come from somewhere it cannot read (a parameter, a
 * call, a spread, an imported object, a variable that is changed later), when the file checks the token's age
 * itself (`maxAge`), and in test code.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo, ImportInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface JwtMissingExpiryResult {
  findings: Array<{ line: number; language: string; api: string }>;
}

type Verdict = 'missing' | 'present' | 'unknown';

const JWT_PACKAGE = 'jsonwebtoken';

function isJsonWebTokenSign(call: CallInfo, imports: readonly ImportInfo[]): boolean {
  if (call.method_name !== 'sign') return false;
  const fromJwt = imports.filter((i) => i.from_package === JWT_PACKAGE);
  const receiver = (call.receiver ?? '').trim();
  if (!receiver) {
    return fromJwt.some((i) => i.imported_name === 'sign' && (i.alias ?? 'sign') === 'sign');
  }
  // `jwt.sign`, and `jwt.default.sign` / `jsonwebtoken_1.default.sign` in compiled code.
  const root = receiver.replace(/\.default$/, '');
  if (!/^[\w$]+$/.test(root)) return false;
  return fromJwt.some((i) => (i.alias ?? i.imported_name) === root);
}

/** Every place in `code` where the variable `name` stands (not `x.name`). */
function placesOf(name: string, code: string): number[] {
  const out: number[] = [];
  for (let i = code.indexOf(name); i >= 0; i = code.indexOf(name, i + name.length)) {
    if (!/[\w$.]/.test(code[i - 1] ?? ' ') && !/[\w$]/.test(code[i + name.length] ?? ' ')) out.push(i);
    // A spread (`...name`) is a use as well.
    else if (code.slice(i - 3, i) === '...') out.push(i);
  }
  return out;
}

/**
 * The object literal `expr` stands for: itself, or the one a variable of this
 * file was declared with. The variable counts only when nothing else can have
 * changed it: besides the declaration it is read (`name.id`) or handed to
 * `sign`. A second assignment, a field written, the object handed to another
 * function or a parameter of the same name make it unreadable.
 */
function objectLiteral(expr: string, code: string): string | null {
  const text = expr.trim();
  if (text.startsWith('{')) return text;
  if (!/^[A-Za-z_$][\w$]*$/.test(text)) return null;
  let literalAt = -1;
  for (const at of placesOf(text, code)) {
    const before = code.slice(Math.max(0, at - 40), at);
    const after = code.slice(at + text.length, at + text.length + 200);
    if (/\b(?:const|let|var)\s+$/.test(before)) {
      const eq = after.indexOf('=');
      const brace = after.indexOf('{', eq);
      if (literalAt >= 0 || eq < 0 || brace < 0 || after.slice(eq + 1, brace).trim() !== '') return null;
      literalAt = at + text.length + brace;
      continue;
    }
    const field = /^\.[\w$]+/.exec(after);
    if (field && !/^\s*(?:\(|\.|\[|\+\+|--|[-+*/%&|^?<>]{0,3}=(?![=>]))/.test(after.slice(field[0].length))) continue;
    if (/^\s*[,)]/.test(after) && isArgumentOfSign(code, at)) continue;
    return null;
  }
  return literalAt < 0 ? null : balanced(code, literalAt);
}

/** Is the text at `at` a direct argument of a `sign(…)` call? */
function isArgumentOfSign(code: string, at: number): boolean {
  let depth = 0;
  for (let i = at - 1; i >= 0 && at - i < 2000; i--) {
    const c = code[i]!;
    if (c === ')' || c === '}' || c === ']') depth++;
    else if (c === '(' || c === '{' || c === '[') {
      if (depth-- === 0) return c === '(' && /(?<![\w$])sign\s*$/.test(code.slice(Math.max(0, i - 20), i));
    } else if (c === ';' && depth === 0) return false;
  }
  return false;
}

/** The text from the brace at `start` to its partner. */
function balanced(code: string, start: number): string | null {
  let depth = 0;
  for (let i = start; i < code.length; i++) {
    const c = code[i];
    if (c === '"' || c === "'" || c === '`') {
      for (i++; i < code.length && code[i] !== c; i++) if (code[i] === '\\') i++;
    } else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return code.slice(start, i + 1);
  }
  return null;
}

function hasKey(literal: string | null, key: string): Verdict {
  if (literal === null) return 'unknown';
  if (new RegExp(`(?<![\\w$.])['"]?${key}['"]?\\s*(?=[:,}])`).test(literal)) return 'present';
  // A spread or a computed key can bring the key in.
  return /\.\.\.|[{,]\s*\[/.test(literal) ? 'unknown' : 'missing';
}

function jsExpiry(call: CallInfo, code: string): Verdict {
  const at = (n: number): string | undefined =>
    call.arguments.find((a) => a.position === n)?.expression?.trim();
  if (call.arguments.some((a) => a.expression?.trim().startsWith('...'))) return 'unknown';
  const payload = at(0);
  if (!payload || at(1) === undefined) return 'unknown';
  const claims = hasKey(objectLiteral(payload, code), 'exp');
  // The third argument is the options, or the callback.
  const third = at(2);
  const isCallback = third !== undefined && /^(?:async\b|function\b|\(|[\w$]+\s*=>)/.test(third);
  const options = third === undefined || isCallback || third === 'undefined'
    ? 'missing'
    : hasKey(objectLiteral(third, code), 'expiresIn');
  if (claims === 'present' || options === 'present') return 'present';
  return claims === 'missing' && options === 'missing' ? 'missing' : 'unknown';
}

/** Any name that may be about an expiry: `setExpiration`, `"exp"`, `CLAIM_EXP`, `expiresAt`. */
const EXPIRY_WORD_RE = /exp(?!ress|ort|ect|lai|lic|and|eri|os)/i;
/** Builder methods that take claims as a whole. `claims()` without an argument opens a nested builder. */
const JAVA_CLAIMS_RE = /\.\s*(?:setClaims|addClaims|claims|setPayload|content)\s*\(\s*([^\s)][^]*)$/;
const JAVA_CLAIMS_INIT_RE = /^\s*(?:Jwts\s*\.\s*claims\s*\(|Map\s*\.\s*of\s*\(|new\s+(?:Linked)?HashMap\b|new\s+DefaultClaims\b)/;

function javaExpiry(call: CallInfo, scope: string): Verdict | null {
  if (call.method_name !== 'compact') return null;
  const chain = call.receiver ?? '';
  if (!/\bJwts\s*\.\s*builder\s*\(\s*\)/.test(chain)) return null;
  if (EXPIRY_WORD_RE.test(chain)) return 'present';
  const claims = JAVA_CLAIMS_RE.exec(chain)?.[1];
  if (claims === undefined || /^Map\s*\.\s*of\s*\(/.test(claims)) return 'missing';
  // Claims from a variable: it has to be built in this method, with keys that can be read.
  const name = /^(\w+)\s*\)/.exec(claims)?.[1];
  if (!name || EXPIRY_WORD_RE.test(scope)) return 'unknown';
  let built = false;
  for (const at of placesOf(name, scope)) {
    const after = scope.slice(at + name.length, at + name.length + 200);
    if (/^\s*=(?!=)/.test(after) && JAVA_CLAIMS_INIT_RE.test(after.slice(after.indexOf('=') + 1))) {
      if (built) return 'unknown';
      built = true;
    } else if (!/^\s*\.\s*(?:put\s*\(\s*"|get\b)/.test(after) &&
      !/\.\s*(?:setClaims|addClaims|claims)\s*\(\s*$/.test(scope.slice(Math.max(0, at - 40), at))) {
      return 'unknown';
    }
  }
  return built ? 'missing' : 'unknown';
}

export class JwtMissingExpiryPass implements AnalysisPass<JwtMissingExpiryResult> {
  readonly name = 'jwt-missing-expiry';
  readonly category = 'security' as const;

  run(ctx: PassContext): JwtMissingExpiryResult {
    const { graph, language, code } = ctx;
    const file = graph.ir.meta.file;
    const findings: JwtMissingExpiryResult['findings'] = [];
    const js = language === 'javascript' || language === 'typescript';
    if ((!js && language !== 'java') || isTestPath(file)) return { findings };
    // The reader limits the age instead: `jwt.verify(token, key, { maxAge: '1h' })`.
    if (js && /\bverify\s*\([^;]*\bmaxAge\b/.test(code)) return { findings };

    const imports = graph.ir.imports ?? [];
    const lines = js ? [] : code.split('\n');
    const methods = js ? [] : graph.ir.types.flatMap((t) => t.methods);
    /** The text of the method around a line, or of the file. */
    const methodText = (line: number): string => {
      const m = methods.find((x) => x.start_line <= line && line <= x.end_line);
      return m ? lines.slice(m.start_line - 1, m.end_line).join('\n') : code;
    };
    for (const call of graph.ir.calls) {
      const verdict = js
        ? isJsonWebTokenSign(call, imports) && jsExpiry(call, code)
        : javaExpiry(call, methodText(call.location.line));
      if (verdict !== 'missing') continue;
      const line = call.location.line;
      const api = js ? 'jwt.sign' : 'Jwts.builder';
      findings.push({ line, language, api });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-613',
        severity: 'medium',
        level: 'warning',
        message:
          `Token issued by \`${api}\` without an expiry. A stolen token keeps working ` +
          'until the signing key is changed.',
        file,
        line,
        fix: js
          ? "Pass a lifetime: `jwt.sign(claims, key, { expiresIn: '1h' })`."
          : 'Set a lifetime on the builder: `.setExpiration(new Date(System.currentTimeMillis() + ttlMs))`.',
        evidence: { api, language },
      });
    }
    return { findings };
  }
}
