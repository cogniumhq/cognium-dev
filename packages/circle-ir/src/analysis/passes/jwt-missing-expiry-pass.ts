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
 * call, a spread, an imported object), when the file checks the token's age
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

/** The object literal `expr` stands for: itself, or a `const` of this file that is never written to. */
function objectLiteral(expr: string, code: string): string | null {
  const text = expr.trim();
  if (text.startsWith('{')) return text;
  if (!/^[A-Za-z_$][\w$]*$/.test(text)) return null;
  const name = text.replace(/\$/g, '\\$');
  const declared = [...code.matchAll(new RegExp(`\\b(?:const|let|var)\\s+${name}\\s*(?::[^=;\\n]+)?=\\s*(\\S)`, 'g'))];
  if (declared.length !== 1 || declared[0]![1] !== '{') return null;
  if (new RegExp(`(?<![\\w$.])${name}\\s*(?:\\.\\s*[\\w$]+|\\[[^\\]\\n]*\\])\\s*=(?!=)`).test(code)) return null;
  if (new RegExp(`\\bassign\\(\\s*${name}\\b`).test(code)) return null;
  return balanced(code, declared[0]!.index + declared[0]![0].length - 1);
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

const JAVA_EXPIRY_RE = /\bsetExpiration\s*\(|\bexpiration\s*\(|["']exp["']|\bEXPIRATION\b/;

function javaExpiry(call: CallInfo, code: string): Verdict | null {
  if (call.method_name !== 'compact') return null;
  const chain = call.receiver ?? '';
  if (!/\bJwts\s*\.\s*builder\s*\(\s*\)/.test(chain)) return null;
  if (JAVA_EXPIRY_RE.test(chain)) return 'present';
  // The claims may carry it: `claims.setExpiration(…)`, `claims.put("exp", …)`.
  if (/\.\s*(?:setClaims|addClaims|claims)\s*\(/.test(chain) && JAVA_EXPIRY_RE.test(code)) return 'unknown';
  return 'missing';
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
    for (const call of graph.ir.calls) {
      const verdict = js
        ? isJsonWebTokenSign(call, imports) && jsExpiry(call, code)
        : javaExpiry(call, code);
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
