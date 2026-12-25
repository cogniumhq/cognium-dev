/**
 * Pass: plaintext-password-encoder (CWE-256, category: security)
 *
 * Spring Security set up with `NoOpPasswordEncoder`, which stores and compares
 * passwords exactly as typed. Anyone who reads the user table has every
 * password.
 *
 * Not reported: the encoder registered under a name in the map of a
 * `DelegatingPasswordEncoder` (`encoders.put("noop", …)`), which is how old
 * entries are read while they are replaced, and test code.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface PlaintextPasswordEncoderResult {
  findings: Array<{ line: number }>;
}

/** Does the text before the call end in `"name",` or `NAME,`? */
function isNamedEntry(before: string): boolean {
  // Leave out a qualified package name in front of the class.
  let end = before.length;
  while (end > 0 && /[\w.\s]/.test(before[end - 1]!)) end--;
  if (before[end - 1] !== ',') return false;
  const argument = before.slice(0, end - 1).trimEnd();
  if (argument.endsWith('"')) return true;
  const name = argument.slice(-80).split(/[^\w.]/).pop()!.split('.').pop()!;
  return /^[A-Z][A-Z0-9_]*$/.test(name);
}

export class PlaintextPasswordEncoderPass implements AnalysisPass<PlaintextPasswordEncoderResult> {
  readonly name = 'plaintext-password-encoder';
  readonly category = 'security' as const;

  run(ctx: PassContext): PlaintextPasswordEncoderResult {
    const { graph, language, code } = ctx;
    const file = graph.ir.meta.file;
    const findings: PlaintextPasswordEncoderResult['findings'] = [];
    if (language !== 'java' || isTestPath(file)) return { findings };

    const lines = code.split('\n');
    for (const call of graph.ir.calls) {
      if (call.method_name !== 'getInstance') continue;
      if (!/(?:^|\.)NoOpPasswordEncoder$/.test(call.receiver ?? '')) continue;
      const line = call.location.line;
      // The argument right before it is a name: `put("noop", …)`, `Map.of("bcrypt", b, "noop", …)`.
      const lineStart = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0);
      const at = code.indexOf('NoOpPasswordEncoder.getInstance', lineStart);
      if (at >= 0 && isNamedEntry(code.slice(0, at))) continue;
      findings.push({ line });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-256',
        severity: 'high',
        level: 'error',
        message:
          'Passwords are kept as plain text: `NoOpPasswordEncoder` stores and compares them as typed. ' +
          'Whoever reads the user table has every password.',
        file,
        line,
        fix: 'Use a password hash: `new BCryptPasswordEncoder()`, or `PasswordEncoderFactories.createDelegatingPasswordEncoder()` to replace old entries step by step.',
      });
    }
    return { findings };
  }
}
