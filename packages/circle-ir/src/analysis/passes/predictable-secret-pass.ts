/**
 * Pass: predictable-secret (CWE-330, category: security)
 *
 * A secret, one-time code, session id, captcha or similar value made with a
 * generator that is not cryptographic. `weak-random` reports every use of such
 * a generator, game dice and retry jitter included. This pass reports only the
 * uses whose own code says the value has to be unguessable, so the two can be
 * filtered apart. `weak-random` skips a line reported here.
 *
 * The purpose is read, in this order, from:
 *   1. the statement: the name assigned (`resetToken = …`), the property set
 *      (`{ secret: … }`), or a string key in the call that takes the value
 *      (`store.setValue("csrf-token", random.nextInt(…))`);
 *   2. the enclosing method, when it makes something (`createPasswordReset`,
 *      `generateOtp`, `captchas`);
 *   3. the enclosing class, only when the value is assigned to an identifier
 *      such as `id`, `code` or `key` (`class SessionStore { long id = … }`).
 *
 * Names about timing or sampling (`tokenRefreshJitter`) are left alone, as are
 * test and generated files. One finding per method: a captcha built from three
 * random numbers is one weakness.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isGeneratedFile, isTestFile } from './scan-secrets-pass.js';
import { detectWeakRandom, weakRandomFix } from './weak-random-pass.js';
import { identifierWords, isMinified, maskComments } from './_source-text.js';

const SECRET_WORDS: ReadonlySet<string> = new Set([
  'password', 'passwords', 'passwd', 'pwd', 'passcode', 'passphrase', 'secret', 'secrets', 'token', 'otp', 'totp', 'pincode',
  'captcha', 'captchas', 'csrf', 'xsrf', 'nonce', 'salt', 'apikey', 'credential', 'credentials',
]);
const SECRET_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ['session', 'id'], ['session', 'key'], ['api', 'key'], ['private', 'key'], ['secret', 'key'], ['signing', 'key'], ['encryption', 'key'],
  ['reset', 'code'], ['reset', 'link'], ['reset', 'key'], ['verification', 'code'], ['activation', 'code'], ['auth', 'code'],
  ['access', 'code'], ['invite', 'code'], ['login', 'code'], ['pin', 'code'], ['pass', 'code'],
];
/** Words that make the value a delay, a sample or a count, whatever else the name says. */
const HARMLESS_WORDS: ReadonlySet<string> = new Set([
  'delay', 'timeout', 'jitter', 'interval', 'backoff', 'sleep', 'retry', 'retries', 'wait', 'ttl', 'expiry', 'expires', 'expiration',
  'refresh', 'sample', 'sampling', 'count', 'size', 'length', 'limit', 'probability', 'chance', 'weight', 'color', 'colour',
  'position', 'offset', 'animation', 'embedding', 'logits', 'tokens', 'tokenizer', 'mock', 'fake', 'demo',
]);
const MAKES_RE = /^(?:create|generate|gen|make|new|issue|build|random|get|next|compute|init|produce)$/;
const CLASS_WORDS: ReadonlySet<string> = new Set(['session', 'token', 'password', 'otp', 'csrf', 'captcha', 'secret', 'credential', 'credentials']);
const CLASS_TARGETS: ReadonlySet<string> = new Set(['id', 'code', 'key', 'link', 'value', 'seed']);

/** Whether the words name a value that has to be unguessable. */
export function namesSecret(words: readonly string[]): boolean {
  if (words.some((w) => HARMLESS_WORDS.has(w))) return false;
  if (words.some((w) => SECRET_WORDS.has(w))) return true;
  return SECRET_PAIRS.some(([a, b]) => words.some((w, i) => w === a && words[i + 1] === b));
}

export interface PredictableSecretResult {
  findings: Array<{ line: number; api: string; purpose: string }>;
}

export class PredictableSecretPass implements AnalysisPass<PredictableSecretResult> {
  readonly name = 'predictable-secret';
  readonly category = 'security' as const;

  run(ctx: PassContext): PredictableSecretResult {
    const findings: PredictableSecretResult['findings'] = [];
    const { graph, language } = ctx;
    const file = graph.ir.meta.file;
    if (isTestFile(file) || isGeneratedFile(file)) return { findings };
    const weak: Array<{ call: CallInfo; api: string }> = [];
    for (const call of graph.ir.calls) {
      // A UUID kept for the life of the module is reused, not predictable: `weak-random` reports it.
      if (call.method_name === 'randomUUID') continue;
      const api = detectWeakRandom(call, language, ctx) ?? javaGeneratorCreated(call, language);
      if (api) weak.push({ call, api });
    }
    if (weak.length === 0 || isMinified(file, ctx.code)) return { findings };

    const lines = maskComments(ctx.code).split('\n');
    const seenLines = new Set<number>();
    const seenMethods = new Set<string>();
    for (const { call, api } of weak) {
      const line = call.location.line;
      if (seenLines.has(line)) continue;
      if (language === 'python' && picksReadyValue(lines[line - 1] ?? '')) continue;
      const scope = enclosing(ctx, line);
      const purpose = this.purpose(statementAt(lines, line), scope, call);
      if (!purpose) continue;
      const methodKey = purpose.from === 'method' ? purpose.name : `line ${line}`;
      if (seenMethods.has(methodKey)) continue;
      seenMethods.add(methodKey);
      seenLines.add(line);
      findings.push({ line, api, purpose: purpose.name });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-330',
        severity: 'high',
        level: 'error',
        message:
          `\`${purpose.name}\` is made with \`${api}\`, whose output can be predicted. ` +
          'Someone who sees or guesses a few values can work out the next one.',
        file,
        line,
        fix: weakRandomFix(language),
        evidence: { api, language, purpose: purpose.name, purpose_from: purpose.from },
      });
    }
    return { findings };
  }

  private purpose(
    statement: string,
    scope: { method: string | null; type: string | null },
    call: CallInfo,
  ): { name: string; from: 'statement' | 'method' | 'class' } | null {
    const targets = statementTargets(statement);
    // A timing or sampling name in the statement settles it, wherever it stands.
    if (targets.some((t) => identifierWords(t).some((w) => HARMLESS_WORDS.has(w)))) return null;
    const direct = targets.find((t) => namesSecret(identifierWords(t)));
    if (direct) return { name: direct, from: 'statement' };

    const method = call.in_method && !/^<.*>$/.test(call.in_method) ? call.in_method : scope.method;
    if (method) {
      const words = identifierWords(method);
      if (namesSecret(words) && (words.length === 1 || words.some((w) => MAKES_RE.test(w)))) return { name: method, from: 'method' };
    }
    if (scope.type && targets.some((t) => CLASS_TARGETS.has(identifierWords(t).pop() ?? ''))) {
      const words = identifierWords(scope.type);
      if (words.some((w) => CLASS_WORDS.has(w)) && !words.some((w) => HARMLESS_WORDS.has(w))) return { name: scope.type, from: 'class' };
    }
    return null;
  }
}

/**
 * Python `api_key = random.choice(api_keys)`: one of the values that exist
 * already is picked, none is made. The plural of the target has to be the name
 * of the list, so a draw from an alphabet or a word list stays.
 */
function picksReadyValue(row: string): boolean {
  const m = /^\s*(?:\w+\.)*(\w+)\s*=\s*random\.choice\(\s*(?:\w+\.)*(\w+)\s*\)\s*$/.exec(row);
  return m !== null && m[2].toLowerCase().endsWith(`${m[1].toLowerCase()}s`);
}

/** `new Random()` kept in a variable: the generator the enclosing method draws from. */
function javaGeneratorCreated(call: CallInfo, language: string): string | null {
  if (language !== 'java' || call.receiver) return null;
  return call.method_name === 'Random' && call.receiver_type === 'Random' ? 'new Random' : null;
}

/** Innermost method and its class around a line. */
function enclosing(ctx: PassContext, line: number): { method: string | null; type: string | null } {
  let method: string | null = null;
  let type: string | null = null;
  let methodSpan = Infinity;
  let typeSpan = Infinity;
  for (const t of ctx.graph.ir.types ?? []) {
    if (line >= t.start_line && line <= t.end_line && t.end_line - t.start_line < typeSpan) {
      typeSpan = t.end_line - t.start_line;
      type = t.name;
    }
    for (const m of t.methods ?? []) {
      if (line < m.start_line || line > m.end_line || m.end_line - m.start_line >= methodSpan) continue;
      methodSpan = m.end_line - m.start_line;
      method = m.name;
    }
  }
  return { method, type };
}

/** The statement a line belongs to: back to the last line that ends one (at most 4 lines), forward to its own end. */
function statementAt(lines: readonly string[], line: number): string {
  let from = line - 1;
  while (from > 0 && line - 1 - from < 4 && lines[from - 1].trim() !== '' && !/[;{}]\s*$/.test(lines[from - 1])) from--;
  let to = line - 1;
  while (to < lines.length - 1 && to - (line - 1) < 4 && !/[;{}]\s*$/.test(lines[to])) {
    if (/^\s*(?:[-+.)?:|&]|\w+\s*\))/.test(lines[to + 1])) to++;
    else break;
  }
  return lines.slice(from, to + 1).join('\n');
}

/** Names the statement gives the value: assigned variables, object keys, and string keys or setters in a call. */
export function statementTargets(statement: string): string[] {
  const out: string[] = [];
  for (const m of statement.matchAll(/(?<![\w$])([A-Za-z_$][\w$]{0,79})\s{0,40}(?::\s*[\w<>[\]]+\s*)?(?::=|\+?=(?![=>]))/g)) out.push(m[1]);
  for (const m of statement.matchAll(/(?:^|[{,(\s])['"]?([A-Za-z_$][\w$]*)['"]?\s*:\s*[^:]/g)) out.push(m[1]);
  for (const m of statement.matchAll(/\.(set[A-Z]\w*|put|setAttribute|set|add_?[cC]ookie|cookie)\(\s*(?:["']([\w .-]+)["'])?/g)) {
    out.push(m[2] ?? m[1]);
  }
  return out;
}
