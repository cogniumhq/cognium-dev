/**
 * Pass: weak-random (CWE-330, category: security)
 *
 * Pattern pass — flags use of non-cryptographic pseudo-random generators.
 * The vulnerability is the *choice of RNG*, not data flow: `new Random()`
 * is always a weak generator regardless of how its output is used.
 *
 * We flag PRNG construction / direct PRNG calls. Mirrors gosec G404 and
 * Bandit B311 behaviour: any use is reported and the developer is expected
 * to triage non-security uses (game RNG, jitter, simulation) as accepted.
 *
 * Detection per language:
 *   Java:
 *     - `new Random()` / `new Random(seed)`
 *     - `Math.random()`
 *     - `ThreadLocalRandom.current().nextX()` (also non-CSPRNG)
 *     - `new SplittableRandom(...)`
 *   Python:
 *     - `random.random()` / `random.randint(...)` / `random.choice(...)` /
 *       `random.uniform(...)` / `random.shuffle(...)` / `random.getrandbits(...)` /
 *       `random.sample(...)` / `random.choices(...)` / `random.randrange(...)` /
 *       `random.seed(...)`
 *   JavaScript / TypeScript:
 *     - `Math.random()`
 *     - `crypto.randomUUID()` (or a bare `randomUUID` import) at module scope —
 *       a single value captured at load and reused is not fresh entropy (CWE-330).
 *   Go:
 *     - `math/rand` package calls — `rand.Int()`, `Intn()`, `Float64()`, etc.
 *       (Note: we check the bare receiver `rand`; the `crypto/rand` package
 *       is typically aliased on import to disambiguate.)
 *   C#, opt-in (`AnalyzerOptions.csharpWeakRandom`, off by default; #2160):
 *     - `new Random()` / `new System.Random(seed)`
 *     - `Next`, `NextDouble`, `NextBytes`, `NextInt64`, `NextSingle`, `Shuffle`,
 *       `GetItems` on a `Random`, on `Random.Shared` or on `new Random()`
 *     One finding a line. Quiet for `RandomNumberGenerator`, a `Random`-typed
 *     method parameter (unknown, as #612 decided for Java), a file that declares
 *     its own `Random` type, and test files. `predictable-secret` does not read
 *     this shape: the shared detector it calls has no C#.
 *
 * Aligned with: gosec G404, Bandit B311, OWASP Benchmark `weakrand` category.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { maskComments } from './_source-text.js';
import { isTestPath } from '../path-classification.js';

// Java
const JAVA_RANDOM_METHODS = new Set([
  'nextInt', 'nextLong', 'nextFloat', 'nextDouble', 'nextBoolean',
  'nextBytes', 'nextGaussian', 'ints', 'longs', 'doubles',
]);

// Python random module functions
const PY_RANDOM_FUNCS = new Set([
  'random', 'randint', 'choice', 'uniform', 'shuffle', 'getrandbits',
  'sample', 'choices', 'randrange', 'seed', 'gauss', 'normalvariate',
  'expovariate', 'paretovariate', 'weibullvariate', 'triangular',
  'lognormvariate', 'vonmisesvariate', 'betavariate', 'gammavariate',
]);

// Go math/rand functions
const GO_RAND_FUNCS = new Set([
  'Int', 'Intn', 'Int31', 'Int31n', 'Int63', 'Int63n',
  'Float32', 'Float64', 'NormFloat64', 'ExpFloat64',
  'Perm', 'Shuffle', 'Read', 'Uint32', 'Uint64',
  'Seed', 'New', 'NewSource',
]);

// C# System.Random generator methods (opt-in shape, #2160)
const CS_RANDOM_METHODS = new Set([
  'Next', 'NextDouble', 'NextBytes', 'NextInt64', 'NextSingle', 'Shuffle', 'GetItems',
]);

const CS_RANDOM_NAME_RE = /^(?:global::)?(?:System\.)?Random$/;
const CS_RANDOM_SHARED_RE = /^(?:global::)?(?:System\.)?Random\.Shared$/;
const CS_NEW_RANDOM_RE = /^new\s{0,4}(?:global::)?(?:System\.)?Random\s{0,4}\(/;

const CS_FIX =
  'Use `System.Security.Cryptography.RandomNumberGenerator` ' +
  '(`RandomNumberGenerator.GetInt32(n)`, `RandomNumberGenerator.GetBytes(n)`, ' +
  '`RandomNumberGenerator.Fill(span)`).';

export interface WeakRandomOptions {
  /** The C# shape (`System.Random`). Off by default: `AnalyzerOptions.csharpWeakRandom` (#2160). */
  csharp?: boolean;
}

export interface WeakRandomResult {
  findings: Array<{
    line: number;
    language: string;
    api: string;
  }>;
}

export class WeakRandomPass implements AnalysisPass<WeakRandomResult> {
  readonly name = 'weak-random';
  readonly category = 'security' as const;

  constructor(private readonly options: WeakRandomOptions = {}) {}

  run(ctx: PassContext): WeakRandomResult {
    const { graph, language } = ctx;
    const file = graph.ir.meta.file;
    const findings: WeakRandomResult['findings'] = [];
    const csharp = language === 'csharp' && this.options.csharp === true && !isTestPath(file) &&
      !(graph.ir.types ?? []).some((t) => t.name === 'Random');
    const csharpLines = new Set<number>();
    // `predictable-secret` runs first and reports the uses that make a secret.
    const reported = new Set<number>();
    for (const f of ctx.getFindings?.() ?? []) {
      if (f.file === file && f.rule_id === 'predictable-secret') reported.add(f.line);
    }

    for (const call of graph.ir.calls) {
      const api = this.detect(call, language, ctx) ?? (csharp ? this.detectCsharp(call, ctx) : null);
      if (!api) continue;

      const line = call.location.line;
      if (reported.has(line)) continue;
      if (language === 'csharp') {
        if (csharpLines.has(line)) continue;
        csharpLines.add(line);
      }
      findings.push({ line, language, api });

      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-330',
        severity: 'medium',
        level: 'warning',
        message:
          `Non-cryptographic random generator \`${api}\` used. The output of ` +
          'this PRNG is predictable and must not be used for security-sensitive ' +
          'values (tokens, session IDs, keys, salts, password reset codes, OTPs).',
        file,
        line,
        fix: language === 'csharp' ? CS_FIX : this.fixFor(language),
        evidence: { api, language },
      });
    }

    return { findings };
  }

  fixFor(language: string): string {
    switch (language) {
      case 'java':
        return 'Use `java.security.SecureRandom`. Example: ' +
          '`SecureRandom sr = new SecureRandom(); byte[] b = new byte[32]; sr.nextBytes(b);`';
      case 'python':
        return 'Use the `secrets` module (`secrets.token_bytes`, ' +
          '`secrets.token_hex`, `secrets.choice`, `secrets.randbelow`).';
      case 'javascript':
      case 'typescript':
      case 'tsx':
        return 'Use `crypto.randomBytes(n)` (Node.js) or ' +
          '`crypto.getRandomValues(typedArray)` (browser).';
      case 'go':
        return 'Use `crypto/rand` instead of `math/rand`. Example: ' +
          '`b := make([]byte, 32); _, _ = rand.Read(b)` (where `rand` is `crypto/rand`).';
      default:
        return 'Use a cryptographically secure random generator from your standard library.';
    }
  }

  detect(call: CallInfo, language: string, ctx: PassContext): string | null {
    const method = call.method_name;
    const receiver = call.receiver ?? '';

    if (language === 'java') {
      // `new Random()`, `new SplittableRandom()`
      if (call.is_constructor) {
        const ctor = method;
        if (ctor === 'Random') return 'new Random';
        if (ctor === 'SplittableRandom') return 'new SplittableRandom';
      }
      // `Math.random()`
      if (method === 'random' && (receiver === 'Math' || receiver.endsWith('.Math'))) {
        return 'Math.random';
      }
      // `someRandomInstance.nextInt()` — receiver_type is Random / SplittableRandom / ThreadLocalRandom
      if (JAVA_RANDOM_METHODS.has(method)) {
        const rt = call.receiver_type ?? '';
        if (rt === 'Random' && this.receiverIsRandomParameter(call, ctx)) {
          // #612 — a `Random`-typed method parameter is whatever the caller
          // passes (often a SecureRandom, often from another file): unknown,
          // not weak. Locals, fields, `Math.random()` and `ThreadLocalRandom`
          // are unaffected.
          return null;
        }
        // `Random rng = new SecureRandom()`: the declared type is the weak one, the object is not.
        if (rt === 'Random' && receiverIsSecureRandom(receiver, call.location.line, ctx.code)) return null;
        if (rt === 'Random' || rt === 'SplittableRandom' || rt === 'ThreadLocalRandom') {
          return `${rt}.${method}`;
        }
      }
      // Chained constructor: `new Random().nextX()` / `new SplittableRandom().nextX()`.
      // For chained `new C().m()`, the IR emits `m` with receiver_type=null
      // (receiver is an expression, not a typed variable), so the receiver_type
      // check above misses. Match the constructor prefix on the receiver
      // expression instead. (cognium-dev #112)
      if (JAVA_RANDOM_METHODS.has(method)) {
        if (/^new\s+Random\s*\(/.test(receiver)) return `new Random.${method}`;
        if (/^new\s+SplittableRandom\s*\(/.test(receiver)) return `new SplittableRandom.${method}`;
      }
      // ThreadLocalRandom.current().nextX() — chained, receiver expression literal
      if (JAVA_RANDOM_METHODS.has(method) && /ThreadLocalRandom\.current\(\)/.test(receiver)) {
        return `ThreadLocalRandom.current.${method}`;
      }
      return null;
    }

    if (language === 'python') {
      // `random.random()`, `random.randint(...)`, etc.
      if ((receiver === 'random' || receiver.endsWith('.random')) && PY_RANDOM_FUNCS.has(method)) {
        return `random.${method}`;
      }
      return null;
    }

    if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
      if (method === 'random' && (receiver === 'Math' || receiver.endsWith('.Math'))) {
        return 'Math.random';
      }
      if (this.jsIsModuleScopedCryptoRandomUuid(call, ctx)) {
        return 'crypto.randomUUID (module scope)';
      }
      return null;
    }

    if (language === 'go') {
      // math/rand — receiver is bare `rand` after `import "math/rand"`.
      // `crypto/rand` is also imported as `rand` by default, so we must
      // disambiguate via import inspection to avoid a false positive when
      // only `crypto/rand` is in scope.
      if (receiver === 'rand' && GO_RAND_FUNCS.has(method)) {
        if (this.goMathRandIsActive(ctx)) {
          return `rand.${method}`;
        }
      }
      return null;
    }

    return null;
  }

  /** The C# `System.Random` use a call makes, or null (opt-in shape, #2160). */
  private detectCsharp(call: CallInfo, ctx: PassContext): string | null {
    const method = call.method_name;
    if (call.is_constructor) return CS_RANDOM_NAME_RE.test(method) ? 'new Random' : null;
    if (!CS_RANDOM_METHODS.has(method)) return null;
    const receiver = (call.receiver ?? '').trim();
    if (CS_RANDOM_SHARED_RE.test(receiver)) return `Random.Shared.${method}`;
    if (CS_NEW_RANDOM_RE.test(receiver)) return `new Random.${method}`;
    const rt = (call.receiver_type ?? '').trim().replace(/\?$/, '');
    if (!CS_RANDOM_NAME_RE.test(rt)) return null;
    // A `Random`-typed parameter is whatever the caller passes: unknown, not weak (#612).
    if (this.receiverIsRandomParameter(call, ctx)) return null;
    return `Random.${method}`;
  }

  /**
   * True when the call's receiver is a parameter of the innermost enclosing
   * method (or constructor) that is declared with the type `Random`.
   */
  private receiverIsRandomParameter(call: CallInfo, ctx: PassContext): boolean {
    const receiver = (call.receiver ?? '').trim();
    if (!/^[A-Za-z_$][\w$]*$/.test(receiver)) return false;
    const line = call.location.line;
    let best: { span: number; isParam: boolean } | null = null;
    for (const type of ctx.graph.ir.types ?? []) {
      for (const m of type.methods ?? []) {
        if (line < m.start_line || line > m.end_line) continue;
        const span = m.end_line - m.start_line;
        if (best && span >= best.span) continue;
        const p = m.parameters.find((x) => x.name === receiver);
        best = { span, isParam: !!p && /^(?:[A-Za-z_$][\w$]*\.)*Random$/.test((p.type ?? '').trim()) };
      }
    }
    return best?.isParam ?? false;
  }

  /**
   * Returns true when `math/rand` is the active `rand` identifier in this
   * file (i.e. `math/rand` imported unaliased; `crypto/rand` is either not
   * imported or imported under an alias).
   */
  /**
   * Module-scoped `crypto.randomUUID()` / `randomUUID()` — entropy fixed at load.
   */
  private jsIsModuleScopedCryptoRandomUuid(call: CallInfo, ctx: PassContext): boolean {
    if (call.method_name !== 'randomUUID') return false;
    if (call.in_method != null && call.in_method !== '') return false;
    const receiver = call.receiver ?? '';
    if (receiver === 'crypto' || receiver.endsWith('.crypto')) return true;
    if (!receiver) {
      const imports = ctx.graph.ir.imports ?? [];
      return imports.some((imp) => {
        const pkg = imp.from_package ?? '';
        if (pkg !== 'crypto' && pkg !== 'node:crypto') return false;
        const name = imp.imported_name ?? imp.alias ?? '';
        const alias = imp.alias ?? imp.imported_name ?? '';
        return name === 'randomUUID' || alias === 'randomUUID';
      });
    }
    return false;
  }

  private goMathRandIsActive(ctx: PassContext): boolean {
    const imports = ctx.graph.ir.imports ?? [];
    let mathRandUnaliased = false;
    let cryptoRandUnaliased = false;
    for (const imp of imports) {
      const pkg = imp.from_package ?? imp.imported_name;
      const alias = imp.alias;
      if (pkg === 'math/rand' && (!alias || alias === 'rand')) {
        mathRandUnaliased = true;
      }
      if (pkg === 'crypto/rand' && (!alias || alias === 'rand')) {
        cryptoRandUnaliased = true;
      }
    }
    // Only flag when math/rand owns the bare `rand` symbol.
    return mathRandUnaliased && !cryptoRandUnaliased;
  }
}

const shared = new WeakRandomPass();

let lastMasked: { code: string; lines: readonly string[] } | null = null;

/** The lines of a file without its comments, kept for the next call in the same file. */
function maskedLines(code: string): readonly string[] {
  if (lastMasked?.code !== code) lastMasked = { code, lines: maskComments(code).split('\n') };
  return lastMasked.lines;
}

/** Whether the last value given to `receiver` before `line` (or else the first one after it) is a `SecureRandom`. */
function receiverIsSecureRandom(receiver: string, line: number, code: string): boolean {
  const name = receiver.replace(/^this\./, '');
  if (!/^\w+$/.test(name) || !code.includes('SecureRandom')) return false;
  const assigned = new RegExp(`\\b${name}\\s{0,20}=\\s{0,20}(?!=)`);
  let secure: boolean | null = null;
  const lines = maskedLines(code);
  for (let i = 0; i < lines.length; i++) {
    if (i >= line && secure !== null) break;
    const m = assigned.exec(lines[i]);
    if (!m) continue;
    const value = lines[i].slice(m.index + m[0].length) || (lines[i + 1] ?? '').trim();
    secure = /^(?:new\s+)?(?:java\.security\.)?SecureRandom\b/.test(value);
  }
  return secure === true;
}

/** The non-cryptographic generator a call uses (`Math.random`, `new Random`, …), or null. */
export function detectWeakRandom(call: CallInfo, language: string, ctx: PassContext): string | null {
  return shared.detect(call, language, ctx);
}

/** The fix text for a language. */
export function weakRandomFix(language: string): string {
  return shared.fixFor(language);
}
