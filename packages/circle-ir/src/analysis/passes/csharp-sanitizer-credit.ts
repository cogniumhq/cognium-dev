/**
 * C# sanitizer and guard credit (cognium-dev C#/.NET Phase-1, #518).
 *
 * C# rides the text-scan propagation, which knows nothing about sanitizers, so
 * `SinkFilterPass` Stage 15k drops a sink when the value reaching it has been
 * made safe. This module answers that question for one sink at a time, inside
 * the method that contains it:
 *
 *   - `sanitizedVarsAt`   the value passed through a sanitizer for the sink's
 *                         type, directly or through a same-file helper;
 *   - `guardedVarsAt`     a check that dominates the sink proves the value
 *                         inert (allowlist, numeric parse, host allowlist);
 *   - `fixedHostRequest`  the request URL has a constant host, including
 *                         `SendAsync` of an `HttpRequestMessage` whose URI
 *                         is a literal or const (#1662).
 *
 * Everything is matched on source text and is deliberately narrow: when a
 * shape is not recognised the sink stays, so a miss here is a false positive,
 * never a silently dropped finding.
 */

import { innermostRangeByLine } from '../../graph/line-range-index.js';

/**
 * `Regex.Replace(x, "[^<allowlist>]", "")` — an allowlist character strip
 * (cognium-dev#272, the LDAP-strip cluster).
 *
 * A **negated** class is the whole point: `[^a-zA-Z0-9]` deletes everything
 * *not* in the set, so the surviving characters are exactly the set. That makes
 * the result provably inert for the metacharacter-driven injection families
 * below. A blacklist replace (`"[<>]"`) proves nothing — it enumerates what to
 * remove and silently misses the rest — and must not match.
 *
 * Two conditions, both load-bearing:
 *
 *  (a) the pattern is a string literal beginning `[^`. A computed pattern could
 *      be anything, including attacker-influenced.
 *  (b) the surviving set contains **no metacharacters**. `[^a-zA-Z0-9']` would
 *      keep the single quote alive, which breaks SQL and LDAP escaping outright
 *      — so the class body is restricted to alphanumerics, `\w`, `\d`, `\s`,
 *      underscore, hyphen and spaces. Anything else (quote, paren, backslash,
 *      dot, asterisk, semicolon) fails the match and the sink still fires.
 *
 * The replacement must be empty or a single safe character, so
 * `Regex.Replace(x, "[^a-z]", "';DROP")` cannot qualify.
 */
export const CSHARP_ALLOWLIST_STRIP_RE =
  /\bRegex\s*\.\s*Replace\s*\([^,]*,\s*@?"\[\^(?:[A-Za-z0-9_\- ]|\\w|\\d|\\s)+\]"\s*,\s*@?"[A-Za-z0-9_]?"\s*\)/;

/**
 * `new string(x.Where(char.IsLetterOrDigit).ToArray())` — the LINQ spelling of
 * the same allowlist strip: only letters and digits survive.
 */
const CSHARP_ALLOWLIST_FILTER_RE =
  /\bnew\s+string\s*\(\s*[A-Za-z_]\w*\s*\.\s*Where\s*\(\s*char\s*\.\s*Is(?:LetterOrDigit|Digit|Letter)\s*\)\s*\.\s*ToArray\s*\(\s*\)\s*\)/;

/**
 * One-way digests (cognium-dev#666): `SHA256.HashData(bytes)`,
 * `hasher.ComputeHash(bytes)`, PBKDF2 and bcrypt. The input cannot be
 * recovered from what they return, so storing or sending the digest does not
 * hand the input out of the program. Credited for the untyped escape fallback
 * only; the typed injection families keep their own sanitizers.
 *
 * The receiver chain (`sha.`, `SHA512.Create().`, `BCrypt.Net.BCrypt.`) is part
 * of the match, so cutting the call out of a line leaves nothing of it.
 */
const HASH_RECEIVER = String.raw`(?:\b[A-Za-z_]\w*(?:\s*\(\s*\))?\s*\.\s*)*`;
const CSHARP_ONE_WAY_HASH_RES: RegExp[] = [
  HASH_RECEIVER + String.raw`\b(?:SHA(?:1|256|384|512)|SHA3_(?:256|384|512)|MD5|HMACSHA(?:1|256|384|512)|HMACMD5)\s*\.\s*HashData\s*\(`,
  HASH_RECEIVER + String.raw`\bComputeHash\s*\(`,
  HASH_RECEIVER + String.raw`\b(?:Rfc2898DeriveBytes|KeyDerivation)\s*\.\s*Pbkdf2\s*\(`,
  HASH_RECEIVER + String.raw`\bBCrypt\s*\.\s*(?:HashPassword|EnhancedHashPassword)\s*\(`,
].map(src => new RegExp(src));

// C# sanitizers and the sink types each neutralises. A tainted value that
// flows through one of these before reaching a sink of the matching type is
// safe. Method names are C#-distinctive (see config-loader C# sanitizers).
export const CSHARP_SANITIZER_RES: Array<{ re: RegExp; type: string; unlessDeclared?: string }> = [
  { re: /\b(?:HtmlEncode|JavaScriptStringEncode)\s*\(/, type: 'xss' },
  // `HtmlEncoder.Default.Encode(x)` is the ASP.NET Core spelling (#520).
  { re: /\bHtmlEncoder\s*\.\s*(?:Default\s*\.\s*)?Encode\s*\(/, type: 'xss' },
  // `UrlEncoder.Default.Encode(x)` percent-encodes `<`, `"` and `'` (#564). A
  // project type that declares its own `UrlEncoder` is not the framework's.
  // Qualified `Evil.UrlEncoder` must not match (#736 case 6); only the framework
  // type or an unqualified `UrlEncoder` after `using System.Text.Encodings.Web`.
  {
    re: /(?:System\.Text\.Encodings\.Web\.UrlEncoder|(?<![\w.])UrlEncoder)\s*\.\s*Default\s*\.\s*Encode\s*\(/,
    type: 'xss',
    unlessDeclared: 'UrlEncoder',
  },
  { re: /\bPath\s*\.\s*GetFileName\s*\(/, type: 'path_traversal' },
  // XML-escapes `< > & " '`. A value escaped this way cannot close the quoted
  // literal it is placed in, which is what XPath injection needs.
  { re: /\bSecurityElement\s*\.\s*Escape\s*\(/, type: 'xpath_injection' },
  // An allowlist strip leaves only inert characters, so it covers every family
  // whose exploitation needs a metacharacter. Each has a fixture; see
  // `issue-272-csharp-allowlist-strip.test.ts`.
  { re: CSHARP_ALLOWLIST_STRIP_RE, type: 'ldap_injection' },
  { re: CSHARP_ALLOWLIST_STRIP_RE, type: 'xpath_injection' },
  { re: CSHARP_ALLOWLIST_STRIP_RE, type: 'command_injection' },
  { re: CSHARP_ALLOWLIST_STRIP_RE, type: 'sql_injection' },
  { re: CSHARP_ALLOWLIST_STRIP_RE, type: 'crlf' },
  { re: CSHARP_ALLOWLIST_FILTER_RE, type: 'ldap_injection' },
  { re: CSHARP_ALLOWLIST_FILTER_RE, type: 'xpath_injection' },
  { re: CSHARP_ALLOWLIST_FILTER_RE, type: 'command_injection' },
  { re: CSHARP_ALLOWLIST_FILTER_RE, type: 'sql_injection' },
  { re: CSHARP_ALLOWLIST_FILTER_RE, type: 'crlf' },
  ...CSHARP_ONE_WAY_HASH_RES.map(re => ({ re, type: 'external_taint_escape' })),
];

/**
 * The built-in sanitizers that apply to `code`: those gated on a type name
 * (`unlessDeclared`) are dropped when the file declares a type of that name.
 */
const FRAMEWORK_URL_ENCODER = 'System.Text.Encodings.Web.UrlEncoder';

/** True when `UrlEncoder` in source text is not the framework encoder (#736 case 5). */
function csharpUrlEncoderShadowed(code: string): boolean {
  if (new RegExp(`\\b(?:class|struct|record|interface|enum)\\s+UrlEncoder\\b`).test(code)) {
    return true;
  }
  const aliasRe = /\busing\s+UrlEncoder\s*=\s*([^;\n]+)\s*;/g;
  for (const m of code.matchAll(aliasRe)) {
    const target = m[1]!.trim();
    if (target === FRAMEWORK_URL_ENCODER || target.endsWith('.' + FRAMEWORK_URL_ENCODER)) continue;
    return true;
  }
  return false;
}

export function csharpSanitizersFor(code: string): ReadonlyArray<{ re: RegExp; type: string }> {
  const declared = (name: string) =>
    name === 'UrlEncoder'
      ? csharpUrlEncoderShadowed(code)
      : new RegExp(`\\b(?:class|struct|record|interface|enum)\\s+${name}\\b`).test(code);
  return CSHARP_SANITIZER_RES.filter(r => !r.unlessDeclared || !declared(r.unlessDeclared));
}

/**
 * Sink types for which a value made only of letters, digits, `_` and `-` is
 * inert: each needs a metacharacter (quote, paren, slash, angle bracket, CR/LF)
 * to be exploited.
 */
const INERT_WHEN_ALPHANUMERIC: ReadonlySet<string> = new Set([
  'ldap_injection', 'xpath_injection', 'command_injection', 'sql_injection',
  'crlf', 'xss', 'path_traversal', 'code_injection',
]);

export interface CsMethodRange {
  name: string;
  start_line: number;
  end_line: number;
}

const IDENT = '[A-Za-z_]\\w*';
/** An optional `UriKind` second argument: `new Uri(x, UriKind.RelativeOrAbsolute)` (#946). */
const URI_KIND_ARG = String.raw`(?:,\s*(?:System\s*\.\s*)?UriKind\s*\.\s*\w+\s*)?`;
const ASSIGN_RE = new RegExp(`^\\s*(?:var\\s+|[A-Za-z_][\\w.<>\\[\\]?]*\\s+)?(${IDENT})\\s*=(?!=)\\s*(.+?);?\\s*$`);
const INNER_ASSIGN_RE = new RegExp(`\\b(${IDENT})\\s*=(?!=)\\s*([^;{}]+)`, 'g');
const APPEND_RE = new RegExp(`^\\s*(${IDENT})\\s*\\+=\\s*(.+?);?\\s*$`);
const ENDS_STATEMENT_RE = /[;{}]\s*(?:\/\/.*)?$/;
/** Percent-decoding after encode restores raw bytes (cognium-dev#736 case 4). */
const CSHARP_DECODE_CALL_HEAD_RE =
  /\b(?:System\.Net\.)?WebUtility\s*\.\s*UrlDecode\s*\(|HttpUtility\s*\.\s*UrlDecode\s*\(|Uri\s*\.\s*UnescapeDataString\s*\(/g;

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function withoutStringLiterals(text: string): string {
  return text.replace(/@"(?:[^"]|"")*"|"(?:[^"\\]|\\.)*"/g, '""');
}

function mentions(text: string, name: string): boolean {
  return new RegExp(`(?<![\\w])${escapeRegex(name)}(?![\\w])`).test(text);
}

/** True when `text` still names a variable after literals are stripped (cognium-dev#736). */
function hasBareIdentifier(text: string): boolean {
  if (/\$"/.test(text)) return true;
  return /\b[A-Za-z_]\w*\b/.test(withoutStringLiterals(text));
}

/** Identifier tokens in `text` after literals are stripped (cognium-dev#736 case 2). */
function bareIdentifiers(text: string): string[] {
  if (/\$"/.test(text)) return ['__interpolated__'];
  const stripped = withoutStringLiterals(text);
  const out: string[] = [];
  for (const m of stripped.matchAll(/\b([A-Za-z_]\w*)\b/g)) out.push(m[1]);
  return out;
}

/** `""`, `null`, `0`, `string.Empty`: a value that carries nothing from input. */
function isLiteralValue(rhs: string): boolean {
  if (/\$"/.test(rhs)) return false;
  const ids = bareIdentifiers(rhs);
  return ids.every(id => id === 'null' || id === 'true' || id === 'false' || id === 'default')
    || /^\s*(?:string|String)\s*\.\s*Empty\s*$/.test(rhs);
}

/** Text inside the parentheses opening at `open`, or null when unbalanced. */
function insideParens(text: string, open: number): string | null {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i);
  }
  return null;
}

/** The argument text of the last call on a line: `a.B(c).D(e + f);` gives `e + f`. */
function lastCallArguments(text: string): string | null {
  const close = text.lastIndexOf(')');
  if (close < 0) return null;
  let depth = 0;
  for (let i = close; i >= 0; i--) {
    if (text[i] === ')') depth++;
    else if (text[i] === '(' && --depth === 0) return text.slice(i + 1, close);
  }
  return null;
}

/** `if (COND) rest` at the start of `text`. */
function leadingIf(text: string): { cond: string; rest: string } | null {
  const m = /^\s*(?:\}\s*)?(?:else\s+)?if\s*\(/.exec(text);
  if (!m) return null;
  const open = m[0].length - 1;
  const cond = insideParens(text, open);
  if (cond === null) return null;
  return { cond: cond.trim(), rest: text.slice(open + cond.length + 2).trim() };
}

/**
 * `[return | x =] COND ? A : B;` split at its top-level `?` and `:`, outside
 * parentheses and string literals. Null when the statement is not one ternary.
 */
function splitTernary(text: string): { cond: string; whenTrue: string; whenFalse: string } | null {
  const body = text.trim().replace(/;\s*(?:\/\/.*)?$/, '')
    .replace(new RegExp(`^(?:return\\s+|(?:var\\s+|[A-Za-z_][\\w.<>\\[\\]?]*\\s+)?${IDENT}\\s*=(?!=)\\s*)`), '');
  let depth = 0; let q = -1; let c = -1; let inStr = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (inStr) { if (ch === '\\') i++; else if (ch === '"') inStr = false; continue; }
    if (ch === '"') inStr = true;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && ch === '?' && body[i + 1] !== '?' && body[i + 1] !== '.' && body[i - 1] !== '?') {
      if (q !== -1) return null;
      q = i;
    } else if (depth === 0 && ch === ':' && q !== -1 && c === -1) c = i;
  }
  if (q === -1 || c === -1) return null;
  return { cond: body.slice(0, q).trim(), whenTrue: body.slice(q + 1, c).trim(), whenFalse: body.slice(c + 1).trim() };
}

const EXITS_RE = /^(?:\{\s*)?(?:return\b|throw\b|continue\b|break\b)/;

type GuardKind = 'allowlist' | 'numeric' | 'host' | 'localUrl';

export class CSharpCredit {
  private readonly lines: string[];
  private readonly helperCache = new Map<string, Set<string>>();
  private readonly guardHelperCache = new Map<GuardKind, Map<string, number>>();
  private readonly sanitizers: ReadonlyArray<{ re: RegExp; type: string }>;

  constructor(code: string, private readonly methods: ReadonlyArray<CsMethodRange>) {
    this.sanitizers = csharpSanitizersFor(code);
    // CRLF files leave `\r` on every line, which `.` and `$` will not cross.
    this.lines = code.split(/\r?\n/);
  }

  /** `methodAt` answers by line, built on first use (cognium-dev#1719). */
  private methodByLine: Int32Array | null | undefined;

  /** The innermost method containing `line`, or null. */
  private methodAt(line: number): CsMethodRange | null {
    // `fieldWrites` asks once per statement of every method; a scan of all
    // methods each time was O(lines × methods).
    if (this.methodByLine === undefined) {
      this.methodByLine = innermostRangeByLine(this.methods, this.lines.length);
    }
    if (this.methodByLine && Number.isInteger(line) && line >= 1 && line <= this.lines.length) {
      const i = this.methodByLine[line];
      return i === -1 ? null : this.methods[i];
    }
    let best: CsMethodRange | null = null;
    for (const m of this.methods) {
      if (line < m.start_line || line > m.end_line) continue;
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
    return best;
  }

  /**
   * Statements of lines `[from, to)`, 1-based, with a statement wrapped over
   * several lines joined up to its `;`. `line` is where the statement starts.
   */
  private statements(from: number, to: number): Array<{ line: number; text: string }> {
    const out: Array<{ line: number; text: string }> = [];
    for (let i = Math.max(from, 1); i < to; i++) {
      let text = (this.lines[i - 1] ?? '').trimEnd();
      const first = i;
      if (/^\s*(?:[\w.<>[\]?]+\s+)?[A-Za-z_]\w*\s*=(?!=)/.test(text) && !ENDS_STATEMENT_RE.test(text)) {
        while (i < to - 1 && i < first + 12) {
          i++;
          text += ' ' + (this.lines[i - 1] ?? '').trim();
          if (ENDS_STATEMENT_RE.test(this.lines[i - 1] ?? '')) break;
        }
      }
      out.push({ line: first, text });
    }
    return out;
  }

  /** Does `text` apply a built-in sanitizer for `type`? */
  private builtinSanitizes(type: string, text: string): boolean {
    for (const { re, type: t } of this.sanitizers) {
      if (t === type && re.test(text)) return true;
    }
    if (type === 'ldap_injection') {
      // RFC 4515 escaping, or stripping, of the filter metacharacters. Both
      // parentheses must be handled: they are what lets input restructure a
      // filter. `x.Replace("(", "\\28").Replace(")", "\\29")`.
      if (/\.\s*Replace\s*\(\s*"\("\s*,/.test(text) && /\.\s*Replace\s*\(\s*"\)"\s*,/.test(text)) return true;
    }
    if (type === 'path_traversal') {
      // `full.StartsWith(prefix) ? full : null` — the value is handed back
      // only when it is under the prefix.
      if (/\b([A-Za-z_]\w*)\s*\.\s*StartsWith\s*\([^)]*\)\s*\?\s*\1\s*:\s*null\b/.test(text)) return true;
    }
    if (type === 'open_redirect') {
      if (/\b(?:Url\s*\.\s*)?IsLocalUrl\s*\(/.test(text)) return true;
      if (/\bLocalRedirect\s*\(/.test(text)) return true;
    }
    return false;
  }

  /**
   * Same-file methods that sanitize for `type`: every `return` hands back a
   * sanitized expression. `static string Clean(string x) { return HtmlEncode(x); }`
   * makes `Clean(input)` an xss sanitizer at its call sites.
   */
  private helpers(type: string): Set<string> {
    const cached = this.helperCache.get(type);
    if (cached) return cached;
    const set = new Set<string>();
    this.helperCache.set(type, set);
    for (const m of this.methods) {
      if (type === 'open_redirect' && this.openRedirectHelperMethod(m)) {
        set.add(m.name);
        continue;
      }
      const returns = this.returnExprs(m);
      if (returns.length === 0) continue;
      const ok = returns.every(r => {
        if (this.builtinSanitizes(type, r.expr)) return true;
        const v = /^([A-Za-z_]\w*)$/.exec(r.expr.trim());
        return !!v && this.sanitizedVarsIn(type, m.start_line, r.line, false).has(v[1]);
      });
      if (ok) set.add(m.name);
    }
    return set;
  }

  /**
   * Same-file helper whose returns are safe for open_redirect: literal fallbacks
   * and parameters returned only under `Url.IsLocalUrl` (cognium-dev#946).
   */
  private openRedirectHelperMethod(m: CsMethodRange): boolean {
    const returns = this.returnExprs(m);
    if (returns.length === 0) return false;
    for (const r of returns) {
      const e = r.expr.trim();
      if (/^"[^"]*"$/.test(e) || /^'[^']*'$/.test(e)) continue;
      if (this.builtinSanitizes('open_redirect', e)) continue;
      const id = /^([A-Za-z_]\w*)$/.exec(e);
      if (!id) return false;
      if (!this.guardedVarsAt('open_redirect', r.line).has(id[1])) return false;
    }
    return true;
  }

  /** Every returned expression of a method: `return e;` and expression bodies. */
  private returnExprs(m: CsMethodRange): Array<{ line: number; expr: string }> {
    const out: Array<{ line: number; expr: string }> = [];
    for (const st of this.statements(m.start_line, m.end_line + 1)) {
      for (const r of st.text.matchAll(/\breturn\s+([^;]+);/g)) out.push({ line: st.line, expr: r[1] });
      if (st.line === m.start_line) {
        const body = /\)\s*=>\s*(.+?);\s*$/.exec(st.text);
        if (body) out.push({ line: st.line, expr: body[1] });
      }
    }
    return out;
  }

  /** Does `text` apply a sanitizer for `type`, built in or a same-file helper? */
  sanitizes(type: string, text: string): boolean {
    if (this.builtinSanitizes(type, text)) return true;
    for (const name of this.helpers(type)) {
      if (new RegExp(`(?<![\\w.])${escapeRegex(name)}\\s*\\(`).test(text)) return true;
    }
    return false;
  }

  /** Decode applied to a built-in sanitizer call undoes the encode (cognium-dev#736). */
  private rhsDecodeUndoesSanitizer(type: string, rhs: string): boolean {
    for (const m of rhs.matchAll(CSHARP_DECODE_CALL_HEAD_RE)) {
      const open = m.index! + m[0].length - 1;
      const inner = insideParens(rhs, open);
      if (inner !== null && this.builtinSanitizes(type, inner)) return true;
    }
    return false;
  }

  /** True when a value built from `rhs` is still safe for `type` given `sanitized` so far. */
  private rhsKeepsSanitizerCredit(
    type: string,
    rhs: string,
    sanitized: ReadonlySet<string>,
    withHelpers: boolean,
    append: boolean,
  ): boolean {
    if (!append && this.rhsDecodeUndoesSanitizer(type, rhs)) return false;
    if (withHelpers ? this.sanitizes(type, rhs) : this.builtinSanitizes(type, rhs)) return true;
    if (append) {
      if (!hasBareIdentifier(rhs)) return true;
      return bareIdentifiers(rhs).every(id => sanitized.has(id));
    }
    const ids = bareIdentifiers(rhs);
    return ids.length > 0 && ids.every(id => sanitized.has(id));
  }

  /** Assignments and appends in one statement line, in source order. */
  private creditOpsInStatement(text: string): Array<{ kind: 'append' | 'assign'; lhs: string; rhs: string }> {
    const append = APPEND_RE.exec(text);
    if (append) return [{ kind: 'append', lhs: append[1], rhs: append[2] }];
    const head = ASSIGN_RE.exec(text);
    if (head) return [{ kind: 'assign', lhs: head[1], rhs: head[2] }];
    const out: Array<{ kind: 'append' | 'assign'; lhs: string; rhs: string }> = [];
    for (const m of text.matchAll(INNER_ASSIGN_RE)) {
      out.push({ kind: 'assign', lhs: m[1], rhs: m[2].trim() });
    }
    return out;
  }

  private sanitizedVarsIn(type: string, from: number, to: number, withHelpers: boolean): Set<string> {
    const sanitized = new Set<string>();
    for (const st of this.statements(from, to)) {
      for (const op of this.creditOpsInStatement(st.text)) {
        if (op.kind === 'append') {
          if (!sanitized.has(op.lhs)) continue;
          if (!this.rhsKeepsSanitizerCredit(type, op.rhs, sanitized, withHelpers, true)) sanitized.delete(op.lhs);
          continue;
        }
        if (this.rhsKeepsSanitizerCredit(type, op.rhs, sanitized, withHelpers, false)) sanitized.add(op.lhs);
        else sanitized.delete(op.lhs);
      }
    }
    return sanitized;
  }

  /**
   * The variables sanitized for `type` at `sinkLine`, judged inside the method
   * that contains the sink (cognium-dev#579). The body is read top to bottom up
   * to the sink and the last assignment to a name decides: a sanitizer call or
   * a derivation from a sanitized name credits it, anything else removes it.
   * Class fields are the caller's concern: they can be sanitized in one method
   * and read in another.
   */
  sanitizedVarsAt(type: string, sinkLine: number): Set<string> {
    return this.sanitizedVarsIn(type, this.methodAt(sinkLine)?.start_line ?? 1, sinkLine, true);
  }

  /**
   * Class fields judged across every method that writes them (cognium-dev#808).
   * A field is read in one method and written in others, so each write is
   * judged in its own method with the same in-method credit as a local, and
   * the field is safe for `type` only when every write is: `sanitized` holds
   * the fields with at least one credited write and no uncredited one,
   * `unsanitized` the fields with an uncredited write. A literal write
   * (`_v = "";`, `_v = null;`) is neutral.
   */
  fieldWrites(type: string, fields: ReadonlySet<string>): { sanitized: Set<string>; unsanitized: Set<string> } {
    const credited = new Set<string>();
    const unsanitized = new Set<string>();
    for (const m of this.methods) {
      const sanitized = new Set<string>();
      for (const st of this.statements(m.start_line, m.end_line + 1)) {
        // A nested method's statements belong to it, not to `m`.
        if (this.methodAt(st.line) !== m) continue;
        for (const op of this.creditOpsInStatement(st.text)) {
          const lhs = op.lhs;
          const keeps = op.kind === 'append'
            ? sanitized.has(lhs) && this.rhsKeepsSanitizerCredit(type, op.rhs, sanitized, true, true)
            : this.rhsKeepsSanitizerCredit(type, op.rhs, sanitized, true, false);
          if (keeps) sanitized.add(lhs);
          else sanitized.delete(lhs);
          if (!fields.has(lhs) || isLiteralValue(op.rhs)) continue;
          if (keeps) credited.add(lhs);
          else unsanitized.add(lhs);
        }
      }
    }
    for (const f of unsanitized) credited.delete(f);
    return { sanitized: credited, unsanitized };
  }

  /**
   * True when the sink on `sinkLine` also receives a tainted value that no
   * sanitizer covers. In `Write(HtmlEncode(a) + b)` the encoder covers `a`
   * only: `b` arrives raw, so the sanitizer on the line must not clear the
   * sink. `credited` are the names already known safe for `type` there;
   * `seeds` are the taint sources that name a variable.
   *
   * Taint is followed through the sink's method top to bottom, last
   * assignment wins. The sink text is then read without its string literals
   * and without the sanitizer calls for `type`; a tainted, uncredited name
   * left over is a raw operand.
   */
  rawTaintReaches(
    type: string,
    sinkLine: number,
    credited: ReadonlySet<string>,
    seeds: ReadonlyArray<{ variable: string; line: number }>,
  ): boolean {
    if (seeds.length === 0) return false;
    const method = this.methodAt(sinkLine);
    const from = method?.start_line ?? 1;
    const tainted = new Set<string>();
    const stmts = this.statements(from, sinkLine);
    for (let i = 0; i < stmts.length; i++) {
      const st = stmts[i];
      const end = i + 1 < stmts.length ? stmts[i + 1].line : sinkLine;
      const m = ASSIGN_RE.exec(st.text);
      if (m) {
        const rhs = withoutStringLiterals(m[2]);
        if ([...tainted].some(v => mentions(rhs, v))) tainted.add(m[1]);
        else tainted.delete(m[1]);
      }
      for (const s of seeds) if (s.line >= st.line && s.line < end) tainted.add(s.variable);
    }
    if (tainted.size === 0) return false;
    const rest = this.withoutSanitizerCalls(type, this.receivedOperands(type, sinkLine));
    // A sanitizer spelled as a chain or a ternary on the name itself
    // (`x.Replace("(", …)`, `p.StartsWith(root) ? p : null`) is not a call
    // that can be cut out; it covers the name it is written on.
    if (this.builtinSanitizes(type, rest)) return false;
    for (const v of tainted) if (!credited.has(v) && mentions(rest, v)) return true;
    return false;
  }

  /**
   * The operands a sink on `sinkLine` receives, string literals blanked. For a
   * property sink (`searcher.Filter = rhs;`) that is the right-hand side. For
   * a call sink it is the call's arguments, so a tainted receiver or cast
   * target (`((XmlDocument)ctx).SelectSingleNode(q)`) is not an operand. The
   * last call on the line is the sink only when it is not itself a sanitizer:
   * in `x.Filter = Escape(input);` it is the sanitizer (cognium-dev#643).
   */
  private receivedOperands(type: string, sinkLine: number): string {
    const text = withoutStringLiterals(this.sinkText(sinkLine)).replace(/\s*;?\s*(?:\/\/.*)?$/, '');
    const property = /^\s*[A-Za-z_][\w.]*\.[A-Za-z_]\w*\s*=(?!=)\s*(.*)$/.exec(text);
    if (property) return property[1];
    if (!text.endsWith(')')) return text;
    const args = lastCallArguments(text);
    if (args === null) return text;
    const open = text.length - args.length - 2;
    const callStart = text.slice(0, open).search(/[A-Za-z_][\w.]*\s*$/);
    const lastCall = callStart < 0 ? '' : text.slice(callStart);
    if (lastCall && this.withoutSanitizerCalls(type, lastCall).trim() === '') return text;
    return args;
  }

  /** `text` with every sanitizer call for `type`, arguments included, removed. */
  private withoutSanitizerCalls(type: string, text: string): string {
    const res: RegExp[] = [];
    for (const { re, type: t } of this.sanitizers) if (t === type) res.push(re);
    for (const name of this.helpers(type)) res.push(new RegExp(`(?<![\\w.])${escapeRegex(name)}\\s*\\(`));
    let out = text;
    for (const re of res) {
      for (let guard = 0; guard < 16; guard++) {
        const m = re.exec(out);
        if (!m) break;
        if (!m[0].endsWith('(')) {
          // The pattern matched the whole call.
          out = out.slice(0, m.index) + out.slice(m.index + m[0].length);
          continue;
        }
        const open = m.index + m[0].length - 1;
        const inner = insideParens(out, open);
        if (inner === null) break;
        out = out.slice(0, m.index) + out.slice(open + inner.length + 2);
      }
    }
    return out;
  }

  /**
   * The text of the statement at `line` that a sink call can be in: for
   * `if (COND) sink(x);` that is `sink(x);`, without the condition. A name
   * that only appears in the condition is not something the sink receives.
   */
  sinkText(line: number): string {
    const text = this.lines[line - 1] ?? '';
    const guarded = leadingIf(text);
    return guarded && guarded.rest !== '' ? guarded.rest : text;
  }

  // -------------------------------------------------------------------------
  // Guards
  // -------------------------------------------------------------------------

  /** Variables a condition proves to hold only letters, digits, `_` and `-`. */
  private allowlistVars(cond: string): string[] {
    const out: string[] = [];
    const anchored = new RegExp(
      `\\bRegex\\s*\\.\\s*IsMatch\\s*\\(\\s*(${IDENT})\\s*,\\s*@?"\\^\\[(?:[A-Za-z0-9_\\- ]|\\\\w|\\\\d)+\\](?:[+*]|\\{\\d+(?:,\\d*)?\\})\\$"`, 'g');
    for (const m of cond.matchAll(anchored)) out.push(m[1]);
    const methodGroup = new RegExp(`(${IDENT})\\s*\\.\\s*All\\s*\\(\\s*char\\s*\\.\\s*Is(?:LetterOrDigit|Digit|Letter)\\s*\\)`, 'g');
    for (const m of cond.matchAll(methodGroup)) out.push(m[1]);
    const lambda = new RegExp(`(${IDENT})\\s*\\.\\s*All\\s*\\(\\s*(${IDENT})\\s*=>`, 'g');
    for (const m of cond.matchAll(lambda)) {
      const open = cond.indexOf('(', m.index + m[1].length);
      const body = insideParens(cond, open)?.replace(new RegExp(`^\\s*${m[2]}\\s*=>`), '') ?? '';
      const c = escapeRegex(m[2]);
      const residue = body
        .replace(new RegExp(`char\\s*\\.\\s*Is(?:LetterOrDigit|Digit|Letter)\\s*\\(\\s*${c}\\s*\\)`, 'g'), '')
        .replace(new RegExp(`${c}\\s*==\\s*'[_\\-]'`, 'g'), '')
        .replace(/\|\||\s/g, '');
      if (residue === '') out.push(m[1]);
    }
    return out;
  }

  /** Variables a condition proves to be numeric (`int.TryParse(x, out _)`). */
  private numericVars(cond: string, parsedFrom: Map<string, string>): string[] {
    const out: string[] = [];
    const tryParse = new RegExp(
      `\\b(?:int|long|short|byte|uint|ulong|decimal|double|float|Int32|Int64|Guid)\\s*\\.\\s*TryParse\\s*\\(\\s*(${IDENT})\\s*,`, 'g');
    for (const m of cond.matchAll(tryParse)) out.push(m[1]);
    for (const [parsed, from] of parsedFrom) {
      if (new RegExp(`(?<![\\w])${escapeRegex(parsed)}\\s*(?:!=\\s*null|\\.\\s*HasValue)\\b`).test(cond)) out.push(from);
    }
    return out;
  }

  /** Variables proven local by `Url.IsLocalUrl(x)` (cognium-dev#275/#946). */
  private localUrlVars(cond: string): string[] {
    const out: string[] = [];
    for (const m of cond.matchAll(/\b(?:Url\s*\.\s*)?IsLocalUrl\s*\(\s*([A-Za-z_]\w*)\s*\)/g)) {
      out.push(m[1]);
    }
    return out;
  }

  /** Variables whose host a condition compares against a constant or an allowlist. */
  private hostVars(cond: string, hostOf: Map<string, string>): string[] {
    const out: string[] = [];
    const compares = (expr: string): boolean => {
      const e = escapeRegex(expr).replace(/\\ /g, '\\s*');
      return (
        new RegExp(`${e}\\s*==\\s*@?"[^"]+"`).test(cond) ||
        new RegExp(`@?"[^"]+"\\s*==\\s*${e}`).test(cond) ||
        new RegExp(`${e}\\s*\\.\\s*Equals\\s*\\(`).test(cond) ||
        new RegExp(`\\.\\s*Contains\\s*\\(\\s*${e}\\s*[),]`).test(cond) ||
        new RegExp(`\\bIndexOf\\s*\\([^()]*,\\s*${e}\\s*\\)\\s*>=\\s*0`).test(cond)
      );
    };
    const direct = new RegExp(`new\\s+(?:System\\s*\\.\\s*)?Uri\\s*\\(\\s*(${IDENT})\\s*${URI_KIND_ARG}\\)\\s*\\.\\s*Host\\b`, 'g');
    for (const m of cond.matchAll(direct)) {
      if (compares(m[0])) out.push(m[1]);
    }
    for (const [hostVar, from] of hostOf) {
      if (mentions(cond, hostVar) && compares(hostVar)) out.push(from);
    }
    return out;
  }

  /**
   * Same-file methods that are guards of `kind` on one of their parameters:
   * `static bool IsAllowed(string c) { return Array.IndexOf(Allowed, new Uri(c).Host) >= 0; }`.
   * Maps the method name to the position of the validated parameter.
   */
  private guardHelpers(kind: GuardKind): Map<string, number> {
    const cached = this.guardHelperCache.get(kind);
    if (cached) return cached;
    const map = new Map<string, number>();
    this.guardHelperCache.set(kind, map);
    for (const m of this.methods) {
      const signature = this.lines[m.start_line - 1] ?? '';
      const open = signature.indexOf('(', signature.indexOf(m.name));
      const params = open === -1 ? null : insideParens(signature, open);
      if (!params) continue;
      const names = params.split(',').map(p => p.trim().split(/\s+/).pop() ?? '');
      const returns = this.returnExprs(m);
      if (returns.length !== 1) continue;
      const proven = this.provenBy(kind, returns[0].expr, new Map(), new Map(), false);
      const pos = names.findIndex(n => proven.includes(n));
      if (pos !== -1) map.set(m.name, pos);
    }
    return map;
  }

  private provenBy(
    kind: GuardKind,
    cond: string,
    parsedFrom: Map<string, string>,
    hostOf: Map<string, string>,
    withHelpers: boolean,
  ): string[] {
    const out =
      kind === 'allowlist' ? this.allowlistVars(cond)
      : kind === 'numeric' ? this.numericVars(cond, parsedFrom)
      : kind === 'localUrl' ? this.localUrlVars(cond)
      : this.hostVars(cond, hostOf);
    if (withHelpers) {
      for (const [name, pos] of this.guardHelpers(kind)) {
        for (const call of cond.matchAll(new RegExp(`(?<![\\w.])${escapeRegex(name)}\\s*\\(`, 'g'))) {
          const args = insideParens(cond, call.index + call[0].length - 1)?.split(',') ?? [];
          const arg = args[pos]?.trim();
          if (arg && new RegExp(`^${IDENT}$`).test(arg)) out.push(arg);
        }
      }
    }
    return out;
  }

  /**
   * The variables a check dominating `sinkLine` proves safe for `type`.
   *
   * Recognised checks:
   *   - allowlist: anchored `Regex.IsMatch(x, "^[A-Za-z0-9_]+$")`, `x.All(char.IsLetterOrDigit)`;
   *   - numeric:   `int.TryParse(x, out _)`, or `p != null` where `p = int.Parse(x)`;
   *   - host (ssrf only): `new Uri(x).Host == "api.example.com"`, an allowlist
   *     `Contains` / `IndexOf` of that host.
   * directly, through a `bool` or host variable, or through a same-file helper.
   *
   * A check dominates the sink when the sink is the body of the `if`, is
   * inside its block, or follows an early exit on the negated check
   * (`if (!ok) return;`).
   */
  guardedVarsAt(type: string, sinkLine: number): Set<string> {
    const kinds: GuardKind[] = [];
    if (INERT_WHEN_ALPHANUMERIC.has(type)) kinds.push('allowlist', 'numeric');
    if (type === 'ssrf') kinds.push('host');
    // A redirect target whose host equals a constant (or an allowlisted host)
    // can only go to that host (#946), the same proof as for ssrf.
    if (type === 'open_redirect') kinds.push('localUrl', 'host');
    const proven = new Set<string>();
    if (kinds.length === 0) return proven;

    const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
    const before = this.statements(scopeStart, sinkLine);
    const boolOf = new Map<string, string>();     // b = <condition>
    const parsedFrom = new Map<string, string>(); // p = int.Parse(x)
    const hostOf = new Map<string, string>();     // h = new Uri(x).Host
    const parseAnywhere = new RegExp(
      `(${IDENT})\\s*=\\s*(?:\\([^)]*\\)\\s*)?(?:int|long|short|byte|uint|ulong|decimal|double|float|Int32|Int64)\\s*\\.\\s*Parse\\s*\\(\\s*(${IDENT})\\s*[,)]`, 'g');
    for (const st of before) {
      // `try { p = int.Parse(x); }` keeps the assignment off the line start.
      for (const p of st.text.matchAll(parseAnywhere)) parsedFrom.set(p[1], p[2]);
      const m = ASSIGN_RE.exec(st.text);
      if (!m) continue;
      const [, lhs, rhs] = m;
      const parse = new RegExp(`^(?:\\([^)]*\\)\\s*)?(?:int|long|short|byte|uint|ulong|decimal|double|float|Int32|Int64)\\s*\\.\\s*Parse\\s*\\(\\s*(${IDENT})\\s*[,)]`).exec(rhs);
      if (parse) parsedFrom.set(lhs, parse[1]);
      const host = new RegExp(`^new\\s+(?:System\\s*\\.\\s*)?Uri\\s*\\(\\s*(${IDENT})\\s*${URI_KIND_ARG}\\)\\s*\\.\\s*Host$`).exec(rhs.trim());
      if (host) hostOf.set(lhs, host[1]);
      boolOf.set(lhs, rhs);
    }

    const credit = (cond: string): void => {
      // A bare variable stands for the condition it was assigned.
      const resolved = new RegExp(`^${IDENT}$`).test(cond) ? boolOf.get(cond) ?? cond : cond;
      for (const kind of kinds) {
        for (const v of this.provenBy(kind, resolved, parsedFrom, hostOf, true)) proven.add(v);
      }
    };

    // (i) the sink is the body of an `if` on its own line.
    const own = leadingIf(this.lines[sinkLine - 1] ?? '');
    if (own && !own.cond.startsWith('!')) credit(own.cond);

    // (ii) the sink is inside the block of an `if`.
    let depth = 0;
    for (let i = sinkLine - 1; i >= scopeStart; i--) {
      const text = this.lines[i - 1] ?? '';
      for (let c = text.length - 1; c >= 0; c--) {
        if (text[c] === '}') depth++;
        else if (text[c] === '{') {
          if (depth > 0) { depth--; continue; }
          let header = text.slice(0, c);
          for (let h = i - 1; header.trim() === '' && h >= scopeStart; h--) header = this.lines[h - 1] ?? '';
          const enclosing = leadingIf(header);
          if (enclosing && !enclosing.cond.startsWith('!')) credit(enclosing.cond);
        }
      }
    }

    // (iii) an early exit on the negated check, earlier in the method.
    for (let i = scopeStart; i < sinkLine; i++) {
      const guard = leadingIf(this.lines[i - 1] ?? '');
      if (!guard) continue;
      let rest = guard.rest;
      for (let n = i + 1; rest === '' && n < sinkLine; n++) rest = (this.lines[n - 1] ?? '').trim();
      if (!EXITS_RE.test(rest)) continue;
      if (guard.cond.startsWith('!')) {
        // `!(a == b)` drops the wrapping parentheses with the `!`; `!F(x)` keeps its call.
        const inner = guard.cond.slice(1).trim();
        const wrapped = inner.startsWith('(') && insideParens(inner, 0)?.length === inner.length - 2;
        credit(wrapped ? inner.slice(1, -1) : inner);
      }
      else if (/!=/.test(guard.cond) && !/[|&]/.test(guard.cond)) credit(guard.cond.replace('!=', '=='));
    }

    // (iv) the sink sits on the true side of a ternary on its own line,
    // `return host == "app.example.com" ? Redirect(input) : Redirect("/home");`
    // (#946). A value is credited only when the false side does not use it.
    const ternary = splitTernary(this.sinkText(sinkLine));
    if (ternary && !ternary.cond.startsWith('!')) {
      const before = new Set(proven);
      proven.clear();
      credit(ternary.cond);
      const fromTernary = [...proven].filter(v => !before.has(v) && mentions(ternary.whenTrue, v) && !mentions(ternary.whenFalse, v));
      proven.clear();
      for (const v of before) proven.add(v);
      for (const v of fromTernary) proven.add(v);
    }
    return proven;
  }

  /**
   * `StringBuilder`s that hold only safe text at `sinkLine`: every write to
   * the builder before the sink is made of string literals and `credited`
   * names. One write with anything else and the builder is not credited, so
   * `sb.Append(validated); sb.Append(raw);` stays tainted.
   *
   * This is how a guard on a value reaches a sink that receives the builder
   * the value was appended to (`if (parsed != null) { sb.Append(data); Compile(sb.ToString()); }`).
   */
  safeBuilders(credited: ReadonlySet<string>, sinkLine: number): Set<string> {
    const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
    const onlySafe = (expr: string): boolean => {
      const idents = expr
        .replace(/\$?@?"(?:[^"\\]|\\.)*"/g, ' ')
        .replace(/'(?:[^'\\]|\\.)'/g, ' ')
        .replace(/\.\s*[A-Za-z_]\w*\s*\(\s*\)/g, ' ')   // x.ToString()
        .match(/[A-Za-z_]\w*/g) ?? [];
      return idents.every(id => credited.has(id));
    };
    const state = new Map<string, boolean>();   // builder -> still safe
    const declRe = new RegExp(`\\b(?:StringBuilder|var)\\s+(${IDENT})\\s*=\\s*new\\s+(?:System\\s*\\.\\s*Text\\s*\\.\\s*)?StringBuilder\\s*\\(`);
    const writeRe = new RegExp(`^\\s*(${IDENT})\\s*\\.\\s*(?:Append|AppendLine|AppendFormat|Insert)\\s*\\(`);
    for (const st of this.statements(scopeStart, sinkLine)) {
      const decl = declRe.exec(st.text);
      if (decl) {
        const args = insideParens(st.text, decl.index + decl[0].length - 1) ?? '';
        state.set(decl[1], onlySafe(args));
        continue;
      }
      const write = writeRe.exec(st.text);
      if (write && state.has(write[1])) {
        const args = insideParens(st.text, write[0].length - 1);
        if (args === null || !onlySafe(args)) state.set(write[1], false);
      }
    }
    return new Set([...state].filter(([, safe]) => safe).map(([name]) => name));
  }

  /**
   * True when what leaves on `line` has been sanitized or validated for some
   * sink type. Used for the untyped "tainted data reaches an external call"
   * fallback, which has no sink type of its own to ask about.
   */
  creditedOnLine(line: number, seeds: ReadonlyArray<{ variable: string; line: number }> = []): boolean {
    const text = this.sinkText(line);
    const types = new Set(CSHARP_SANITIZER_RES.map(r => r.type));
    for (const t of INERT_WHEN_ALPHANUMERIC) types.add(t);
    types.add('ssrf');
    for (const type of types) {
      const credited = new Set([...this.sanitizedVarsAt(type, line), ...this.guardedVarsAt(type, line)]);
      for (const v of this.safeBuilders(credited, line)) credited.add(v);
      const covered = this.sanitizes(type, text) || [...credited].some(v => mentions(text, v));
      if (covered && !this.rawTaintReaches(type, line, credited, seeds)) return true;
    }
    return this.fixedHostRequest(line);
  }

  // -------------------------------------------------------------------------
  // SSRF: constant host
  // -------------------------------------------------------------------------

  /**
   * True when the request on `sinkLine` goes to a constant host: the URL
   * argument starts with a string literal holding the whole authority, as in
   * `GetAsync("https://api.internal.example.com/?x=" + v)`. Input can then only
   * extend the path or query. The literal must be the first operand of the
   * argument, and must end the authority (`/`, `?` or `#` after the host), or
   * `"https://api.example.com" + x` would let `x = ".evil.org"` move the host.
   *
   * `SendAsync(request)` is the same question one hop earlier: the destination
   * is the `HttpRequestMessage` URI, not the request object. A compile-time
   * URI with taint only on `Content` / headers is not SSRF (#1662).
   */
  fixedHostRequest(sinkLine: number): boolean {
    const fixedLiteral = '\\$?@?"https?:\\/\\/[A-Za-z0-9.\\-]+(?::\\d+)?[\\/?#][^"]*"';
    const text = this.lines[sinkLine - 1] ?? '';
    const argStart = `\\(\\s*(?:new\\s+(?:System\\s*\\.\\s*)?Uri\\s*\\(\\s*)?`;
    if (new RegExp(argStart + fixedLiteral).test(text)) return true;
    // The URL was built into a variable first.
    const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
    const fixed = new Set<string>();
    for (const st of this.statements(scopeStart, sinkLine)) {
      const m = ASSIGN_RE.exec(st.text);
      if (!m) continue;
      if (new RegExp('^(?:new\\s+(?:System\\s*\\.\\s*)?Uri\\s*\\(\\s*)?' + fixedLiteral).test(m[2].trim())) fixed.add(m[1]);
      else fixed.delete(m[1]);
    }
    for (const v of fixed) {
      if (new RegExp(argStart + escapeRegex(v) + '\\s*[,)]').test(text)) return true;
    }
    return this.fixedHostHttpRequestMessage(sinkLine);
  }

  /**
   * `client.SendAsync(request)` whose `HttpRequestMessage` destination is a
   * literal or const. Taint on `Content` or headers does not move the host.
   */
  private fixedHostHttpRequestMessage(sinkLine: number): boolean {
    const text = this.callTextAt(sinkLine);
    const send = /\b([A-Za-z_]\w*)\s*\.\s*SendAsync\s*\(/.exec(text);
    if (!send) return false;
    const open = text.indexOf('(', send.index + send[0].length - 1);
    if (open < 0) return false;
    const args = insideParens(text, open);
    if (args === null) return false;
    const requestExpr = (splitTopLevelArgs(args)[0] ?? '').trim();
    if (!requestExpr) return false;
    const client = send[1];

    if (/^new\s+(?:System\s*\.\s*Net\s*\.\s*Http\s*\.\s*)?HttpRequestMessage\b/.test(requestExpr)) {
      return this.httpRequestMessageExprHasFixedHost(requestExpr, sinkLine, client, null);
    }
    if (!/^[A-Za-z_]\w*$/.test(requestExpr)) return false;
    return this.namedHttpRequestMessageHasFixedHost(requestExpr, sinkLine, client);
  }

  private namedHttpRequestMessageHasFixedHost(name: string, sinkLine: number, client: string): boolean {
    const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
    let constructed: string | null = null;
    let requestUriWrite: string | null = null;
    const assignRe = new RegExp(
      `\\b(?:var|HttpRequestMessage)\\s+${escapeRegex(name)}\\s*=\\s*(.+)$|\\b${escapeRegex(name)}\\s*=(?!=)\\s*(.+)$`,
    );
    const uriWriteRe = new RegExp(`\\b${escapeRegex(name)}\\s*\\.\\s*RequestUri\\s*=(?!=)\\s*(.+)$`);
    for (const st of this.statements(scopeStart, sinkLine)) {
      const uriWrite = uriWriteRe.exec(st.text);
      if (uriWrite) {
        requestUriWrite = stripStatementTail(uriWrite[1]);
        continue;
      }
      const assigned = assignRe.exec(st.text);
      if (!assigned) continue;
      const rhs = stripStatementTail(assigned[1] ?? assigned[2] ?? '');
      if (/^new\s+(?:System\s*\.\s*Net\s*\.\s*Http\s*\.\s*)?HttpRequestMessage\b/.test(rhs)) {
        constructed = rhs;
        requestUriWrite = null;
      } else {
        constructed = null;
        requestUriWrite = null;
      }
    }
    if (requestUriWrite !== null) {
      return this.uriExprHasFixedHost(requestUriWrite, sinkLine, client);
    }
    if (!constructed) return false;
    return this.httpRequestMessageExprHasFixedHost(constructed, sinkLine, client, name);
  }

  private httpRequestMessageExprHasFixedHost(
    expr: string,
    sinkLine: number,
    client: string,
    name: string | null,
  ): boolean {
    const open = expr.indexOf('(');
    const args = open >= 0 ? insideParens(expr, open) : '';
    const parts = args !== null && args !== undefined ? splitTopLevelArgs(args) : [];
    let uriExpr: string | null = parts.length >= 2 ? parts[1].trim() : null;
    const initUri = /\bRequestUri\s*=\s*([^,}]+)/.exec(expr);
    if (initUri) uriExpr = initUri[1].trim();
    if (name) {
      const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
      const uriWriteRe = new RegExp(`\\b${escapeRegex(name)}\\s*\\.\\s*RequestUri\\s*=(?!=)\\s*(.+)$`);
      for (const st of this.statements(scopeStart, sinkLine)) {
        const uriWrite = uriWriteRe.exec(st.text);
        if (uriWrite) uriExpr = stripStatementTail(uriWrite[1]);
      }
    }
    if (uriExpr) return this.uriExprHasFixedHost(uriExpr, sinkLine, client);
    // Parameterless construction with no RequestUri: destination is BaseAddress.
    return this.clientHasConstBaseAddress(client);
  }

  private uriExprHasFixedHost(expr: string, sinkLine: number, client: string): boolean {
    let e = expr.trim();
    while (e.startsWith('(')) e = e.slice(1).trim();
    while (e.endsWith(')')) e = e.slice(0, -1).trim();
    const uriCtor = /^new\s+(?:System\s*\.\s*)?Uri\s*\(/.exec(e);
    if (uriCtor) {
      const inner = insideParens(e, uriCtor[0].length - 1);
      if (inner === null) return false;
      return this.uriExprHasFixedHost(splitTopLevelArgs(inner)[0] ?? '', sinkLine, client);
    }
    if (this.literalFixesHost(e)) return true;
    if (this.relativeLiteralWithConstBase(e, client)) return true;
    if (/^[A-Za-z_]\w*$/.test(e)) {
      const bound = this.constantUriBinding(e, sinkLine);
      if (bound === null) return false;
      if (this.literalFixesHost(`"${bound}"`)) return true;
      return this.relativeLiteralWithConstBase(`"${bound}"`, client);
    }
    return false;
  }

  /** Complete-authority literal, optionally followed by a path/query concat. */
  private literalFixesHost(expr: string): boolean {
    const m = /^\s*\$?@?"(https?:\/\/[A-Za-z0-9.\-]+(?::\d+)?[/?#][^"]*)"/.exec(expr);
    return m !== null;
  }

  private relativeLiteralWithConstBase(expr: string, client: string): boolean {
    const m = /^\s*\$?@?"([^"]*)"/.exec(expr);
    if (!m) return false;
    const lit = m[1];
    if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(lit) || lit.startsWith('//')) return false;
    return this.clientHasConstBaseAddress(client);
  }

  private clientHasConstBaseAddress(client: string): boolean {
    const constUri = String.raw`new\s+(?:System\s*\.\s*)?Uri\s*\(\s*\$?@?"https?:\/\/[A-Za-z0-9.\-]+(?::\d+)?[\/?#][^"]*"`;
    const decl = new RegExp(
      String.raw`\b(?:var|HttpClient)\s+${escapeRegex(client)}\s*=\s*new\s+HttpClient\s*(?:\([^)]*\)\s*)?\{[^}]*\bBaseAddress\s*=\s*${constUri}`,
    );
    const assign = new RegExp(
      String.raw`\b${escapeRegex(client)}\s*\.\s*BaseAddress\s*=\s*${constUri}`,
    );
    return this.lines.some(line => decl.test(line) || assign.test(line));
  }

  /**
   * Compile-time string value of `name` at `sinkLine`: a `const` / `readonly`
   * field, or a local assigned a string literal and not overwritten.
   */
  private constantUriBinding(name: string, sinkLine: number): string | null {
    const fieldRe = new RegExp(
      String.raw`\b(?:const|readonly)\s+string\s+${escapeRegex(name)}\s*=\s*\$?@?"([^"]*)"`,
    );
    for (const line of this.lines) {
      const m = fieldRe.exec(line);
      if (m) return m[1];
    }
    const scopeStart = this.methodAt(sinkLine)?.start_line ?? 1;
    let bound: string | null = null;
    const localRe = new RegExp(
      String.raw`\b(?:var|string|String)\s+${escapeRegex(name)}\s*=\s*\$?@?"([^"]*)"|\b${escapeRegex(name)}\s*=(?!=)\s*(.+)$`,
    );
    for (const st of this.statements(scopeStart, sinkLine)) {
      const m = localRe.exec(st.text);
      if (!m) continue;
      if (m[1] !== undefined) bound = m[1];
      else {
        const lit = /^\$?@?"([^"]*)"\s*;?$/.exec((m[2] ?? '').trim());
        bound = lit ? lit[1] : null;
      }
    }
    return bound;
  }

  /** Sink statement text, joined across lines until `SendAsync(...)` closes. */
  private callTextAt(line: number): string {
    let text = this.sinkText(line);
    const balance = (s: string): number => {
      let depth = 0;
      let inStr = false;
      for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (inStr) {
          if (ch === '\\') i++;
          else if (ch === '"') inStr = false;
          continue;
        }
        if (ch === '"') inStr = true;
        else if (ch === '(') depth++;
        else if (ch === ')') depth--;
      }
      return depth;
    };
    let i = line;
    while (balance(text) > 0 && i < this.lines.length && i < line + 8) {
      i++;
      text += ' ' + (this.lines[i - 1] ?? '').trim();
    }
    return text;
  }
}

/** Drop a trailing `;` and a following `//` comment without eating `://` in a URL. */
function stripStatementTail(text: string): string {
  let t = text.trim();
  const comment = t.indexOf('//');
  if (comment >= 0 && !t.slice(0, comment).includes('"')) t = t.slice(0, comment).trim();
  if (t.endsWith(';')) t = t.slice(0, -1).trim();
  return t;
}

/** Split a C# argument list on top-level commas, ignoring nested calls and strings. */
function splitTopLevelArgs(argText: string): string[] {
  const out: string[] = [];
  let start = 0;
  let depth = 0;
  let inStr = false;
  for (let i = 0; i < argText.length; i++) {
    const ch = argText[i];
    if (inStr) {
      if (ch === '\\') i++;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '(' || ch === '{' || ch === '[') depth++;
    else if (ch === ')' || ch === '}' || ch === ']') depth--;
    else if (ch === ',' && depth === 0) {
      out.push(argText.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = argText.slice(start).trim();
  if (last) out.push(last);
  return out;
}
