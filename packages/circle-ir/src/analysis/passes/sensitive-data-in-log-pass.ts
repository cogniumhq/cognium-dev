/**
 * Pass: sensitive-data-in-log (CWE-532, category: security)
 *
 * Pattern pass for JavaScript / TypeScript, Java, Python and Go: a
 * secret-named value (password, client secret, API key, access / refresh /
 * ID / session token, private key, `Authorization` header, SSN, credit card
 * number) is written to a log call as is.
 *
 * Log calls recognised (JavaScript / TypeScript):
 *   - `console.{log,info,warn,error,debug,trace}(...)`
 *   - `<logger>.{log,info,warn,warning,error,debug,trace,fatal,verbose,critical}(...)`
 *     where the receiver's last segment is `log`, `logger`, `_log`, `_logger`
 *     or ends in `Logger` (`this.logger`, `appLogger`, `ctx.log`)
 *   - bare `log(...)`, `logLine(...)`, `logInfo / logWarn / logWarning /
 *     logError / logDebug / logTrace(...)`
 *
 * Java: the same logger receivers (`LOG`, `LOGGER`, `log`, `this.logger`)
 * with the slf4j / log4j methods plus java.util.logging's `severe`,
 * `config`, `fine`, `finer`, `finest`. A no-argument getter whose name is a
 * secret (`user.getPassword()`) counts as the value; `String.valueOf(x)` and
 * the arguments of `String.format(fmt, ...)` are followed.
 *
 * Python: `logging.<level>(...)` and the logger receivers above, with
 * `debug`, `info`, `warning`, `warn`, `error`, `exception`, `critical`,
 * `fatal`, `log`. f-string substitutions (`f"{password!r}"`), `%` operands
 * (`"pw=%s" % password`), `"...".format(...)` arguments (positional or
 * keyword), `extra=` values and `str(x)` / `repr(x)` are followed; other
 * keyword arguments (`exc_info=`, `stack_info=`) are not.
 *
 * Go: stdlib `log.Print*` / `Fatal*` / `Panic*`, `slog`, `logrus`
 * (including `WithField` / `WithFields`), zap (`Logger` / `SugaredLogger`
 * methods such as `Infow` / `Errorf`, `zap.S()` / `zap.L()`), `glog`, `klog`.
 * `fmt.Sprint*` arguments, `string(x)`, field helpers such as
 * `zap.String(k, v)` / `slog.Any(k, v)` and `logrus.Fields{...}` values
 * are followed. zerolog's `log.Info().Str(k, v)` counts as well.
 *
 * Console output is a log once the program runs as a service, so
 * `System.out` / `System.err`, Python's `print` and `sys.stdout.write`, and
 * Go's `fmt.Print*`, `fmt.Fprint*(os.Stdout | os.Stderr, …)` and `println`
 * count too. They do not count in a file of a command line tool (one that
 * imports an argument parser or asks for a password on the terminal), where
 * the console is the screen of the person who runs it.
 *
 * A value counts only when the secret reaches the log text unchanged:
 *   - the argument itself is a reference (`password`, `user.password`,
 *     `process.env.DB_PASSWORD`, `req.headers['authorization']`, `this.apiKey!`,
 *     `token as string`);
 *   - a template-literal substitution (`` `key=${apiKey}` ``);
 *   - an operand of a string `+` concatenation;
 *   - an object-literal value or shorthand (`{ password }`, `{ pw: user.password }`);
 *   - an array element;
 *   - the first argument of `JSON.stringify(...)` or `String(...)`;
 *   - a read by a literal name (`request.getParameter("password")`,
 *     `r.FormValue("passwd")`, `os.getenv("DB_PASSWORD")`,
 *     `request.form.get("password")`).
 *
 * Precision (abstain rather than guess):
 *   - Any other call around the value (`mask(apiKey)`, `hash(password)`,
 *     `apiKey.slice(0, 4)`), a member read past the secret (`password.length`,
 *     `token.expiresAt`), `typeof`, `!`, comparisons and ternaries are not
 *     followed: they log a derived value, not the secret.
 *   - Names are matched whole, after dropping `_` / `-` / `$` and case:
 *     `passwordHash`, `tokenCount`, `secretName`, `apiKeyId`, `pageToken`,
 *     `passwordResetUrl` do not match. A bare `token` does not match either
 *     (lexer and pagination tokens), nor does `credential` (WebAuthn
 *     credentials are public), nor `cookie`.
 *   - The short words `pass` and `pwd` (`newPass`, `userPwd`) also mean a
 *     pass of a compiler, a passed test or a directory. They count only in a
 *     file that names a password in full elsewhere, and not when the name
 *     counts passes (`firstPass`, `testPass`) or the file reads the current directory.
 *   - Flag-like names (`isSecret`, `hasPassword`, `showPassword`,
 *     `requirePassword`) do not match.
 *   - String literals never match (`console.log('password reset sent')`).
 *   - Receivers that are not loggers (`Math.log`, `catalog.log`, `res.json`)
 *     are not sinks.
 *
 * Out of scope: a whole object logged by reference (`logger.info(user)`),
 * secrets reaching a log through an intermediate variable, logger-side
 * redaction configured elsewhere (pino `redact`, a logback mask converter),
 * and languages other than the four above.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestFile } from './scan-secrets-pass.js';

const CONSOLE_METHODS: ReadonlySet<string> = new Set(['log', 'info', 'warn', 'error', 'debug', 'trace']);

const LOGGER_METHODS: ReadonlySet<string> = new Set([
  'log', 'info', 'warn', 'warning', 'error', 'debug', 'trace', 'fatal', 'verbose', 'critical',
]);

const LOGGER_RECEIVERS: ReadonlySet<string> = new Set(['log', 'logger', '_log', '_logger']);

const JS_LOGGER_RECEIVERS: ReadonlySet<string> = new Set([...LOGGER_RECEIVERS, 'winston']);

/** `LoggerFactory.getLogger(X.class)`, `logging.getLogger(__name__)`, `structlog.get_logger()`, used without a variable. */
const LOGGER_CALL_RE = /(?:^|\.)(?:getLogger|get_logger|createLogger)\([^()]*(?:\(\))?\)$/;

/** zerolog: `log.Info().Str("user", u)`. */
const ZEROLOG_EVENT_RE = /^(?:[\w.]*\.)?(?:log|logger)\.(?:Trace|Debug|Info|Warn|Error|Fatal|Panic|Log)\(\)/i;
const ZEROLOG_FIELDS: ReadonlySet<string> = new Set(['Str', 'Interface', 'Any', 'Bytes', 'Stringer']);

/** Imports that make a file a command line tool: argument parsers and password prompts. */
const COMMAND_LINE_RE: Readonly<Record<string, RegExp>> = {
  python: /^[ \t]*(?:import|from)\s+(?:argparse|optparse|getopt|getpass|click|typer|docopt|fire|django\.core\.management)\b/m,
  go: /"(?:flag|golang\.org\/x\/term|github\.com\/(?:spf13\/(?:cobra|pflag)|urfave\/cli(?:\/v\d+)?|alecthomas\/kingpin(?:\/v\d+)?))"/,
  java: /\bimport\s+(?:picocli|org\.apache\.commons\.cli|com\.beust\.jcommander|org\.kohsuke\.args4j)\.|\bSystem\s*\.\s*(?:in|console)\b/,
};

/** Java: slf4j / log4j / commons-logging plus java.util.logging levels. */
const JAVA_LOGGER_METHODS: ReadonlySet<string> = new Set([
  'info', 'warn', 'error', 'debug', 'trace', 'fatal', 'log',
  'severe', 'warning', 'config', 'fine', 'finer', 'finest',
]);

/** Python: `logging` module functions and `Logger` methods. */
const PYTHON_LOGGER_METHODS: ReadonlySet<string> = new Set([
  'debug', 'info', 'warning', 'warn', 'error', 'exception', 'critical', 'fatal', 'log',
]);

const PYTHON_LOGGER_RECEIVERS: ReadonlySet<string> = new Set(['logging']);

/** Go: stdlib log, slog, logrus, zap (plain and sugared), glog, klog. */
const GO_LOGGER_METHODS: ReadonlySet<string> = new Set([
  'Print', 'Printf', 'Println', 'Fatal', 'Fatalf', 'Fatalln', 'Panic', 'Panicf', 'Panicln',
  'Debug', 'Debugf', 'Debugw', 'Info', 'Infof', 'Infow', 'Warn', 'Warnf', 'Warnw',
  'Warning', 'Warningf', 'Error', 'Errorf', 'Errorw', 'Trace', 'Tracef',
  'Fatalw', 'Panicw', 'DPanic', 'DPanicf', 'DPanicw', 'Log', 'Logf',
  'DebugContext', 'InfoContext', 'WarnContext', 'ErrorContext',
  'With', 'WithField', 'WithFields',
]);

const GO_LOGGER_RECEIVERS: ReadonlySet<string> = new Set([
  'logrus', 'slog', 'glog', 'klog', 'sugar', 'zap.S()', 'zap.L()',
]);

const BARE_LOG_FUNCTIONS: ReadonlySet<string> = new Set([
  'log', 'logLine', 'logInfo', 'logWarn', 'logWarning', 'logError', 'logDebug', 'logTrace',
]);

/** Whole secret names, normalised (lower case, no `_` / `-` / `$`). */
const SECRET_NAMES: ReadonlySet<string> = new Set([
  'password', 'passwd', 'passphrase',
  'secret', 'clientsecret', 'apisecret', 'secretkey', 'secretaccesskey',
  'apikey', 'apitoken',
  'accesstoken', 'refreshtoken', 'idtoken', 'sessiontoken', 'authtoken', 'bearertoken',
  'privatekey', 'signingkey',
  'authorization',
  'ssn', 'socialsecuritynumber', 'creditcard', 'creditcardnumber', 'cardnumber', 'cvv',
]);

/** Suffixes that keep their meaning behind a qualifier (`dbPassword`, `webhookSecret`, `githubAccessToken`). */
const SECRET_SUFFIXES: readonly string[] = [
  'password', 'passwd', 'passphrase', 'secret', 'apikey', 'privatekey', 'accesstoken', 'refreshtoken',
];

/** Flag-like prefixes: `isSecret`, `hasPassword`, `showPassword`, `HAS_API_KEY`. */
const FLAG_PREFIXES: readonly string[] = [
  'is', 'has', 'show', 'should', 'need', 'needs', 'require', 'requires', 'allow', 'use',
  'min', 'max', 'num', 'no', 'with', 'without', 'enable', 'enabled', 'disable', 'valid', 'invalid', 'missing',
];

/** A password named in full: next to it `newPass` and `userPwd` are passwords as well. */
const PASSWORD_IN_FULL_RE = /passw(?:or)?d/i;
const CURRENT_DIRECTORY_RE = /\bgetcwd\b|\bGetwd\b|\bprocess\.cwd\b|\bPath\.cwd\b|\buser\.dir\b|["']PWD["']|\benv\.PWD\b/;
/** Words before `pass` that count or qualify a run (`firstPass`, `renderPass`, `testPass`). */
const RUN_WORDS: ReadonlySet<string> = new Set([
  'first', 'second', 'third', 'last', 'next', 'previous', 'prev', 'final', 'single', 'multi', 'one', 'two', 'per', 'each', 'every', 'nth',
  'test', 'tests', 'check', 'checks', 'did', 'does', 'can', 'will', 'must', 'total', 'count', 'render', 'shader', 'depth', 'shadow', 'by', 'boarding', 'season', 'to', 'not',
]);

const MAX_EXPR_LENGTH = 2000;
const MAX_DEPTH = 6;

/** Split an identifier into words: camelCase, snake_case, kebab-case, SCREAMING_CASE. */
function words(name: string): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < name.length; i++) {
    const ch = name[i];
    if (ch === '_' || ch === '-' || ch === '$') {
      if (cur) out.push(cur);
      cur = '';
      continue;
    }
    const prev = i > 0 ? name[i - 1] : '';
    const isUpper = ch >= 'A' && ch <= 'Z';
    const prevLower = (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9');
    if (isUpper && prevLower && cur) {
      out.push(cur);
      cur = '';
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out.map((w) => w.toLowerCase());
}

/** True when an identifier names a secret value (whole-name match, see header). */
export function isSecretName(name: string): boolean {
  if (!name || name.length < 3) return false;
  const ws = words(name);
  if (ws.length === 0) return false;
  if (ws.length > 1 && FLAG_PREFIXES.includes(ws[0])) return false;
  const norm = ws.join('');
  if (SECRET_NAMES.has(norm)) return true;
  return SECRET_SUFFIXES.some((s) => norm.length > s.length && norm.endsWith(s));
}

/** `newPass`, `db_pwd`, `pwd`: the short forms, for a file that also names a password in full. */
export function isShortPasswordName(name: string): boolean {
  const ws = words(name);
  const last = ws[ws.length - 1];
  if (last !== 'pass' && last !== 'pwd') return false;
  return ws.length === 1 || !(FLAG_PREFIXES.includes(ws[0]) || ws.slice(0, -1).some((w) => RUN_WORDS.has(w)));
}

function isIdentStart(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$';
}

function isIdentChar(ch: string): boolean {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

/** Index just past the string literal starting at `i` (quote at `s[i]`), or -1 if unterminated. */
function skipString(s: string, i: number): number {
  const q = s[i];
  for (let j = i + 1; j < s.length; j++) {
    if (s[j] === '\\') { j++; continue; }
    if (q === '`' && s[j] === '$' && s[j + 1] === '{') {
      const end = skipBalanced(s, j + 1);
      if (end < 0) return -1;
      j = end - 1;
      continue;
    }
    if (s[j] === q) return j + 1;
  }
  return -1;
}

/** Index just past the bracket group opening at `s[i]`, or -1 if unbalanced. */
function skipBalanced(s: string, i: number): number {
  const open = s[i];
  const close = open === '(' ? ')' : open === '[' ? ']' : '}';
  let depth = 0;
  for (let j = i; j < s.length; j++) {
    const ch = s[j];
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = skipString(s, j);
      if (end < 0) return -1;
      j = end - 1;
      continue;
    }
    if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) return j + 1;
    }
  }
  return -1;
}

/**
 * Split `s` at top-level occurrences of `sep` (`,` or `+`). Returns null when
 * the text cannot be scanned (unbalanced brackets / strings). For `+`, a `++`
 * or `+=` makes the whole expression unscannable (abstain).
 */
function splitTopLevel(s: string, sep: ',' | '+'): string[] | null {
  const parts: string[] = [];
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = skipString(s, i);
      if (end < 0) return null;
      i = end - 1;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      const end = skipBalanced(s, i);
      if (end < 0) return null;
      i = end - 1;
      continue;
    }
    if (ch === sep) {
      if (sep === '+' && (s[i + 1] === '+' || s[i + 1] === '=' || s[i - 1] === '+')) return null;
      parts.push(s.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(s.slice(start));
  return parts.map((p) => p.trim());
}

/** The `${...}` substitutions of a template literal (text between the backticks). */
function templateSubstitutions(s: string): string[] | null {
  const subs: string[] = [];
  for (let i = 1; i < s.length - 1; i++) {
    if (s[i] === '\\') { i++; continue; }
    if (s[i] === '$' && s[i + 1] === '{') {
      const end = skipBalanced(s, i + 1);
      if (end < 0) return null;
      subs.push(s.slice(i + 2, end - 1).trim());
      i = end - 1;
    }
  }
  return subs;
}

/** Strip TypeScript-only wrappers that leave the value unchanged: `x!`, `x as T`, `x satisfies T`, `(x)`. */
function stripTransparent(expr: string): string {
  let e = expr.trim();
  for (let guard = 0; guard < 8; guard++) {
    const before = e;
    const asIdx = Math.max(e.lastIndexOf(' as '), e.lastIndexOf(' satisfies '));
    if (asIdx > 0 && splitTopLevel(e.slice(0, asIdx), ',')?.length === 1) {
      const head = e.slice(0, asIdx).trim();
      // Only when the head is itself a plain reference (avoid cutting inside a larger expression).
      if (referenceTerminal(head) !== null) e = head;
    }
    if (e.endsWith('!') && !e.endsWith('!=')) e = e.slice(0, -1).trim();
    if (e.startsWith('(') && skipBalanced(e, 0) === e.length) e = e.slice(1, -1).trim();
    if (e === before) break;
  }
  return e;
}

/**
 * When `expr` is a plain reference — an identifier, optionally `this.`-rooted,
 * followed by `.name`, `?.name`, `!` or `['literal']` segments — return its
 * last segment's name. Otherwise null.
 */
function referenceTerminal(expr: string): string | null {
  const s = expr.trim();
  if (!s || !isIdentStart(s[0])) return null;
  let i = 0;
  const readIdent = (): string | null => {
    if (i >= s.length || !isIdentStart(s[i])) return null;
    const st = i;
    while (i < s.length && isIdentChar(s[i])) i++;
    return s.slice(st, i);
  };
  const first = readIdent();
  if (first === null) return null;
  let last = first;
  while (i < s.length) {
    if (s[i] === '!') { i++; continue; }
    if (s[i] === '.' || (s[i] === '?' && s[i + 1] === '.' && s[i + 2] !== '[')) {
      i += s[i] === '.' ? 1 : 2;
      const id = readIdent();
      if (id === null) return null;
      last = id;
      continue;
    }
    if (s[i] === '[' || (s[i] === '?' && s[i + 1] === '.' && s[i + 2] === '[')) {
      if (s[i] === '?') i += 2;
      const end = skipBalanced(s, i);
      if (end < 0) return null;
      const inner = s.slice(i + 1, end - 1).trim();
      const q = inner[0];
      if ((q !== '"' && q !== "'") || inner.length < 2 || inner[inner.length - 1] !== q) return null;
      const key = inner.slice(1, -1);
      for (const ch of key) if (!isIdentChar(ch) && ch !== '-') return null;
      last = key;
      i = end;
      continue;
    }
    return null;
  }
  return last;
}

function isJsLike(language: string): boolean {
  return language === 'javascript' || language === 'typescript';
}

/** Languages the pass covers. */
const LANGUAGES: ReadonlySet<string> = new Set(['javascript', 'typescript', 'java', 'python', 'go']);

/**
 * Python string-literal prefix (`f`, `rb`, `F`, ...) length when `e` starts
 * with a prefixed literal, 0 for an unprefixed literal, -1 when `e` does not
 * start with a string literal at all.
 */
function pythonPrefixLength(e: string): number {
  let i = 0;
  while (i < 2 && i < e.length && 'rRbBuUfF'.includes(e[i])) i++;
  if (e[i] === '"' || e[i] === "'") return i;
  return -1;
}

/**
 * Index just past the Python string literal starting at `i` (after any
 * prefix), handling triple quotes. -1 when unterminated.
 */
function skipPythonString(s: string, i: number): number {
  const q = s[i];
  const triple = s.slice(i, i + 3) === q + q + q;
  const close = triple ? q + q + q : q;
  for (let j = i + close.length; j < s.length; j++) {
    if (s[j] === '\\') { j++; continue; }
    if (s.startsWith(close, j)) return j + close.length;
  }
  return -1;
}

/** The expressions substituted into a Python f-string body (between the quotes). */
function fStringFields(body: string): string[] | null {
  const out: string[] = [];
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '{' && body[i + 1] === '{') { i++; continue; }
    if (ch !== '{') continue;
    const end = skipBalanced(body, i);
    if (end < 0) return null;
    let inner = body.slice(i + 1, end - 1);
    // Cut the conversion (`!r`) or format spec (`:>10`) at the top level.
    for (let j = 0; j < inner.length; j++) {
      const c = inner[j];
      if (c === '"' || c === "'") {
        const e2 = skipString(inner, j);
        if (e2 < 0) return null;
        j = e2 - 1;
        continue;
      }
      if (c === '(' || c === '[' || c === '{') {
        const e2 = skipBalanced(inner, j);
        if (e2 < 0) return null;
        j = e2 - 1;
        continue;
      }
      if ((c === '!' && inner[j + 1] !== '=') || (c === ':' && inner[j + 1] !== '=')) {
        inner = inner.slice(0, j);
        break;
      }
    }
    inner = inner.trim();
    // Self-documenting `{password=}` prints the value too.
    if (inner.endsWith('=') && !/[=!<>]=$/.test(inner)) inner = inner.slice(0, -1).trim();
    out.push(inner);
    i = end - 1;
  }
  return out;
}

/**
 * A read by a literal name: a request parameter, a form field, a header, an
 * environment variable or a setting. `get` alone reads anything (a text by
 * its key, too), so it needs a receiver that holds a request or settings.
 */
const NAMED_READ_ARGS_RE = /^\(\s*(["'])([\w.-]{3,60})\1\s*(?:,[^()]*)?\)$/;
const NAMED_READERS: ReadonlySet<string> = new Set([
  'getparameter', 'getheader', 'getenv', 'getproperty', 'formvalue', 'postformvalue', 'postform', 'param', 'queryparam', 'lookupenv',
]);
const HOLDS_NAMED_VALUES_RE =
  /(?:^|\.)_?(?:request|req|args|form|values|params|query|query_params|headers?|cookies|body|json|environ|env|session|config|settings|GET|POST|META|Query\(\)|get_json\(\)|cleaned_data|validated_data)$/i;

function namedRead(e: string): string | null {
  const open = e.lastIndexOf('(');
  const name = open < 0 ? undefined : NAMED_READ_ARGS_RE.exec(e.slice(open))?.[2];
  if (!name) return null;
  const callee = e.slice(0, open);
  const method = /(?<![A-Za-z_])[A-Za-z_]+$/.exec(callee)?.[0] ?? '';
  const receiver = callee.slice(0, callee.length - method.length).replace(/\.$/, '');
  const reads = NAMED_READERS.has(method.toLowerCase()) || (method.toLowerCase() === 'get' && HOLDS_NAMED_VALUES_RE.test(receiver));
  return reads ? name.slice(name.lastIndexOf('.') + 1) : null;
}

/**
 * The secret names that reach the log text unchanged through `expr`.
 * `shortNames` also counts `newPass` and `pwd` (see `isShortPasswordName`).
 */
export function secretsLogged(expr: string, language = 'typescript', shortNames = false, depth = 0): string[] {
  if (depth > MAX_DEPTH || expr.length > MAX_EXPR_LENGTH) return [];
  const e = stripTransparent(expr);
  if (!e) return [];
  const recurse = (x: string): string[] => secretsLogged(x, language, shortNames, depth + 1);
  const secret = (n: string): boolean => isSecretName(n) || (shortNames && isShortPasswordName(n));

  const term = referenceTerminal(e);
  if (term !== null) return secret(term) ? [term] : [];

  const read = namedRead(e);
  if (read !== null) return secret(read) ? [read] : [];

  if (language === 'java') {
    // A no-argument getter is the field itself: `user.getPassword()`.
    const m = /^(.+)\.get([A-Z][A-Za-z0-9_]*)\(\s*\)$/.exec(e);
    if (m && referenceTerminal(m[1]) !== null) return secret(m[2]) ? [`get${m[2]}()`] : [];
  }

  if (language === 'python') {
    // Keyword argument: only `extra={"pw": password}` reaches the log
    // record; `exc_info=`, `stack_info=`, `stacklevel=` do not.
    const kw = /^([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)/.exec(e);
    if (kw) return kw[1] === 'extra' ? recurse(e.slice(kw[0].length)) : [];
    const pre = pythonPrefixLength(e);
    if (pre >= 0) {
      const litEnd = skipPythonString(e, pre);
      if (litEnd < 0) return [];
      const rest = e.slice(litEnd).trim();
      const out: string[] = [];
      if (/[fF]/.test(e.slice(0, pre))) {
        const q = e[pre];
        const qlen = e.slice(pre, pre + 3) === q + q + q ? 3 : 1;
        const fields = fStringFields(e.slice(pre + qlen, litEnd - qlen));
        if (fields === null) return [];
        for (const f of fields) out.push(...recurse(f));
      }
      if (!rest) return out;
      // `"pw=%s" % password` / `% (user, password)`.
      if (rest[0] === '%' && rest[1] !== '=') return [...out, ...recurse(rest.slice(1))];
      // `"pw={}".format(password)`.
      if (rest.startsWith('.format(') && skipBalanced(rest, 7) === rest.length) {
        const args = splitTopLevel(rest.slice(8, -1), ',');
        // `.format(pw=password)`: the keyword value is substituted too.
        const value = (a: string): string => a.replace(/^[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)/, '');
        return args ? [...out, ...args.flatMap((a) => recurse(value(a)))] : out;
      }
      // Fall through for `"a" + b`.
    }
    // A tuple left after the parentheses were stripped: `(user, password)`.
    const items = splitTopLevel(e, ',');
    if (items && items.length > 1) return items.flatMap((x) => (x ? recurse(x) : []));
  }

  const first = e[0];
  if (first === '`') {
    if (skipString(e, 0) !== e.length) return [];
    if (!isJsLike(language)) return []; // Go raw string: no substitution.
    const subs = templateSubstitutions(e);
    return subs ? subs.flatMap(recurse) : [];
  }
  if (first === '"' || first === "'") {
    if (skipString(e, 0) === e.length) return [];
  }
  let obj = e;
  if (language === 'go') {
    // Composite literal: `logrus.Fields{"password": pw}`.
    const m = /^[A-Za-z_][A-Za-z0-9_.]*\{/.exec(e);
    if (m) obj = e.slice(m[0].length - 1);
  }
  if (obj[0] === '{' && skipBalanced(obj, 0) === obj.length) {
    const entries = splitTopLevel(obj.slice(1, -1), ',');
    if (!entries) return [];
    const out: string[] = [];
    for (const entry of entries) {
      if (!entry || entry.startsWith('...') || entry.startsWith('**')) continue;
      const shorthand = referenceTerminal(entry);
      if (shorthand !== null && shorthand === entry) {
        if (secret(entry)) out.push(entry);
        continue;
      }
      const colon = topLevelColon(entry);
      if (colon < 0) continue; // method shorthand, getter, etc.
      out.push(...recurse(entry.slice(colon + 1)));
    }
    return out;
  }
  if (first === '[' && skipBalanced(e, 0) === e.length) {
    const items = splitTopLevel(e.slice(1, -1), ',');
    return items ? items.flatMap((x) => (x.startsWith('...') || x.startsWith('*') ? [] : recurse(x))) : [];
  }
  const wrapped = transparentCallArgs(e, language);
  if (wrapped !== null) return wrapped.flatMap(recurse);

  const plus = splitTopLevel(e, '+');
  if (plus && plus.length > 1 && plus.every((p) => p.length > 0)) {
    return plus.flatMap(recurse);
  }
  return [];
}

/** Index of the key/value `:` at the top level of an object-literal entry, or -1. */
function topLevelColon(entry: string): number {
  for (let i = 0; i < entry.length; i++) {
    const ch = entry[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = skipString(entry, i);
      if (end < 0) return -1;
      i = end - 1;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      // A computed key `[k]: v` is fine; a `(` before any `:` is a method.
      if (ch === '(') return -1;
      const end = skipBalanced(entry, i);
      if (end < 0) return -1;
      i = end - 1;
      continue;
    }
    if (ch === ':') return i;
  }
  return -1;
}

/**
 * Calls that pass a value through to the log text unchanged, per language:
 * callee → which arguments carry the value (`'all'`, `'rest'` = all but the
 * first, or a single position).
 */
const TRANSPARENT_CALLS: Readonly<Record<string, ReadonlyMap<string, 'all' | 'rest' | number>>> = {
  javascript: new Map([['JSON.stringify', 0], ['String', 0]]),
  typescript: new Map([['JSON.stringify', 0], ['String', 0]]),
  java: new Map<string, 'all' | 'rest' | number>([['String.valueOf', 0], ['String.format', 'rest']]),
  python: new Map([['str', 0], ['repr', 0], ['json.dumps', 0]]),
  go: new Map<string, 'all' | 'rest' | number>([
    ['fmt.Sprintf', 'rest'], ['fmt.Sprint', 'all'], ['fmt.Sprintln', 'all'], ['string', 0],
    ['zap.String', 1], ['zap.Any', 1], ['zap.Reflect', 1], ['zap.ByteString', 1], ['zap.Stringer', 1],
    ['slog.String', 1], ['slog.Any', 1],
  ]),
};

/** For a pass-through call (`JSON.stringify(x)`, `fmt.Sprintf(f, x)`), the argument texts that carry the value; otherwise null. */
function transparentCallArgs(e: string, language: string): string[] | null {
  const table = TRANSPARENT_CALLS[language];
  if (!table) return null;
  const m = /^([A-Za-z_][A-Za-z0-9_.]*)\(/.exec(e);
  if (!m) return null;
  const which = table.get(m[1]);
  if (which === undefined) return null;
  const open = m[1].length;
  if (skipBalanced(e, open) !== e.length) return null;
  const args = splitTopLevel(e.slice(open + 1, -1), ',');
  if (!args || !args[0]) return null;
  if (which === 'all') return args;
  if (which === 'rest') return args.slice(1);
  return args[which] ? [args[which]] : null;
}

/** The method set and extra receivers a language's log calls use. */
function loggerShape(language: string): { methods: ReadonlySet<string>; receivers: ReadonlySet<string> } | null {
  if (isJsLike(language)) return { methods: LOGGER_METHODS, receivers: JS_LOGGER_RECEIVERS };
  if (language === 'java') return { methods: JAVA_LOGGER_METHODS, receivers: LOGGER_RECEIVERS };
  if (language === 'python') {
    return { methods: PYTHON_LOGGER_METHODS, receivers: new Set([...LOGGER_RECEIVERS, ...PYTHON_LOGGER_RECEIVERS]) };
  }
  if (language === 'go') {
    return { methods: GO_LOGGER_METHODS, receivers: new Set([...LOGGER_RECEIVERS, ...GO_LOGGER_RECEIVERS]) };
  }
  return null;
}

/** The console API of Java, Python or Go a call prints to, or null. */
export function consoleApi(call: CallInfo, language: string): string | null {
  const method = call.method_name;
  const receiver = (call.receiver ?? '').trim();
  if (language === 'java') {
    return /^System\s*\.\s*(?:out|err)$/.test(receiver) && /^(?:print|println|printf|format)$/.test(method) ? `${receiver}.${method}` : null;
  }
  if (language === 'python') {
    if (!receiver) return method === 'print' ? method : null;
    return /^sys\.(?:stdout|stderr)$/.test(receiver) && method === 'write' ? `${receiver}.${method}` : null;
  }
  if (language === 'go') {
    if (!receiver) return method === 'println' || method === 'print' ? method : null;
    if (receiver !== 'fmt') return null;
    if (/^Print(?:f|ln)?$/.test(method)) return `fmt.${method}`;
    const out = call.arguments[0]?.expression?.trim();
    return /^Fprint(?:f|ln)?$/.test(method) && (out === 'os.Stdout' || out === 'os.Stderr') ? `fmt.${method}` : null;
  }
  return null;
}

/** The log API a call writes to, or null when the call is not a log call. */
export function logApi(call: CallInfo, language = 'javascript'): string | null {
  const method = call.method_name;
  const receiver = (call.receiver ?? '').trim();
  const shape = loggerShape(language);
  if (!shape) return null;
  if (!receiver) return isJsLike(language) && BARE_LOG_FUNCTIONS.has(method) ? method : null;
  if (isJsLike(language) && receiver === 'console') return CONSOLE_METHODS.has(method) ? `console.${method}` : null;
  if (language === 'go' && ZEROLOG_FIELDS.has(method) && ZEROLOG_EVENT_RE.test(receiver)) return `zerolog.${method}`;
  if (!shape.methods.has(method)) return null;
  if (shape.receivers.has(receiver) || LOGGER_CALL_RE.test(receiver)) return `${receiver}.${method}`;
  const lastDot = receiver.lastIndexOf('.');
  const seg = receiver.slice(lastDot + 1);
  for (const ch of seg) if (!isIdentChar(ch)) return null;
  if (shape.receivers.has(seg.toLowerCase()) || (seg.length > 'Logger'.length && seg.endsWith('Logger'))) {
    return `${receiver}.${method}`;
  }
  return null;
}

export interface SensitiveDataInLogResult {
  findings: Array<{ line: number; api: string; names: string[] }>;
}

export class SensitiveDataInLogPass implements AnalysisPass<SensitiveDataInLogResult> {
  readonly name = 'sensitive-data-in-log';
  readonly category = 'security' as const;

  run(ctx: PassContext): SensitiveDataInLogResult {
    const { graph, language, code } = ctx;
    const findings: SensitiveDataInLogResult['findings'] = [];
    if (!LANGUAGES.has(language)) return { findings };
    const file = graph.ir.meta.file;
    const seen = new Set<number>();
    const shortNames = PASSWORD_IN_FULL_RE.test(code) && !CURRENT_DIRECTORY_RE.test(code);
    const consoleIsLog = !isTestFile(file) && !COMMAND_LINE_RE[language]?.test(code);

    for (const call of graph.ir.calls) {
      const api = logApi(call, language) ?? (consoleIsLog ? consoleApi(call, language) : null);
      if (!api) continue;
      const names: string[] = [];
      for (const arg of call.arguments) {
        const expr = arg.expression ?? '';
        if (!expr) continue;
        for (const n of secretsLogged(expr, language, shortNames)) if (!names.includes(n)) names.push(n);
      }
      if (names.length === 0) continue;
      const line = call.location.line;
      if (seen.has(line)) continue;
      seen.add(line);
      findings.push({ line, api, names });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-532',
        severity: 'medium',
        level: 'warning',
        message:
          `Secret value${names.length > 1 ? 's' : ''} ${names.map((n) => `\`${n}\``).join(', ')} ` +
          `written to the log by \`${api}\`. Anyone who can read the logs (log storage, ` +
          'aggregation, support tooling) can reuse the credential.',
        file,
        line,
        fix:
          'Do not log the secret. Log a non-secret handle instead (a key id, the last ' +
          'four characters, a fingerprint such as a truncated hash), or drop the field.',
        evidence: { api, names, language },
      });
    }
    return { findings };
  }
}
