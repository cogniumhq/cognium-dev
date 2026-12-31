/**
 * Pass: hardcoded-credential-value (CWE-798, category: security)
 *
 * Pattern pass for Java, JavaScript / TypeScript, Python (accounts and database calls) and Go (database calls): a string literal that the
 * code itself treats as a password, key or token, where the value is too short
 * or too plain for the shape and entropy gates of `scan-secrets`.
 * `scan-secrets` asks whether the value looks random; this pass asks whether
 * the code uses it as a credential, so `"letmein"` counts when a password is
 * compared with it.
 *
 * Shapes:
 *   1. named value:   `String DB_PASSWORD = "winter24"`, also through one
 *                     encoding call (`KEY = BASE64.encode("winter")`)
 *   2. comparison:    `"winter24".equals(password)`, `password === 'winter24'`
 *   3. keyed value:   `user.put("password", "winter24")`,
 *                     `{ username: u, password: 'winter24' }`
 *   4. list:          `String[] PASSWORDS = { "winter", "summer" }`
 *   5. used as a key: `Algorithm.HMAC256(SECRET)` with `SECRET = "123456"`,
 *                     `KEY = Base64.getDecoder().decode("<16 bytes>")`,
 *                     `process.env.JWT_SECRET || "winter24"`
 *   6. account:       `withUser("admin").password("winter24")`
 *                     and in Python `user.password = 'winter24'`
 *   7. database call: `psycopg2.connect(host=h, password="winter24")`,
 *                     `DriverManager.getConnection(url, "app", "winter24")`,
 *                     `redis.Options{Password: "winter24"}` (the only shape read in Go)
 *   8. wallet phrase: `const mnemonic = '<twelve words>'`
 *
 * Abstains on test, generated, minified and translation files; on names that
 * describe a credential rather than hold one (`PASSWORD_PARAM`, `tokenUrl`,
 * `SECRET_NAME`); on values that name a slot, a header, a property key, a type
 * or a validation rule; on placeholders; and on masks (`'****'`).
 *
 * Emits `rule_id: 'hardcoded-credential'`, the CWE-798 rule id the other
 * layers use, and skips a line that already carries one.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isAlphabet, isAnnotationKey } from '../credential-shapes.js';
import { PLACEHOLDER_RE, applyDemoDowngrade, isGeneratedFile, isTestFile } from './scan-secrets-pass.js';
import { DEMO_PATH_RE } from './source-semantics-pass.js';
import { balancedEnd, identifierWords, isMinified, maskComments, skipLiteral } from './_source-text.js';

type CredentialKind = 'password' | 'key';

const TRANSLATION_PATH_RE = /(?:^|[\\/])(?:i18n|l10n|locales?|lang|langs|translations?|messages)(?:[\\/]|$)/i;

/** Last words that say the name describes a credential instead of holding one. */
const DESCRIPTIVE_WORDS: ReadonlySet<string> = new Set([
  'name', 'names', 'param', 'params', 'parameter', 'parameters', 'field', 'fields', 'header', 'headers', 'attribute', 'attributes',
  'attr', 'property', 'properties', 'prop', 'type', 'types', 'url', 'uri', 'path', 'paths', 'endpoint', 'file', 'filename', 'dir',
  'prefix', 'suffix', 'pattern', 'regex', 'regexp', 'format', 'label', 'title', 'text', 'hint', 'message', 'msg', 'error', 'err',
  'description', 'desc', 'placeholder', 'id', 'ids', 'column', 'col', 'table', 'query', 'sql', 'selector', 'class', 'icon', 'event',
  'action', 'command', 'cmd', 'option', 'opt', 'flag', 'arg', 'env', 'var', 'variable', 'config', 'setting', 'scope', 'algorithm',
  'alg', 'encoder', 'encoding', 'charset', 'provider', 'mode', 'policy', 'status', 'state', 'strength', 'page', 'view', 'template',
  'route', 'topic', 'queue', 'cache', 'length', 'size', 'rule', 'rules', 'validator', 'version', 'kind', 'category', 'issuer',
  'audience', 'subject', 'claim', 'claims', 'expiry', 'expiration', 'ttl', 'separator', 'delimiter', 'role', 'permission', 'authority',
  'chars', 'characters', 'alphabet', 'grant', 'mapping', 'annotation', 'bean', 'tag', 'constant', 'reset', 'change', 'required', 'valid', 'invalid', 'mismatch',
]);

/** Values that name a slot, a type, a check or a state. */
const NON_SECRET_VALUES: ReadonlySet<string> = new Set([
  'string', 'text', 'number', 'boolean', 'object', 'required', 'optional', 'hidden', 'null', 'undefined', 'none', 'true', 'false',
  'bearer', 'basic', 'digest', 'header', 'cookie', 'body', 'query', 'empty', 'invalid', 'valid', 'missing', 'redacted', 'masked',
  'encrypted', 'removed', 'default', 'expected', 'unknown', 'error', 'jwt', 'oauth', 'oauth2', 'plain', 'private', 'public', 'on', 'off', 'yes', 'no',
]);

/** First words of a name for something done with a password (`RESET_PASSWORD`, `showPassword`), not for one. */
const ACTION_WORDS: ReadonlySet<string> = new Set([
  'reset', 'forgot', 'forget', 'forgotten', 'change', 'update', 'show', 'hide', 'toggle', 'set', 'edit', 'save', 'send', 'request',
  'recover', 'restore', 'lost', 'confirm', 'check', 'verify', 'validate', 'enter', 'create', 'generate', 'remove', 'clear', 'submit',
  'fetch', 'load', 'require', 'has', 'is', 'use', 'with', 'without', 'skip', 'allow', 'needs', 'no', 'on', 'handle',
]);

const CREDENTIAL_WORD_RE = /pass(?:word|wd|phrase|code)?s?\b|passw|pwd|secret|token|credential|api[-_ ]?key|private[-_ ]?key|access[-_ ]?key/i;

/** The kind of credential a name holds, or null. */
export function credentialKind(name: string): CredentialKind | null {
  const words = identifierWords(name);
  if (words.length === 0 || DESCRIPTIVE_WORDS.has(words[words.length - 1])) return null;
  const has = (...w: string[]): boolean => w.some((x) => words.includes(x));
  const pair = (a: string, b: string): boolean => words.some((w, i) => w === a && words[i + 1] === b);
  if (has('password', 'passwords', 'passwd', 'pwd', 'passphrase', 'passcode')) return 'password';
  if (words.some((w) => /^pwd\d+$/.test(w)) || pair('pass', 'word')) return 'password';
  if (has('secret', 'secrets', 'token', 'apikey', 'secretkey', 'credential')) return 'key';
  if (pair('api', 'key') || pair('private', 'key') || pair('signing', 'key') || pair('encryption', 'key') || pair('access', 'key')) return 'key';
  return null;
}

/** Whether `value` can be a real credential of this kind. */
export function isCredentialValue(value: string, kind: CredentialKind): boolean {
  const v = value.trim();
  if (v.length < 3 || v.length > 200 || v !== value) return false;
  if (/\s/.test(v)) return false;
  if (PLACEHOLDER_RE.test(v) || NON_SECRET_VALUES.has(v.toLowerCase())) return false;
  if (/[<>{}]|%[sd]|\$\{|\\u/.test(v)) return false;
  if (/^(?:[a-z][a-z0-9+.-]*:|\/|\.{1,2}\/|#|\.|--?[a-z])/i.test(v)) return false;
  // Names of constants and settings (`USER_ACCESS_TOKEN`).
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v) && CREDENTIAL_WORD_RE.test(v.replace(/_/g, ' '))) return false;
  // One repeated character: a mask such as '****' or 'xxxx'.
  if (/^(.)\1+$/.test(v) || isAlphabet(v) || isAnnotationKey(v)) return false;
  // Paths and addresses in plain words (`user/reset`, `app.acme.test/backup`).
  if (/^[a-z][a-z.-]*(?:\/[a-z][a-z.-]*)+$/i.test(v)) return false;
  // Dotted property keys (`spring.datasource.password`) and qualified names.
  if (/^[A-Za-z][\w-]*(?:\.[A-Za-z][\w-]*)+$/.test(v)) return false;
  const letters = /[A-Za-z]/.test(v);
  const digits = /\d/.test(v);
  if (kind === 'password') {
    if (digits) return letters || v.length >= 4;
    return !CREDENTIAL_WORD_RE.test(v) || /[^\w\s.-]/.test(v);
  }
  // Keys and tokens: names of tokens are common (`TOKEN = "access"`), so ask for a mixed value.
  return letters && digits && v.length >= 8 && !/^[A-Za-z]+\d$/.test(v);
}

export interface HardcodedCredentialValueResult {
  findings: Array<{ line: number; shape: string; name: string }>;
}

const STR = `"((?:\\\\.|[^"\\\\\\n])*)"`;
const JS_STR = `(?:"((?:\\\\.|[^"\\\\\\n])*)"|'((?:\\\\.|[^'\\\\\\n])*)')`;

interface Candidate { at: number; name: string; value: string; shape: string; kind: CredentialKind }

export class HardcodedCredentialValuePass implements AnalysisPass<HardcodedCredentialValueResult> {
  readonly name = 'hardcoded-credential-value';
  readonly category = 'security' as const;

  run(ctx: PassContext): HardcodedCredentialValueResult {
    const findings: HardcodedCredentialValueResult['findings'] = [];
    const { language } = ctx;
    const isJs = language === 'javascript' || language === 'typescript';
    if (!isJs && language !== 'java' && language !== 'python' && language !== 'go') return { findings };
    const file = ctx.graph.ir.meta.file;
    if (isTestFile(file) || isGeneratedFile(file) || TRANSLATION_PATH_RE.test(file) || isMinified(file, ctx.code)) return { findings };
    if (!CREDENTIAL_WORD_RE.test(ctx.code) && !/getConnection|\.connect\(|mnemonic|seed_?phrase|(?:key|KEY|Key)s?S?\s*=[^;\n]*Base64/i.test(ctx.code)) return { findings };

    const code = language === 'python' ? ctx.code : maskComments(ctx.code);
    const seen = new Set<number>();
    for (const f of ctx.getFindings?.() ?? []) {
      if (f.file === file && (f.rule_id === 'hardcoded-credential' || f.rule_id === 'hardcoded-credential-entropy')) seen.add(f.line);
    }
    const lineOf = lineIndex(code);
    const demoPath = DEMO_PATH_RE.test(file);

    for (const c of isJs ? jsCandidates(code) : language === 'python' ? pythonCandidates(code) : language === 'go' ? goCandidates(code) : javaCandidates(code)) {
      const line = lineOf(c.at);
      if (seen.has(line)) continue;
      seen.add(line);
      findings.push({ line, shape: c.shape, name: c.name });
      const { severity, level } = applyDemoDowngrade(demoPath, 'high', 'error');
      ctx.addFinding({
        id: `hardcoded-credential-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: 'hardcoded-credential',
        cwe: 'CWE-798',
        severity,
        level,
        message:
          `Hardcoded credential: \`${c.name}\` ${c.shape === 'comparison' ? 'is compared with' : 'holds'} a literal value. ` +
          'Anyone who can read the source or the built files can use it.',
        file,
        line,
        fix: 'Load the value from the environment or a secrets manager, store only a salted hash of a user password, and change the exposed value.',
        evidence: { kind: 'credential-value', shape: c.shape, name: c.name, language },
      });
    }
    return { findings };
  }
}

function lineIndex(code: string): (offset: number) => number {
  const starts = [0];
  for (let i = 0; i < code.length; i++) if (code[i] === '\n') starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** Add `value` when `name` holds a credential and the value can be one. */
function consider(out: Candidate[], at: number, name: string, value: string | undefined, shape: string): void {
  if (value === undefined) return;
  const kind = credentialKind(name);
  if (!kind || !isCredentialValue(value, kind) || namesAction(name, value)) return;
  if (value.replace(/[\W_]/g, '').toLowerCase() === name.replace(/[\W_]/g, '').toLowerCase()) return;
  out.push({ at, name, value, shape, kind });
}

/** A name for an action, with a plain word: an action type, a route or a form state, not a password. */
function namesAction(name: string, value: string): boolean {
  return ACTION_WORDS.has(identifierWords(name)[0] ?? '') && !/[^A-Za-z_./: -]/.test(value);
}

/** Offset of the first quote at or after `from`. */
function quoteAt(code: string, from: number): number {
  for (let i = from; i < code.length; i++) if (code[i] === '"' || code[i] === "'") return i;
  return from;
}

/** Offset of the literal in a match whose text holds exactly one. */
function literalOffset(code: string, m: RegExpMatchArray): number {
  return quoteAt(code, m.index ?? 0);
}

function javaCandidates(code: string): Candidate[] {
  const out: Candidate[] = [];
  for (const m of code.matchAll(new RegExp(`\\bString\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:[\\w.]+\\.encode\\w*\\(\\s*)?${STR}\\s{0,40}(?:\\.getBytes\\(\\s{0,40}\\)\\s{0,40})?(?:\\)\\s{0,40})?;`, 'g'))) {
    // A key that goes through an encoder is a key whatever its value looks like.
    const encoded = /\.encode\w*\(/.test(m[0]);
    const kind = credentialKind(m[1]);
    if (encoded && kind && isCredentialValue(m[2], 'password') && !namesAction(m[1], m[2])) {
      out.push({ at: literalOffset(code, m), name: m[1], value: m[2], shape: 'encoded-value', kind });
    } else {
      consider(out, literalOffset(code, m), m[1], m[2], 'named-value');
    }
  }
  for (const m of code.matchAll(new RegExp(`${STR}\\s*\\.equals(?:IgnoreCase)?\\(\\s*(?:[a-z]\\w*\\.)?([A-Za-z_$][\\w$]*)(?:\\(\\))?\\s*\\)`, 'g'))) {
    comparison(out, literalOffset(code, m), m[2], m[1]);
  }
  for (const m of code.matchAll(new RegExp(`\\b([A-Za-z_$][\\w$]*)(?:\\(\\))?\\s*\\.equals(?:IgnoreCase)?\\(\\s*${STR}\\s*\\)`, 'g'))) {
    comparison(out, literalOffset(code, m), m[1], m[2]);
  }
  for (const m of code.matchAll(new RegExp(`\\.put\\(\\s*"([\\w-]+)"\\s*,\\s*${STR}\\s*\\)`, 'g'))) {
    if (credentialKind(m[1]) === 'password') consider(out, m.index ?? 0, m[1], m[2], 'keyed-value');
  }
  for (const m of code.matchAll(/\bString\s*\[\s*\]\s+(\w*(?:SECRET|PASSWORD)S|\w*(?:[sS]ecret|[pP]assword)s)\s*=\s*(?:new\s+String\s*\[\s*\]\s*)?\{([^{}]*)\}/g)) {
    literalList(out, code, m);
  }
  // Spring Security accounts: `withUser("admin").password("winter24")`, also as `"{noop}winter24"` and through an encoder.
  for (const m of code.matchAll(/\b(?:withUser|withUsername|username)\(\s*"[^"\\\n]*"\s*\)\s*\.password\(\s*(?:[\w.()]{1,60}\.encode\(\s*)?"(?:\{noop\})?([^"\\\n]+)"/g)) {
    if (!/^[{$]/.test(m[1]!)) consider(out, (m.index ?? 0) + m[0].length - 1, 'password', m[1], 'account');
  }
  signingKeys(out, code);
  for (const m of code.matchAll(/\bDriverManager\s*\.\s*getConnection\s*\(/g)) {
    const args = argumentTexts(code, m.index + m[0].length - 1);
    if (args.length === 3) databasePassword(out, args[2]!, 'password');
  }
  // A pool or a data source: `config.setPassword("winter24")` in a file that names a JDBC address.
  if (/["']jdbc:/.test(code) || /\bimport\s+[\w.]*(?:DataSource|HikariConfig|ConnectionFactory)\s*;/.test(code)) {
    for (const m of code.matchAll(/\b(\w*(?:[dD]ata[sS]ource|[cC]onfig|[fF]actory|[pP]ool|[dD]s))\s*\.\s*setPassword\s*\(/g)) {
      const args = argumentTexts(code, m.index + m[0].length - 1);
      if (args.length === 1) databasePassword(out, args[0]!, 'password');
    }
  }
  return out;
}

/** The arguments of the call whose `(` is at `open`, with their offsets. */
function argumentTexts(code: string, open: number): Array<{ at: number; text: string }> {
  const out: Array<{ at: number; text: string }> = [];
  const end = balancedEnd(code, open) - 1;
  let from = open + 1;
  const add = (to: number): void => {
    const raw = code.slice(from, to);
    if (raw.trim() !== '') out.push({ at: from + raw.length - raw.trimStart().length, text: raw.trim() });
    from = to + 1;
  };
  for (let i = open + 1; i < end; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') i = skipLiteral(code, i) - 1;
    else if (ch === '(' || ch === '[' || ch === '{') i = balancedEnd(code, i) - 1;
    else if (ch === ',') add(i);
  }
  add(end);
  return out;
}

/** An argument that is a text and can be a password: the place says that it is one. */
function databasePassword(out: Candidate[], argument: { at: number; text: string }, name: string): void {
  const value = /^[rbu]?(?:"([^"\\\n]*)"|'([^'\\\n]*)'|`([^`\n]*)`)$/.exec(argument.text);
  consider(out, argument.at, name, value?.[1] ?? value?.[2] ?? value?.[3], 'database-call');
}

const PY_DRIVERS = 'psycopg2|psycopg|pymysql|MySQLdb|mysql|asyncpg|aiopg|aiomysql|mariadb|oracledb|cx_Oracle|pyodbc|pymssql|clickhouse_driver|redis|pymongo|motor|pika|ldap3|cassandra';
const PY_DRIVER_IMPORT_RE = new RegExp(`^[ \\t]*(?:import|from)[ \\t]+(?:${PY_DRIVERS})\\b`, 'm');
const PY_DRIVER_CALL_RE = /(?<![\w])((?:\w+\.)*)(connect|connect_async|create_pool|ConnectionPool|ThreadedConnectionPool|SimpleConnectionPool|Redis|StrictRedis|MongoClient|AsyncIOMotorClient|PlainCredentials|Client|PlainTextAuthProvider)\s*\(/g;
/** Where the password stands without its name. */
const PY_POSITIONAL: Readonly<Record<string, number>> = { 'pymysql.connect': 2, 'MySQLdb.connect': 2, 'aiomysql.connect': 2, 'pika.PlainCredentials': 1, 'PlainCredentials': 1 };

/** `psycopg2.connect(host="db", password="winter24")`, in a file that imports a database client. */
function pythonDatabaseCalls(out: Candidate[], code: string): void {
  // Django: `DATABASES = {"default": {"PASSWORD": "winter24"}}`.
  for (const m of code.matchAll(/^DATABASES\s*=\s*\{/gm)) {
    const open = m.index + m[0].length - 1;
    const block = code.slice(open, balancedEnd(code, open));
    for (const p of block.matchAll(/["']PASSWORD["']\s*:\s*(["'][^"'\\\n]*["'])\s*[,}\n]/g)) {
      databasePassword(out, { at: open + p.index + p[0].indexOf(p[1]!), text: p[1]! }, 'PASSWORD');
    }
  }
  if (!PY_DRIVER_IMPORT_RE.test(code)) return;
  for (const m of code.matchAll(PY_DRIVER_CALL_RE)) {
    if (/(?:^|\n)[ \t]*#[^\n]*$/.test(code.slice(Math.max(0, m.index - 200), m.index))) continue;
    const args = argumentTexts(code, m.index + m[0].length - 1);
    for (const a of args) {
      const named = /^(password|passwd|pwd)\s*=\s*/.exec(a.text);
      if (named) databasePassword(out, { at: a.at, text: a.text.slice(named[0].length) }, named[1]!);
    }
    const place = PY_POSITIONAL[`${m[1]}${m[2]}`];
    if (place !== undefined && args.length > place && !args.slice(0, place + 1).some(a => /^\w+\s*=/.test(a.text))) databasePassword(out, args[place]!, 'password');
  }
}

/** `&redis.Options{Addr: a, Password: "winter24"}`, `mysql.Config{User: u, Passwd: "winter24"}`. */
function goCandidates(code: string): Candidate[] {
  const out: Candidate[] = [];
  for (const m of code.matchAll(/\b(?:redis\.(?:\w*Options)|mysql\.Config|pg\.Options|pgx\.ConnConfig|pgconn\.Config|clickhouse\.Auth|options\.Credential|gocql\.PasswordAuthenticator)\s*\{/g)) {
    for (const a of argumentTexts(code, m.index + m[0].length - 1)) {
      const named = /^(Password|Passwd)\s*:\s*/.exec(a.text);
      if (named) databasePassword(out, { at: a.at, text: a.text.slice(named[0].length) }, named[1]!);
    }
  }
  return out;
}

/** Calls of the auth0 and jjwt libraries whose argument is the key that signs a token. */
const SIGNING_KEY_USE = /\b(?:Algorithm\.HMAC\d{3}\(|signWith\(\s*SignatureAlgorithm\.HS\d{3}\s*,|setSigningKey\()\s*(?:"([^"\\\n]+)"|([A-Za-z_]\w*))\s*(?:\.getBytes\([^()]*\)\s*)?\)/g;
/** An AES key written as Base64: 16, 24 or 32 bytes. */
const BASE64_KEY = /\b(?:(\w*(?:key|KEY|Key)s?S?)\s*=\s*|setCipherKey\(\s*)(?:[\w.]{1,40}\.)?Base64\s*(?:\.\s*getDecoder\(\)\s*)?\.\s*decode\w*\(\s*"([A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{32}|[A-Za-z0-9+/]{43}=)"/g;

/**
 * Keys that their use names: any literal that signs a token counts, `"123456"`
 * too, and any Base64 text of the length of an AES key that is decoded into one.
 */
function signingKeys(out: Candidate[], code: string): void {
  if (/\b(?:com\.auth0\.jwt|io\.jsonwebtoken)\b/.test(code)) {
    for (const m of code.matchAll(SIGNING_KEY_USE)) {
      const held = m[2] === undefined ? undefined : new RegExp(`\\bString\\s+${m[2]}\\s*=\\s*"([^"\\\\\\n]+)"\\s*;`).exec(code);
      const value = m[1] ?? held?.[1];
      if (value === undefined || PLACEHOLDER_RE.test(value) || /^\$\{|^#\{/.test(value)) continue;
      out.push({ at: held ? literalOffset(code, held) : literalOffset(code, m), name: m[2] ?? 'signing key', value, shape: 'signing-key', kind: 'key' });
    }
  }
  for (const m of code.matchAll(BASE64_KEY)) {
    if (/public/i.test(m[1] ?? '')) continue;
    out.push({ at: literalOffset(code, m), name: m[1] ?? 'cipher key', value: m[2]!, shape: 'encoded-key', kind: 'key' });
  }
}

/** `user.password = 'winter24'`: the account gets a password that is in the code. */
function pythonCandidates(code: string): Candidate[] {
  const out: Candidate[] = [];
  for (const m of code.matchAll(/^[ \t]+(?!self\b)[a-z]\w*\.(password|passwd|pwd)[ \t]*=[ \t]*(?:"([^"\\\n]*)"|'([^'\\\n]*)')[ \t]*(?:#.*)?$/gm)) {
    consider(out, literalOffset(code, m), m[1]!, m[2] ?? m[3], 'account');
  }
  pythonDatabaseCalls(out, code);
  return out;
}

function comparison(out: Candidate[], at: number, name: string, value: string): void {
  if (credentialKind(name) !== 'password' || namesAction(name, value)) return;
  // Comparing a password with one plain word is a check of the password, whatever the word is.
  if (/^[a-z]{12,}$/.test(value) && isCredentialValue(value.replace(CREDENTIAL_WORD_RE, ''), 'password')) {
    out.push({ at, name, value, shape: 'comparison', kind: 'password' });
  } else consider(out, at, name, value, 'comparison');
}

/** `PASSWORDS = { "a", "b" }`: every element a literal, and most of them not the name of a field. */
function literalList(out: Candidate[], code: string, m: RegExpMatchArray): void {
  const parts = m[2].split(',').map((p) => p.trim()).filter((p) => p !== '');
  const vals = parts.map((p) => /^"([^"\\]*)"$/.exec(p)?.[1] ?? /^'([^'\\]*)'$/.exec(p)?.[1]);
  if (vals.length < 2 || vals.some((v) => v === undefined)) return;
  const real = vals.filter((v) => isCredentialValue(v as string, 'password'));
  if (real.length * 2 <= vals.length) return;
  out.push({ at: quoteAt(code, m.index ?? 0), name: m[1], value: real[0] as string, shape: 'list', kind: 'password' });
}

/** The secret of a session, a cookie or a token, read from the environment with a value from the code in its place. */
const ENV_SECRET_FALLBACK = /\bprocess\.env\.((?:[A-Z0-9]+_)*(?:SESSION|JWT|COOKIE|TOKEN|SIGNING|AUTH|APP)_(?:[A-Z0-9]+_)*SECRET(?:_KEY)?)\s*(?:\|\||\?\?)\s*(?:"([^"\\\n]{6,})"|'([^'\\\n]{6,})')/g;

/** Keys that show an object literal is a sign-in, not a form description. */
const ACCOUNT_KEY_RE = /(?:^|[{,\s])['"]?(?:user(?:name|_name|Id|_id)?|email|login|account)['"]?\s*(?::|,|\})/;

function jsCandidates(code: string): Candidate[] {
  const out: Candidate[] = [];
  // `process.env.JWT_SECRET || "literal"`: without the variable, anyone who reads the code can sign.
  for (const m of code.matchAll(ENV_SECRET_FALLBACK)) {
    const value = m[2] ?? m[3]!;
    if (PLACEHOLDER_RE.test(value)) continue;
    out.push({ at: literalOffset(code, m), name: m[1]!, value, shape: 'fallback', kind: 'key' });
  }
  const val = (m: RegExpMatchArray, i: number): string | undefined => m[i] ?? m[i + 1];
  for (const m of code.matchAll(new RegExp(`\\b(?:const|let|var|public|private|protected|static|readonly)\\s+([A-Za-z_$][\\w$]*)\\s*(?::\\s*string\\s*)?=\\s*${JS_STR}\\s*(?=[;,\\n]|$)`, 'g'))) {
    const v = val(m, 2);
    if (v !== undefined && /mnemonic|seed_?phrase/i.test(m[1])) {
      if (/^[a-z]{3,8}(?: [a-z]{3,8}){11}(?:(?: [a-z]{3,8}){12})?$/.test(v)) {
        out.push({ at: literalOffset(code, m), name: m[1], value: v, shape: 'wallet-phrase', kind: 'key' });
      }
      continue;
    }
    consider(out, literalOffset(code, m), m[1], v, 'named-value');
  }
  for (const m of code.matchAll(new RegExp(`(?<![\\w$.?])(typeof\\s+)?((?:[\\w$]{1,80}\\??\\.){0,12})([A-Za-z_$][\\w$]{0,79})\\s*(?:={2,3}|!={1,2})\\s*${JS_STR}`, 'g'))) {
    if (!m[1]) comparison(out, literalOffset(code, m), m[3], val(m, 4) ?? '');
  }
  for (const m of code.matchAll(new RegExp(`(?:^|[{,\\s])['"]?(password|passwd|pwd)['"]?\\s*:\\s*${JS_STR}`, 'g'))) {
    const object = enclosingObject(code, m.index ?? 0);
    if (object === null || !ACCOUNT_KEY_RE.test(object)) continue;
    const v = val(m, 2);
    const at = code.indexOf(m[1], m.index ?? 0);
    consider(out, at, m[1], v, 'keyed-value');
  }
  return out;
}

/** Text of the innermost `{ … }` around `at` (up to 2,000 characters each way), or null. */
function enclosingObject(code: string, at: number): string | null {
  let depth = 0;
  let start = -1;
  for (let i = at; i >= 0 && at - i < 2000; i--) {
    if (code[i] === '}') depth++;
    else if (code[i] === '{') {
      if (depth === 0) { start = i; break; }
      depth--;
    }
  }
  if (start < 0) return null;
  depth = 0;
  for (let i = start; i < code.length && i - start < 4000; i++) {
    if (code[i] === '{') depth++;
    else if (code[i] === '}' && --depth === 0) return code.slice(start, i + 1);
  }
  return null;
}
