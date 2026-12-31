/**
 * What the value of a credential-named key in a config file is: a secret, a
 * weak default of a development setup, or no secret at all.
 *
 * `config-secrets.ts` finds the keys (`password`, `client_secret`, `apiKey`).
 * Many of them hold something else: a reference to a secret manager, a file
 * path, a header name, a type in an API definition. Those are not reported. A
 * weak default (`POSTGRES_PASSWORD=password`) in a compose, dev or example file
 * is reported at `low`, and so is a text to be replaced (`changethis`) in any
 * file. A value that looks like a real key keeps its severity wherever it is.
 */

import { hasProviderKeyShape } from './passes/scan-secrets-pass.js';

/** `tokenHeader` → `token-header`, `APIKeyID` → `api-key-id`. */
function kebab(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1-$2')
    .replace(/[_.]/g, '-')
    .toLowerCase();
}

/** Last words of a key that say the value describes the secret and is not it. */
const DESCRIBING_WORDS: ReadonlySet<string> = new Set([
  'id', 'ids', 'name', 'names', 'header', 'headers', 'head', 'prefix', 'suffix', 'namespace', 'url', 'uri', 'path',
  'file', 'filename', 'dir', 'location', 'type', 'format', 'algorithm', 'alg', 'issuer', 'audience', 'scope', 'scopes',
  'user', 'users', 'username', 'label', 'title', 'hint', 'description', 'placeholder', 'param', 'parameter', 'field',
  'expiry', 'expiration', 'expires', 'ttl', 'timeout', 'duration', 'validity', 'length', 'size', 'count', 'limit',
  'version', 'enabled', 'required', 'policy', 'strategy', 'mode', 'provider', 'endpoint', 'support', 'encoder', 'encoding',
  'ref', 'reference', 'class', 'text', 'icon', 'style',
]);

/** `tokenizers=0.9.2`: a package, not a token. */
const PACKAGE_RE = /^tokeniz(?:er|ers|ing|ation)$/i;

/** True for `tokenHeader`, `secretNamespace`, `accessKeyId`, `token-start-with`. */
export function describesSecret(leaf: string): boolean {
  const words = kebab(leaf).split('-');
  if (words.length < 2) return false;
  return DESCRIBING_WORDS.has(words[words.length - 1]) || kebab(leaf).endsWith('-start-with');
}

const ENTRY_KEY_RE = /(?:^|-)(?:password|passwd|token|credentials?|(?:[a-z0-9]+-)+secret)-key$/;

/**
 * True when a setting of a deployment file names the place of a secret and is
 * not the secret: the entry of a Kubernetes Secret (`userPasswordKey: password`,
 * `secretKey: SMTP_PASSWORD`), the Secret itself (`existingSecret: app-secrets`),
 * an annotation of an operator (`vault.example/agent-inject-secret-db: …`), or a
 * value nothing uses (`step-one-unused`).
 */
export function namesSecretEntry(leaf: string, value: string): boolean {
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(value) || /^(?:default|unused|dummy)$|[-_](?:unused|dummy|placeholder)$/i.test(value)) return true;
  if (looksLikeRealSecret(value)) return false;
  // `AWS_SECRET_KEY` is a variable of the program, and `jwtSecretKey: orchard` a weak key.
  const entry = !/^[A-Z0-9_]+$/.test(leaf) && ENTRY_KEY_RE.test(kebab(leaf)) && /pass|token|secret|key|cred/i.test(value);
  return leaf.includes('/') || entry || /^existing-?secret/i.test(kebab(leaf));
}

/** Parents whose children are texts of a form or a documentation page. */
const TEXT_PARENTS: ReadonlySet<string> = new Set([
  'placeholder', 'placeholders', 'example', 'examples', 'relabeling', 'label', 'labels', 'description', 'descriptions',
]);

const AUTH_SCHEME_RE = /^(?:bearer|basic|digest|token|authorization|jwt|api-?key|hmac)$/i;
const TYPE_WORD_RE = /^(?:string|str|int|integer|long|number|float|double|boolean|bool|object|array|bytes|uuid|date|datetime|any)(?:\[\])?$/i;
const GENERIC_TYPE_RE = /^(?:list|set|map|dict|record|array|optional|nullable|literal)<[^>]/i;
const MANAGER_REFERENCE_RE = /^(?:projects\/[^/]{1,80}\/secrets\/|(?:op|awssm|secretsmanager|aws-sm|aws-ssm|ssm|gcpsm|gsm|akv|keyvault|azurekeyvault|doppler|infisical|bws|sops|vault|env|secretref|secretkeyref):)/i;
const TEMPLATE_RE = /\$\{\{?[^{}]{1,200}\}|\$\([^()]{1,200}\)|\{\{[^{}]{1,200}\}\}|<%[^%]{1,200}%>/g;
/** `^_^password^_^`, `##token##`: a mark of a program's own on both sides of the name of a setting. `!Welcome!` is a password. */
const MARKED_NAME_RE = /^([#%@$^~|&]{1,3}|[^\w\s]\w[^\w\s])(?=[a-zA-Z_]*(?:[Pp]ass|[Pp]wd|[Tt]oken|[Ss]ecret|[Kk]ey|[Cc]red))_{0,3}[a-z][A-Za-z_]{1,60}\1$/;
/** A text no program runs with. */
const FILL_IN_RE = /X{8}|填写|请输入|你的|您的/i;
/** A text to be replaced that works all the same when nobody does. */
const TO_REPLACE_RE = /^change[-_]?(?:me|this|it)|^(?:my|some|the)[-_](?:password|passwd|secret|token|key|api[-_]?key)$/i;
const CREDENTIAL_NAME_RE = /^[a-z][a-z0-9]{0,40}(?:[-_.][a-z0-9]{1,40}){1,6}$/;
const VERSION_RE = /^v?\d{1,6}\.\d{1,6}(?:\.\d{1,6}){0,2}$/;

/** `/run/secrets/db-password`, `./certs/key.pem`; not base64 that starts with a slash. */
function isFilePath(v: string): boolean {
  if (!/^(?:\/|\.\/|\.\.\/|~\/)/.test(v)) return false;
  // An AWS secret key may start with a slash and hold others.
  if (/^[A-Za-z0-9+/]{40}$/.test(v) && /[A-Z]/.test(v) && /[a-z]/.test(v) && /[0-9]/.test(v)) return false;
  const parts = v.split('/').filter(p => p !== '' && p !== '.' && p !== '..' && p !== '~');
  return parts.length > 0 && parts.every(p => /^[\w.@-]+$/.test(p)) && !parts.some(looksLikeRealSecret);
}

/** What an API definition or a project of type declarations says about its values. */
export interface ConfigFileKind {
  /** An OpenAPI, Swagger or AsyncAPI document: its values are examples. */
  apiDocument: boolean;
  /** The values are type names (`secretKey: string`). */
  typeDefinitions: boolean;
}

export function configFileKind(text: string, values: readonly string[]): ConfigFileKind {
  const apiDocument = /^["']?(?:openapi|swagger|asyncapi)["']?:[ \t]{1,4}["']?\d/m.test(text);
  let types = 0;
  for (const v of values) if (TYPE_WORD_RE.test(v) || GENERIC_TYPE_RE.test(v)) types++;
  return { apiDocument, typeDefinitions: types >= 3 };
}

/** True when the literal under a credential-named key is not a secret. */
export function isNoSecret(value: string, leaf: string, path: string, kind: ConfigFileKind): boolean {
  if (hasProviderKeyShape(value)) return false;
  if (PACKAGE_RE.test(leaf)) return true;
  // Under a name that describes a secret, or beside texts, a value that is hard to guess still is one; an id often looks like that.
  const real = looksLikeRealSecret(value);
  if (kind.apiDocument || (describesSecret(leaf) && (!real || /ids?$/i.test(leaf)))) return true;
  if (!real && path.split('.').slice(0, -1).some(p => TEXT_PARENTS.has(p))) return true;
  // `password: basic` is a weak password, `token: bearer` a scheme.
  if ((AUTH_SCHEME_RE.test(value) && !/pass|pwd/i.test(leaf)) || /^x(?:-[a-z]{1,30}){1,6}$/i.test(value)) return true;
  if (TYPE_WORD_RE.test(value) || GENERIC_TYPE_RE.test(value)) return true;
  if (kind.typeDefinitions && /^[A-Z][A-Za-z]*$/.test(value)) return true;
  if (MANAGER_REFERENCE_RE.test(value) || isFilePath(value)) return true;
  if (MARKED_NAME_RE.test(value)) return true;
  if ((!real || /X{8}/i.test(value)) && FILL_IN_RE.test(value)) return true;
  if (CREDENTIAL_NAME_RE.test(value) && /[-_.](?:creds|credentials)$/.test(value)) return true;
  if (VERSION_RE.test(value) && !/pass|pwd/i.test(leaf)) return true;
  const rest = value.replace(TEMPLATE_RE, '');
  return rest !== value && !looksLikeRealSecret(rest);
}

/** `changethis`, `my_password`: a known weak value, not a chosen one. */
export function isToBeReplaced(value: string): boolean {
  return TO_REPLACE_RE.test(value) && !looksLikeRealSecret(value);
}

const DEV_DIRS: ReadonlySet<string> = new Set([
  'example', 'examples', 'sample', 'samples', 'demo', 'demos', 'dev', 'devel', 'development', '.devcontainer', '.maestro',
  'benchmark', 'benchmarks', 'e2e', 'ci', 'playground', 'quickstart', 'getting-started', 'doc', 'docs', 'documentation',
  'testing', 'tutorial', 'tutorials',
]);
const DEV_WORDS: ReadonlySet<string> = new Set([
  'dev', 'devel', 'development', 'local', 'example', 'examples', 'sample', 'samples', 'demo', 'benchmark', 'e2e', 'tests',
]);
const LIVE_WORDS: ReadonlySet<string> = new Set(['prod', 'prd', 'production', 'preprod', 'staging', 'live']);

/** A compose file, or a file of a development, example, benchmark or CI setup. `root` counts only when it names a live setup. */
export function isDevelopmentConfig(file: string, root = ''): boolean {
  if (file.toLowerCase().split(/[-_.\\/]/).some(w => LIVE_WORDS.has(w))) return false;
  const parts = file.slice(root.length).toLowerCase().split(/[\\/]/);
  const nameWords = (parts.pop() ?? '').split(/[-_.]/);
  if (nameWords.includes('compose') || nameWords.some(w => DEV_WORDS.has(w))) return true;
  return parts.some(d => DEV_DIRS.has(d) || DEV_WORDS.has(d.split(/[-_.]/).pop() ?? ''));
}

const COMMON_WORDS_RE =
  /p[a@]ss?w[o0]r?d|passphrase|s[e3]cr[e3]t|token|credentials?|access|private|key|testing|test|example|sample|demo|default|localhost|local|admin|root|user|change|super|0?1234\d*/gi;

function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/**
 * True for a value that looks generated or chosen to be hard to guess: a key of
 * a known provider, a private key, a UUID, hex or base64 text, or a password
 * that mixes its characters. Common words (`password`, `test`, `123456`) do
 * not count towards it.
 */
export function looksLikeRealSecret(value: string): boolean {
  if (hasProviderKeyShape(value)) return true;
  const rest = value.replace(COMMON_WORDS_RE, '');
  const packed = rest.replace(/[-_.:]/g, '');
  const lower = /[a-z]/.test(packed);
  const upper = /[A-Z]/.test(packed);
  const digit = /[0-9]/.test(packed);
  const other = /[^A-Za-z0-9]/.test(packed);
  const classes = Number(lower) + Number(upper) + Number(digit) + Number(other);
  if (classes === 4 && packed.length >= 8) return true;
  if (classes >= 3 && packed.length >= 12) return true;
  if (/^[0-9a-f]{24,}$/i.test(packed) && digit && (lower || upper) && entropy(packed) >= 3) return true;
  if (lower && upper && packed.length >= 24 && entropy(packed) >= 4) return true;
  // One word and a short number (`devstorage123`) is easy to guess.
  if (/^[a-z]{1,16}\d{1,4}$/.test(value)) return false;
  const longest = rest.split(/[-_.:]/).reduce((a, b) => (b.length > a.length ? b : a), '');
  return longest.length >= 12 && /[0-9]/.test(longest) && /[A-Za-z]/.test(longest) && entropy(longest) >= 3;
}
