/**
 * Texts next to a credential word that are no credential, told by the text
 * itself: a set of characters, a sentence, the key of an annotation or of a
 * translation, a route, an example of the documentation, and a connection
 * string that takes its password from a variable or is a pattern.
 */

/** Characters of an alphabet that say it is one; a password in keyboard order is shorter. */
const ALPHABET_LENGTH = 20;

/**
 * A character set to draw from (`ABC…xyz0123456789`, also with look-alikes left
 * out): no character twice, and capitals, small letters and digits each in
 * their order.
 */
export function isAlphabet(value: string): boolean {
  if (value.length > 128) return false;
  const last = { upper: '', lower: '', digit: '' };
  const seen = new Set<string>();
  let counted = 0;
  for (const ch of value) {
    if (seen.has(ch)) return false;
    seen.add(ch);
    const kind = ch >= 'A' && ch <= 'Z' ? 'upper' : ch >= 'a' && ch <= 'z' ? 'lower' : ch >= '0' && ch <= '9' ? 'digit' : undefined;
    if (!kind) continue;
    // `1234567890` has the zero last.
    if (ch <= last[kind] && !(ch === '0' && last.digit === '9')) return false;
    last[kind] = ch;
    counted++;
  }
  return counted >= ALPHABET_LENGTH;
}

const CREDENTIAL_NOUN_RE = /^(?:passwords?|passwd|passphrases?|passcodes?|secrets?|tokens?|keys?|credentials?|username|usernames)$/i;

/** `Invalid API key`, `Confirm password`: how a message or a label starts, and no passphrase. */
const MESSAGE_START_RE = /^(?:Invalid|Incorrect|Wrong|Missing|Unknown|Expired|Enter|Confirm|Repeat|Reset|Change|Forgot|Please|Unmatched)$/i;

/**
 * A sentence about a credential: `Current account password.` A passphrase is
 * made of words too, and may well hold "secret" or "password". So the text has
 * to name a credential, and to end like a sentence or start like a message.
 */
export function isSentenceAboutCredential(value: string): boolean {
  const words = value.trim().split(' ');
  if (words.length < 2 || !words.every(w => /^['"(]?\p{L}+(?:['’-]\p{L}+)*[)'"]?[.,:;!?…]{0,3}$/u.test(w))) return false;
  if (!words.some(w => CREDENTIAL_NOUN_RE.test(w.replace(/[^\p{L}]/gu, '')))) return false;
  return /[.!?:…]$/.test(value.trim()) || (words.length >= 3 && MESSAGE_START_RE.test(words[0]!));
}

/** The key of a label or an annotation: a domain, and a name in words (`backup.example.com/admin-password`). */
export function isAnnotationKey(value: string): boolean {
  return /^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,8}\.[a-z]{2,24}\/[a-z]{1,40}(?:[-_.][a-z]{1,40}){0,8}$/i.test(value);
}

/**
 * Is the password at `at` of `line` a variable? `$DB_PASSWORD` stands for one
 * wherever a tool fills in such texts, `$password` where the shell reads it:
 * not between single quotes.
 */
export function isPasswordVariable(password: string, line: string, at: number, isShell: boolean): boolean {
  if (/^\$[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(password)) return true;
  if (!isShell || !/^\$[A-Za-z_]\w*$|^\$\d$/.test(password)) return false;
  let quote = '';
  for (let i = 0; i < at; i++) {
    const c = line[i]!;
    if (c === '\\' && quote !== "'") i++;
    else if (quote === '' && (c === '"' || c === "'")) quote = c;
    else if (c === quote) quote = '';
  }
  return quote !== "'";
}

/** A field that is asked for a password: the owner may choose one made of words. */
const CHOSEN_BY_PERSON_RE = /pass(?:word|wd|phrase|code)?|pwd|secret|credential|seed|mnemonic/i;

/**
 * A name in words (`billingPlanSwitchConfirmDescription`), as the key of a
 * translation, a message or a stored setting has it. A key or a token that a
 * machine drew has a capital or a digit every other character; here a capital
 * only starts the next word, and nearly every word can be spoken. A field for
 * a password gives no such credit: people do write those in words.
 */
export function isNameInWords(field: string, value: string): boolean {
  if (CHOSEN_BY_PERSON_RE.test(field) || !/^[A-Za-z]+\d{0,2}$/.test(value)) return false;
  const words = value.replace(/\d{1,2}$/, '').split(/(?<=[a-z])(?=[A-Z])/);
  if (words.length < 3 || !words.every(w => /^[A-Z]?[a-z]*$/.test(w) || /^[A-Z]{2,5}$/.test(w))) return false;
  const long = words.filter(w => w.length >= 3);
  return value.length / words.length >= 4 && long.length * 3 >= words.length * 2
    && long.every(w => /[aeiouy]/i.test(w) && !/[^aeiouy]{6}/i.test(w));
}

/** The payload `{"sub":"1234567890","name":"John D…` of the token every JWT tutorial shows. */
const JWT_EXAMPLE_RE = /^eyJ[\w-]+\.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gR/;

/** The example token of a tutorial, which opens nothing. */
export function isDocumentationExample(value: string): boolean {
  return JWT_EXAMPLE_RE.test(value);
}

/** The route of a page or an API that is about a credential: `/api/v1/users/reset-password`, `user/:id/set-password/`. */
export function isCredentialRoute(value: string): boolean {
  if (value.length > 200) return false;
  const parts = value.replace(/^\//, '').replace(/\/$/, '').split('/');
  if (parts.length < (value.startsWith('/') ? 2 : 3)) return false;
  if (!parts.every(p => /^(?:v\d{1,2}|:[A-Za-z]\w*|\{[A-Za-z]\w*\}|<[\w:]+>|[a-z]{2,20}(?:[-_][a-z]{2,20})*)$/.test(p))) return false;
  return /(?:password|passwd|token|secret|key|credential|auth|login)s?$/.test(parts[parts.length - 1]!) || /[:{<]/.test(value);
}

/** `(?:[^@/]*@)?`: the place of a user and a password in a pattern that reads addresses. */
export function isPatternText(value: string): boolean {
  return /\(\?[:=!<P]|\[\^|\\[dwsS]|\][*+?]/.test(value);
}

/** Words that say where a value is kept or sent under the name in the constant. */
const PLACE_WORD_RE = /_(?:STORE|STORAGE|KEYRING|COOKIE|HEADER|FIELD|PARAM|CACHE|NAME)(?:_|$)/;

/**
 * `AUTH_TOKEN_STORE_KEY = "auth_token"`, `CSRF_TOKEN_HEADER = "X-CSRF-Token"`:
 * the constant holds the name under which a value is kept, not the value. The
 * constant says so, and the text repeats its words. `ADMIN_TOKEN = "admin-token"`
 * stays: a program may well compare with that text.
 */
export function namesAPlace(name: string, value: string): boolean {
  if (!PLACE_WORD_RE.test(name) || !/^[A-Za-z]+(?:[-_][A-Za-z]+)+$/.test(value)) return false;
  const own = new Set(name.toLowerCase().split('_'));
  return value.toLowerCase().replace(/^x-/, '').split(/[-_]/).every(word => own.has(word));
}

/**
 * Letters-only value that says what the identifier says: an upper-case variable
 * name behind an `Env…` constant, or a CamelCase value made of the first words
 * of the identifier.
 */
export function namesItsOwnSlot(name: string, value: string): boolean {
  if (/^(?:env|Env|ENV)(?=[A-Z_])/.test(name) && /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(value)) return true;
  return /^[A-Z][a-z]*[A-Z][A-Za-z]*$/.test(value) && name.toLowerCase().startsWith(value.toLowerCase());
}
