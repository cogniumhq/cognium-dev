/**
 * Texts next to a credential word that are no credential, told by the text
 * itself: a set of characters, a sentence, the key of an annotation, and a
 * connection string that takes its password from a variable.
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
