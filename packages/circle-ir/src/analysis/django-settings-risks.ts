/** Django settings that weaken stored passwords or let a cookie run code. Text only. */

export interface SettingsRisk {
  /** 1-based row. */
  line: number;
  rule: string;
  cwe: string;
  message: string;
  fix: string;
}

/** Settings of a test run or a pipeline: a fast hasher is right there. */
const NO_PRODUCTION_SETTINGS_RE = /(?:^|[\\/_.-])(?:tests?|testing|ci|pytest)(?:[\\/_.-])/i;
const WEAK_HASHER_RE =
  /^PASSWORD_HASHERS\s*=\s*[[(]\s*(?:#[^\n]*\n\s*)*["']django\.contrib\.auth\.hashers\.((?:Unsalted)?(?:MD5|SHA1)|Crypt)PasswordHasher["']/m;
const PICKLED_SESSION_RE = /^SESSION_SERIALIZER\s*=\s*["'][\w.]*\.PickleSerializer["']/m;
const SESSION_IN_COOKIE_RE = /^SESSION_ENGINE\s*=\s*["'][\w.]*\.signed_cookies["']/m;

const rowOf = (code: string, at: number): number => code.slice(0, at).split('\n').length;

export function djangoSettingsRisks(file: string, code: string): SettingsRisk[] {
  const risks: SettingsRisk[] = [];
  const hasher = NO_PRODUCTION_SETTINGS_RE.test(file) ? null : WEAK_HASHER_RE.exec(code);
  if (hasher) {
    risks.push({
      line: rowOf(code, hasher.index),
      rule: 'django-weak-password-hasher',
      cwe: 'CWE-916',
      message: `Django stores new passwords as ${hasher[1]} hashes, which are guessed by the billion once the table leaks`,
      fix: 'Remove PASSWORD_HASHERS, or put `PBKDF2PasswordHasher`, `ScryptPasswordHasher` or `Argon2PasswordHasher` first.',
    });
  }
  const pickled = SESSION_IN_COOKIE_RE.test(code) ? PICKLED_SESSION_RE.exec(code) : null;
  if (pickled) {
    risks.push({
      line: rowOf(code, pickled.index),
      rule: 'insecure-deserialization-config',
      cwe: 'CWE-502',
      message: 'Django reads the session with pickle from a cookie that the browser holds: whoever knows SECRET_KEY can run code on the server',
      fix: 'Leave SESSION_SERIALIZER at its default (JSONSerializer).',
    });
  }
  return risks;
}
