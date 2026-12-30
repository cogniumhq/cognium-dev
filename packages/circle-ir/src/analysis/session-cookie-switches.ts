/**
 * The cookie of a session, set up in code with a protection switched off by
 * name: `secure: false`, `httpOnly: false`. A flag that is only absent is not
 * reported here, nor one that is computed (`secure: isProduction`).
 *
 *   JavaScript  the options of `express-session`, `cookie-session`,
 *               `koa-session`, `@fastify/session`, `@fastify/secure-session`,
 *               `iron-session` and `client-sessions`, written in the call or in
 *               a constant of the file.
 *   Python      `aiohttp_session` storages (`httponly=False`) and Flask's
 *               `SESSION_COOKIE_HTTPONLY` / `SESSION_COOKIE_SECURE`. Django
 *               settings are read in `scan-secrets-pass.ts`.
 */

import { balancedEnd, maskComments } from './passes/_source-text.js';

export interface CookieSwitch {
  /** 1-based row of the flag. */
  line: number;
  flag: 'secure' | 'httpOnly';
}

const JS_SESSION_LIBRARY_RE =
  /["'](?:express-session|cookie-session|koa-session|@fastify\/(?:session|secure-session|cookie)|iron-session(?:\/\w+)?|client-sessions)["']/g;
const OFF_RE = /(?<![\w$.])["']?(secure|httpOnly|httponly)["']?\s*:\s*false\b/g;

const rowOf = (code: string, at: number): number => code.slice(0, at).split('\n').length;

/** The names an import gives a library, from the text in front of the library's name. */
function importedNames(before: string): string[] {
  let text = before.trimEnd();
  const drop = (end: RegExp): boolean => {
    const m = end.exec(text);
    if (m) text = text.slice(0, m.index).trimEnd();
    return m !== null;
  };
  if (drop(/\($/)) {
    if (!drop(/\b(?:require|import)$/)) return [];
    drop(/\bawait$/);
    if (!drop(/=$/)) return [];
  } else if (!drop(/\bfrom$/)) return [];
  if (!text.endsWith('}')) return /(?<![\w$])[A-Za-z_$][\w$]*$/.exec(text) ?? [];
  return text.slice(text.lastIndexOf('{') + 1, -1).split(',').map(part => part.split(/\bas\b|:/).pop()!.trim());
}

export function jsSessionCookieSwitches(source: string): CookieSwitch[] {
  const names = [...source.matchAll(JS_SESSION_LIBRARY_RE)].flatMap(m => importedNames(source.slice(Math.max(0, m.index - 300), m.index)));
  const usable = names.filter(n => /^[A-Za-z_$][\w$]*$/.test(n)).map(n => n.replace(/\$/g, '\\$'));
  if (usable.length === 0) return [];
  const code = maskComments(source);
  const found = new Map<number, CookieSwitch>();
  // The usual set-up turns the flag on for the server that is reached from outside.
  const turnedOn = (flag: string): boolean => new RegExp(`\\.${flag}\\s*=\\s*true\\b`).test(code);
  // `cookie-session` and `koa-session` take the flags themselves, the others inside `cookie`.
  const flat = /["'](?:cookie-session|koa-session)["']/.test(source);
  const read = (from: number, to: number, isCookie = false): void => {
    if (!flat && !isCookie) {
      const cookie = /\bcookie(?:Options)?\s*:\s*\{/.exec(code.slice(from, to));
      if (cookie) read(from + cookie.index + cookie[0].length - 1, balancedEnd(code, from + cookie.index + cookie[0].length - 1), true);
      return;
    }
    for (const m of code.slice(from, to).matchAll(OFF_RE)) {
      const flag = m[1] === 'secure' ? 'secure' : 'httpOnly';
      const at = from + m.index;
      if (!turnedOn(flag)) found.set(at, { line: rowOf(code, at), flag });
    }
  };
  /** The object a constant of the file holds, when `name` is one. */
  const constant = (name: string): [number, number] | undefined => {
    const m = new RegExp(`\\b(?:const|let|var)\\s+${name.replace(/\$/g, '\\$')}\\s*(?::[^=;]+)?=\\s*\\{`).exec(code);
    if (!m) return undefined;
    const open = m.index + m[0].length - 1;
    return [open, balancedEnd(code, open)];
  };
  // `session(options)`, `app.use(session({ … }))`, `fastify.register(session, { … })`.
  const uses = new RegExp(`(?<![\\w$.])(?:${usable.join('|')})\\s*(?:<[^<>()]*>)?\\s*\\(|\\.register\\s*\\(\\s*(?:${usable.join('|')})\\s*,`, 'g');
  for (const use of code.matchAll(uses)) {
    const open = code.indexOf('(', use.index);
    const end = balancedEnd(code, open);
    const args = code.slice(open, end);
    if (/^\(\s*["']/.test(args)) continue;
    read(open, end);
    const inCall = /\bcookie(?:Options)?\s*:\s*([A-Za-z_$][\w$]*)/.exec(args)?.[1];
    const own = inCall ? constant(inCall) : undefined;
    if (own) read(...own, true);
    const holders = [/^\(\s*([A-Za-z_$][\w$]*)\s*[,)]/.exec(args)?.[1], /,\s*([A-Za-z_$][\w$]*)\s*\)$/.exec(args)?.[1]];
    for (const name of holders) {
      const at = name && constant(name);
      if (!at) continue;
      read(...at);
      const inner = /\bcookie(?:Options)?\s*:\s*([A-Za-z_$][\w$]*)/.exec(code.slice(...at))?.[1];
      const cookie = inner && constant(inner);
      if (cookie) read(...cookie, true);
    }
  }
  return once([...found.values()]);
}

const PY_STORAGE_RE = /(?<!\w)(?:\w+\.)*(?:SimpleCookieStorage|EncryptedCookieStorage|NaClCookieStorage|RedisStorage|MemcachedStorage)\s*\(/g;

export function pythonSessionCookieSwitches(source: string): CookieSwitch[] {
  const storage = /^[ \t]*(?:from|import)[ \t]+aiohttp_session\b/m.test(source);
  const flask = /^[ \t]*(?:from|import)[ \t]+(?:flask|quart)\b/m.test(source);
  if (!storage && !flask) return [];
  const code = source.split('\n').map(row => (/^\s*#/.test(row) ? '' : row)).join('\n');
  const found: CookieSwitch[] = [];
  if (storage) {
    for (const m of code.matchAll(PY_STORAGE_RE)) {
      const open = m.index + m[0].length - 1;
      for (const flag of code.slice(open, balancedEnd(code, open)).matchAll(/\b(httponly|secure)\s*=\s*False\b/g)) {
        found.push({ line: rowOf(code, open + flag.index), flag: flag[1] === 'secure' ? 'secure' : 'httpOnly' });
      }
    }
  }
  if (flask) {
    const add = (at: number, name: string): void => { found.push({ line: rowOf(code, at), flag: name === 'SECURE' ? 'secure' : 'httpOnly' }); };
    for (const m of code.matchAll(/(?:\bconfig\s*\[\s*["']|^[ \t]*)SESSION_COOKIE_(HTTPONLY|SECURE)(?:["']\s*\])?\s*=\s*False\b/gm)) add(m.index + m[0].length, m[1]!);
    for (const m of code.matchAll(/\bconfig\.(?:update|from_mapping)\s*\(/g)) {
      const open = m.index + m[0].length - 1;
      for (const flag of code.slice(open, balancedEnd(code, open)).matchAll(/\bSESSION_COOKIE_(HTTPONLY|SECURE)["']?\s*[=:]\s*False\b/g)) add(open + flag.index, flag[1]!);
    }
  }
  return once(found);
}

function once(found: readonly CookieSwitch[]): CookieSwitch[] {
  return found.filter((s, i) => found.findIndex(o => o.line === s.line && o.flag === s.flag) === i);
}
