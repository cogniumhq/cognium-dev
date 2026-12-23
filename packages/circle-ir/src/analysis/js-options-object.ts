/**
 * Environment reads passed as a field of an options object (cognium-dev#1637).
 *
 *   const store = openStore({ dbPath, adminPin: process.env.ADMIN_PIN });
 *
 * The environment value configures the callee through one field of the
 * options object. The call's result (`store`) is not that value, so tainting
 * `store` with `env_input` spreads one field's taint to every later use of
 * the object: `store.list()` rendered into a page became an XSS path from the
 * PIN. The read itself stays a source on its line (a sink in the callee that
 * uses the field is still found through the call's argument); only the
 * assignment's left-hand side is not credited with it.
 *
 * Limited to `env_input`: deployment configuration, not request data. A
 * request value in an options object (`User.create({ name: req.body.name })`)
 * is often stored and returned by the call, so it keeps the left-hand side.
 */

const CALL_RHS = /^\s*(?:await\s+)?(?:new\s+)?[A-Za-z_$][\w$.]*\s*\(\s*\{/;
const ENV_READ = /\bprocess\s*\.\s*env\b/g;
/** `{ key:` / `, 'key':`, optionally followed by wrapping calls (`Number(`). */
const FIELD_VALUE_PREFIX =
  /[{,]\s*(?:[A-Za-z_$][\w$]*|'[^'\n]*'|"[^"\n]*")\s*:\s*(?:[A-Za-z_$][\w$.]*\s*\(\s*)*$/;

/**
 * True when `rhs` is a single call whose first argument is an object literal
 * and every `process.env` read in it is the value of one of that literal's
 * fields.
 */
export function jsEnvReadOnlyInOptionsArg(rhs: string): boolean {
  if (!CALL_RHS.test(rhs)) return false;
  let any = false;
  for (const m of rhs.matchAll(ENV_READ)) {
    any = true;
    if (!FIELD_VALUE_PREFIX.test(rhs.slice(0, m.index))) return false;
  }
  return any;
}

const ASSIGNMENT_RHS =
  /^\s*(?:export\s+)?(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*\s*(?::[^=]+?)?=(?![=>])(.*)$/;

/** `jsEnvReadOnlyInOptionsArg` on the right-hand side of an assignment line. */
export function jsLineAssignsEnvOptionsCall(line: string): boolean {
  const m = ASSIGNMENT_RHS.exec(line);
  return !!m && jsEnvReadOnlyInOptionsArg(m[1]!);
}

/**
 * The top-level properties of an object literal `{ a, b: x, 'c': y, ...rest }`
 * as `[key, valueText]` pairs (`key` is `...` for a spread), or undefined when
 * `text` is not a single object literal.
 */
export function jsObjectLiteralProps(text: string): Array<[string, string]> | undefined {
  const t = text.trim();
  if (!t.startsWith('{') || !t.endsWith('}')) return undefined;
  const parts: string[] = [];
  let depth = 0;
  let quote = '';
  let start = 1;
  for (let i = 1; i < t.length - 1; i++) {
    const c = t[i]!;
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '{' || c === '[' || c === '(') depth++;
    else if (c === '}' || c === ']' || c === ')') {
      if (--depth < 0) return undefined;
    } else if (c === ',' && depth === 0) {
      parts.push(t.slice(start, i));
      start = i + 1;
    }
  }
  if (depth !== 0 || quote) return undefined;
  parts.push(t.slice(start, t.length - 1));
  const out: Array<[string, string]> = [];
  for (const raw of parts) {
    const p = raw.trim();
    if (!p) continue;
    if (p.startsWith('...')) { out.push(['...', p.slice(3)]); continue; }
    const kv = /^(?:([A-Za-z_$][\w$]*)|'([^'\n]*)'|"([^"\n]*)")\s*:([\s\S]*)$/.exec(p);
    if (kv) { out.push([kv[1] ?? kv[2] ?? kv[3]!, kv[4]!.trim()]); continue; }
    const short = /^([A-Za-z_$][\w$]*)(?:\s*=[\s\S]*)?$/.exec(p);
    if (short) { out.push([short[1]!, short[1]!]); continue; }
    // Methods, computed keys, getters: not a plain field list.
    return undefined;
  }
  return out;
}
