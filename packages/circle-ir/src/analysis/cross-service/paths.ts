/**
 * HTTP path normalisation and route matching.
 *
 * Both sides are reduced to path segments. A path parameter in any spelling
 * (`:id`, `{id}`, `{id:[0-9]+}`, `<int:id>`, `${id}` on the client) becomes
 * the segment `{}`. A client URL that starts with a base the analysis cannot
 * read (`${environment.apiUrl}/auth/x`) matches a backend route that ends
 * with the rest of the path.
 */
import type { BackendRoute } from './types.js';

/** Stands for a dynamic part of a client URL while it is built up as text. */
export const DYNAMIC = '\u0001';

export const PARAM = '{}';

/** Segments of a backend route path. */
export function routeSegments(raw: string): string[] {
  const path = raw.split('?')[0];
  const out: string[] = [];
  for (const seg of path.split('/')) {
    if (seg === '') continue;
    if (/^[:*]/.test(seg) || /^\{.*\}$/.test(seg) || /^<.*>$/.test(seg)) out.push(PARAM);
    else out.push(seg);
  }
  return out;
}

/** Join route path parts (`/api` + `items` + `/{id}`) into segments. */
export function joinSegments(...parts: Array<string | string[]>): string[] {
  const out: string[] = [];
  for (const p of parts) out.push(...(Array.isArray(p) ? p : routeSegments(p)));
  return out;
}

export interface ClientUrl {
  segments: string[];
  /** The URL starts with a base the analysis could not read. */
  baseUnknown: boolean;
}

/**
 * Parse a client URL built as text, with `DYNAMIC` for every part the
 * analysis could not read. Returns `null` for a URL that is entirely dynamic
 * or names another origin's scheme the analysis does not follow.
 */
export function clientUrl(text: string): ClientUrl | null {
  let t = text;
  let baseUnknown = false;
  if (t.startsWith(DYNAMIC)) {
    baseUnknown = true;
    while (t.startsWith(DYNAMIC)) t = t.slice(DYNAMIC.length);
    // `${base}/x` and `${base}x` alike; a base with a trailing slash leaves `x`.
    if (!t.startsWith('/')) t = '/' + t;
  }
  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]*/.exec(t);
  if (scheme) t = t.slice(scheme[0].length);
  else if (/^\/\//.test(t)) t = t.replace(/^\/\/[^/]*/, '');
  else if (!t.startsWith('/') && !baseUnknown) {
    // A relative URL (`api/items`) resolves against the page; treat it as rooted.
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(t)) return null;
    t = '/' + t;
  }
  const cut = t.search(/[?#]/);
  if (cut >= 0) t = t.slice(0, cut);
  const segments: string[] = [];
  for (const seg of t.split('/')) {
    if (seg === '' || seg === '.') continue;
    segments.push(seg.includes(DYNAMIC) ? PARAM : seg);
  }
  if (segments.length === 0 && baseUnknown) return null;
  return { segments, baseUnknown };
}

function segScore(fe: string, be: string): number {
  if (be === '**') return 0.25;
  if (fe === PARAM && be === PARAM) return 2;
  if (fe === be) return 3;
  if (be === PARAM) return 1;
  // A dynamic client segment may well be this literal, but it is a weak match.
  if (fe === PARAM) return 0.5;
  return -1;
}

/** Match score of a client URL against a backend path, or `null` when they differ. */
export function matchScore(fe: ClientUrl, be: readonly string[]): number | null {
  const f = fe.segments;
  if (fe.baseUnknown) {
    if (f.length > be.length) return null;
  } else if (f.length !== be.length) {
    return null;
  }
  const off = be.length - f.length;
  let score = 0;
  for (let i = 0; i < f.length; i++) {
    const s = segScore(f[i], be[off + i]);
    if (s < 0) return null;
    score += s;
  }
  // An exact-length match beats a suffix match of the same segments.
  return score - off * 0.1;
}

/**
 * The backend routes a client call reaches: same method, best-matching path.
 * Literal segments beat parameters, as the frameworks resolve them.
 */
export function matchRoutes(
  method: string,
  url: ClientUrl,
  routes: readonly BackendRoute[],
  globalPrefixes: readonly string[],
): BackendRoute[] {
  let best = -Infinity;
  let found: BackendRoute[] = [];
  const m = method.toUpperCase();
  for (const r of routes) {
    if (r.methods && !r.methods.has(m)) continue;
    const variants: string[][] = [r.segments];
    for (const g of globalPrefixes) variants.push(joinSegments(g, r.segments));
    let score: number | null = null;
    for (const v of variants) {
      const s = matchScore(url, v);
      if (s !== null && (score === null || s > score)) score = s;
    }
    if (score === null) continue;
    if (score > best) {
      best = score;
      found = [r];
    } else if (score === best) {
      found.push(r);
    }
  }
  return found;
}
