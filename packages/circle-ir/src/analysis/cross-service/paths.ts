/**
 * HTTP path normalisation and route matching.
 *
 * Both sides are reduced to path segments. A path parameter in any spelling
 * (`:id`, `{id}`, `{id:[0-9]+}`, `<int:id>`, `${id}` on the client) becomes
 * the segment `{}`.
 *
 * A client call is linked to a route only when its URL is shown to reach the
 * project's own server:
 *
 *   - a relative URL, or one built on the page's own origin
 *     (`location.origin + '/api/x'`), or one to a loopback host
 *     (`http://localhost:8080/api/x`, a development server): the whole path
 *     is known and must equal the route's (`exact`);
 *   - a URL that starts with a base the analysis cannot read but that is the
 *     project's own API (`OWN`: the page's path, an axios instance whose
 *     `baseURL` is a build setting, an Angular environment value): the rest
 *     of the path must match the end of a route (`tail`);
 *   - a URL to another host, a dynamic client segment standing where the
 *     route has a literal one, or a catch-all route (`weak`).
 *
 * A URL with any other unreadable base (`${window.SOME_API}/status`) reaches
 * a server the analysis does not know, and is matched to nothing.
 */
import type { BackendRoute } from './types.js';

/** Stands for a dynamic part of a client URL while it is built up as text. */
export const DYNAMIC = '\u0001';

/** Stands for the leading part of a URL that is the project's own API, text unknown. */
export const OWN = '\u0002';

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

/**
 * Where a client URL's path starts:
 *   - `path`: the whole path is known, on the page's origin or a loopback host;
 *   - `own`: after a base that is the project's own API, text unknown;
 *   - `host`: the whole path is known, on another host.
 */
export type UrlBase = 'path' | 'own' | 'host';

export interface ClientUrl {
  segments: string[];
  base: UrlBase;
}

const LOOPBACK_HOST = /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])$/i;

/** The host of an absolute URL's authority (`user@host:port`). */
function hostOf(authority: string): string {
  const at = authority.lastIndexOf('@');
  const hp = at >= 0 ? authority.slice(at + 1) : authority;
  return hp.startsWith('[') ? hp.slice(0, hp.indexOf(']') + 1) : hp.replace(/:\d*$/, '');
}

/** Whether an absolute URL text names a loopback host (`http://localhost:3000/api`). */
export function isLoopbackUrl(text: string): boolean {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(text) ?? /^\/\/([^/?#]*)/.exec(text);
  return !!m && LOOPBACK_HOST.test(hostOf(m[1]));
}

/**
 * Whether URL text reaches the page's own server: a relative path, an
 * `OWN` base, an origin left empty (`location.protocol + '//' + location.host`),
 * or a loopback host.
 */
export function isOwnUrlText(text: string): boolean {
  if (text.startsWith(OWN)) return true;
  if (text.startsWith(DYNAMIC)) return false;
  const abs = /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?\/\/([^/?#]*)/.exec(text);
  if (abs) {
    const host = hostOf(abs[1]);
    return host === '' || LOOPBACK_HOST.test(host);
  }
  return !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(text);
}

/** The path, query and fragment of an absolute URL text (`https://h/api?x` → `/api?x`); other text unchanged. */
export function stripOrigin(text: string): string {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*/.exec(text) ?? /^\/\/[^/?#]*/.exec(text);
  return m ? text.slice(m[0].length) : text;
}

/**
 * Parse a client URL built as text, with `DYNAMIC` for every part the
 * analysis could not read and a leading `OWN` for the project's own API
 * base. Returns `null` for a URL whose base is unknown (or that is entirely
 * dynamic), or that names another scheme.
 */
export function clientUrl(text: string): ClientUrl | null {
  let t = text;
  let base: UrlBase = 'path';
  if (t.startsWith(DYNAMIC)) return null;
  if (t.startsWith(OWN)) {
    base = 'own';
    while (t.startsWith(OWN) || t.startsWith(DYNAMIC)) t = t.slice(1);
    // `${base}/x` and `${base}x` alike; a base with a trailing slash leaves `x`.
    if (!t.startsWith('/')) t = '/' + t;
  }
  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*/.exec(t);
  if (scheme) {
    if (base === 'path' && !isLoopbackUrl(t)) base = 'host';
    t = t.slice(scheme[0].length);
  } else if (/^\/\//.test(t)) {
    // A scheme-relative URL; an empty host (`location.protocol + '//' + location.host`) is the page's.
    if (base === 'path' && !isOwnUrlText(t)) base = 'host';
    t = t.replace(/^\/\/[^/?#]*/, '');
  } else if (!t.startsWith('/') && base === 'path') {
    // A relative URL (`api/items`) resolves against the page; treat it as rooted.
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(t)) return null;
    t = '/' + t;
  }
  const cut = t.search(/[?#]/);
  if (cut >= 0) t = t.slice(0, cut);
  const segments: string[] = [];
  for (const seg of t.split('/')) {
    if (seg === '' || seg === '.') continue;
    segments.push(seg.includes(DYNAMIC) || seg.includes(OWN) ? PARAM : seg);
  }
  if (segments.length === 0 && base === 'own') return null;
  return { segments, base };
}

/** How sure a link from a client call to a route is. */
export type MatchStrength = 'exact' | 'tail' | 'weak';

/**
 * The confidence of a cross-service path through a match of that strength.
 * Only an `exact` match decides the call's per-file flows; a `weak` one is
 * reported only when speculative results are asked for.
 */
export const MATCH_CONFIDENCE: Readonly<Record<MatchStrength, number>> = { exact: 0.8, tail: 0.6, weak: 0.4 };

interface SegMatch { score: number; weak: boolean }

function segScore(fe: string, be: string): SegMatch | null {
  // A catch-all route serves any path (often the page itself).
  if (be === '**') return { score: 0.25, weak: true };
  if (fe === PARAM && be === PARAM) return { score: 2, weak: false };
  if (fe === be) return { score: 3, weak: false };
  if (be === PARAM) return { score: 1, weak: false };
  // A dynamic client segment may well be this literal, but nothing shows it is.
  if (fe === PARAM) return { score: 0.5, weak: true };
  return null;
}

/** Match of a client URL against a backend path, or `null` when they differ. */
export function matchScore(fe: ClientUrl, be: readonly string[]): { score: number; strength: MatchStrength } | null {
  const f = fe.segments;
  if (fe.base === 'own') {
    if (f.length > be.length) return null;
  } else if (f.length !== be.length) {
    return null;
  }
  const off = be.length - f.length;
  let score = 0;
  let weak = fe.base === 'host';
  for (let i = 0; i < f.length; i++) {
    const s = segScore(f[i], be[off + i]);
    if (!s) return null;
    score += s.score;
    weak ||= s.weak;
  }
  const strength: MatchStrength = weak ? 'weak' : fe.base === 'own' ? 'tail' : 'exact';
  // An exact-length match beats a suffix match of the same segments.
  return { score: score - off * 0.1, strength };
}

const RANK: Readonly<Record<MatchStrength, number>> = { exact: 2, tail: 1, weak: 0 };

export interface RouteMatch {
  routes: BackendRoute[];
  /** The weakest strength among the matched routes. */
  strength: MatchStrength;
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
): RouteMatch {
  let best = -Infinity;
  let found: BackendRoute[] = [];
  let strength: MatchStrength = 'exact';
  const m = method.toUpperCase();
  for (const r of routes) {
    if (r.methods && !r.methods.has(m)) continue;
    const variants: string[][] = [r.segments];
    for (const g of globalPrefixes) variants.push(joinSegments(g, r.segments));
    let hit: { score: number; strength: MatchStrength } | null = null;
    for (const v of variants) {
      const s = matchScore(url, v);
      if (s !== null && (hit === null || s.score > hit.score)) hit = s;
    }
    if (hit === null) continue;
    if (hit.score > best) {
      best = hit.score;
      found = [r];
      strength = hit.strength;
    } else if (hit.score === best) {
      found.push(r);
      if (RANK[hit.strength] < RANK[strength]) strength = hit.strength;
    }
  }
  return { routes: found, strength };
}
