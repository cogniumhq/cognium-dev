/**
 * Pass 149: fastapi-cors-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.fastapiCorsAllowList`
 * (and is skipped by `disabledPasses: ['fastapi-cors-allow-list']`), so a
 * default scan does not change. Issue #2089.
 *
 * Pattern pass for Python (FastAPI and Starlette), read from the file's call
 * list and imports, not from text:
 *
 *   app.add_middleware(CORSMiddleware, allow_origins=["*"])              # reported
 *   app.add_middleware(CORSMiddleware, allow_origin_regex=".*")          # reported
 *   Starlette(middleware=[Middleware(CORSMiddleware, allow_origins=["*"])])  # reported
 *   CORSMiddleware(app, allow_origins=["*"])                             # reported
 *   app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"])  # quiet
 *
 * `CORSMiddleware` counts only when the file imports it from
 * `fastapi.middleware.cors` or `starlette.middleware.cors` (an alias is
 * followed); a local class of that name never counts.
 *
 * Reported: `allow_origins` of `"*"` or a list or tuple literal holding `"*"`,
 * or an `allow_origin_regex` literal that matches every origin, or every
 * origin of a scheme (`.*`, `.+`, `https?://.*`, `https://.*`, with or without
 * `^` / `$`), or whose host wildcard is not
 * closed by an escaped dot where the rest is a name anyone can register under
 * (`.*example\.com`, `.*.(a.com|b.com)`: an attacker registers
 * `evilexample.com`; `.*--site\.netlify\.app` on a shared host). A wildcard
 * in front of a label under the owner's own domain
 * (`.*-preview\.example\.com`) stays quiet: every host it admits is a
 * subdomain of `example.com`. `allow_credentials=True` beside it
 * makes the finding high: Starlette then answers a request that carries
 * cookies with the caller's own `Origin`.
 *
 * Quiet (abstain rather than guess):
 *   - No `allow_origins` and no `allow_origin_regex` (Starlette allows none).
 *   - Explicit origins, or a value it cannot read (a variable, `settings.X`,
 *     a comprehension, a call, `*args` / `**kwargs`).
 *   - Test files.
 *
 * `CORSMiddleware` written out from its module counts too:
 * `import fastapi.middleware.cors` then `fastapi.middleware.cors.CORSMiddleware`,
 * or `from fastapi.middleware import cors` then `cors.CORSMiddleware`.
 *
 * Known limit: a list bound to a variable (`origins = ["*"]`, then
 * `allow_origins=origins`) is not followed.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface FastapiCorsAllowListResult {
  findings: Array<{ line: number; reason: string }>;
}

const CORS_MODULES: ReadonlySet<string> = new Set(['fastapi.middleware.cors', 'starlette.middleware.cors']);
const CORS_CLASSES: ReadonlySet<string> = new Set([...CORS_MODULES].map((m) => `${m}.CORSMiddleware`));
const MIDDLEWARE_CLASSES: ReadonlySet<string> = new Set(['starlette.middleware.Middleware', 'fastapi.middleware.Middleware']);

const STAR_RE = /^[rbu]?(['"])\*\1$/i;
/** A list or tuple literal with `"*"` as one of its elements. */
const STAR_ELEMENT_RE = /[[(,]\s*[rbu]?(['"])\*\1\s*(?=[,\])])/i;
const SEQUENCE_RE = /^[[(][\s\S]*[\])]$/;
/** A string literal, its prefix and quotes taken off; null for anything else. */
const STRING_RE = /^[rbu]{0,2}(['"])([^'"]*)\1$/i;
/** What is left of a pattern after its scheme when it matches every host. */
const ANY_HOST: ReadonlySet<string> = new Set(['.*', '.+', '.*?', '.+?']);
/** Shared hosts where anyone can get a name: `evil--site.netlify.app` is not the site's. */
const SHARED_HOSTS: ReadonlySet<string> = new Set([
  'netlify.app', 'vercel.app', 'herokuapp.com', 'github.io', 'gitlab.io', 'pages.dev', 'workers.dev',
  'web.app', 'firebaseapp.com', 'appspot.com', 'azurewebsites.net', 'azurestaticapps.net', 'cloudfront.net',
  'onrender.com', 'fly.dev', 'glitch.me', 'ngrok.io', 'ngrok.app', 'ngrok-free.app', 'surge.sh',
  'amplifyapp.com', 'up.railway.app',
]);
/** Second-level labels under a two-letter country code where names are registered: `co.uk`, `com.au`. */
const COUNTRY_SECOND_LEVEL: ReadonlySet<string> = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'ne', 'or', 'go']);

function kwargs(call: CallInfo): { named: Map<string, string>; positional: string[]; splat: boolean } {
  const named = new Map<string, string>();
  const positional: string[] = [];
  let splat = false;
  for (const a of call.arguments) {
    const e = a.expression.trim();
    if (e.startsWith('*')) { splat = true; continue; }
    const m = /^([A-Za-z_]\w*)\s*=(?!=)([\s\S]*)$/.exec(e);
    if (m) named.set(m[1], m[2].trim());
    else positional.push(e);
  }
  return { named, positional, splat };
}

function allowsEveryOrigin(origins: string | undefined): boolean {
  if (origins === undefined) return false;
  if (STAR_RE.test(origins)) return true;
  return SEQUENCE_RE.test(origins) && STAR_ELEMENT_RE.test(origins);
}

/** The pattern of an `allow_origin_regex` string literal, `^` / `$` taken off; null for anything else. */
function regexBody(regex: string | undefined): string | null {
  if (regex === undefined) return null;
  const m = STRING_RE.exec(regex);
  return m ? m[2].replace(/^\^/, '').replace(/\$$/, '') : null;
}

/** The pattern with a leading scheme taken off: `https://`, `http://`, `https?://` or `(https?://)?`. */
function afterScheme(body: string): string {
  return body.replace(/^(?:\(https\?:\/\/\)\?|https\?:\/\/|https?:\/\/)/, '');
}

/**
 * Every origin, or every origin of a scheme: `.*`, `.+`, `https?://.*`,
 * `https://.*`, `(https?://)?.+`. Nothing but a wildcard after the scheme.
 */
export function regexAnyHost(body: string): boolean {
  // `(.*)`: a group around nothing but the wildcard.
  return ANY_HOST.has(afterScheme(body).replace(/^\((\.[*+]\??)\)$/, '$1'));
}

/** A suffix anyone can register a name under: a top-level domain, a country's second level (`co.uk`), a shared host. */
function publicSuffix(suffix: string): boolean {
  const labels = suffix.toLowerCase().split('.');
  if (labels.length === 1) return true;
  if (SHARED_HOSTS.has(labels.join('.'))) return true;
  return labels.length === 2 && labels[1].length === 2 && COUNTRY_SECOND_LEVEL.has(labels[0]);
}

/**
 * The end of a host right after a wildcard: true when an attacker can register
 * a name that ends in it. The wildcard runs into the first label; each
 * unescaped dot after it can stand for a letter, so the attacker's own name
 * reaches every label up to the first escaped dot. A look-alike exists when
 * that reach covers the label right under a public suffix:
 * `.*example\.com` (`evilexample.com`), `.*-preview.example.com`
 * (`evil-previewxexample.com`), `.*--site\.netlify\.app`; not
 * `.*-preview\.example\.com`, whose every host is under `example.com`.
 */
function lookAlikeTail(tail: string): boolean {
  if (tail.startsWith('\\')) return false;
  const labels: string[] = [''];
  const escapedDot: boolean[] = []; // escapedDot[i]: the dot before labels[i + 1]
  for (let i = 0; i < tail.length; i++) {
    const c = tail[i];
    if (c === '\\' && tail[i + 1] === '.') {
      escapedDot.push(true);
      labels.push('');
      i++;
    } else if (c === '.') {
      escapedDot.push(false);
      labels.push('');
    } else if (/[A-Za-z0-9-]/.test(c)) labels[labels.length - 1] += c;
    else if (c === '[') {
      // A class of label characters with its count (`[0-9]+`, `[a-z]{2,8}`) stays in the label.
      const cls = /^\[([A-Za-z0-9-]+)\](?:[*+?]|\{\d+(?:,\d*)?\})?/.exec(tail.slice(i));
      if (!cls) break;
      labels[labels.length - 1] += 'x';
      i += cls[0].length - 1;
    } else break;
  }
  const n = labels.length - 1;
  // No label boundary it can read (`.*:8080`, `.*example(…)`): reported as before.
  if (n === 0 || labels.some((l) => l.length === 0)) return true;
  for (let p = 1; p <= n; p++) {
    if (!publicSuffix(labels.slice(n - p + 1).join('.'))) continue;
    if (escapedDot.slice(0, n - p).every((e) => !e)) return true;
  }
  return false;
}

/**
 * A host wildcard not closed by an escaped dot: `.*example\.com`,
 * `.*.(a.com|b.com)`, `https://.*example.com`. Starlette matches the whole
 * origin, so `https://evilexample.com` passes; `https://.*\.example\.com` does not.
 */
export function regexOpenSuffix(body: string): boolean {
  const rest = afterScheme(body);
  const m = /^\.[*+]\??/.exec(rest);
  if (!m) return false;
  // `[.]` is an escaped dot; more unescaped dots after the wildcard are more wildcard (`.*.` is `.+`).
  const tail = rest.slice(m[0].length).replace(/\[\.\]/g, '\\.').replace(/^(?:\.(?:[*+?]\??)?)+/, '');
  if (tail.length === 0) return false;
  // One group of alternatives right after the wildcard: `.*.(a.com|b.com)`.
  const alt = /^\((?:\?:)?([^()]*)\)(.*)$/.exec(tail);
  if (alt && alt[1].includes('|')) return alt[1].split('|').some((a) => lookAlikeTail(a + alt[2]));
  return lookAlikeTail(tail);
}

export class FastapiCorsAllowListPass implements AnalysisPass<FastapiCorsAllowListResult> {
  readonly name = 'fastapi-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): FastapiCorsAllowListResult {
    const { graph, language } = ctx;
    const findings: FastapiCorsAllowListResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };

    // Local names bound to CORSMiddleware by `from fastapi.middleware.cors import CORSMiddleware [as X]`.
    const corsNames = new Set<string>();
    for (const imp of graph.ir.imports) {
      if (imp.imported_name === 'CORSMiddleware' && imp.from_package !== null && CORS_MODULES.has(imp.from_package)) {
        corsNames.add(imp.alias ?? imp.imported_name);
      }
    }
    // `import fastapi.middleware.cors` / `from fastapi.middleware import cors [as m]`:
    // CORSMiddleware written out from its module.
    for (const imp of graph.ir.imports) {
      const module = imp.from_package !== null ? `${imp.from_package}.${imp.imported_name}` : imp.imported_name;
      if (!CORS_MODULES.has(module)) continue;
      corsNames.add(`${imp.alias ?? imp.imported_name}.CORSMiddleware`);
      if (imp.alias === null) corsNames.add(`${module}.CORSMiddleware`);
    }
    if (corsNames.size === 0) return { findings };

    for (const call of graph.ir.calls) {
      const target = call.resolution?.target ?? '';
      const { named, positional, splat } = kwargs(call);
      let read = false;
      if (CORS_CLASSES.has(target)) read = true;
      else if ((call.method_name === 'add_middleware' || MIDDLEWARE_CLASSES.has(target)) && positional.length > 0) {
        read = corsNames.has(positional[0]);
      }
      if (!read || splat) continue;

      const origins = named.get('allow_origins');
      const regex = named.get('allow_origin_regex');
      let reason: string | null = null;
      let suffix = false;
      if (allowsEveryOrigin(origins)) reason = 'allow_origins holds "*"';
      else {
        const body = regexBody(regex);
        if (body !== null && regexAnyHost(body)) reason = 'allow_origin_regex matches every origin';
        else if (body !== null && regexOpenSuffix(body)) {
          suffix = true;
          reason = 'allow_origin_regex lets any host that ends in the allowed name through: its `.*` is not followed by `\\.`';
        }
      }
      if (reason === null) continue;

      const credentials = /^True$/.test(named.get('allow_credentials') ?? '');
      const line = call.location.line;
      findings.push({ line, reason });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: credentials ? 'error' : 'warning',
        message: suffix
          ? `\`CORSMiddleware\` allows origins it did not mean to (${reason})` +
            (credentials
              ? ', with `allow_credentials=True`: a site on a look-alike name can make credentialed requests and read the answers.'
              : ': a site on a look-alike name can read the responses.')
          : `\`CORSMiddleware\` allows every origin (${reason})` +
            (credentials
              ? ', with `allow_credentials=True`: any site can make credentialed requests and read the answers.'
              : ': any site can read the responses.'),
        file,
        line,
        fix:
          'Pass the origins that may call this app: `allow_origins=["https://app.example.com"]`, ' +
          'or close a host wildcard with an escaped dot: `allow_origin_regex=r"https://.*\\.example\\.com"`.',
        evidence: { reason, lookAlikeHosts: suffix, allowCredentials: credentials, language },
      });
    }
    return { findings };
  }
}
