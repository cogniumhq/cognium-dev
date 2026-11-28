/**
 * Where a value lands in an HTML string, and whether an escape function
 * covers that place.
 *
 * An escape that replaces `& < >` is enough between tags but not inside a
 * double-quoted attribute, where `"` ends the value. Escaping through the DOM
 * (`d.textContent = s; return d.innerHTML`) is such an escape: serialising a
 * text node escapes `& < >` and no quote. An unquoted attribute ends at
 * whitespace, so entity-escaping `< > & " '` does not keep a value in it
 * either. No HTML escape stops a `javascript:` URL in `href`/`src`: only a
 * fixed leading path or scheme does, or an encoding of `:`
 * (`encodeURIComponent`); a fixed path does not stop a `"` breakout.
 */
import { DYNAMIC } from './paths.js';

export type HtmlContext =
  | { kind: 'text' }
  | { kind: 'attr'; name: string; quote: '"' | "'" | ''; valuePrefix: string }
  | { kind: 'tag' }
  | { kind: 'raw'; tag: string }
  | { kind: 'comment' };

/** What an escape function replaces. */
export interface Escape {
  chars: ReadonlySet<string>;
  /** Encodes `:` and `/`, so the value cannot start a URL scheme. */
  urlSafe: boolean;
  /** A sanitiser that removes markup outright (DOMPurify): safe in any HTML context. */
  full?: boolean;
  /**
   * Written in the project and judged from its body. Such a helper must cover
   * `<` and `>` in element content and all of `< > " '` in an attribute value,
   * the same bar the per-file rule sets (js-html-escape-helper.ts).
   */
  project?: boolean;
  name: string;
}

const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);

export const URL_ATTRS = new Set([
  'href', 'src', 'action', 'formaction', 'xlink:href', 'poster', 'data', 'background', 'cite',
  'codebase', 'longdesc', 'manifest', 'ping', 'srcset', 'lowsrc', 'dynsrc', 'icon', 'profile',
  'usemap', 'classid', 'archive', 'srcdoc',
]);

type State =
  | 'text' | 'tagOpen' | 'tagName' | 'inTag' | 'attrName' | 'afterAttrName'
  | 'beforeValue' | 'dq' | 'sq' | 'uq' | 'raw' | 'comment';

/** The HTML context at the end of `html` (the text before a substituted value). */
export function contextAfter(html: string): HtmlContext {
  let state: State = 'text';
  let tag = '';
  let closing = false;
  let attr = '';
  let value = '';
  let rawTag = '';
  const close = (): State => {
    if (!closing && RAW_TEXT.has(tag)) {
      rawTag = tag;
      return 'raw';
    }
    return 'text';
  };
  for (let i = 0; i < html.length; i++) {
    const c = html[i];
    switch (state) {
      case 'text':
        if (c === '<') {
          if (html.startsWith('<!--', i)) { state = 'comment'; i += 3; } else state = 'tagOpen';
        }
        break;
      case 'tagOpen':
        if (/[a-zA-Z]/.test(c)) { state = 'tagName'; tag = c.toLowerCase(); closing = false; }
        else if (c === '/') { closing = true; tag = ''; state = 'tagName'; }
        else state = 'text';
        break;
      case 'tagName':
        if (/\s/.test(c) || c === '/') state = 'inTag';
        else if (c === '>') state = close();
        else tag += c.toLowerCase();
        break;
      case 'inTag':
        if (c === '>') state = close();
        else if (!/[\s/]/.test(c)) { attr = c.toLowerCase(); state = 'attrName'; }
        break;
      case 'attrName':
        if (c === '=') state = 'beforeValue';
        else if (/\s/.test(c)) state = 'afterAttrName';
        else if (c === '>') state = close();
        else if (c === '/') state = 'inTag';
        else attr += c.toLowerCase();
        break;
      case 'afterAttrName':
        if (c === '=') state = 'beforeValue';
        else if (c === '>') state = close();
        else if (!/\s/.test(c)) { attr = c.toLowerCase(); state = 'attrName'; }
        break;
      case 'beforeValue':
        value = '';
        if (c === '"') state = 'dq';
        else if (c === "'") state = 'sq';
        else if (c === '>') state = close();
        else if (!/\s/.test(c)) { state = 'uq'; value = c; }
        break;
      case 'dq':
        if (c === '"') state = 'inTag'; else value += c;
        break;
      case 'sq':
        if (c === "'") state = 'inTag'; else value += c;
        break;
      case 'uq':
        if (/\s/.test(c)) state = 'inTag';
        else if (c === '>') state = close();
        else value += c;
        break;
      case 'raw':
        if (c === '<' && html[i + 1] === '/' && html.slice(i + 2, i + 2 + rawTag.length).toLowerCase() === rawTag) {
          state = 'tagName'; closing = true; tag = ''; i += 1;
        }
        break;
      case 'comment':
        if (html.startsWith('-->', i)) { state = 'text'; i += 2; }
        break;
    }
  }
  switch (state) {
    case 'text': return { kind: 'text' };
    case 'raw': return { kind: 'raw', tag: rawTag };
    case 'comment': return { kind: 'comment' };
    case 'beforeValue': return { kind: 'attr', name: attr, quote: '', valuePrefix: '' };
    case 'dq': return { kind: 'attr', name: attr, quote: '"', valuePrefix: value };
    case 'sq': return { kind: 'attr', name: attr, quote: "'", valuePrefix: value };
    case 'uq': return { kind: 'attr', name: attr, quote: '', valuePrefix: value };
    default: return { kind: 'tag' };
  }
}

/**
 * Whether a fixed leading part of a URL stops it being read as a scheme:
 * a path (`/uploads/`), a relative path (`./`), a query or fragment, or an
 * explicit web scheme.
 */
export function pinsScheme(prefix: string | undefined): boolean {
  if (!prefix || prefix.startsWith(DYNAMIC)) return false;
  if (/^(?:https?:|mailto:|tel:|[\/.?#])/i.test(prefix)) return true;
  const colon = prefix.indexOf(':');
  const head = colon >= 0 ? prefix.slice(0, colon) : prefix;
  const dyn = head.indexOf(DYNAMIC);
  return /[\/?#]/.test(dyn >= 0 ? head.slice(0, dyn) : head);
}

/**
 * Whether a value escaped by `esc` is safe in `ctx`. `backendPrefix` is the
 * constant text the backend always put before the value.
 */
export function safeIn(ctx: HtmlContext, esc: Escape | undefined, backendPrefix?: string): boolean {
  if (esc?.full) return true;
  if (!esc) return false;
  switch (ctx.kind) {
    case 'text':
      return esc.chars.has('<') && (!esc.project || esc.chars.has('>'));
    case 'attr': {
      if (ctx.name.startsWith('on') || ctx.name === 'style' || ctx.name === 'srcdoc') return false;
      if (esc.project && !['<', '>', '"', "'"].every(c => esc.chars.has(c))) return false;
      if (ctx.quote === '"' && !esc.chars.has('"')) return false;
      if (ctx.quote === "'" && !esc.chars.has("'")) return false;
      if (ctx.quote === '' && !coversUnquoted(esc.chars)) return false;
      if (URL_ATTRS.has(ctx.name)) {
        return esc.urlSafe || pinsScheme(ctx.valuePrefix) || (ctx.valuePrefix === '' && pinsScheme(backendPrefix));
      }
      return true;
    }
    default:
      return false;
  }
}

/**
 * The characters an escape must replace to keep a value inside an unquoted
 * attribute: the value ends at whitespace or `>` (HTML spec, attribute value
 * (unquoted) state; the input stream turns CR into LF), so `x onerror=alert(1)`
 * breaks out of `alt=${v}`; `=` and `` ` `` are the parse-error characters
 * OWASP lists with them.
 */
export const UNQUOTED_BREAKERS: readonly string[] = [' ', '\t', '\n', '\r', '\f', '>', '=', '`'];

/** Whether an escape replacing `chars` keeps a value inside an unquoted attribute. */
export function coversUnquoted(chars: ReadonlySet<string>): boolean {
  return UNQUOTED_BREAKERS.every(c => chars.has(c));
}

/** A short description of `ctx` for a finding's path. */
export function describeContext(ctx: HtmlContext): string {
  switch (ctx.kind) {
    case 'text': return 'element content';
    case 'attr': return `${ctx.quote ? 'quoted ' : 'unquoted '}${ctx.name} attribute`;
    case 'raw': return `<${ctx.tag}> content`;
    case 'comment': return 'an HTML comment';
    default: return 'a tag';
  }
}

const ALL_HTML = new Set(['&', '<', '>', '"', "'"]);

/** Escapes and sanitisers from libraries, by callee name. */
export function knownEscape(callee: string): Escape | undefined {
  const name = callee.replace(/^window\./, '');
  if (/^(?:DOMPurify|purify)\.sanitize$|^sanitizeHtml$|^sanitize$|^xss$|^filterXSS$/.test(name)) {
    return { chars: ALL_HTML, urlSafe: true, full: true, name };
  }
  if (/^(?:_|lodash|he|validator|escapeHtml|escape_html|Handlebars\.Utils)\.(?:escape|encode|escapeExpression)$/.test(name)) {
    return { chars: ALL_HTML, urlSafe: false, name };
  }
  if (name === 'encodeURIComponent') {
    return { chars: new Set(['<', '>', '"', '&', ' ', '\t', '\n', '\r', '\f', '`', ':', '/', '?', '#', '=']), urlSafe: true, name };
  }
  if (name === 'encodeURI') return { chars: new Set(['<', '>', '"', ' ']), urlSafe: false, name };
  return undefined;
}

/**
 * The characters an escape function written in the project replaces, read
 * from its `replace` calls and replacement maps. `body` is its source text.
 */
export function escapeFromBody(name: string, body: string): Escape | undefined {
  const chars = new Set<string>();
  // `.replace(/&/g, ...)`, `.replace(/[&<>"']/g, ...)`, `.replaceAll('<', ...)`. A call
  // covers a character only when it replaces every occurrence: a regex with the
  // `g` flag, or `replaceAll` with that one character.
  const callRe = /\.replace(All)?\(\s*(\/(?:\\.|[^/\\\n])+\/[a-z]*|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")/g;
  for (const m of body.matchAll(callRe)) {
    const pat = m[2];
    if (pat.startsWith('/')) {
      const end = pat.lastIndexOf('/');
      const flags = pat.slice(end + 1);
      if (!flags.includes('g') && m[1] !== 'All') continue;
      for (const ch of regexChars(pat.slice(1, end))) chars.add(ch);
      for (const ch of regexMatches(pat.slice(1, end), flags)) chars.add(ch);
    } else {
      const lit = pat.slice(1, -1).replace(/\\(.)/g, '$1');
      if (lit.length === 1 && m[1] === 'All') chars.add(lit);
    }
  }
  // Escaping through the DOM: `div.textContent = s; return div.innerHTML`.
  if (/\.(?:textContent|innerText)\s*=/.test(body) && /\.innerHTML\b/.test(body)) {
    chars.add('&'); chars.add('<'); chars.add('>');
  }
  if (/\bencodeURIComponent\s*\(/.test(body)) {
    // A helper that hands the value to `encodeURIComponent` is that library call.
    for (const c of ['<', '>', '"', '&', ' ', '\t', '\n', '\r', '\f', '`', '=', ':', '/']) chars.add(c);
    return { chars, urlSafe: true, name };
  }
  if (chars.size === 0) return undefined;
  return { chars, urlSafe: chars.has(':'), name, project: true };
}

/**
 * The quote, markup and whitespace characters a regex matches on its own,
 * tested on the compiled pattern: `/[^\w]/g` and `/\s/g` cover characters no
 * literal in their source names. `:` and `/` are left to `regexChars`, which
 * reads them only from a literal in the pattern.
 */
function regexMatches(src: string, flags: string): string[] {
  let re: RegExp;
  try {
    re = new RegExp(src, flags.replace(/[gy]/g, ''));
  } catch {
    return [];
  }
  return [...new Set(['&', '<', '>', '"', "'", ...UNQUOTED_BREAKERS])].filter(c => re.test(c));
}

/** The HTML-relevant characters a regex source (`[&<>"']`, `&`, `\x3c`) matches. */
function regexChars(src: string): string[] {
  const out: string[] = [];
  const decode = (s: string): string => {
    if (/^\\x[0-9a-fA-F]{2}$/.test(s)) return String.fromCharCode(parseInt(s.slice(2), 16));
    if (/^\\u[0-9a-fA-F]{4}$/.test(s)) return String.fromCharCode(parseInt(s.slice(2), 16));
    if (s.startsWith('\\')) return s.slice(1);
    return s;
  };
  const tokens = src.match(/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\.|[^\\]/g) ?? [];
  for (const t of tokens) {
    const c = decode(t);
    if (c.length === 1 && /[&<>"'`=\/: ]/.test(c)) out.push(c);
  }
  return out;
}
