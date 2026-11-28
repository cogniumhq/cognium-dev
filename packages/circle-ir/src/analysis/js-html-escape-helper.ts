/**
 * JS/TS same-file HTML escape helpers.
 *
 * A helper such as `clean(s)` or `escapeAttr(s)` written in the file is an
 * XSS sanitiser only if it really neutralises the characters that matter
 * where its result is written:
 *
 *   - inside an HTML attribute value (`<img alt="${clean(x)}">`) it must
 *     escape or remove `<`, `>`, `"` and `'`;
 *   - in element content (`<p>${clean(x)}</p>`, `el.innerHTML = clean(x)`)
 *     `<` and `>` are enough.
 *
 * The judgement is read from the helper's `.replace` / `.replaceAll` calls: a
 * call covers a character when its pattern matches that character on its own
 * and replaces every occurrence (a regex with the `g` flag, or `replaceAll`
 * with a one-character string). `s.replace(/<script>/gi, '')` covers none of
 * them, so a helper that only strips `<script>` is not a sanitiser in either
 * place.
 *
 * Escaping through the DOM (`d.textContent = s; return d.innerHTML`, or a
 * text node appended to an element whose `innerHTML` is returned) is judged
 * too: serialising a text node escapes `& < >` and no quote, so such a
 * helper covers element content only, and `<img alt="${esc(v)}">` is XSS
 * (a `"` in `v` ends the value).
 *
 * An unquoted attribute value (`alt=${esc(x)}`) ends at whitespace, so a
 * helper covers it only if it also replaces whitespace, `=` and `` ` ``
 * (`'unquoted'`); escaping `< > & " '` is not enough.
 *
 * Only helpers made of such calls are judged. A helper that delegates to a
 * library (`DOMPurify.sanitize`, `escapeHtml`, `he.encode`, …) or does
 * anything else is `unknown`, and the caller keeps its existing behaviour.
 *
 * Some places no HTML escape makes safe (`jsHelperCleansHtmlAt`): a URL
 * attribute, where a `javascript:` URL needs no markup, unless the value
 * starts with a fixed path; an event-handler or `style` attribute;
 * `<script>` / `<style>` content. The project-level route analysis applies
 * the same bar (cross-service/html-context.ts).
 */

import { contextAfter, pinsScheme, UNQUOTED_BREAKERS, URL_ATTRS } from './cross-service/html-context.js';
import { DYNAMIC } from './cross-service/paths.js';

/**
 * What a same-file helper escapes: every character that can end an attribute
 * value, quoted or not (`unquoted`); `< > " '` (`attribute`); `<` and `>`
 * (`content`); none of them (`none`); or it cannot be told (`unknown`).
 */
export type JsHtmlEscape = 'unquoted' | 'attribute' | 'content' | 'none' | 'unknown';

const QUOTED_CHARS = ['<', '>', '"', "'"];
const ALL_CHARS = [...new Set([...QUOTED_CHARS, ...UNQUOTED_BREAKERS])];

/**
 * Escaping through the DOM: the value is set as text (`.textContent =`,
 * `.innerText =`, `createTextNode(`) and the element's `innerHTML` is read back.
 */
const DOM_TEXT_WRITE = /\.(?:textContent|innerText)\s*=(?!=)|\bcreateTextNode\s*\(/;
const DOM_HTML_READ = /\.innerHTML\b(?!\s*=[^=])/;

const LIBRARY_CALL =
  /\b(?:DOMPurify|purify|sanitizeHtml|xss|filterXSS|he|entities|validator|escapeHtml|htmlEscape|lodash|_)\s*[.(]/;

/** The body text of the single same-file declaration of `name`, or null. */
export function helperBody(code: string, name: string): string | null {
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return null;
  const n = name.replace(/\$/g, '\\$');
  const heads = [
    ...code.matchAll(new RegExp(`\\bfunction\\s+${n}\\s*\\([^)]*\\)\\s*(?::\\s*[\\w<>\\[\\]| ]+)?\\{`, 'g')),
    ...code.matchAll(new RegExp(`\\b(?:const|let|var)\\s+${n}\\s*=\\s*(?:function\\s*\\([^)]*\\)|\\([^)]*\\)\\s*(?::\\s*[\\w<>\\[\\]| ]+)?\\s*=>|[A-Za-z_$][\\w$]*\\s*=>)\\s*`, 'g')),
  ];
  if (heads.length !== 1) return null;
  const head = heads[0]!;
  const after = (head.index ?? 0) + head[0].length;
  const open = head[0].endsWith('{') ? after - 1 : code[after] === '{' ? after : -1;
  if (open < 0) {
    // Arrow with an expression body: up to the end of the statement.
    const end = code.indexOf('\n', after);
    return code.slice(after, end < 0 ? code.length : end).replace(/;\s*$/, '');
  }
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const ch = code[i];
    if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) return code.slice(open + 1, i);
  }
  return null;
}

/** The quote, markup and whitespace characters that the replace calls in `body` neutralise. */
function coveredChars(body: string): Set<string> | null {
  const covered = new Set<string>();
  let calls = 0;
  const regexCall = /\.replace(All)?\s*\(\s*\/((?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n[])+)\/([a-z]*)\s*,/g;
  for (const m of body.matchAll(regexCall)) {
    calls++;
    const flags = m[3] ?? '';
    if (!flags.includes('g')) continue;
    let re: RegExp;
    try {
      re = new RegExp(m[2]!, flags.replace(/[gy]/g, ''));
    } catch {
      continue;
    }
    for (const c of ALL_CHARS) {
      if (re.test(c)) covered.add(c);
    }
  }
  const stringCall = /\.replace(All)?\s*\(\s*(['"`])((?:\\.|(?!\2).)*)\2\s*,/g;
  for (const m of body.matchAll(stringCall)) {
    calls++;
    const text = (m[3] ?? '').replace(/\\(.)/g, '$1');
    if (m[1] === 'All' && text.length === 1) covered.add(text);
  }
  return calls > 0 ? covered : null;
}

/**
 * What the same-file helper `name` escapes, judged from its body (see the
 * module comment).
 */
export function jsHelperHtmlEscape(code: string, name: string): JsHtmlEscape {
  const body = helperBody(code, name);
  if (body === null || LIBRARY_CALL.test(body)) return 'unknown';
  const replaced = coveredChars(body);
  const viaDom = DOM_TEXT_WRITE.test(body) && DOM_HTML_READ.test(body);
  if (replaced === null && !viaDom) return 'unknown';
  const covered = replaced ?? new Set<string>();
  if (viaDom) {
    covered.add('<');
    covered.add('>');
  }
  if (ALL_CHARS.every((c) => covered.has(c))) return 'unquoted';
  if (QUOTED_CHARS.every((c) => covered.has(c))) return 'attribute';
  if (covered.has('<') && covered.has('>')) return 'content';
  return 'none';
}

/**
 * Whether a call to a same-file helper judged `escape` cleans XSS where its
 * result is written, given the text before the call on its line.
 */
export function jsHelperCleansHtmlAt(escape: JsHtmlEscape, textBefore: string): boolean {
  if (escape === 'unknown') return true;
  if (escape === 'none') return false;
  const ctx = contextAfter(textBefore);
  if (jsCallInHtmlAttribute(textBefore) || ctx.kind === 'attr') {
    if (ctx.kind !== 'attr' || escape === 'content') return false;
    // An unquoted value ends at a space: only a helper that replaces whitespace keeps it in.
    if (ctx.quote === '' && escape !== 'unquoted') return false;
    if (ctx.name.startsWith('on') || ctx.name === 'style' || ctx.name === 'srcdoc') return false;
    // `href="/items/${esc(x)}"`: the fixed path keeps the value from naming a scheme.
    return !URL_ATTRS.has(ctx.name) || pinsScheme(ctx.valuePrefix);
  }
  return ctx.kind !== 'raw' && ctx.kind !== 'comment' && ctx.kind !== 'tag';
}

/** How far back a template literal is looked for (characters). */
const MAX_TEMPLATE_BACK = 8000;

function escapedAt(text: string, i: number): boolean {
  let n = 0;
  for (let j = i - 1; j >= 0 && text[j] === '\\'; j--) n++;
  return n % 2 === 1;
}

/**
 * The literal text of the template that the substitution starting at `dollar`
 * (the `$` of `${`) sits in, from its opening backtick, with earlier
 * substitutions as `DYNAMIC`; null when no opening backtick is found.
 */
function templateTextBefore(text: string, dollar: number): string | null {
  const out: string[] = [];
  let i = dollar - 1;
  while (i >= 0) {
    const c = text[i]!;
    if (c === '`' && !escapedAt(text, i)) return out.reverse().join('');
    if (c === '}' && !escapedAt(text, i)) {
      // An earlier `${…}`; a `}` with no `${` before its `{` is template text.
      let depth = 1;
      let j = i - 1;
      for (; j >= 0; j--) {
        if (text[j] === '}') depth++;
        else if (text[j] === '{' && --depth === 0) break;
      }
      if (j > 0 && text[j - 1] === '$') {
        out.push(DYNAMIC);
        i = j - 2;
        continue;
      }
    }
    out.push(c);
    i--;
  }
  return null;
}

/**
 * The HTML text a call's result is written after, for `jsHelperCleansHtmlAt`:
 *
 *   - a call that is a whole template substitution (`${esc(v.label)}`) gets
 *     the template's text from its opening backtick, over as many lines as it
 *     spans (`<img class="t"\n src="${esc(u)}"` is inside `src`);
 *   - a call after `+` gets its line's text before it
 *     (`'<a title="' + esc(t)`);
 *   - any other call is not written into an HTML string there, and gets ''
 *     (element content: JSX values and plain assignments are not parsed as
 *     markup).
 *
 * `line` is 1-based, `column` 0-based (where the callee starts).
 */
export function jsTextBeforeCall(lines: readonly string[], line: number, column: number): string {
  const head = (lines[line - 1] ?? '').slice(0, column);
  if (/\+\s*$/.test(head)) return head;
  // `${` ends the text before the call, on its line or (`${\n  esc(v)}`) the one above.
  const above = /\S/.test(head) ? '' : (lines[line - 2] ?? '');
  if (!/\$\{\s*$/.test(/\S/.test(head) ? head : above)) return '';
  const parts = [head];
  let size = head.length;
  for (let l = line - 2; l >= 0 && size < MAX_TEMPLATE_BACK; l--) {
    const t = lines[l] ?? '';
    parts.push(t);
    size += t.length + 1;
  }
  const text = parts.reverse().join('\n');
  return templateTextBefore(text, text.lastIndexOf('${')) ?? '';
}

let judgedCode = '';
const judged = new Map<string, JsHtmlEscape>();

/**
 * Whether a call of `name` at `line`/`column` cleans XSS where its result is
 * written, when `name` is a helper written in this file (`code`). True for a
 * helper that cannot be judged (a library call, no such helper).
 */
export function jsHelperCallCleansHtml(code: string, lines: readonly string[], name: string, line: number, column: number): boolean {
  if (code !== judgedCode) {
    judgedCode = code;
    judged.clear();
  }
  let escape = judged.get(name);
  if (escape === undefined) judged.set(name, escape = jsHelperHtmlEscape(code, name));
  return escape === 'unknown' || jsHelperCleansHtmlAt(escape, jsTextBeforeCall(lines, line, column));
}

/**
 * True when the text before a call on its line ends inside an HTML start tag
 * (`<img src="/a.png" alt=${`, `'<a title="' + `), so the call's result is
 * written into an attribute value.
 */
export function jsCallInHtmlAttribute(textBefore: string): boolean {
  const lt = textBefore.lastIndexOf('<');
  if (lt < 0 || textBefore.lastIndexOf('>') > lt) return false;
  return /^<[A-Za-z][\w:-]*\s[^<>]*$/.test(textBefore.slice(lt));
}
