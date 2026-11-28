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
 * Only helpers made of such calls are judged. A helper that delegates to a
 * library (`DOMPurify.sanitize`, `escapeHtml`, `he.encode`, …) or does
 * anything else is `unknown`, and the caller keeps its existing behaviour.
 *
 * Some places no HTML escape makes safe (`jsHelperCleansHtmlAt`): a URL
 * attribute, where a `javascript:` URL needs no markup, unless the value
 * starts with a fixed path; an event-handler or `style` attribute; an
 * unquoted value, which a space ends; `<script>` / `<style>` content. The
 * project-level route analysis applies the same bar (cross-service/html-context.ts).
 */

import { contextAfter, pinsScheme, URL_ATTRS } from './cross-service/html-context.js';

/** What a same-file helper escapes. */
export type JsHtmlEscape = 'attribute' | 'content' | 'none' | 'unknown';

const LIBRARY_CALL =
  /\b(?:DOMPurify|purify|sanitizeHtml|xss|filterXSS|he|entities|validator|escapeHtml|htmlEscape|lodash|_)\s*[.(]/;

/** The body text of the single same-file declaration of `name`, or null. */
function helperBody(code: string, name: string): string | null {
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

/** The characters among `< > " '` that the replace calls in `body` neutralise. */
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
    for (const c of ['<', '>', '"', "'"]) {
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
  const covered = coveredChars(body);
  if (covered === null) return 'unknown';
  if (['<', '>', '"', "'"].every((c) => covered.has(c))) return 'attribute';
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
    if (escape !== 'attribute' || ctx.kind !== 'attr' || ctx.quote === '') return false;
    if (ctx.name.startsWith('on') || ctx.name === 'style' || ctx.name === 'srcdoc') return false;
    // `href="/items/${esc(x)}"`: the fixed path keeps the value from naming a scheme.
    return !URL_ATTRS.has(ctx.name) || pinsScheme(ctx.valuePrefix);
  }
  return ctx.kind !== 'raw' && ctx.kind !== 'comment' && ctx.kind !== 'tag';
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
