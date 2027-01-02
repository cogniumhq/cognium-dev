/**
 * Pass: dom-unescaped-html (CWE-79, category: security)
 *
 * Pattern pass for browser JavaScript / TypeScript. Text that came back from
 * the server is written into the page as HTML without an escape. The page
 * cannot tell whether the server escaped it, and most APIs return stored text
 * as it was typed. `cross-service-taint` proves the whole route when the
 * back end is in the same project; this pass needs only the browser file.
 *
 * Response values: the first parameter of the callback of `$.get` / `$.post` /
 * `$.getJSON` / `$.ajax`, `fetch` and `axios` calls (`success:`, `.then`,
 * `.done`, `.success`) and of an Angular `subscribe` (`next:` too), a value
 * awaited from such a call or from `.json()`, and `JSON.parse(…responseText)`.
 * They are followed through assignments, `for…of` and `forEach` inside the
 * callback, not into other functions.
 *
 * Sinks: `innerHTML` / `outerHTML`, `insertAdjacentHTML`, `document.write`,
 * jQuery `html()`, and jQuery `append` / `prepend` / `before` / `after` /
 * `replaceWith` when the value is built from markup (they also take nodes).
 * Angular's `bypassSecurityTrustHtml` is a sink for response values, query
 * parameters and stored values: it switches the framework's own escape off.
 *
 * Abstains when the value passes through an escape or a number conversion,
 * when only a count, id or flag of the response is written, when the whole
 * response is inserted (`$el.html(data)`: a server-rendered fragment), and on
 * test, generated and minified files. `analyze()` drops the finding on a line
 * that ends up with an `xss` flow (`dropFindingsWithFlow`).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { SastFinding, TaintFlowInfo } from '../../types/index.js';
import { isGeneratedFile, isTestFile } from './scan-secrets-pass.js';
import { balancedEnd, expressionAt, isMinified, maskComments, skipLiteral } from './_source-text.js';

/** Calls whose value is made safe for HTML text, or is a number. */
const SAFE_CALL_RE = /(?:^|[^\w$])((?:[\w$]+\.)*(?:_?esc(?:ape)?(?:Html|HTML|Attr|Xml)?|html_?[eE]scape|encodeHtml|encodeHTML|htmlEncode|sanitize\w*|purify|encodeURI(?:Component)?|Number|parseInt|parseFloat|toFixed|text|val|createTextNode|Mustache\.(?:render|to_html)|ejs\.render|nunjucks\.render(?:String)?|Handlebars\.escapeExpression))\s*\(/g;
/** Members that hold a number, a date part or a flag, not text. */
const HARMLESS_MEMBER_RE = /(?:^|\.)(?:id|ids|count|total|size|length|status|statusCode|index|page|pages|enabled|\w+(?:Id|Count|Total|Size|Index))$/;

const HTTP_CALL_RE = /(?:\$|\bjQuery)\.(?:get|post|getJSON|ajax)\s*\(|(?:^|[^\w$.])fetch\s*\(|\baxios(?:\.\w+)?\s*\(/g;
const SUBSCRIBE_RE = /\.subscribe\s*\(/g;
const CALLBACK_RE = /(?:async\s+)?(?:function\b[\s\w$]{0,80}\(\s{0,40}([\w$]{1,80})[^)]{0,400}\)\s*\{|\(\s{0,40}([\w$]{1,80})[^()]{0,400}\)\s*(?::\s*[\w<>[\]]+\s*)?=>|([\w$]{1,80})\s*=>)/g;
const CALLBACK_SLOT_RE = /(?:\b(?:success|next)\s*:|\.(?:then|done|success|subscribe)\s*\(|,)\s*$/;

export interface DomUnescapedHtmlResult {
  findings: Array<{ line: number; sink: string }>;
}

export class DomUnescapedHtmlPass implements AnalysisPass<DomUnescapedHtmlResult> {
  readonly name = 'dom-unescaped-html';
  readonly category = 'security' as const;

  run(ctx: PassContext): DomUnescapedHtmlResult {
    const findings: DomUnescapedHtmlResult['findings'] = [];
    const { language } = ctx;
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    const file = ctx.graph.ir.meta.file;
    if (isTestFile(file) || isGeneratedFile(file)) return { findings };
    if (!/innerHTML|outerHTML|insertAdjacentHTML|document|\.html\s*\(|\.(?:append|prepend|before|after|replaceWith)\s*\(|bypassSecurityTrustHtml/.test(ctx.code)) return { findings };
    if (isMinified(file, ctx.code)) return { findings };

    const code = maskComments(ctx.code);
    const reported = new Set<number>();
    const hits = new Map<number, string>();
    for (const region of responseRegions(code)) {
      for (const h of sinksIn(code, region)) hits.set(h.at, h.sink);
    }
    for (const h of trustBypasses(code)) hits.set(h.at, h.sink);

    for (const [at, sink] of [...hits].sort((a, b) => a[0] - b[0])) {
      const line = lineAt(code, at);
      if (reported.has(line)) continue;
      reported.add(line);
      findings.push({ line, sink });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-79',
        severity: 'medium',
        level: 'warning',
        message:
          `Data from outside the page is written as HTML with \`${sink}\` and no escape. ` +
          'If it holds text another person entered, their script runs in this page.',
        file,
        line,
        fix: 'Write it as text (`textContent`, jQuery `.text()`, a normal Angular binding), or escape each value before it goes into the markup.',
        evidence: { sink, language },
      });
    }
    return { findings };
  }
}

function lineAt(code: string, at: number): number {
  let n = 1;
  for (let i = 0; i < at; i++) if (code[i] === '\n') n++;
  return n;
}

interface Region { from: number; to: number; values: string[] }

/** Code where a name holds a response value: callback bodies, and the rest of a block after an `await`. */
function responseRegions(code: string): Region[] {
  const out: Region[] = [];
  const spans: Array<[number, number]> = [];
  for (const re of [HTTP_CALL_RE, SUBSCRIBE_RE]) {
    for (const m of code.matchAll(re)) {
      const start = m.index ?? 0;
      let end = balancedEnd(code, start + m[0].length - 1);
      // `.then(…).catch(…)` chained on the call.
      for (;;) {
        const next = /^\s*\.\s*\w+\s*\(/.exec(code.slice(end, end + 200));
        if (!next) break;
        end = balancedEnd(code, end + next[0].length - 1);
      }
      spans.push([start, end]);
    }
  }
  const seen = new Set<number>();
  for (const [start, end] of spans) {
    for (const m of code.slice(start, end).matchAll(CALLBACK_RE)) {
      const at = start + (m.index ?? 0);
      if (seen.has(at) || !CALLBACK_SLOT_RE.test(code.slice(Math.max(0, at - 40), at))) continue;
      seen.add(at);
      const bodyAt = at + m[0].length;
      let from = bodyAt;
      while (/\s/.test(code[from] ?? '')) from++;
      const open = m[0].endsWith('{') ? bodyAt - 1 : code[from] === '{' ? from : -1;
      const to = open >= 0 ? balancedEnd(code, open) : from + expressionAt(code, from).length;
      out.push({ from: open >= 0 ? open + 1 : from, to, values: [m[1] ?? m[2] ?? m[3]] });
    }
  }
  for (const m of code.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*/g)) {
    const from = (m.index ?? 0) + m[0].length;
    const expr = expressionAt(code, from);
    const awaited = /^\(?\s*await\b/.test(expr) && /\.json\s*\(|(?:\$|\bjQuery)\.\w+\s*\(|\baxios\b/.test(expr);
    if (!awaited && !/\bJSON\.parse\(\s*[\w$.]*responseText\s*\)/.test(expr)) continue;
    out.push({ from: from + expr.length, to: blockEnd(code, from + expr.length), values: [m[1]] });
  }
  return out;
}

/** End of the block `at` is in. */
function blockEnd(code: string, at: number): number {
  for (let i = at; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(code, i) - 1; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { i = balancedEnd(code, i) - 1; continue; }
    if (ch === ')' || ch === ']' || ch === '}') return i;
  }
  return code.length;
}

/** Follow the region's values through its assignments and return the sinks they reach. */
function sinksIn(code: string, region: Region): Array<{ at: number; sink: string }> {
  const { from, to } = region;
  const body = code.slice(from, to);
  const root = region.values[0];
  let values = new Set(region.values);
  const markup = new Set<string>();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*=\s*/g)) {
    if (/^\s*(["'`])(?:(?!\1)[\s\S])*<\w/.test(code.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 400))) markup.add(m[1]);
  }
  const events: Array<{ at: number; run: () => void }> = [];
  const hits: Array<{ at: number; sink: string }> = [];

  for (const m of body.matchAll(/(?:^|[^\w$.])((?:const|let|var)\s+)?((?:this\.)?[\w$]+)\s*(?::\s*[\w<>[\]]+\s*)?(\+?=)(?![=>])\s*/g)) {
    const at = (m.index ?? 0) + m[0].length;
    events.push({ at, run: () => {
      const expr = expressionAt(body, at);
      if (carries(expr, values)) values.add(m[2]);
      else if (m[3] === '=' && m[2] !== root) values = new Set([...values].filter((v) => v !== m[2]));
      if (isMarkup(expr, markup)) markup.add(m[2]);
    } });
  }
  for (const m of body.matchAll(/\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s([^)]*)\)/g)) {
    events.push({ at: m.index ?? 0, run: () => { if (carries(m[2], values)) values.add(m[1]); } });
  }
  for (const m of body.matchAll(/(?<![\w$.])([\w$.]{1,200})\s{0,40}\.\s{0,40}(?:forEach|map)\s*\(\s*(?:function\s*\(\s*([\w$]+)|(?:\(\s*)?([\w$]+))/g)) {
    events.push({ at: m.index ?? 0, run: () => { if (carries(m[1], values)) values.add(m[2] ?? m[3]); } });
  }
  for (const m of body.matchAll(/(?:\$|\bjQuery)\.each\s*\(\s*([\w$.]+)\s*,\s*(?:function\s*)?\(\s*[\w$]+\s*,\s*([\w$]+)/g)) {
    events.push({ at: m.index ?? 0, run: () => { if (carries(m[1], values)) values.add(m[2]); } });
  }

  const sink = (at: number, argAt: number, name: string, needsMarkup: boolean): void => {
    events.push({ at, run: () => {
      const expr = expressionAt(body, argAt).trim();
      // The whole response, or one built elsewhere: a fragment the server rendered.
      if (values.has(expr) && expr === root) return;
      if (!carries(expr, values)) return;
      if (needsMarkup && !isMarkup(expr, markup)) return;
      hits.push({ at: from + at, sink: name });
    } });
  };
  for (const m of body.matchAll(/\.(innerHTML|outerHTML)\s*\+?=(?!=)\s*/g)) sink(m.index ?? 0, (m.index ?? 0) + m[0].length, m[1], false);
  for (const m of body.matchAll(/\.insertAdjacentHTML\s*\([^,]+,\s*/g)) sink(m.index ?? 0, (m.index ?? 0) + m[0].length, 'insertAdjacentHTML', false);
  for (const m of body.matchAll(/\bdocument\s*\.\s*(write(?:ln)?)\s*\(\s*/g)) sink(m.index ?? 0, (m.index ?? 0) + m[0].length, `document.${m[1]}`, false);
  for (const m of body.matchAll(/(\$\w{0,80}|\bjQuery|\))(?:\.[\w$]+)*\s*\.\s*(html|append|prepend|before|after|replaceWith)\s*\(\s*/g)) {
    sink(m.index ?? 0, (m.index ?? 0) + m[0].length, m[2], m[2] !== 'html');
  }
  events.sort((a, b) => a.at - b.at);
  for (const e of events) e.run();
  return hits;
}

/** `bypassSecurityTrustHtml(x)` where `x` holds response, address or stored data. */
function trustBypasses(code: string): Array<{ at: number; sink: string }> {
  const out: Array<{ at: number; sink: string }> = [];
  const regions = responseRegions(code);
  for (const m of code.matchAll(/\bbypassSecurityTrustHtml\s*\(\s*/g)) {
    const at = m.index ?? 0;
    const expr = expressionAt(code, at + m[0].length);
    const names = new Set<string>();
    // Names set in the same function from the address bar, storage or a token.
    const before = code.slice(Math.max(0, at - 3000), at);
    for (const a of before.matchAll(/(?<![\w$])([\w$]{1,80})\s{0,40}(?::\s*[\w<>[\]]+\s*)?=(?![=>])\s*/g)) {
      const value = expressionAt(before, (a.index ?? 0) + a[0].length);
      if (/queryParams|queryParamMap|paramMap|location\.(?:search|hash|href)|(?:local|session)Storage\.getItem|jwtDecode\s*\(/.test(value) || carries(value, names)) names.add(a[1]);
    }
    for (const r of regions) {
      if (at < r.from || at >= r.to) continue;
      for (const v of r.values) names.add(v);
      const body = code.slice(r.from, at);
      // `this.rows = response; for (const row of this.rows)` reads the same data.
      for (const a of body.matchAll(/(this\.[\w$]+)\s*=(?![=>])\s*/g)) {
        if (carries(expressionAt(body, (a.index ?? 0) + a[0].length), names)) names.add(a[1]);
      }
      for (const f of body.matchAll(/\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s([^)]*)\)/g)) {
        if (carries(f[2], names)) names.add(f[1]);
      }
    }
    if (carries(expr, names)) out.push({ at, sink: 'bypassSecurityTrustHtml' });
  }
  return out;
}

/** Whether the expression has markup in a literal, or a name that holds markup. */
function isMarkup(expr: string, markup: ReadonlySet<string>): boolean {
  if (/["'`][^"'`]*<\/?\w/.test(expr)) return true;
  for (const m of expr.matchAll(/(?:^|[^\w$.])([A-Za-z_$][\w$]*)/g)) if (markup.has(m[1])) return true;
  return false;
}

/** Whether text of one of `values` reaches the result of `expr` unescaped. */
export function carries(expr: string, values: ReadonlySet<string>): boolean {
  if (values.size === 0) return false;
  let e = codeParts(expr);
  // Escaped and converted parts.
  for (;;) {
    SAFE_CALL_RE.lastIndex = 0;
    const m = SAFE_CALL_RE.exec(e);
    if (!m) break;
    const nameAt = m.index + m[0].indexOf(m[1]);
    const open = m.index + m[0].length - 1;
    e = `${e.slice(0, nameAt)} 0 ${e.slice(balancedEnd(e, open))}`;
  }
  // The test of a conditional chooses the text; it is not written.
  e = e.replace(/[^?(){}+,]{0,400}\?(?![.?])/g, ' ');
  for (const m of e.matchAll(/(?:^|[^\w$.])([A-Za-z_$][\w$]*)((?:\s*\??\.\s*[A-Za-z_$][\w$]*|\s*\[[^\]]{0,200}\])*)/g)) {
    let path = m[2].replace(/\s+|\?/g, '').replace(/\[[^\]]{0,200}\]/g, '');
    let name = m[1];
    if (name === 'this') {
      const field = /^\.[\w$]+/.exec(path)?.[0] ?? '';
      name += field;
      path = path.slice(field.length);
    }
    if (!values.has(name)) continue;
    if (!HARMLESS_MEMBER_RE.test(path)) return true;
  }
  return false;
}

/** The expression with plain strings blanked and only the `${…}` parts of templates kept. */
function codeParts(expr: string): string {
  let out = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === '"' || ch === "'") { i = skipLiteral(expr, i) - 1; out += ' 0 '; continue; }
    if (ch !== '`') { out += ch; continue; }
    const end = skipLiteral(expr, i);
    out += '(0';
    for (let j = i + 1; j < end; j++) {
      if (expr[j] === '\\') { j++; continue; }
      if (expr[j] !== '$' || expr[j + 1] !== '{') continue;
      const close = balancedEnd(expr, j + 1);
      out += ` + (${codeParts(expr.slice(j + 2, close - 1))})`;
      j = close - 1;
    }
    out += ')';
    i = end - 1;
  }
  return out;
}

/** Leave out the findings of this pass and of `template-escaping-off` on lines where a taint flow reports the same `xss`. */
export function dropFindingsWithFlow(findings: SastFinding[], flows: readonly TaintFlowInfo[]): SastFinding[] {
  const lines = new Set(flows.filter((f) => f.sink_type === 'xss').map((f) => f.sink_line));
  return lines.size === 0 ? findings : findings.filter((f) => (f.rule_id !== 'dom-unescaped-html' && f.rule_id !== 'template-escaping-off') || !lines.has(f.line));
}
