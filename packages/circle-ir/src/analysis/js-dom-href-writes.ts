/**
 * `el.href = x` in a page script, where `x` starts with something another
 * party writes (#1915).
 *
 * A link runs a `javascript:` address when it is clicked, so what matters is
 * the start of the value: `next` and `next + '?a=1'` are the attacker's,
 * `'/items/' + id`, `` `${API}/items/${id}` `` and the page's own address
 * (`location.pathname + location.search`, `location.href.split('?')[0]`) are
 * not. The start of the assigned expression is followed through locals, the
 * arms of `?:`, `||` and `??`, and functions of the file, back to one of:
 *
 *   - a parameter of the page's address (`new URLSearchParams(location.search).get('u')`),
 *   - a part cut out of it (`location.hash.slice(1)`, `location.href.split('u=')[1]`),
 *   - a query or path parameter of the router (`route.query.u`),
 *   - the payload of a window `message` event whose sender is not checked.
 *
 * A value the function checks is left alone, as is a write to something that
 * is no link: an object, a `URL`, a `<link>`, or an `<a>` made only to read
 * the parts of an address (`a.href = u; return a.hostname`).
 */

import type { SourceType, TaintFlowInfo, TaintSanitizer, TaintSink, TaintSource } from '../types/index.js';
import { jsHrefAssignmentPinsJavascriptScheme } from './js-navigation-target.js';
import { expressionFullyWrappedBySanitizer } from './taint-propagation.js';
import { windowMessageHandlers, readsMessageData, type WindowMessageHandler } from './js-message-events.js';
import { isJavascriptSchemeBlocklist } from './jsx-url-attribute-gate.js';
import { balancedEnd, expressionAt, maskComments, skipLiteral } from './passes/_source-text.js';
import { findFunctions, maskLiterals, tokenize, type Tok } from './passes/prototype-pollution-pass.js';
import { jsAssignmentMayBeSkipped } from './passes/unused-variable-pass.js';

const READS_PAGE_INPUT = /\blocation\b|\$route\b|\buse(?:Route|Router|SearchParams)\b|\bmessage\b/;
const MAX_DEPTH = 14;
const MAX_CODE_LENGTH = 1_000_000;

/** Calls that give back the text they are given, for its start. */
const SAME_TEXT_CALL = /^(?:(?:window|self|globalThis)\.)?(?:String|decodeURIComponent|decodeURI|unescape|atob|new\s+URL)\s*\(/;
/** Members at the end of a value that leave its start as it is. */
const SAME_START = /\??\.\s{0,9}(?:(?:trim|trimStart|trimEnd|toString|toLowerCase|normalize|valueOf)\s{0,9}\(\s{0,9}\)|href)$/;

const LOCATION_PART = /^(?:(?:window|self|globalThis|document|top|parent)\s*\.\s*)*location\s*\.\s*(hash|search|href)(?![\w$])\s*/;
const PAGE_ADDRESS = /(?<![\w$])location\s*(?:\.\s*(?:hash|search|href)(?![\w$])|$|\))/;
/** A piece from further on: `[1]`, `.pop()`. */
const LATER_PIECE = /^\s{0,99}(?:\?\.)?(?:\[\s*[1-9]\d*\s*\]|\.\s*pop\s*\()/;

const NO_LINK = /^(?:\{|\[|new\s|Object\s*\.|(?:window\.)?document\s*\.\s*createElement\(\s*(['"`])(?!a\1|area\1)|[^;\n]*\bquerySelector\(\s*['"`]\s*(?:link|base)(?![\w-]))/i;
const MADE_LINK = /^(?:window\.)?document\s*\.\s*createElement\(\s*(['"`])a(?:rea)?\1/i;
const FINDS_ELEMENT = /\b(?:getElement(?:s?By\w+)|querySelector(?:All)?|closest|createElement)\s*\(|^(?:\$|jQuery)\s*\(/;
/** A holder of an element: `useRef(null)`, Vue's `ref(null)`. */
const ELEMENT_REF = /^(?:[A-Za-z_$][\w$]*\.)?(?:useRef|createRef|useTemplateRef|shallowRef|ref)\s*(?:<[^()]{0,80}>\s*)?\(/;
const LOCATION = /(?:^|\.)location$/;
const ELEMENT_NAME = /^(?:a|el|elem|element|link|anchor|btn|button)\d*$|(?:El|Elem|Element|Link|Anchor|Button|Btn)$/;
/** After the name of an `<a>`: a part of its address is read, or the address is written. */
const READS_ADDRESS = /^\s*\??\.\s*(?:href|protocol|host|hostname|port|pathname|search|hash|origin|username|password|searchParams|toString)(?![\w$])/;

/** `text` without a TypeScript cast at its end. */
function withoutCast(text: string): string {
  const at = text.lastIndexOf(' as ');
  return at > 0 && /^[\w$.<>[\]| ]+$/.test(text.slice(at + 4)) ? text.slice(0, at).trimEnd() : text;
}

const escaped = (name: string): string => name.replace(/\$/g, '\\$');
const IDENT = /^[A-Za-z_$][\w$]*/;

interface Found { line: number; type: SourceType; steps: Array<{ variable: string; line: number }> }
interface Binding { at: number; text: string }
/** `to`: the end of the loop the name belongs to. */
interface Assignment extends Binding { declares: boolean; to?: number }
interface Scope { from: number; to: number; params: string[] }
/** `bare`: called by its name alone, so no method. */
interface PageFunction extends Scope { name: string | null; bare: boolean }

/** The index of the `(` of the parameters that end before the token at `before`, or -1. */
function parametersBefore(toks: readonly Tok[], before: number): number {
  for (let j = before; j > Math.max(0, before - 16); j--) {
    const t = toks[j]!.t;
    if (t === ')' && (j === before || toks[j + 1]!.t === ':')) return toks[j]!.m;
    if (t === ';' || t === '}') break;
  }
  return -1;
}

/** The names a pattern among the parameters `( … )` at `open` takes: `next` of `({ next, to: url })`. */
function patternNames(toks: readonly Tok[], open: number): string[] {
  const out: string[] = [];
  for (let j = open + 1, depth = 0; j < toks[open]!.m; j++) {
    const t = toks[j]!.t;
    if (t === '{' || t === '[') depth++;
    else if (t === '}' || t === ']') depth--;
    else if (depth > 0 && IDENT.test(t) && /^[,}\]=]$/.test(toks[j + 1]!.t)) out.push(t);
  }
  return out;
}

/** Where the operators of `text` outside brackets and literals start. */
function operators(text: string): Array<{ at: number; op: string }> {
  const out: Array<{ at: number; op: string }> = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '"' || ch === "'" || ch === '`') { i = skipLiteral(text, i) - 1; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { i = balancedEnd(text, i) - 1; continue; }
    if (ch === '/') {
      // A regex literal, where an operand can start.
      if (/(?:^|[(,=:[!&|?{;+])\s*$/.test(text.slice(0, i))) {
        const end = /^\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\[\n])+\/[a-z]*/.exec(text.slice(i));
        if (end) i += end[0].length - 1;
      }
      continue;
    }
    const op = /^(?:\?\?|\?(?!\.\D)|:|\|\||&&|===?|!==?|=>|<=?|>=?|\+\+|\+)/.exec(text.slice(i, i + 3))?.[0];
    if (!op) continue;
    out.push({ at: i, op });
    i += op.length - 1;
  }
  return out;
}

/** The operands `text` can start with, `&&` and conditions left out: `a ? b + 'x' : c || d` gives `b`, `c` and `d`. */
function starts(expr: string, depth = 0): string[] {
  let text = withoutCast(expr.trim().replace(/^(?:await|return)\s+/, '')).replace(/!$/, '').trim();
  if (text === '' || depth > MAX_DEPTH) return [];
  const ops = operators(text);
  const question = ops.findIndex((o) => o.op === '?');
  if (question >= 0) {
    let open = 0;
    for (const o of ops.slice(question)) {
      if (o.op === '?') open++;
      else if (o.op === ':' && --open === 0) {
        return [...starts(text.slice(ops[question]!.at + 1, o.at), depth + 1), ...starts(text.slice(o.at + 1), depth + 1)];
      }
    }
    return [];
  }
  const either = ops.filter((o) => o.op === '||' || o.op === '??');
  if (either.length > 0) {
    const cuts = [0, ...either.map((o) => o.at + 2)];
    return cuts.flatMap((from, i) => starts(text.slice(from, either[i]?.at ?? text.length), depth + 1));
  }
  const and = ops.filter((o) => o.op === '&&').pop();
  if (and) return starts(text.slice(and.at + 2), depth + 1);
  if (ops.some((o) => /^(?:[=!]==?|<=?|>=?|=>|\+\+)$/.test(o.op))) return [];
  const plus = ops.find((o) => o.op === '+' && o.at > 0);
  if (plus) {
    const first = text.slice(0, plus.at).trim();
    return starts(/^(?:''|""|``)$/.test(first) ? text.slice(plus.at + 1) : first, depth + 1);
  }
  if (text[0] === '`') {
    return text.startsWith('`${') ? starts(text.slice(3, balancedEnd(text, 2) - 1), depth + 1) : [];
  }
  if (text[0] === '(') {
    const end = balancedEnd(text, 0);
    const rest = text.slice(end);
    return starts(text.slice(1, end - 1), depth + 1).map((s) => s + rest);
  }
  for (let m = SAME_START.exec(text); m; m = SAME_START.exec(text)) text = text.slice(0, m.index).trimEnd();
  const call = SAME_TEXT_CALL.exec(text);
  if (call && balancedEnd(text, call[0].length - 1) === text.length) {
    return starts(expressionAt(text, call[0].length), depth + 1);
  }
  return [text];
}

/** One page script, read once for all its `.href` writes. */
class PageScript {
  readonly text: string;
  private readonly masked: string;
  private readonly fns: PageFunction[];
  /** Arrow functions that are one expression: `(u) => (a.href = u)`. */
  private readonly arrows: Scope[] = [];
  private readonly lineStarts: number[] = [0];
  private readonly handlers: WindowMessageHandler[];
  private maySkip?: ReturnType<typeof jsAssignmentMayBeSkipped>;
  private readonly aroundCache = new Map<number, Scope[]>();
  private readonly declaringCache = new Map<string, Set<number>>();
  private readonly bindingCache = new Map<string, Assignment[]>();
  private readonly valueCache = new Map<string, Binding[]>();
  /** Expressions `follow` found nothing behind, with the number of steps it had taken. */
  private readonly nothingBehind = new Map<string, number>();

  constructor(private readonly code: string) {
    this.text = maskComments(code);
    this.masked = maskLiterals(code);
    const toks = tokenize(this.masked);
    this.fns = findFunctions(toks).map((f) => {
      const last = toks[f.open - 1]!.t === '=>' ? f.open - 2 : f.open - 1;
      // `x => {`, or `( … ) {` and `( … ): T => {`.
      const arrow = last === f.open - 2;
      const single = arrow && toks[last]!.t !== ')' && !(toks[last - 1]?.t === ':' && toks[last - 2]?.t === ')');
      const open = single ? -1 : parametersBefore(toks, last);
      let before = (open < 0 ? last : open) - 1;
      const method = toks[before]?.t === f.name && toks[before - 1]?.t !== 'function';
      while (/^(?:function|async|\*)$/.test(toks[before]?.t ?? '')) before--;
      return {
        // With a return type the finder takes the type for the parameter.
        name: f.name ?? (arrow && open > 1 && toks[before]?.t === '=' ? toks[before - 1]!.t : null), from: toks[f.open]!.pos, to: toks[f.close]!.pos,
        params: open < 0 ? f.params : [...f.params, ...patternNames(toks, open)],
        bare: !method && toks[before]?.t !== ':',
      };
    });
    toks.forEach((tok, i) => {
      if (tok.t !== '=>' || toks[i + 1]?.t === '{' || i === 0) return;
      const open = toks[i - 1]!.t === ')' ? toks[i - 1]!.m : -1;
      const names = toks.slice(open < 0 ? i - 1 : open + 1, i - (open < 0 ? 0 : 1)).filter((x, k, all) => IDENT.test(x.t) && !/^[:.]$/.test(all[k - 1]?.t ?? '')).map((x) => x.t);
      this.arrows.push({ from: tok.pos, to: tok.pos + 2 + expressionAt(this.text, tok.pos + 2).length, params: names });
    });
    for (let i = code.indexOf('\n'); i >= 0; i = code.indexOf('\n', i + 1)) this.lineStarts.push(i + 1);
    this.handlers = windowMessageHandlers(code);
  }

  lineAt(at: number): number {
    let low = 0;
    let high = this.lineStarts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (this.lineStarts[mid]! <= at) low = mid; else high = mid - 1;
    }
    return low + 1;
  }

  startOf(line: number): number {
    return this.lineStarts[line - 1] ?? this.text.length;
  }

  /** The functions around `at`, innermost first. */
  private around(at: number): Scope[] {
    let found = this.aroundCache.get(at);
    if (!found) this.aroundCache.set(at, found = this.fns.filter((f) => f.from < at && at < f.to).sort((a, b) => b.from - a.from));
    return found;
  }

  /** The text of the function around `at`, or the whole file. */
  functionText(at: number): string {
    const fn = this.around(at)[0];
    return fn ? this.text.slice(fn.from, fn.to) : this.text;
  }

  /** Every `name = …` of the file, in order; a name out of a pattern is read as the property (`{ hash: h } = location` → `(location).hash`). */
  private assignments(name: string): Assignment[] {
    let all = this.bindingCache.get(name);
    if (all) return all;
    all = [];
    const n = escaped(name);
    for (const m of this.masked.matchAll(new RegExp(`(?<![\\w$.])${n}\\s{0,9}(?::\\s{0,9}[\\w$.<>[\\]| ]{1,60})?=(?![=>])`, 'g'))) {
      const declares = /\b(?:const|let|var)\s+$/.test(this.masked.slice(Math.max(0, m.index - 20), m.index));
      all.push({ at: m.index, text: expressionAt(this.text, m.index + m[0].length).trim(), declares });
    }
    for (const m of this.masked.matchAll(new RegExp(`\\b(?:const|let|var)\\s+([{[])([^{}[\\]=]{0,200}(?<![\\w$])${n}(?![\\w$])[^{}[\\]=]{0,200})[}\\]]\\s*=(?![=>])`, 'g'))) {
      const value = expressionAt(this.text, m.index + m[0].length).trim();
      const parts = m[2]!.split(',');
      const i = parts.findIndex((p) => new RegExp(`(?:^|:)\\s*${n}\\s*$`).test(p));
      if (i < 0) continue;
      const key = IDENT.exec(parts[i]!.trim())?.[0];
      all.push({ at: m.index, text: m[1] === '{' ? `(${value}).${key}` : `(${value})[${i}]`, declares: true });
    }
    for (const m of this.masked.matchAll(new RegExp(`\\b(?:let|var)\\s+${n}\\s*(?::[^=;\\n]{1,60})?;`, 'g'))) {
      all.push({ at: m.index, text: '', declares: true });
    }
    for (const m of this.masked.matchAll(new RegExp(`\\bfor\\s*(?:await\\s*)?\\(\\s*(?:const|let|var)\\s+${n}\\s+(of|in)(?![\\w$])`, 'g'))) {
      const list = expressionAt(this.text, m.index + m[0].length);
      const body = m.index + m[0].length + list.length + 1;
      const brace = /^\s*\{/.exec(this.masked.slice(body, body + 200));
      const to = brace ? balancedEnd(this.masked, body + brace[0].length - 1) : body + expressionAt(this.text, body).length + 1;
      all.push({ at: m.index, text: m[1] === 'of' ? `(${list.trim()})[0]` : "''", declares: true, to });
    }
    all.sort((a, b) => a.at - b.at);
    this.bindingCache.set(name, all);
    return all;
  }

  /** The function (its start) whose `name` is meant at `at`; -1 for the file's. */
  private scopeOf(name: string, at: number): { from: number; to: number; param: boolean } {
    let declaring = this.declaringCache.get(name);
    if (!declaring) {
      declaring = new Set(this.assignments(name).filter((b) => b.declares).map((b) => this.around(b.at)[0]?.from ?? -1));
      this.declaringCache.set(name, declaring);
    }
    const arrows = this.arrows.filter((f) => f.from < at && at <= f.to && f.params.includes(name));
    const scopes = arrows.length === 0 ? this.around(at) : [...this.around(at), ...arrows].sort((a, b) => b.from - a.from);
    for (const f of scopes) {
      if (f.params.includes(name)) return { ...f, param: true };
      if (declaring.has(f.from)) return { ...f, param: false };
    }
    return { from: -1, to: this.text.length, param: false };
  }

  /** The values `name` can have at `at`: the last one that is sure to be assigned, and those after it that may be. */
  bindings(name: string, at: number): Binding[] {
    const key = `${at} ${name}`;
    let found = this.valueCache.get(key);
    if (!found) this.valueCache.set(key, found = this.findBindings(name, at));
    return found;
  }

  private findBindings(name: string, at: number): Binding[] {
    const scope = this.scopeOf(name, at);
    const out: Binding[] = [];
    const place = (p: number): { line: number; column: number } => {
      const line = this.lineAt(p);
      return { line, column: p - this.startOf(line) };
    };
    const own = this.assignments(name).filter((b) => b.at > scope.from && b.at < at && (b.to === undefined || at < b.to) && this.scopeOf(name, b.at).from === scope.from);
    for (const b of own.reverse()) {
      if (b.text !== '') out.push(b);
      const sameFunction = this.around(b.at)[0]?.from === this.around(at)[0]?.from;
      if (sameFunction && !(this.maySkip ??= jsAssignmentMayBeSkipped(this.code))(place(b.at), place(at))) break;
    }
    // Set later in the file, before this function runs.
    if (out.length === 0 && !scope.param && this.around(at).length > 0 && scope.from < (this.around(at)[0]?.from ?? 0)) {
      out.push(...this.assignments(name).filter((b) => b.at > at && b.text !== '' && this.scopeOf(name, b.at).from === scope.from));
    }
    return out;
  }

  /** What the function `name` of the file gives back. */
  private returnsOf(name: string): Binding[] {
    const out: Binding[] = [];
    for (const f of this.fns.filter((g) => g.name === name && g.bare)) {
      for (const m of this.masked.slice(f.from, f.to).matchAll(/(?<![\w$.])return(?![\w$])/g)) {
        const at = f.from + m.index;
        if (this.around(at)[0]?.from === f.from) out.push({ at, text: expressionAt(this.text, at + 6).trim() });
      }
    }
    for (const b of this.assignments(name)) {
      const arrow = /^(?:async\s+)?(?:\([^()]*\)|[\w$]+)\s*(?::[\w$.<>| ]{1,80})?=>(?!\s*\{)/.exec(b.text);
      if (arrow) out.push({ at: b.at, text: b.text.slice(arrow[0].length) });
    }
    return out;
  }

  /** Whether `text` holds the parameters of the page's address. */
  private isPageParams(text: string, at: number, depth = 0): boolean {
    if (depth > 5) return false;
    const value = text.trim();
    if (/^useSearchParams\s*\(/.test(value) || /^\(useSearchParams\s*\(\s*\)\)\[0\]$/.test(value)) return true;
    const made = /^new\s+(?:window\.)?(?:URLSearchParams|URL)\s*\(/.exec(value);
    const inside = made ? value.slice(made[0].length, balancedEnd(value, made[0].length - 1) - 1) : value.replace(/\??\.\s{0,9}searchParams$/, '').trimEnd();
    if (made && PAGE_ADDRESS.test(inside)) return true;
    if (made || inside !== value) {
      const sub = inside.trim();
      if (sub !== value && !IDENT.test(sub)) return false;
      if (/^new\s/.test(sub)) return this.isPageParams(sub, at, depth + 1);
    }
    const root = IDENT.exec(inside.trim())?.[0];
    if (!root) return false;
    const rest = inside.trim().slice(root.length);
    if (made && !/^(?:\s*\.\s*(?:slice|substring|substr|replace|toString)\s*\([^()]*\))*$/.test(rest)) return false;
    if (!made && rest !== '') return false;
    return this.bindings(root, at).some((b) => (made && PAGE_ADDRESS.test(b.text)) || this.isPageParams(b.text, b.at, depth + 1));
  }

  /** Whether `operand` is itself something the attacker writes from its first character. */
  private source(operand: string, at: number): SourceType | undefined {
    const get = /\??\.\s{0,9}(?:get|getAll)\s{0,9}\(\s{0,9}(?:['"`][^'"`]{0,200}['"`]|[\w$.]{1,200})\s{0,9}\)(?:\s{0,9}\[\s{0,9}\d{1,9}\s{0,9}\])?$/.exec(operand);
    if (get && this.isPageParams(operand.slice(0, get.index).trimEnd(), at)) return 'http_param';
    if (/^(?:this\s*\.\s*)?(?:\$route|\$router\s*\.\s*currentRoute|useRoute(?:r)?\s*\(\s*\))\s*\.\s*(?:query|params)\s*(?:\.\s*[A-Za-z_$]|\[)/.test(operand)) return 'http_param';
    const part = LOCATION_PART.exec(operand);
    if (part) {
      const rest = operand.slice(part[0].length);
      const step = /^\??\.\s*(slice|substring|substr|replace|split|match)\s*\(/.exec(rest);
      if (!step) return undefined;
      const end = balancedEnd(rest, step[0].length - 1);
      const args = rest.slice(step[0].length, end - 1).trim();
      const after = rest.slice(end);
      if (step[1] === 'split' || step[1] === 'match') return LATER_PIECE.test(after) ? 'http_param' : undefined;
      if (part[1] === 'href') return undefined;
      if (step[1] === 'replace') return /^(?:(['"`])[#?]\1|\/\^?\\?(?:[#?]|\[[^\]]*\])\S*?\/[a-z]*)\s*,\s*(?:''|""|``)$/.test(args) ? 'http_param' : undefined;
      return /^[1-9]/.test(args) ? 'http_param' : undefined;
    }
    const exec = /^\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\[\n])+\/[a-z]*\s*\.\s*exec\s*\(/.exec(operand);
    if (exec) {
      const end = balancedEnd(operand, exec[0].length - 1);
      return PAGE_ADDRESS.test(operand.slice(exec[0].length, end - 1)) && LATER_PIECE.test(operand.slice(end)) ? 'http_param' : undefined;
    }
    if (this.handlers.length > 0 && IDENT.test(operand)) {
      const root = IDENT.exec(operand)![0];
      const scope = this.scopeOf(root, at);
      if (readsMessageData(this.handlers.filter((h) => this.startOf(h.line) <= at && at < this.startOf(h.endLine + 1)), operand, this.handlerLine(at, root)) && (scope.param || scope.from < 0)) return 'dom_input';
    }
    return undefined;
  }

  private handlerLine(at: number, root: string): number {
    const inside = this.handlers.filter((h) => (h.event ?? h.data) === root && this.startOf(h.line) <= at && at < this.startOf(h.endLine + 1));
    return inside.sort((a, b) => b.line - a.line)[0]?.line ?? -1;
  }

  /** Follow the start of `expr`, read at `at`, to what the attacker writes. */
  follow(expr: string, at: number, steps: Found['steps'] = []): Found | undefined {
    if (steps.length > MAX_DEPTH) return undefined;
    // Every value a name may have is followed, so many names lead to the same
    // expression over and over.
    const key = `${at} ${expr}`;
    if ((this.nothingBehind.get(key) ?? Infinity) <= steps.length) return undefined;
    for (const operand of starts(expr)) {
      const type = this.source(operand, at);
      if (type) return { line: this.lineAt(at), type, steps };
      const name = IDENT.exec(operand)?.[0];
      if (!name || name === 'new') continue;
      const rest = operand.slice(name.length);
      const called = /^\s*\(/.test(rest);
      const values = called ? this.returnsOf(name) : this.bindings(name, at);
      const tail = called ? rest.slice(balancedEnd(rest, rest.indexOf('('))) : rest;
      for (const b of values.slice(0, 8)) {
        if (steps.some((s) => s.variable === name && s.line === this.lineAt(b.at))) continue;
        const found = this.follow(tail === '' ? b.text : `(${b.text})${tail}`, b.at, [{ variable: name, line: this.lineAt(b.at) }, ...steps]);
        if (found) return found;
      }
    }
    this.nothingBehind.set(key, steps.length);
    return undefined;
  }

  /** Whether the code around the write checks one of `names`. */
  checks(names: readonly string[], at: number): boolean {
    const text = this.functionText(at);
    const parsed = names.flatMap((name) => [...text.matchAll(new RegExp(`(?<![\\w$.])([A-Za-z_$][\\w$]*)\\s*=\\s*(?:new\\s+(?:window\\.)?URL|URL\\s*\\.\\s*parse)\\(\\s*${escaped(name)}\\s*[,)]`, 'g'))].map((m) => m[1]!));
    return [...new Set([...names, ...parsed])].some((name) => {
      const n = `(?<![\\w$.])${escaped(name)}`;
      const tests = [
        `${n}\\s*\\??\\.\\s*(?:protocol|origin|host|hostname)(?![\\w$])`,
        `${n}\\s*\\??\\.\\s*startsWith\\(\\s*['"\`](?:/|https?:)`,
        `new\\s+URL\\(\\s*${n}\\s*(?:,[^()\\n]{0,120})?\\)\\s*\\??\\.\\s*(?:protocol|origin|host|hostname)(?![\\w$])`,
        `hasOwn(?:Property)?(?:\\s*\\.\\s*call)?\\(\\s*[\\w$.]+\\s*,\\s*${n}\\s*\\)`,
        `${n}\\s*(?:\\[0\\]|\\.charAt\\(0\\))\\s*[!=]==?\\s*['"\`]/`,
        `${n}\\s*\\.\\s*(?:match|search)\\(\\s*/\\^`,
        `${n}\\s*===?\\s*['"\`]`,
        `(?:includes|has|test|indexOf|hasOwn(?:Property)?|is\\w*|valid\\w*|allow\\w*|safe\\w*|check\\w*|assert\\w*|sanitize\\w*)\\(\\s*${n}\\s*[,)]`,
      ];
      const re = new RegExp(tests.join('|'), 'gi');
      return [...text.matchAll(re)].some((m) => {
        const from = text.lastIndexOf('\n', m.index) + 1;
        const end = text.indexOf('\n', m.index);
        return !isJavascriptSchemeBlocklist(text.slice(from, end < 0 ? undefined : end));
      });
    });
  }

  /** Whether `receiver`, written to at `at`, can be a link the visitor clicks. */
  isLink(receiver: string, at: number): boolean {
    const text = withoutCast(receiver.replace(/^\(([\s\S]*)\)$/, '$1').trim());
    if (LOCATION.test(text) || NO_LINK.test(text)) return false;
    if (text === 'this') {
      const fn = this.around(at)[0];
      return !!fn && /\.\s*(?:each|on|click|addEventListener)\s*\([^{}]*$/.test(this.masked.slice(Math.max(0, fn.from - 120), fn.from));
    }
    if (FINDS_ELEMENT.test(text)) return true;
    if (!/^[A-Za-z_$][\w$]*$/.test(text)) {
      // `this.link`, `ref.current`, `links[0]`: judged by what the root is known to hold.
      const root = IDENT.exec(text)?.[0];
      if (!root || root === 'this') return true;
      const held = this.bindings(root, at);
      // An object, a list or what some function gives back: no known element.
      return held.length === 0 || held.some((b) => FINDS_ELEMENT.test(b.text) || ELEMENT_REF.test(b.text) || /^[\w$.\s]+$/.test(b.text));
    }
    const values = this.bindings(text, at);
    if (values.length === 0) return ELEMENT_NAME.test(text);
    if (values.every((b) => NO_LINK.test(b.text) || LOCATION.test(b.text))) return false;
    return !values.every((b) => MADE_LINK.test(b.text)) || !this.onlyReadsAddress(text, at);
  }

  private onlyReadsAddress(name: string, at: number): boolean {
    const scope = this.scopeOf(name, at);
    const re = new RegExp(`(?<![\\w$.])${escaped(name)}(?![\\w$])`, 'g');
    re.lastIndex = Math.max(0, scope.from);
    for (let m = re.exec(this.masked); m && m.index < scope.to; m = re.exec(this.masked)) {
      const after = this.masked.slice(m.index + name.length, m.index + name.length + 40);
      if (READS_ADDRESS.test(after) || /^\s*(?::[^=;,]+)?(?:=(?!=)|;)/.test(after) && !/[=(,:]\s*$|return\s+$/.test(this.masked.slice(Math.max(0, m.index - 12), m.index))) continue;
      if (/\{[^{}]*\}\s*=\s*$/.test(this.masked.slice(Math.max(0, m.index - 120), m.index))) continue;
      if (this.scopeOf(name, m.index).from !== scope.from) continue;
      return false;
    }
    return true;
  }
}

/** The chain that ends at `end`: what `.href` is written on. */
function receiverBefore(text: string, end: number): string {
  let i = end;
  let depth = 0;
  while (i > 0) {
    const ch = text[i - 1]!;
    if (ch === ')' || ch === ']') depth++;
    else if (ch === '(' || ch === '[') { if (depth === 0) break; depth--; }
    else if (depth === 0 && !/[\w$.?!]/.test(ch) && !(/\s/.test(ch) && /^\s*\??\./.test(text.slice(i, i + 40)))) break;
    i--;
  }
  return text.slice(i, end).trim();
}

/** The flows into the `.href` writes among `sinks` whose value starts with input of the page. */
export function jsDomHrefFlows(code: string, sinks: readonly TaintSink[]): TaintFlowInfo[] {
  const writes = sinks.filter((s) => s.type === 'xss' && s.method === 'href');
  if (writes.length === 0 || code.length > MAX_CODE_LENGTH || !READS_PAGE_INPUT.test(code)) return [];
  const page = new PageScript(code);
  const out: TaintFlowInfo[] = [];
  for (const line of new Set(writes.map((s) => s.line))) {
    const from = page.startOf(line);
    const row = page.text.slice(from, page.startOf(line + 1));
    for (const m of row.matchAll(/\.\s*href\s*=(?!=)/g)) {
      const at = from + m.index;
      const found = page.follow(expressionAt(page.text, at + m[0].length), at);
      if (!found || !page.isLink(receiverBefore(page.text, at), at)) continue;
      if (page.checks([...new Set(found.steps.map((s) => s.variable))], at)) continue;
      const last = found.steps[found.steps.length - 1]?.variable ?? '<inline>';
      out.push({
        source_line: found.line,
        sink_line: line,
        source_type: found.type,
        sink_type: 'xss',
        path: [
          { variable: found.steps[0]?.variable ?? '<inline>', line: found.line, type: 'source' },
          ...found.steps.slice(1).map((s) => ({ variable: s.variable, line: s.line, type: 'assignment' as const })),
          { variable: last, line, type: 'sink' },
        ],
        confidence: 0.8,
        sanitized: false,
      });
      break;
    }
  }
  return out;
}

/**
 * `dom_input` (e.g. FormData fields) written to `.href` (#2036 / #2044). The
 * page-address follower above does not cover these; member-assignment sinks are
 * also outside the call-argument expression scanner.
 */
export function jsDomInputHrefFlows(
  code: string,
  sources: readonly TaintSource[],
  sinks: readonly TaintSink[],
  sanitizers: readonly TaintSanitizer[],
): TaintFlowInfo[] {
  const domSources = sources.filter(
    (s): s is TaintSource & { variable: string } => s.type === 'dom_input' && typeof s.variable === 'string' && s.variable.length > 0,
  );
  const hrefSinks = sinks.filter((s) => s.type === 'xss' && s.method === 'href');
  if (domSources.length === 0 || hrefSinks.length === 0 || code.length > MAX_CODE_LENGTH) return [];

  const rows = code.split('\n');
  const out: TaintFlowInfo[] = [];

  for (const sink of hrefSinks) {
    const row = rows[sink.line - 1] ?? '';
    const assign = /\.href\s*=(?!=)/.exec(row);
    if (!assign) continue;
    const rawRhs = row.slice(assign.index + assign[0].length);
    const semi = rawRhs.indexOf(';');
    const rhs = (semi >= 0 ? rawRhs.slice(0, semi) : rawRhs).trim();
    const hrefPinsJs = jsHrefAssignmentPinsJavascriptScheme(row);
    // Only supplement when the RHS pins a javascript: URL (#2044). Other dom_input
    // → .href cases are handled by jsDomHrefFlows / ordinary taint (#1915).
    if (!hrefPinsJs) continue;
    const atSink = sanitizers.filter((s) => s.line === sink.line);

    for (const source of domSources) {
      if (source.line >= sink.line) continue;
      const name = escaped(source.variable);
      if (!new RegExp(`(?<![\\w$.])${name}(?:\\s{0,9}\\??\\.\\s{0,9}\\w+)?\\b`).test(rhs)) continue;
      if (expressionFullyWrappedBySanitizer(rhs, atSink, 'xss')) continue;

      out.push({
        source_line: source.line,
        sink_line: sink.line,
        source_type: source.type,
        sink_type: 'xss',
        path: [
          { variable: source.variable, line: source.line, type: 'source' },
          { variable: source.variable, line: sink.line, type: 'sink' },
        ],
        confidence: 0.85,
        sanitized: false,
      });
      break;
    }
  }
  return out;
}
