/**
 * Front-end HTTP calls and where their responses go.
 *
 * Finds `fetch`, axios (and axios instances with a `baseURL`) and Angular
 * `HttpClient` calls, reads each one's method and URL, then follows the
 * response forward: through `.then(res => res.json())`, `await`, `res.data`,
 * `subscribe`, React `useState` setters, array callbacks, local template
 * functions and functions that return the call, to the HTML sinks it
 * reaches (`innerHTML`, `insertAdjacentHTML`, `document.write`,
 * `dangerouslySetInnerHTML`, `bypassSecurityTrustHtml`). Along the way it
 * notes every escape the value passes through and the HTML context it is
 * substituted into, so the caller can decide whether the escape covers it.
 */
import type { TaintHop } from '../../types/index.js';
import { lineOf, literalString, nodesWithin, allNodes, type SyntaxNode } from './syntax.js';
import { DYNAMIC, clientUrl, type ClientUrl } from './paths.js';
import { contextAfter, escapeFromBody, knownEscape, type Escape, type HtmlContext } from './html-context.js';
import { resolveModule } from './modules.js';

/** One parsed front-end script: a JS/TS file, or an inline `<script>` of a page. */
export interface ScriptUnit {
  /** The file the script is in (the page, for an inline script). */
  file: string;
  /** Lines to add to a node's row to get its line in `file`. */
  lineOffset: number;
  root: SyntaxNode;
  lines: readonly string[];
}

export type ClientKind = 'fetch' | 'axios' | 'angular' | 'jquery';

export interface ClientCall {
  unit: ScriptUnit;
  node: SyntaxNode;
  kind: ClientKind;
  method: string;
  url: ClientUrl;
  /** What the call expression evaluates to: a response wrapper, or the body itself. */
  level: Level;
}

type Level = 'resp' | 'body';

/** Where a value is substituted into markup. */
interface Place {
  file: string;
  line: number;
  code: string;
}

type Event = { kind: 'escape'; esc: Escape } | { kind: 'ctx'; ctx: HtmlContext; at?: Place };

interface Label {
  level: Level;
  /** Property names read off the body; `*` stands for the body as text. */
  path: string[];
  events: Event[];
  steps: TaintHop[];
}

/** A response value that reaches an HTML sink. */
export interface SinkHit {
  call: ClientCall;
  path: string[];
  events: Event[];
  steps: TaintHop[];
  sink: { file: string; line: number; code: string; what: string };
}

interface Frame {
  fn: SyntaxNode;
  site: SyntaxNode;
  unit: ScriptUnit;
}

interface Work {
  node: SyntaxNode;
  unit: ScriptUnit;
  label: Label;
  stack: Frame[];
}

const FUNCTION_TYPES = new Set(['arrow_function', 'function_expression', 'function', 'function_declaration', 'method_definition', 'generator_function', 'generator_function_declaration']);
const SCOPE_TYPES = new Set([...FUNCTION_TYPES, 'program', 'class_body']);
const WRAPPERS = new Set(['await_expression', 'parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression', 'type_assertion']);
const HTTP_VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request', 'jsonp']);
const SAME_VALUE_METHODS = new Set([
  'filter', 'find', 'findLast', 'slice', 'sort', 'reverse', 'concat', 'at', 'flat', 'join', 'toString', 'trim',
  'trimStart', 'trimEnd', 'toUpperCase', 'toLowerCase', 'substring', 'substr', 'padStart', 'padEnd', 'catch',
  'finally', 'toPromise', 'valueOf', 'values', 'toSorted', 'toReversed', 'normalize',
]);
const ELEMENT_CALLBACKS = new Set(['map', 'flatMap', 'forEach', 'filter', 'find', 'findLast', 'some', 'every', 'findIndex']);
const TRUST_BYPASS = /^bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)$/;
const MAX_STEPS = 8;
const MAX_WORK = 4000;

function hopOf(unit: ScriptUnit, n: SyntaxNode, method: string, variable = ''): TaintHop {
  const line = lineOf(n, unit.lineOffset);
  return { file: unit.file, method, line, code: (unit.lines[line - 1] ?? '').trim(), variable };
}

function enclosingName(n: SyntaxNode): string {
  let p: SyntaxNode | null = n;
  while (p) {
    if (p.type === 'function_declaration' || p.type === 'method_definition') return p.childForFieldName('name')?.text ?? '';
    if (FUNCTION_TYPES.has(p.type) && p.parent?.type === 'variable_declarator') return p.parent.childForFieldName('name')?.text ?? '';
    p = p.parent;
  }
  return '';
}

function placeOf(unit: ScriptUnit, n: SyntaxNode): Place {
  const line = lineOf(n, unit.lineOffset);
  return { file: unit.file, line, code: (unit.lines[line - 1] ?? '').trim() };
}

/**
 * What a label's events say, for telling work items apart: the same value can
 * reach one node escaped for an attribute and escaped for element content.
 */
function eventsKey(events: readonly Event[]): string {
  return events.map(e => {
    if (e.kind === 'escape') return `e:${e.esc.name}`;
    const c = e.ctx;
    return c.kind === 'attr' ? `a:${c.name}:${c.quote}:${c.valuePrefix}` : c.kind === 'raw' ? `r:${c.tag}` : c.kind;
  }).join('|');
}

function addStep(label: Label, step: TaintHop): Label {
  const last = label.steps[label.steps.length - 1];
  if (last && last.file === step.file && last.line === step.line) return label;
  if (label.steps.length >= MAX_STEPS) return label;
  return { ...label, steps: [...label.steps, step] };
}

// ---------------------------------------------------------------------------
// Per-unit facts: string constants, axios instances, HttpClient fields
// ---------------------------------------------------------------------------

interface UnitFacts {
  consts: Map<string, string>;
  /** Local name → axios instance base URL text ('' for `axios` itself). */
  axios: Map<string, string>;
  /** Names of `this.<field>` that hold an Angular `HttpClient`. */
  httpFields: Set<string>;
  /** Imported local name → source module file. */
  imports: Map<string, { file: string; imported: string }>;
}

/** Exported axios instances per file: export name (`default` for a default export) → base URL text. */
type AxiosExports = Map<string, Map<string, string>>;

function functionOf(n: SyntaxNode): SyntaxNode | null {
  let p = n.parent;
  while (p && !FUNCTION_TYPES.has(p.type)) p = p.parent;
  return p;
}

export class FrontendTracer {
  readonly units: ScriptUnit[] = [];
  private readonly facts = new Map<ScriptUnit, UnitFacts>();
  private readonly axiosExports: AxiosExports = new Map();
  private readonly escapeCache = new Map<number, Escape | null>();
  private readonly callerCache = new Map<string, Array<{ node: SyntaxNode; unit: ScriptUnit }>>();
  private readonly receiverCache = new Map<string, boolean>();
  readonly hits: SinkHit[] = [];
  /** Lines (per file) the response of each call was bound or used on. */
  readonly touched = new Map<ClientCall, Map<string, Set<number>>>();
  /** Sink lines each call's response was evaluated at, clean or not. */
  readonly sinkLines = new Map<ClientCall, Map<string, Set<number>>>();
  /** Names of functions that return a response, whose callers were looked for. */
  readonly wanted = new Set<string>();
  private readonly fileSet: ReadonlySet<string>;
  /** `touched` of the call being traced. */
  private touching: Map<string, Set<number>> | null = null;

  constructor(units: ScriptUnit[], projectFiles: ReadonlySet<string>) {
    this.fileSet = projectFiles;
    this.units.push(...units);
    for (const u of units) this.collectExports(u);
    for (const u of units) this.facts.set(u, this.collectFacts(u));
  }

  private collectExports(u: ScriptUnit): void {
    const local = new Map<string, string>();
    const nodes = allNodes(u.root);
    for (const n of nodes) {
      if (n.type !== 'variable_declarator') continue;
      const name = n.childForFieldName('name');
      const value = n.childForFieldName('value');
      if (name?.type === 'identifier' && value?.type === 'call_expression' && /^axios\.create$/.test(value.childForFieldName('function')?.text ?? '')) {
        local.set(name.text, this.axiosBase(value, new Map()));
      }
    }
    if (local.size === 0) return;
    const exp = new Map<string, string>();
    for (const n of nodes) {
      if (n.type !== 'export_statement') continue;
      const m = /^export\s+default\s+(\w+)/.exec(n.text);
      if (m && local.has(m[1])) exp.set('default', local.get(m[1]) as string);
      const decl = n.namedChildren.find(c => c.type === 'lexical_declaration' || c.type === 'variable_declaration');
      for (const d of decl?.namedChildren ?? []) {
        const nm = d.childForFieldName('name')?.text;
        if (nm && local.has(nm)) exp.set(nm, local.get(nm) as string);
      }
    }
    if (/module\.exports\s*=\s*(\w+)/.test(u.root.text)) {
      const m = /module\.exports\s*=\s*(\w+)/.exec(u.root.text);
      if (m && local.has(m[1])) exp.set('default', local.get(m[1]) as string);
    }
    this.axiosExports.set(u.file, exp);
  }

  private axiosBase(createCall: SyntaxNode, consts: Map<string, string>): string {
    const cfg = createCall.childForFieldName('arguments')?.namedChildren[0];
    if (cfg?.type !== 'object') return '';
    for (const p of cfg.namedChildren) {
      if (p.type === 'pair' && /^['"]?baseURL['"]?$/.test(p.childForFieldName('key')?.text ?? '')) {
        return this.urlText(p.childForFieldName('value'), consts);
      }
    }
    return '';
  }

  private collectFacts(u: ScriptUnit): UnitFacts {
    const facts: UnitFacts = { consts: new Map(), axios: new Map(), httpFields: new Set(), imports: new Map() };
    const nodes = allNodes(u.root);
    for (const n of nodes) {
      if (n.type === 'variable_declarator') {
        const name = n.childForFieldName('name');
        const value = n.childForFieldName('value');
        if (name?.type !== 'identifier' || !value) continue;
        const s = literalString(value);
        if (s !== null && functionOf(n) === null) facts.consts.set(name.text, s);
        if (value.type === 'call_expression') {
          const fn = value.childForFieldName('function')?.text ?? '';
          if (fn === 'axios.create') facts.axios.set(name.text, this.axiosBase(value, facts.consts));
          if (/^(?:inject)$/.test(fn) && /HttpClient/.test(value.text)) facts.httpFields.add(name.text);
          const req = /^require\(\s*['"]([^'"]+)['"]\s*\)$/.exec(value.text);
          if (req) {
            if (req[1] === 'axios') facts.axios.set(name.text, '');
            const target = resolveModule(u.file, req[1], this.fileSet);
            if (target) facts.imports.set(name.text, { file: target, imported: 'default' });
          }
        }
      } else if (n.type === 'import_statement') {
        const spec = literalString(n.childForFieldName('source'));
        if (!spec) continue;
        const target = resolveModule(u.file, spec, this.fileSet);
        const clause = n.namedChildren.find(c => c.type === 'import_clause');
        for (const c of clause?.namedChildren ?? []) {
          if (c.type === 'identifier') {
            if (spec === 'axios') facts.axios.set(c.text, '');
            if (target) facts.imports.set(c.text, { file: target, imported: 'default' });
          } else if (c.type === 'named_imports') {
            for (const s of c.namedChildren.filter(x => x.type === 'import_specifier')) {
              const imported = s.childForFieldName('name')?.text ?? '';
              const local = s.childForFieldName('alias')?.text ?? imported;
              if (target) facts.imports.set(local, { file: target, imported });
            }
          }
        }
      } else if ((n.type === 'required_parameter' || n.type === 'optional_parameter') && /HttpClient\b/.test(n.childForFieldName('type')?.text ?? '')) {
        const p = n.childForFieldName('pattern');
        if (p) facts.httpFields.add(p.text);
      } else if (n.type === 'public_field_definition' && /HttpClient\b/.test(n.text)) {
        const p = n.childForFieldName('name');
        if (p) facts.httpFields.add(p.text);
      }
    }
    for (const [local, imp] of facts.imports) {
      const base = this.axiosExports.get(imp.file)?.get(imp.imported);
      if (base !== undefined) facts.axios.set(local, base);
    }
    return facts;
  }

  /** The URL a node builds, as text with `DYNAMIC` for what cannot be read. */
  urlText(n: SyntaxNode | null | undefined, consts: ReadonlyMap<string, string>): string {
    if (!n) return DYNAMIC;
    const s = literalString(n);
    if (s !== null) return s;
    switch (n.type) {
      case 'template_string': {
        let out = '';
        let pos = n.startIndex + 1;
        for (const c of n.namedChildren) {
          if (c.type !== 'template_substitution') continue;
          out += n.text.slice(pos - n.startIndex, c.startIndex - n.startIndex);
          out += this.urlText(c.namedChildren[0], consts);
          pos = c.endIndex;
        }
        out += n.text.slice(pos - n.startIndex, n.text.length - 1);
        return out;
      }
      case 'binary_expression':
        return this.urlText(n.childForFieldName('left'), consts) + this.urlText(n.childForFieldName('right'), consts);
      case 'identifier':
        return consts.get(n.text) ?? DYNAMIC;
      case 'parenthesized_expression':
        return this.urlText(n.namedChildren[0], consts);
      default:
        return DYNAMIC;
    }
  }

  // -------------------------------------------------------------------------
  // Client calls
  // -------------------------------------------------------------------------

  /** Every HTTP client call in the units. */
  findCalls(): ClientCall[] {
    const out: ClientCall[] = [];
    for (const u of this.units) {
      const facts = this.facts.get(u) as UnitFacts;
      for (const n of allNodes(u.root)) {
        if (n.type !== 'call_expression') continue;
        const c = this.classify(n, u, facts);
        if (c) out.push(c);
      }
    }
    return out;
  }

  private classify(n: SyntaxNode, u: ScriptUnit, facts: UnitFacts): ClientCall | null {
    const fn = n.childForFieldName('function');
    const args = n.childForFieldName('arguments')?.namedChildren ?? [];
    if (!fn) return null;
    const fnText = fn.text;
    const mk = (kind: ClientKind, method: string, urlNode: SyntaxNode | null | undefined, base: string, level: Level): ClientCall | null => {
      let text = this.urlText(urlNode, facts.consts);
      if (base && !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text) && !text.startsWith('//')) {
        let b = base;
        while (b.endsWith('/')) b = b.slice(0, -1);
        text = b + (text.startsWith('/') || text.startsWith(DYNAMIC) ? '' : '/') + text;
      }
      const url = clientUrl(text);
      return url ? { unit: u, node: n, kind, method: method.toUpperCase(), url, level } : null;
    };
    if (fnText === 'fetch' || fnText === 'window.fetch' || fnText === 'globalThis.fetch') {
      return mk('fetch', objectProp(args[1], 'method') ?? 'GET', args[0], '', 'resp');
    }
    if (fn.type === 'identifier' && facts.axios.has(fnText)) {
      if (args[0]?.type === 'object') {
        return mk('axios', objectProp(args[0], 'method') ?? 'GET', objectPropNode(args[0], 'url'), facts.axios.get(fnText) ?? '', 'resp');
      }
      return mk('axios', objectProp(args[1], 'method') ?? 'GET', args[0], facts.axios.get(fnText) ?? '', 'resp');
    }
    if (fn.type !== 'member_expression') return null;
    const prop = fn.childForFieldName('property')?.text ?? '';
    const obj = fn.childForFieldName('object');
    // jQuery: `$.getJSON(url, cb)`, `$.get(url).done(cb)`.
    if ((obj?.text === '$' || obj?.text === 'jQuery') && /^(?:getJSON|get|post)$/.test(prop)) {
      const c = mk('jquery', prop === 'post' ? 'POST' : 'GET', args[0], '', 'body');
      return c;
    }
    if (!obj || !HTTP_VERBS.has(prop)) return null;
    if (obj.type === 'identifier' && facts.axios.has(obj.text)) {
      if (prop === 'request') {
        return mk('axios', objectProp(args[0], 'method') ?? 'GET', objectPropNode(args[0], 'url'), facts.axios.get(obj.text) ?? '', 'resp');
      }
      return mk('axios', prop, args[0], facts.axios.get(obj.text) ?? '', 'resp');
    }
    const field = obj.type === 'member_expression' && obj.childForFieldName('object')?.type === 'this'
      ? obj.childForFieldName('property')?.text : obj.type === 'identifier' ? obj.text : undefined;
    if (field && facts.httpFields.has(field)) {
      if (prop === 'request') return mk('angular', literalString(args[0]) ?? 'GET', args[1], '', 'body');
      return mk('angular', prop, args[0], '', 'body');
    }
    return null;
  }

  // -------------------------------------------------------------------------
  // Following a response
  // -------------------------------------------------------------------------

  trace(call: ClientCall): void {
    const work: Work[] = [];
    const seen = new Set<string>();
    const touched = new Map<string, Set<number>>();
    this.touched.set(call, touched);
    this.touching = touched;
    this.sinkLines.set(call, new Map());
    const start: Label = { level: call.level, path: [], events: [], steps: [] };
    work.push({ node: call.node, unit: call.unit, label: start, stack: [] });
    if (call.kind === 'jquery') {
      const cb = (call.node.childForFieldName('arguments')?.namedChildren ?? []).slice(1).find(a => FUNCTION_TYPES.has(a.type) || a.type === 'identifier');
      if (cb) this.callback(call, call.unit, cb, 0, start, null, [], work);
    }
    let budget = MAX_WORK;
    while (work.length > 0 && budget-- > 0) {
      const w = work.pop() as Work;
      const key = `${w.unit.file}:${w.unit.lineOffset}:${w.node.id}:${w.label.level}:${w.label.path.join('.')}:${eventsKey(w.label.events)}:${w.stack.length}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const line = lineOf(w.node, w.unit.lineOffset);
      let lines = touched.get(w.unit.file);
      if (!lines) { lines = new Set(); touched.set(w.unit.file, lines); }
      lines.add(line);
      this.step(call, w, work);
    }
  }

  private push(work: Work[], node: SyntaxNode, unit: ScriptUnit, label: Label, stack: Frame[]): void {
    work.push({ node, unit, label, stack });
  }

  /** Note that the response is bound at `n` (a parameter or variable declaring it). */
  private touch(unit: ScriptUnit, n: SyntaxNode): void {
    if (!this.touching) return;
    let lines = this.touching.get(unit.file);
    if (!lines) { lines = new Set(); this.touching.set(unit.file, lines); }
    lines.add(lineOf(n, unit.lineOffset));
  }

  private step(call: ClientCall, w: Work, work: Work[]): void {
    const { node, unit, label, stack } = w;
    const parent = node.parent;
    if (!parent) return;
    const next = (n: SyntaxNode, l: Label = label, s: Frame[] = stack): void => this.push(work, n, unit, l, s);

    if (WRAPPERS.has(parent.type)) { next(parent); return; }

    switch (parent.type) {
      case 'member_expression': {
        if (parent.childForFieldName('object')?.id !== node.id) return;
        const prop = parent.childForFieldName('property')?.text ?? '';
        const gp = parent.parent;
        if (gp?.type === 'call_expression' && gp.childForFieldName('function')?.id === parent.id) {
          this.method(call, w, prop, gp, work);
          return;
        }
        if (label.level === 'resp') {
          if (prop === 'data' || prop === 'body') next(parent, { ...label, level: 'body', path: [] });
          return;
        }
        // A length carries no markup; it is followed only so the sink it reaches is decided.
        next(parent, { ...label, path: [...label.path, prop === 'length' ? '#length' : prop] });
        return;
      }
      case 'subscript_expression': {
        if (parent.childForFieldName('object')?.id !== node.id) return;
        const idx = literalString(parent.childForFieldName('index'));
        next(parent, idx !== null && !/^\d+$/.test(idx) ? { ...label, path: [...label.path, idx] } : label);
        return;
      }
      case 'arguments': {
        const callNode = parent.parent;
        if (callNode?.type !== 'call_expression' && callNode?.type !== 'new_expression') return;
        const idx = parent.namedChildren.findIndex(c => c.id === node.id);
        this.argument(call, w, callNode, idx, work);
        return;
      }
      case 'variable_declarator': {
        if (parent.childForFieldName('value')?.id !== node.id) return;
        const target = parent.childForFieldName('name');
        if (target) this.bindPattern(call, target, unit, addStep(label, hopOf(unit, parent, enclosingName(parent), target.text)), stack, work);
        return;
      }
      case 'assignment_expression':
      case 'augmented_assignment_expression': {
        if (parent.childForFieldName('right')?.id !== node.id) return;
        const left = parent.childForFieldName('left');
        if (!left) return;
        if (left.type === 'member_expression') {
          const prop = left.childForFieldName('property')?.text ?? '';
          if (prop === 'innerHTML' || prop === 'outerHTML') {
            this.sink(call, unit, parent, label, `${prop} assignment`);
            return;
          }
          if (left.childForFieldName('object')?.type === 'this') {
            this.bindThisField(call, unit, left, addStep(label, hopOf(unit, parent, enclosingName(parent), left.text)), work);
          }
          return;
        }
        if (left.type === 'identifier') {
          const decl = this.declarationOf(left);
          if (decl) this.bindIdentifier(call, decl.ident, decl.scope, unit, addStep(label, hopOf(unit, parent, enclosingName(parent), left.text)), stack, work, left);
        }
        return;
      }
      case 'template_substitution': {
        const tpl = parent.parent;
        if (tpl?.type !== 'template_string') return;
        const before = templateTextBefore(tpl, parent);
        next(tpl, { ...label, events: [...label.events, { kind: 'ctx', ctx: contextAfter(before), at: placeOf(unit, parent) }] });
        return;
      }
      case 'binary_expression': {
        const op = parent.childForFieldName('operator')?.text ?? parent.children.find(c => !c.isNamed)?.text ?? '';
        if (op === '+') {
          const before = concatTextBefore(parent, node);
          const l = before !== '' ? { ...label, events: [...label.events, { kind: 'ctx' as const, ctx: contextAfter(before), at: placeOf(unit, node) }] } : label;
          next(parent, l);
        } else if (op === '||' || op === '??' || op === '&&') {
          next(parent);
        }
        return;
      }
      case 'ternary_expression':
        if (parent.childForFieldName('condition')?.id !== node.id) next(parent);
        return;
      case 'spread_element':
      case 'array':
        next(parent);
        return;
      case 'pair': {
        if (parent.childForFieldName('value')?.id !== node.id) return;
        const key = parent.childForFieldName('key')?.text ?? '';
        const obj = parent.parent;
        if (key === '__html' && obj?.type === 'object' && obj.parent?.type === 'jsx_expression' && obj.parent.parent?.type === 'jsx_attribute'
          && obj.parent.parent.namedChildren[0]?.text === 'dangerouslySetInnerHTML') {
          this.sink(call, unit, obj.parent.parent, label, 'dangerouslySetInnerHTML');
        }
        return;
      }
      case 'return_statement': {
        const fn = functionOf(parent);
        if (fn) this.returned(call, w, fn, work);
        return;
      }
      case 'arrow_function':
        if (parent.childForFieldName('body')?.id === node.id) this.returned(call, w, parent, work);
        return;
      case 'for_in_statement': {
        if (parent.childForFieldName('right')?.id !== node.id) return;
        const left = parent.childForFieldName('left');
        if (left) this.bindPattern(call, left, unit, addStep(label, hopOf(unit, parent, enclosingName(parent), left.text)), stack, work);
        return;
      }
      default:
        return;
    }
  }

  /** `value.prop(args)` with `value` carrying the label. */
  private method(call: ClientCall, w: Work, prop: string, callNode: SyntaxNode, work: Work[]): void {
    const { unit, label, stack } = w;
    const args = callNode.childForFieldName('arguments')?.namedChildren ?? [];
    const next = (l: Label): void => this.push(work, callNode, unit, l, stack);
    if (label.level === 'resp') {
      if (prop === 'json') next({ ...label, level: 'body', path: [] });
      else if (prop === 'text') next({ ...label, level: 'body', path: ['*'] });
      else if (prop === 'then') this.callback(call, unit, args[0], 0, label, callNode, stack, work);
      else if (prop === 'catch' || prop === 'finally') next(label);
      return;
    }
    if (prop === 'then') { this.callback(call, unit, args[0], 0, label, callNode, stack, work); return; }
    if (prop === 'done' || prop === 'success') { this.callback(call, unit, args[0], 0, label, null, stack, work); return; }
    if (prop === 'subscribe') {
      const a = args[0];
      if (a?.type === 'object') {
        const nextFn = objectPropNode(a, 'next');
        if (nextFn) this.callback(call, unit, nextFn, 0, label, null, stack, work);
      } else {
        this.callback(call, unit, a, 0, label, null, stack, work);
      }
      return;
    }
    if (prop === 'pipe') {
      const map = args.find(a => a.type === 'call_expression' && /^(?:map|switchMap|concatMap|mergeMap)$/.test(a.childForFieldName('function')?.text ?? ''));
      const fn = map?.childForFieldName('arguments')?.namedChildren[0];
      if (fn) this.callback(call, unit, fn, 0, label, callNode, stack, work);
      else next(label);
      return;
    }
    if (prop === 'replace' || prop === 'replaceAll') {
      const esc = escapeFromBody('replace', callNode.text.slice(callNode.text.indexOf('.' + prop)));
      next(esc ? { ...label, events: [...label.events, { kind: 'escape', esc }] } : label);
      return;
    }
    if (ELEMENT_CALLBACKS.has(prop)) {
      const returnsValue = prop === 'map' || prop === 'flatMap';
      this.callback(call, unit, args[0], 0, label, returnsValue ? callNode : null, stack, work);
      if (SAME_VALUE_METHODS.has(prop)) next(label);
      return;
    }
    if (SAME_VALUE_METHODS.has(prop)) next(label);
  }

  /** The value is argument `idx` of `callNode`. */
  private argument(call: ClientCall, w: Work, callNode: SyntaxNode, idx: number, work: Work[]): void {
    const { unit, label, stack } = w;
    const fn = callNode.childForFieldName('function') ?? callNode.childForFieldName('constructor');
    if (!fn) return;
    const text = fn.text.replace(/\s+/g, '');
    // The JS grammar reads `await (x).json()` as a call of a function named `await`.
    if (fn.type === 'identifier' && text === 'await') { this.push(work, callNode, unit, label, stack); return; }
    const prop = fn.type === 'member_expression' ? fn.childForFieldName('property')?.text ?? '' : '';
    if (prop === 'insertAdjacentHTML' && idx === 1) { this.sink(call, unit, callNode, label, 'insertAdjacentHTML'); return; }
    if (/^document\.write(?:ln)?$/.test(text)) { this.sink(call, unit, callNode, label, 'document.write'); return; }
    if (TRUST_BYPASS.test(prop) && idx === 0) { this.sink(call, unit, callNode, label, prop); return; }
    if (prop === 'html' && idx === 0 && /^(?:\$|jQuery)\(/.test(fn.childForFieldName('object')?.text ?? '')) {
      this.sink(call, unit, callNode, label, 'jQuery html()');
      return;
    }
    const known = knownEscape(text);
    if (known) {
      if (!known.full) this.push(work, callNode, unit, { ...label, events: [...label.events, { kind: 'escape', esc: known }] }, stack);
      return;
    }
    if (/^(?:Number|parseInt|parseFloat|Boolean|Math\.\w+|isNaN)$/.test(text)) {
      this.push(work, callNode, unit, { ...label, path: [...label.path, '#number'] }, stack);
      return;
    }
    if (text === 'JSON.stringify') return;
    if (/^(?:String|firstValueFrom|lastValueFrom|Object\.values|Array\.from|Promise\.resolve|structuredClone)$/.test(text)) {
      this.push(work, callNode, unit, label, stack);
      return;
    }
    if (fn.type === 'identifier') {
      // React state: `setItems(res.data)` makes `items` the response.
      const setter = this.useStateValue(fn);
      if (setter) {
        this.bindIdentifier(call, setter.ident, setter.scope, unit, addStep(label, hopOf(unit, callNode, enclosingName(callNode), setter.ident.text)), stack, work);
        return;
      }
    }
    const target = this.resolveFunction(fn, unit);
    if (!target) return;
    const esc = this.escapeOf(target.fn, target.unit);
    if (esc) {
      if (!esc.full) this.push(work, callNode, unit, { ...label, events: [...label.events, { kind: 'escape', esc }] }, stack);
      return;
    }
    if (stack.length > 6 || stack.some(f => f.fn.id === target.fn.id)) return;
    const frame: Frame = { fn: target.fn, site: callNode, unit };
    const params = paramList(target.fn);
    const p = params[idx];
    if (!p) return;
    this.bindPattern(call, p, target.unit, addStep(label, hopOf(target.unit, target.fn, enclosingName(p), p.text)), [...stack, frame], work);
  }

  /** A function value passed as a callback: its parameter `idx` gets the label; its return goes to `returnTo`. */
  private callback(
    call: ClientCall, unit: ScriptUnit, fnNode: SyntaxNode | undefined | null, idx: number, label: Label,
    returnTo: SyntaxNode | null, stack: Frame[], work: Work[],
  ): void {
    if (!fnNode) return;
    let fn: SyntaxNode | null = FUNCTION_TYPES.has(fnNode.type) ? fnNode : null;
    let fnUnit = unit;
    if (!fn) {
      const r = this.resolveFunction(fnNode, unit);
      if (r) { fn = r.fn; fnUnit = r.unit; }
    }
    if (!fn) {
      // `.then(setItems)`: a state setter passed directly.
      if (fnNode.type === 'identifier') {
        const s = this.useStateValue(fnNode);
        if (s) this.bindIdentifier(call, s.ident, s.scope, unit, label, stack, work);
      }
      return;
    }
    const p = paramList(fn)[idx];
    if (!p) return;
    const newStack = returnTo ? [...stack, { fn, site: returnTo, unit }] : stack;
    this.bindPattern(call, p, fnUnit, addStep(label, hopOf(fnUnit, fn, enclosingName(fn), p.text)), newStack, work);
  }

  /** The value reaches a `return` of `fn` (or `fn`'s expression body). */
  private returned(call: ClientCall, w: Work, fn: SyntaxNode, work: Work[]): void {
    const { label, stack } = w;
    const top = stack[stack.length - 1];
    if (top && top.fn.id === fn.id) {
      this.push(work, top.site, top.unit, label, stack.slice(0, -1));
      return;
    }
    if (stack.some(f => f.fn.id === fn.id)) return;
    // A function that returns the response: every caller gets it.
    for (const site of this.callersOf(fn, w.unit)) {
      this.push(work, site.node, site.unit, addStep(label, hopOf(site.unit, site.node, enclosingName(site.node))), []);
    }
  }

  private callersOf(fn: SyntaxNode, unit: ScriptUnit): Array<{ node: SyntaxNode; unit: ScriptUnit }> {
    const key = `${unit.file}:${unit.lineOffset}:${fn.id}`;
    const cached = this.callerCache.get(key);
    if (cached) return cached;
    const found = this.findCallers(fn, unit);
    this.callerCache.set(key, found);
    return found;
  }

  private findCallers(fn: SyntaxNode, unit: ScriptUnit): Array<{ node: SyntaxNode; unit: ScriptUnit }> {
    let name: string | undefined;
    let cls: string | undefined;
    if (fn.type === 'function_declaration') name = fn.childForFieldName('name')?.text;
    else if (fn.type === 'method_definition') {
      name = fn.childForFieldName('name')?.text;
      const c = fn.parent?.parent;
      cls = c?.childForFieldName('name')?.text;
    } else if (fn.parent?.type === 'variable_declarator') name = fn.parent.childForFieldName('name')?.text;
    else if (fn.parent?.type === 'pair') name = fn.parent.childForFieldName('key')?.text;
    if (!name) return [];
    this.wanted.add(name);
    const out: Array<{ node: SyntaxNode; unit: ScriptUnit }> = [];
    for (const u of this.units) {
      const sameFile = u.file === unit.file;
      if (!sameFile && !u.root.text.includes(name)) continue;
      const facts = this.facts.get(u) as UnitFacts;
      const importedHere = facts.imports.get(name)?.file === unit.file;
      for (const n of allNodes(u.root)) {
        if (n.type !== 'call_expression') continue;
        const f = n.childForFieldName('function');
        if (!f) continue;
        if (f.type === 'identifier' && f.text === name && cls === undefined && (sameFile || importedHere)) out.push({ node: n, unit: u });
        else if (f.type === 'member_expression' && f.childForFieldName('property')?.text === name) {
          const recv = f.childForFieldName('object');
          if (!recv) continue;
          if (cls === undefined) {
            // `api.getItems()` with `import * as api from './api'` or a default export object.
            const base = recv.type === 'identifier' ? facts.imports.get(recv.text)?.file : undefined;
            if (base === unit.file) out.push({ node: n, unit: u });
            continue;
          }
          if (recv.type === 'this' && sameFile) { out.push({ node: n, unit: u }); continue; }
          if (this.receiverIs(recv, cls, u)) out.push({ node: n, unit: u });
        }
      }
    }
    return out;
  }

  /** Whether `recv` (`this.authService`, `authService`) holds an instance of `cls`. */
  private receiverIs(recv: SyntaxNode, cls: string, u: ScriptUnit): boolean {
    const name = recv.type === 'member_expression' ? recv.childForFieldName('property')?.text : recv.type === 'identifier' ? recv.text : undefined;
    if (!name) return false;
    const key = `${u.file}:${u.lineOffset}:${name}:${cls}`;
    const cached = this.receiverCache.get(key);
    if (cached !== undefined) return cached;
    const r = this.receiverTyped(name, cls, u);
    this.receiverCache.set(key, r);
    return r;
  }

  private receiverTyped(name: string, cls: string, u: ScriptUnit): boolean {
    for (const n of allNodes(u.root)) {
      if ((n.type === 'required_parameter' || n.type === 'optional_parameter' || n.type === 'public_field_definition')
        && (n.childForFieldName('pattern') ?? n.childForFieldName('name'))?.text === name) {
        const t = n.childForFieldName('type')?.text ?? n.text;
        if (new RegExp(`\\b${cls}\\b`).test(t)) return true;
      }
    }
    return name.toLowerCase() === cls.toLowerCase();
  }

  private bindPattern(call: ClientCall, target: SyntaxNode, unit: ScriptUnit, label: Label, stack: Frame[], work: Work[]): void {
    let t = target;
    if (t.type === 'required_parameter' || t.type === 'optional_parameter') t = t.childForFieldName('pattern') ?? t;
    if (t.type === 'assignment_pattern') t = t.childForFieldName('left') ?? t;
    if (t.type === 'identifier') {
      const scope = this.scopeOfDeclaration(t);
      if (scope) this.bindIdentifier(call, t, scope, unit, label, stack, work);
      return;
    }
    if (t.type === 'object_pattern') {
      for (const p of t.namedChildren) {
        if (p.type === 'shorthand_property_identifier_pattern') {
          const l = this.memberLabel(label, p.text);
          const scope = this.scopeOfDeclaration(p);
          if (l && scope) this.bindIdentifier(call, p, scope, unit, l, stack, work);
        } else if (p.type === 'pair_pattern') {
          const key = p.childForFieldName('key')?.text ?? '';
          const value = p.childForFieldName('value');
          const l = this.memberLabel(label, key);
          if (value && l) this.bindPattern(call, value, unit, l, stack, work);
        }
      }
      return;
    }
    if (t.type === 'array_pattern') {
      const first = t.namedChildren[0];
      if (first) this.bindPattern(call, first, unit, label, stack, work);
    }
  }

  private memberLabel(label: Label, prop: string): Label | null {
    if (label.level === 'resp') return prop === 'data' || prop === 'body' ? { ...label, level: 'body', path: [] } : null;
    return { ...label, path: [...label.path, prop] };
  }

  /** Every reference to the variable `ident` declares, within `scope`. */
  private bindIdentifier(
    call: ClientCall, ident: SyntaxNode, scope: SyntaxNode, unit: ScriptUnit, label: Label, stack: Frame[], work: Work[],
    except?: SyntaxNode,
  ): void {
    const name = ident.text;
    this.touch(unit, ident);
    for (const n of nodesWithin(scope, () => false)) {
      if (n.id === ident.id || n.id === except?.id) continue;
      if (n.type !== 'identifier' && n.type !== 'shorthand_property_identifier') continue;
      if (n.text !== name) continue;
      if (this.shadowed(n, scope, name)) continue;
      // Skip the left side of an assignment and declarations of the same name.
      const p = n.parent;
      if (p?.type === 'assignment_expression' && p.childForFieldName('left')?.id === n.id) continue;
      if (p?.type === 'variable_declarator' && p.childForFieldName('name')?.id === n.id) continue;
      this.push(work, n, unit, label, stack);
    }
  }

  private bindThisField(call: ClientCall, unit: ScriptUnit, left: SyntaxNode, label: Label, work: Work[]): void {
    const prop = left.childForFieldName('property')?.text;
    let cls: SyntaxNode | null = left.parent;
    while (cls && cls.type !== 'class_body') cls = cls.parent;
    if (!prop || !cls) return;
    for (const n of nodesWithin(cls, () => false)) {
      if (n.type !== 'member_expression' || n.id === left.id) continue;
      if (n.childForFieldName('object')?.type !== 'this' || n.childForFieldName('property')?.text !== prop) continue;
      const p = n.parent;
      if (p?.type === 'assignment_expression' && p.childForFieldName('left')?.id === n.id) continue;
      this.push(work, n, unit, label, []);
    }
  }

  /** Whether a function between `ref` and `scope` declares its own `name`. */
  private shadowed(ref: SyntaxNode, scope: SyntaxNode, name: string): boolean {
    let p = ref.parent;
    while (p && p.id !== scope.id) {
      if (FUNCTION_TYPES.has(p.type) && declaresName(p, name)) return true;
      p = p.parent;
    }
    return false;
  }

  private scopeOfDeclaration(ident: SyntaxNode): SyntaxNode | null {
    let p = ident.parent;
    // A parameter's scope is its function; a variable's, the enclosing function or program.
    while (p && !SCOPE_TYPES.has(p.type)) p = p.parent;
    return p;
  }

  /** The declaration (identifier and scope) a reference resolves to. */
  private declarationOf(ref: SyntaxNode): { ident: SyntaxNode; scope: SyntaxNode } | null {
    let scope: SyntaxNode | null = ref.parent;
    while (scope) {
      if (SCOPE_TYPES.has(scope.type)) {
        const d = findDeclaration(scope, ref.text);
        if (d) return { ident: d, scope };
      }
      scope = scope.parent;
    }
    return null;
  }

  /** For a `setX` from `const [x, setX] = useState(...)`, the `x` declaration. */
  private useStateValue(setter: SyntaxNode): { ident: SyntaxNode; scope: SyntaxNode } | null {
    let scope: SyntaxNode | null = setter.parent;
    while (scope) {
      if (SCOPE_TYPES.has(scope.type)) {
        for (const n of nodesWithin(scope, c => FUNCTION_TYPES.has(c.type))) {
          if (n.type !== 'variable_declarator') continue;
          const name = n.childForFieldName('name');
          const value = n.childForFieldName('value');
          if (name?.type !== 'array_pattern' || value?.type !== 'call_expression') continue;
          if (!/^(?:React\.)?use(?:State|Reducer)$/.test(value.childForFieldName('function')?.text ?? '')) continue;
          const [v, s] = name.namedChildren;
          if (s?.text === setter.text && v?.type === 'identifier') return { ident: v, scope };
        }
      }
      scope = scope.parent;
    }
    return null;
  }

  /** The function a callee names: a local function, a method of this class, or an imported function. */
  private resolveFunction(fn: SyntaxNode, unit: ScriptUnit): { fn: SyntaxNode; unit: ScriptUnit } | null {
    if (FUNCTION_TYPES.has(fn.type)) return { fn, unit };
    if (fn.type === 'identifier') {
      const d = this.declarationOf(fn);
      if (d) {
        const p = d.ident.parent;
        if (p && FUNCTION_TYPES.has(p.type)) return { fn: p, unit };
        if (p?.type === 'variable_declarator') {
          const v = p.childForFieldName('value');
          if (v && FUNCTION_TYPES.has(v.type)) return { fn: v, unit };
        }
        return null;
      }
      const imp = this.facts.get(unit)?.imports.get(fn.text);
      if (imp) {
        for (const u of this.units) {
          if (u.file !== imp.file) continue;
          const f = exportedFunction(u.root, imp.imported);
          if (f) return { fn: f, unit: u };
        }
      }
      return null;
    }
    if (fn.type === 'member_expression' && fn.childForFieldName('object')?.type === 'this') {
      const name = fn.childForFieldName('property')?.text;
      let cls: SyntaxNode | null = fn.parent;
      while (cls && cls.type !== 'class_body') cls = cls.parent;
      const m = cls?.namedChildren.find(c => c.type === 'method_definition' && c.childForFieldName('name')?.text === name);
      if (m) return { fn: m, unit };
    }
    return null;
  }

  private escapeOf(fn: SyntaxNode, unit: ScriptUnit): Escape | null {
    const key = fn.id * 31 + unit.lineOffset;
    if (this.escapeCache.has(key)) return this.escapeCache.get(key) ?? null;
    const name = (fn.childForFieldName('name')?.text ?? (fn.parent?.type === 'variable_declarator' ? fn.parent.childForFieldName('name')?.text : '')) ?? '';
    const body = fn.childForFieldName('body')?.text ?? '';
    // A function that builds markup is not an escape, whatever it replaces.
    const esc = /<\w/.test(body.replace(/'<'|"<"|\/<\/|&lt;/g, '')) ? undefined : escapeFromBody(name, body);
    this.escapeCache.set(key, esc ?? null);
    return esc ?? null;
  }

  private sink(call: ClientCall, unit: ScriptUnit, at: SyntaxNode, label: Label, what: string): void {
    if (label.level === 'resp') return;
    const line = lineOf(at, unit.lineOffset);
    let lines = this.sinkLines.get(call)?.get(unit.file);
    if (!lines) { lines = new Set(); this.sinkLines.get(call)?.set(unit.file, lines); }
    lines.add(line);
    // A value substituted into an attribute (`<img alt="${esc(r.label)}">` in a
    // `tile(r)` template helper) is reported on that attribute's line: each
    // attribute is its own sink, wherever the markup is written.
    const first = label.events.find(e => e.kind === 'ctx');
    const place = first?.kind === 'ctx' && first.ctx.kind === 'attr' && first.at ? first.at : undefined;
    const sink = place && (place.file !== unit.file || place.line !== line)
      ? { ...place, what }
      : { file: unit.file, line, code: (unit.lines[line - 1] ?? '').trim(), what };
    if (sink.file === unit.file) lines.add(sink.line);
    this.hits.push({ call, path: label.path, events: label.events, steps: label.steps, sink });
  }
}

function paramList(fn: SyntaxNode): SyntaxNode[] {
  const single = fn.childForFieldName('parameter');
  if (single) return [single];
  return fn.childForFieldName('parameters')?.namedChildren.filter(c => c.type !== 'comment') ?? [];
}

function declaresName(fn: SyntaxNode, name: string): boolean {
  for (const p of paramList(fn)) {
    if (patternNames(p).includes(name)) return true;
  }
  const body = fn.childForFieldName('body');
  if (!body) return false;
  for (const n of nodesWithin(body, c => FUNCTION_TYPES.has(c.type))) {
    if (n.type === 'variable_declarator' && patternNames(n.childForFieldName('name')).includes(name)) return true;
    if (n.type === 'function_declaration' && n.childForFieldName('name')?.text === name) return true;
  }
  return false;
}

function patternNames(p: SyntaxNode | null | undefined): string[] {
  if (!p) return [];
  if (p.type === 'identifier' || p.type === 'shorthand_property_identifier_pattern') return [p.text];
  if (p.type === 'required_parameter' || p.type === 'optional_parameter') return patternNames(p.childForFieldName('pattern'));
  if (p.type === 'assignment_pattern') return patternNames(p.childForFieldName('left'));
  if (p.type === 'pair_pattern') return patternNames(p.childForFieldName('value'));
  return p.namedChildren.flatMap(patternNames);
}

/** The identifier that declares `name` directly in `scope` (not in a nested function). */
function findDeclaration(scope: SyntaxNode, name: string): SyntaxNode | null {
  if (FUNCTION_TYPES.has(scope.type)) {
    for (const p of paramList(scope)) {
      const id = findIdent(p, name);
      if (id) return id;
    }
  }
  for (const n of nodesWithin(scope, c => c.id !== scope.id && FUNCTION_TYPES.has(c.type))) {
    if (n.type === 'variable_declarator') {
      const id = findIdent(n.childForFieldName('name'), name);
      if (id) return id;
    } else if (n.type === 'function_declaration' && n.id !== scope.id && n.childForFieldName('name')?.text === name) {
      return n.childForFieldName('name');
    }
  }
  return null;
}

function findIdent(p: SyntaxNode | null | undefined, name: string): SyntaxNode | null {
  if (!p) return null;
  if ((p.type === 'identifier' || p.type === 'shorthand_property_identifier_pattern') && p.text === name) return p;
  for (const c of p.namedChildren) {
    if (c.type === 'type_annotation') continue;
    if (p.type === 'pair_pattern' && c.id === p.childForFieldName('key')?.id) continue;
    const r = findIdent(c, name);
    if (r) return r;
  }
  return null;
}

function exportedFunction(root: SyntaxNode, name: string): SyntaxNode | null {
  for (const n of root.namedChildren) {
    if (n.type !== 'export_statement') continue;
    const decl = n.childForFieldName('declaration') ?? n.namedChildren.find(c => FUNCTION_TYPES.has(c.type) || c.type === 'lexical_declaration');
    if (!decl) continue;
    if (name === 'default' && /^export\s+default\b/.test(n.text) && FUNCTION_TYPES.has(decl.type)) return decl;
    if (decl.type === 'function_declaration' && decl.childForFieldName('name')?.text === name) return decl;
    if (decl.type === 'lexical_declaration') {
      for (const d of decl.namedChildren) {
        const v = d.childForFieldName('value');
        if (d.childForFieldName('name')?.text === name && v && FUNCTION_TYPES.has(v.type)) return v;
      }
    }
  }
  return null;
}

function objectPropNode(obj: SyntaxNode | undefined, key: string): SyntaxNode | null {
  if (obj?.type !== 'object') return null;
  for (const p of obj.namedChildren) {
    if (p.type === 'pair' && (literalString(p.childForFieldName('key')) ?? p.childForFieldName('key')?.text) === key) return p.childForFieldName('value');
    if (p.type === 'method_definition' && p.childForFieldName('name')?.text === key) return p;
  }
  return null;
}

function objectProp(obj: SyntaxNode | undefined, key: string): string | null {
  return literalString(objectPropNode(obj, key));
}

/** The literal text of a template string before substitution `sub`, earlier substitutions as `DYNAMIC`. */
function templateTextBefore(tpl: SyntaxNode, sub: SyntaxNode): string {
  let out = '';
  let pos = tpl.startIndex + 1;
  for (const c of tpl.namedChildren) {
    if (c.type !== 'template_substitution') continue;
    out += tpl.text.slice(pos - tpl.startIndex, c.startIndex - tpl.startIndex);
    if (c.id === sub.id) return out;
    out += DYNAMIC;
    pos = c.endIndex;
  }
  return out;
}

/** The literal text a `+` chain puts before operand `node`. */
function concatTextBefore(bin: SyntaxNode, node: SyntaxNode): string {
  let top = bin;
  while (top.parent?.type === 'binary_expression' && (top.parent.childForFieldName('operator')?.text ?? '+') === '+') top = top.parent;
  const operands: SyntaxNode[] = [];
  const flatten = (n: SyntaxNode): void => {
    if (n.type === 'binary_expression' && (n.childForFieldName('operator')?.text ?? '') === '+') {
      const l = n.childForFieldName('left');
      const r = n.childForFieldName('right');
      if (l) flatten(l);
      if (r) flatten(r);
    } else operands.push(n);
  };
  flatten(top);
  let out = '';
  for (const o of operands) {
    if (o.startIndex >= node.startIndex && o.endIndex <= node.endIndex) break;
    if (o.startIndex <= node.startIndex && o.endIndex >= node.endIndex) break;
    const s = literalString(o);
    out += s ?? DYNAMIC;
  }
  return [...out].every(c => c === DYNAMIC) ? '' : out;
}
