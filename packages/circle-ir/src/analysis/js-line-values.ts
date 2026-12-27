/**
 * JS/TS: does a raw value reach a sink on a line that also calls a sanitizer
 * (cognium-dev#1895)?
 *
 *   const v = escapeHtml(u); res.write(v + u);
 *   const v = escapeHtml(u); for (const x of [u]) res.write(x);
 *
 * Sanitizers are matched to sinks by line. The walk below runs the statements
 * that start on the line in order and keeps the names and properties that hold
 * the raw value, so the sanitizer counts only for what it returned.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { callArguments, calledName, unwrapJs as unwrap } from './js-bindings.js';

export interface JsLineQuery {
  /** Line of the sinks, from 1. */
  line: number;
  /** The sinks on the line, by the name of the call or of the property that is set. */
  sinks: readonly { name: string; positions?: readonly number[] }[];
  /** The names of the calls that clean the value. */
  cleaning: readonly string[];
  /** The raw value: a name (`u`), or a read (`req.query.a`). */
  value: string;
  /** The names in the file that raw values are read into or from. */
  sources?: ReadonlySet<string>;
}

/** Undefined when the line is not read. */
export type JsLineValues = (query: JsLineQuery) => boolean | undefined;

/** The names and the property paths (`o.k`, `a.0`) that hold a raw value. */
type Raw = Set<string>;

/** A longer line is a bundle. */
const MAX_COLUMNS = 2000;
/** What one question may look at. Loops and callbacks inside each other are read again on each level. */
const MAX_STEPS = 20_000;
const STATEMENT = /_(?:statement|declaration)$/;
const FUNCTION = /^(?:arrow_function|function_expression|function|function_declaration|method_definition|generator_function|generator_function_declaration)$/;
const CALL = /^(?:call_expression|new_expression)$/;
const LEAVES = /^(?:return|throw|break|continue)_statement$/;
/** Members and calls that give a number, a flag or a position. */
const COUNT = /^(?:length|size|byteLength)$/;
const PLAIN_METHOD = /^(?:includes|indexOf|lastIndexOf|findIndex|startsWith|endsWith|test|search|has|hasOwnProperty|localeCompare|charCodeAt|codePointAt|isArray|every|some)$/;
const PLAIN_FUNCTION = /^(?:Number|parseInt|parseFloat|Boolean|isNaN|isFinite|isInteger|BigInt)$/;
/** Methods that call their function with each value of the receiver. */
const EACH = /^(?:forEach|map|flatMap|filter|find|findLast|some|every|reduce|reduceRight|then)$/;
const MAPPING = /^(?:map|flatMap|reduce|reduceRight|then)$/;
/** Methods that put their arguments into the receiver. */
const STORING = /^(?:push|unshift|add|set|append|splice|fill)$/;

const children = (node: SyntaxNode): SyntaxNode[] => node.namedChildren.filter((c): c is SyntaxNode => !!c && c.type !== 'comment');

/** `o.k`, `a.0` for `a[0]`; undefined for anything else. */
function pathOf(node: SyntaxNode | null): string | undefined {
  const at = unwrap(node);
  if (!at) return undefined;
  if (/^(?:identifier|this|shorthand_property_identifier|shorthand_property_identifier_pattern)$/.test(at.type)) return at.text;
  const object = /^(?:member|subscript)_expression$/.test(at.type) ? pathOf(at.childForFieldName('object')) : undefined;
  if (object === undefined) return undefined;
  const key = at.childForFieldName('property')?.text ?? keyText(at.childForFieldName('index'));
  return key === undefined ? undefined : `${object}.${key}`;
}

/** The fixed key that a node names. */
function keyText(node: SyntaxNode | null): string | undefined {
  if (!node) return undefined;
  if (node.type === 'property_identifier' || node.type === 'number') return node.text;
  return node.type === 'string' ? node.text.slice(1, -1) : undefined;
}

/** The outermost statements that start on `row`, in order. */
function statementsOn(root: SyntaxNode, row: number): SyntaxNode[] {
  const found: SyntaxNode[] = [];
  const collect = (node: SyntaxNode): void => {
    if (node.startPosition.row > row || node.endPosition.row < row) return;
    if (node.startPosition.row === row && STATEMENT.test(node.type)) { found.push(node); return; }
    for (const child of children(node)) collect(child);
  };
  collect(root);
  return found;
}

class LineWalk {
  reached = false;
  private raw: Raw;
  /** The value got a new text on this line. */
  private replaced = false;
  /** The names that hold what a sanitizer made on this line. */
  private readonly clean = new Set<string>();
  private steps = 0;
  /** The results of the function that the walk is in are raw. */
  private returnsRaw = false;
  private readonly cleaning: ReadonlySet<string>;

  constructor(private readonly query: JsLineQuery, private readonly sources: readonly string[]) {
    this.raw = new Set([query.value]);
    this.cleaning = new Set(query.cleaning);
  }

  // --- statements ---------------------------------------------------------

  /** Runs a statement or an expression; false when it always leaves the block. */
  run(node: SyntaxNode): boolean {
    if (this.reached || ++this.steps > MAX_STEPS) return false;
    switch (node.type) {
      case 'statement_block':
      case 'else_clause':
        for (const c of children(node)) if (!this.run(c)) return false;
        return true;
      case 'if_statement': {
        this.visit(node.childForFieldName('condition'));
        return this.either([node.childForFieldName('consequence'), node.childForFieldName('alternative')]);
      }
      case 'for_in_statement': {
        const right = node.childForFieldName('right');
        this.visit(right);
        const left = node.childForFieldName('left');
        const keys = node.childForFieldName('operator')?.text === 'in';
        return this.loop(node, () => { if (left) this.bind(left, !keys && this.holds(right)); });
      }
      case 'for_statement':
      case 'while_statement':
      case 'do_statement': {
        const init = node.childForFieldName('initializer');
        if (init) this.run(init);
        return this.loop(node, () => {
          this.visit(node.childForFieldName('condition'));
          this.visit(node.childForFieldName('increment'));
        });
      }
      case 'try_statement': {
        this.either([node.childForFieldName('body'), null]);
        this.either([node.childForFieldName('handler')?.childForFieldName('body') ?? null, null]);
        const last = node.childForFieldName('finalizer');
        return !last || this.run(last);
      }
      case 'switch_statement': {
        this.visit(node.childForFieldName('value'));
        for (const arm of children(node.childForFieldName('body') ?? node)) this.either([arm, null]);
        return true;
      }
      case 'switch_case':
      case 'switch_default':
      case 'finally_clause':
        for (const c of children(node)) if (!this.run(c)) return false;
        return true;
      case 'return_statement':
        this.returnsRaw ||= this.holds(node.namedChild(0));
        break;
      default:
    }
    this.visit(node);
    return !LEAVES.test(node.type);
  }

  /** Runs each way from the same state; after them, what one of them holds is raw. */
  private either(ways: (SyntaxNode | null)[]): boolean {
    const before = this.raw;
    const after: Raw[] = [];
    for (const way of ways) {
      this.raw = new Set(before);
      if (!way || this.run(way)) after.push(this.raw);
    }
    this.raw = new Set(after.flatMap(raw => [...raw]));
    return after.length > 0;
  }

  /** The second round reads what the first one kept. */
  private loop(node: SyntaxNode, enter: () => void): boolean {
    const body = node.childForFieldName('body');
    for (let round = 0; round < 2; round++) {
      const before = this.raw;
      enter();
      this.either([body, null]);
      if (this.raw.size === before.size && [...this.raw].every(r => before.has(r))) break;
    }
    return true;
  }

  // --- expressions --------------------------------------------------------

  /** The sinks, assignments and functions inside an expression. */
  private visit(node: SyntaxNode | null): void {
    if (!node || this.reached || ++this.steps > MAX_STEPS) return;
    if (FUNCTION.test(node.type)) { this.enter(node, () => false); return; }
    if (CALL.test(node.type)) { this.call(node); return; }
    if (STATEMENT.test(node.type) && node.type !== 'expression_statement' && !LEAVES.test(node.type)
      && !/^(?:lexical|variable)_declaration$/.test(node.type)) {
      for (const c of children(node)) this.run(c);
      return;
    }
    for (const c of children(node)) this.visit(c);
    if (node.type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      const value = node.childForFieldName('value');
      if (name && value) this.assign(name, value);
    } else if (node.type === 'assignment_expression' || node.type === 'augmented_assignment_expression') {
      const left = unwrap(node.childForFieldName('left'));
      const right = node.childForFieldName('right');
      if (!left || !right) return;
      if (left.type === 'member_expression' && this.isSink(left.childForFieldName('property')?.text ?? '') && this.holds(right)) this.reached = true;
      if (node.type === 'assignment_expression') this.assign(left, right);
      else if (this.holds(right)) this.add(left);
    }
  }

  private isSink(name: string, position?: number): boolean {
    return this.query.sinks.some(s => s.name === name
      && (position === undefined || !s.positions?.length || s.positions.includes(position)));
  }

  private call(node: SyntaxNode): void {
    const name = calledName(node);
    const callee = unwrap(node.childForFieldName(node.type === 'new_expression' ? 'constructor' : 'function'));
    const object = callee?.type === 'member_expression' ? callee.childForFieldName('object') : null;
    this.visit(callee);
    const args = callArguments(node);
    for (const [i, arg] of args.entries()) {
      const fn = unwrap(arg);
      if (fn && FUNCTION.test(fn.type)) this.enter(fn, this.given(name, object, args));
      else this.visit(arg);
      if (node.startPosition.row === this.query.line - 1 && this.isSink(name, i) && this.holds(arg)) this.reached = true;
    }
    // `m.set(k, v)` holds `v`.
    if (object && STORING.test(name) && args.slice(name === 'set' ? 1 : 0).some(a => this.holds(a))) this.add(object);
    if (name === 'assign' && object?.text === 'Object' && args[0] && args.slice(1).some(a => this.holds(a))) this.add(args[0]);
  }

  /** Which parameters of a function get a raw value: the items of `[u].forEach(…)`. */
  private given(name: string, object: SyntaxNode | null, args: SyntaxNode[]): (param: number) => boolean {
    const items = EACH.test(name) && !!object && this.holds(object);
    if (!/^reduce/.test(name)) return param => param === 0 && items;
    const start = !!args[1] && this.holds(args[1]);
    return param => (param === 0 ? start : param === 1 && items);
  }

  /** Runs the body of a function; true when it can return a raw value. */
  private enter(node: SyntaxNode, given: (param: number) => boolean): boolean {
    const outer = this.raw;
    const outerReturns = this.returnsRaw;
    this.raw = new Set(outer);
    this.returnsRaw = false;
    const list = node.childForFieldName('parameters');
    const params = node.childForFieldName('parameter') ? [node.childForFieldName('parameter')!] : list ? children(list) : [];
    params.forEach((p, i) => this.bind(p.childForFieldName('pattern') ?? p, given(i)));
    const body = node.childForFieldName('body');
    if (body?.type === 'statement_block') this.run(body);
    else if (body) { this.visit(body); this.returnsRaw = this.holds(body); }
    const result = this.returnsRaw;
    // What the function stored in an outer name stays there.
    const own = new Set(params.flatMap(p => p.text.match(/[\w$]+/g) ?? []));
    this.raw = new Set([...outer, ...[...this.raw].filter(r => !own.has(r.split('.')[0]!))]);
    this.returnsRaw = outerReturns;
    return result;
  }

  // --- names --------------------------------------------------------------

  private forget(path: string): void {
    for (const r of this.raw) if (r === path || r.startsWith(`${path}.`)) this.raw.delete(r);
  }

  /** Gives the names of a pattern a value that is raw or not. */
  private bind(target: SyntaxNode, isRaw: boolean): void {
    if (target.type === 'member_expression' || target.type === 'subscript_expression') { if (isRaw) this.add(target); return; }
    if (/^(?:identifier|shorthand_property_identifier_pattern)$/.test(target.type)) {
      if (!isRaw && target.text === this.query.value && !this.replaced && target.parent?.type !== 'formal_parameters') return;
      this.forget(target.text);
      if (isRaw && !COUNT.test(target.text)) this.raw.add(target.text);
      return;
    }
    if (target.type === 'pair_pattern') {
      const value = target.childForFieldName('value');
      if (value) this.bind(value, isRaw && !COUNT.test(target.childForFieldName('key')?.text ?? ''));
      return;
    }
    if (target.type === 'assignment_pattern' || target.type === 'object_assignment_pattern') {
      const left = target.childForFieldName('left');
      if (left) this.bind(left, isRaw || this.holds(target.childForFieldName('right')));
      return;
    }
    for (const c of children(target)) this.bind(c, isRaw);
  }

  /** The raw value goes into a name, or into the object that a path starts with. */
  private add(target: SyntaxNode): void {
    let at = unwrap(target);
    while (at && pathOf(at) === undefined) at = unwrap(at.childForFieldName('object') ?? at.childForFieldName('function'));
    const path = pathOf(at);
    if (path !== undefined) this.raw.add(path);
  }

  private assign(target: SyntaxNode, value: SyntaxNode): void {
    const path = pathOf(target);
    if (path === undefined) {
      if (target.type === 'subscript_expression') { if (this.holds(value)) this.add(target); return; }
      this.pattern(target, value);
      return;
    }
    const isRaw = path === this.query.value && !this.replaced ? this.firstValue(value) : undefined;
    if (isRaw !== undefined) this.replaced = true;
    const parts = isRaw ? [''] : this.partsOf(value);
    if (this.isCleaned(value)) this.clean.add(path);
    else this.clean.delete(path);
    this.forget(path);
    for (const part of parts) this.raw.add(path + part);
  }

  /** Does an expression hold what a sanitizer made on this line, and nothing raw? */
  private isCleaned(value: SyntaxNode): boolean {
    const made = this.clean.size > 0 && value.descendantsOfType(['identifier', 'shorthand_property_identifier']).some(n => !!n && this.clean.has(n.text));
    return (made || this.cleaningCalls(value).length > 0) && !this.holdsAny(value);
  }

  /** `holds` for every raw value of the file. */
  private holdsAny(value: SyntaxNode): boolean {
    const { raw } = this;
    this.raw = new Set([...raw, ...this.sources]);
    for (const name of this.clean) this.forget(name);
    const result = this.holds(value);
    this.raw = raw;
    return result;
  }

  private cleaningCalls(value: SyntaxNode): SyntaxNode[] {
    return value.descendantsOfType(['call_expression', 'new_expression'])
      .filter((c): c is SyntaxNode => !!c && (this.cleaning.has(calledName(c)) || PLAIN_FUNCTION.test(calledName(c))));
  }

  /** `const [a, b] = [clean(u), u]`, `const { a, b } = { a: clean(u), b: u }`: the value for each name; undefined for other forms. */
  private pairs(target: SyntaxNode, value: SyntaxNode): [SyntaxNode, SyntaxNode][] | undefined {
    if (target.parent?.type !== 'variable_declarator') return undefined;
    const names = children(target);
    const given = children(value);
    if (target.type === 'array_pattern' && value.type === 'array') {
      const hasGap = [target, value].some(list => list.childCount !== 2 * list.namedChildCount + 1);
      return hasGap || names.length > given.length || [...names, ...given].some(n => /^(?:spread_element|rest_pattern|assignment_pattern)$/.test(n.type)) ? undefined
        : names.map((n, i) => [n, given[i]!]);
    }
    if (target.type !== 'object_pattern' || value.type !== 'object') return undefined;
    const found: [SyntaxNode, SyntaxNode][] = [];
    for (const n of names) {
      const key = n.type === 'shorthand_property_identifier_pattern' ? n.text : n.type === 'pair_pattern' ? keyText(n.childForFieldName('key')) : undefined;
      const same = given.filter(g => (g.type === 'pair' ? keyText(g.childForFieldName('key')) : g.text) === key);
      const name = n.type === 'pair_pattern' ? n.childForFieldName('value') : n;
      if (key === undefined || same.length !== 1 || !name || given.some(g => g.type === 'spread_element')) return undefined;
      found.push([name, same[0]!.type === 'pair' ? same[0]!.childForFieldName('value')! : same[0]!]);
    }
    return found;
  }

  /** `const { a, b: c } = o` */
  private pattern(target: SyntaxNode, value: SyntaxNode): void {
    const pairs = this.pairs(target, unwrap(value) ?? value);
    if (pairs) {
      for (const [name, given] of pairs) this.assign(name, given);
      return;
    }
    const from = pathOf(value);
    if (target.type !== 'object_pattern' || from === undefined) { this.bind(target, this.holds(value)); return; }
    for (const c of children(target)) {
      const key = c.type === 'pair_pattern' ? keyText(c.childForFieldName('key')) : c.type === 'shorthand_property_identifier_pattern' ? c.text : undefined;
      this.bind(c, key === undefined ? this.holds(value) : this.holdsPath(`${from}.${key}`));
    }
  }

  /**
   * The value that the engine follows is itself set on this line. It is raw
   * unless a sanitizer made it; then what went into the sanitizer was raw.
   */
  private firstValue(value: SyntaxNode): boolean {
    if (this.isCleaned(value)) return false;
    const cleaned = this.cleaningCalls(value).filter(c => this.cleaning.has(calledName(c)));
    if (cleaned.length === 0) return !/^(?:string|number|true|false|null|undefined|array|object)$/.test(value.type) || this.holds(value);
    for (const call of cleaned) {
      const args = callArguments(call);
      const path = args.length > 0 ? pathOf(args[0]!) : undefined;
      if (path !== undefined && path !== this.query.value) this.raw.add(path);
    }
    this.forget(this.query.value);
    return this.holds(value);
  }

  /** Where in a value the raw one is: `''` for all of it, `.k` for a property of an object. */
  private partsOf(value: SyntaxNode): string[] {
    const at = unwrap(value);
    if (!at) return [];
    const path = pathOf(at);
    if (path !== undefined && !this.isUnder(path)) {
      return [...this.raw].filter(r => r.startsWith(`${path}.`)).map(r => r.slice(path.length));
    }
    if (at.type === 'object' || at.type === 'array') {
      const parts = children(at).map((c, i): string[] => {
        if (c.type === 'spread_element' || c.type === 'method_definition') return this.holds(c) ? [''] : [];
        if (c.type === 'shorthand_property_identifier') return this.partsOf(c).map(p => `.${c.text}${p}`);
        const key = c.type === 'pair' ? keyText(c.childForFieldName('key')) : String(i);
        const inner = this.partsOf(c.type === 'pair' ? c.childForFieldName('value')! : c);
        return key === undefined ? (inner.length > 0 ? [''] : []) : inner.map(p => `.${key}${p}`);
      });
      const spread = children(at).some(c => c.type === 'spread_element');
      return at.type === 'array' && spread && parts.some(p => p.length > 0) ? [''] : parts.flat();
    }
    return this.holds(at) ? [''] : [];
  }

  /** The path, or something that it is a part of, is raw. */
  private isUnder(path: string): boolean {
    for (let at = path; ; at = at.slice(0, at.lastIndexOf('.'))) {
      if (this.raw.has(at)) return true;
      if (!at.includes('.')) return false;
    }
  }

  private holdsPath(path: string): boolean {
    if (COUNT.test(path.slice(path.lastIndexOf('.') + 1)) && path.includes('.')) return false;
    return this.isUnder(path) || [...this.raw].some(r => r.startsWith(`${path}.`));
  }

  /** Can the text of an expression hold the raw value? */
  private holds(node: SyntaxNode | null): boolean {
    const at = unwrap(node);
    if (!at || ++this.steps > MAX_STEPS) return false;
    const path = pathOf(at);
    if (path !== undefined) return this.holdsPath(path);
    if (FUNCTION.test(at.type)) return false;
    if (CALL.test(at.type)) return this.callHolds(at);
    switch (at.type) {
      case 'member_expression':
        return !COUNT.test(at.childForFieldName('property')?.text ?? '') && this.holds(at.childForFieldName('object'));
      case 'subscript_expression':
        return this.holds(at.childForFieldName('object'));
      case 'unary_expression':
      case 'update_expression':
        return false;
      case 'ternary_expression':
        return this.holds(at.childForFieldName('consequence')) || this.holds(at.childForFieldName('alternative'));
      case 'binary_expression': {
        const operator = at.childForFieldName('operator')?.text ?? '';
        if (operator === '&&') return this.holds(at.childForFieldName('right'));
        return /^(?:\+|\|\||\?\?)$/.test(operator) && children(at).some(c => this.holds(c));
      }
      case 'pair':
        return this.holds(at.childForFieldName('value'));
      case 'assignment_expression':
        return this.holds(at.childForFieldName('right'));
      case 'sequence_expression':
        return this.holds(children(at).pop() ?? null);
      default:
        return children(at).some(c => this.holds(c));
    }
  }

  private callHolds(node: SyntaxNode): boolean {
    const name = calledName(node);
    if (this.cleaning.has(name)) return false;
    const callee = unwrap(node.childForFieldName(node.type === 'new_expression' ? 'constructor' : 'function'));
    const object = callee?.type === 'member_expression' ? callee.childForFieldName('object') : null;
    if (object ? PLAIN_METHOD.test(name) || /^(?:Number|Math)$/.test(object.text) : PLAIN_FUNCTION.test(name)) return false;
    const args = callArguments(node);
    const fn = unwrap(args[0]);
    if (object && MAPPING.test(name) && fn) {
      if (FUNCTION.test(fn.type)) return this.enter(fn, this.given(name, object, args));
      if (this.cleaning.has(fn.text) || PLAIN_FUNCTION.test(fn.text)) return false;
    }
    return (!!object && this.holds(object)) || (!object && !!callee && CALL.test(callee.type) && this.holds(callee)) || args.some(a => this.holds(a));
  }
}

/** The lookup for a file. The statements of a line are looked for when it is first asked about; each question is answered once. */
export function jsLineValues(root: SyntaxNode): JsLineValues {
  const lines = new Map<number, { statements: SyntaxNode[]; names: ReadonlySet<string>; answers: Map<string, boolean> }>();
  return query => {
    const row = query.line - 1;
    let line = lines.get(row);
    if (!line) {
      let statements = statementsOn(root, row);
      const last = statements[statements.length - 1];
      if (last && last.endPosition.row === row && last.endPosition.column > MAX_COLUMNS) statements = [];
      lines.set(row, (line = { statements, names: new Set(statements.flatMap(s => s.text.match(/[\w$]+/g) ?? [])), answers: new Map() }));
    }
    if (line.statements.length === 0) return undefined;
    const name = /^[\w$]+/.exec(query.value)?.[0];
    if (!name || !line.names.has(name)) return false;
    const sources = [...line.names].filter(n => query.sources?.has(n));
    const question = JSON.stringify([query.value, [...new Set(query.cleaning)], query.sinks, sources]);
    let answer = line.answers.get(question);
    if (answer === undefined) {
      const walk = new LineWalk(query, sources);
      for (const statement of line.statements) if (!walk.run(statement)) break;
      line.answers.set(question, (answer = walk.reached));
    }
    return answer;
  };
}
