/**
 * JS/TS values a handler refuses unless they are on a list or have a fixed
 * form:
 *
 *   if (!files.includes(`${pkg}/${name}`)) return res.status(404).end();
 *   if (!NAME_RE.test(name)) { … throw …; }
 *
 * Below such a check, in the same block, the value is one the program knows.
 * Read from the syntax tree, and the other way round from a taint rule: a value
 * counts as known only when every part of it is of a kind listed here.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { JsBindings, type JsBinding } from './js-bindings.js';

/** Hold what a client sent, whatever the file calls their owner. */
const REQUEST_NAME_RE = /^(?:req|request|ctx|context|event|params|param|query|body|headers?|cookies?|searchParams|location|process)$/i;
const REQUEST_CALL_RE = /param|query|body|header|cookie|request|getStore|prompt|argv/i;
/** Make other text out of checked text. */
const DECODES_RE = /decode|decrypt|unescape|unzip|inflate|atob|^from|parse/i;
/** Globals that only compute, called or as the owner of a method. */
const PURE_GLOBALS = new Set(['String', 'Number', 'Boolean', 'Object', 'Array', 'Math', 'Date', 'JSON', 'encodeURIComponent', 'encodeURI', 'parseInt']);
const FIXED_GLOBALS = new Set(['__dirname', '__filename', 'undefined', 'NaN', 'Infinity']);
const COLLECTIONS = new Set(['Set', 'Map', 'Array']);
/** Methods that put something into a list, a set, a map or an object. */
const FILLS_RE = /^(?:add|set|push|unshift|splice|fill|append|prepend|insert|assign|merge|register|put|save|store|update|upsert|enqueue|copyWithin|defineProp)/;
/** Calls whose answer is text, in which `includes` looks for a part. */
const TEXT_METHODS = new Set(['join', 'toString', 'stringify', 'readFile', 'readFileSync', 'trim', 'concat', 'toLowerCase', 'toUpperCase', 'replace', 'replaceAll', 'slice', 'substring', 'resolve', 'normalize', 'basename', 'dirname', 'relative', 'get', 'find', 'at', 'pop', 'shift']);
const LEAVES = new Set(['return_statement', 'throw_statement', 'continue_statement', 'break_statement']);
const BLOCKS = new Set(['program', 'statement_block', 'switch_case', 'switch_default']);

/**
 * A regular expression whose whole match is made of letters, digits, `_`, `-`,
 * `.` and `:`: no path separator, no space, no shell character.
 */
export function matchesPlainWordsOnly(literal: string): boolean {
  const m = /^\/\^(.*)\$\/([a-z]*)$/.exec(literal.trim());
  if (!m || /[mv]/.test(m[2])) return false;
  const p = m[1];
  let i = 0;
  const sequence = (inGroup: boolean): boolean => {
    while (i < p.length) {
      if (p[i] === ')') return inGroup;
      if (p[i] === '|') { if (!inGroup) return false; i++; continue; }
      if (p[i] === '(') {
        i += p.startsWith('(?:', i) ? 3 : 1;
        if (p[i] === '?' || !sequence(true) || p[i] !== ')') return false;
        i++;
      } else {
        const one = /^(?:[\w:-]|\\[wd.-]|\[(?:a-z|a-f|A-Z|A-F|0-9|\\[wd.-](?!-[^\]])|[\w.:](?!-[^\]])|-(?=\])|(?<=\[)-)+\])/.exec(p.slice(i));
        if (!one) return false;
        i += one[0].length;
      }
      i += /^(?:[*+?]|\{\d+(?:,\d*)?\})?\??/.exec(p.slice(i))![0].length;
    }
    return !inGroup;
  };
  // `..` alone is the folder above.
  return sequence(false) && !new RegExp(`^${p}$`, m[2].replace(/[gy]/g, '')).test('..');
}

function unwrap(node: SyntaxNode | null | undefined): SyntaxNode | null {
  let at = node ?? null;
  while (at && /^(?:parenthesized|non_null|as|satisfies|await)_expression$/.test(at.type)) at = at.namedChild(0);
  return at;
}

const argumentsOf = (call: SyntaxNode): SyntaxNode[] =>
  (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a): a is SyntaxNode => !!a && a.type !== 'comment');

const propertyOf = (member: SyntaxNode | null): string => (member?.type === 'member_expression' ? member.childForFieldName('property')?.text ?? '' : '');

class CheckedValues {
  private readonly names: JsBindings;
  private readonly kept = new Map<JsBinding, boolean>();

  constructor(root: SyntaxNode) { this.names = new JsBindings(root); }

  /** Is every argument of the call built from checked values and from what the program sets itself? */
  accepts(row: number, column: number | undefined, method: string): boolean {
    const found = this.names.callsOnRow(row).filter((c) => (column === undefined || c.startPosition.column === column) && this.calledName(c) === method);
    if (found.length !== 1) return false;
    const args = argumentsOf(found[0]).filter((a) => !/^(?:arrow_function|function_expression|function)$/.test(a.type));
    const checked = this.checkedAt(found[0]);
    const used = new Set<JsBinding>();
    return checked.size > 0 && args.length > 0 && args.every((a) => this.known(a, checked, used)) && used.size > 0;
  }

  private calledName(call: SyntaxNode): string {
    const callee = unwrap(call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function'));
    return callee?.type === 'member_expression' ? propertyOf(callee) : callee?.text ?? '';
  }

  /** The names that have passed a check wherever control reaches `node`. */
  private checkedAt(node: SyntaxNode): Set<JsBinding> {
    const checked = new Set<JsBinding>();
    for (let at = node, up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      // A declared function can be called from above the check.
      if (/^(?:generator_)?function_declaration$/.test(at.type)) break;
      if (!BLOCKS.has(up.type)) continue;
      for (const row of up.namedChildren) {
        if (!row || row.startIndex >= at.startIndex) break;
        if (row.type === 'if_statement') this.refusals(row, checked);
      }
    }
    return checked;
  }

  /** `if (!list.includes(name) || …) return …;`: adds what the rows below it can rely on. */
  private refusals(branch: SyntaxNode, checked: Set<JsBinding>): void {
    const body = branch.childForFieldName('consequence');
    if (!body || !(LEAVES.has(body.type) || (body.type === 'statement_block' && body.namedChildren.some((r) => !!r && LEAVES.has(r.type))))) return;
    const parts = [unwrap(branch.childForFieldName('condition'))];
    while (parts.length > 0) {
      const part = parts.pop();
      if (part?.type === 'binary_expression' && part.childForFieldName('operator')?.text === '||') {
        parts.push(unwrap(part.childForFieldName('left')), unwrap(part.childForFieldName('right')));
      } else if (part?.type === 'unary_expression' && part.childForFieldName('operator')?.text === '!') {
        const call = part.childForFieldName('argument');
        const inner = call?.type === 'parenthesized_expression' ? call.namedChild(0) : call;
        if (inner?.type === 'call_expression') this.passes(inner, checked);
      }
    }
  }

  private passes(call: SyntaxNode, checked: Set<JsBinding>): void {
    const callee = call.childForFieldName('function');
    const owner = unwrap(callee?.type === 'member_expression' ? callee.childForFieldName('object') : null);
    const method = propertyOf(callee);
    const argument = argumentsOf(call)[0];
    if (!owner || !argument) return;
    let names: SyntaxNode[] = [];
    if (argument.type === 'identifier') names = [argument];
    else if (method !== 'test' && argument.type === 'template_string') {
      const parts = argument.namedChildren.filter((p) => p?.type === 'template_substitution').map((p) => p!.namedChild(0));
      const text = argument.text.replace(/\$\{\s*[\w$]+\s*\}/g, '').slice(1, -1);
      if (parts.every((p) => p?.type === 'identifier') && /^[\w./:-]*$/.test(text)) names = parts as SyntaxNode[];
    }
    if (method === 'test') {
      const binding = owner.type === 'identifier' ? this.names.of(owner) : undefined;
      const pattern = binding ? (binding.kind === 'value' && !binding.part && !binding.changes ? unwrap(binding.init) : null) : owner;
      if (pattern?.type !== 'regex' || !matchesPlainWordsOnly(pattern.text)) return;
    } else if (method === 'includes' ? this.isText(owner) || !this.known(owner, new Set(), new Set()) : method !== 'has' || !this.known(owner, new Set(), new Set())) return;
    for (const name of names) {
      const binding = this.names.of(name);
      if (binding && !binding.changes && (binding.kind === 'value' || binding.kind === 'param')) checked.add(binding);
    }
  }

  /** Is it certain, or likely, that the expression is a text and no list? */
  private isText(node: SyntaxNode | null, depth = 0): boolean {
    if (!node || depth > 8) return true;
    if (/^(?:string|template_string|binary_expression|ternary_expression)$/.test(node.type)) return true;
    if (node.type === 'call_expression') {
      const callee = unwrap(node.childForFieldName('function'));
      return callee?.text === 'String' || TEXT_METHODS.has(propertyOf(callee));
    }
    if (node.type === 'member_expression') {
      const owner = unwrap(node.childForFieldName('object'));
      const object = owner?.type === 'identifier' ? this.names.of(owner) : undefined;
      if (object?.kind === 'import' || owner?.type === 'member_expression') return this.isText(owner, depth + 1);
      const init = object && !object.part ? unwrap(object.init) : null;
      if (init?.type === 'call_expression') return false;
      const pair = init?.type === 'object' ? init.namedChildren.find((c) => c?.type === 'pair' && c.childForFieldName('key')?.text === propertyOf(node)) : null;
      return this.isText(unwrap(pair?.childForFieldName('value')), depth + 1);
    }
    if (node.type !== 'identifier') return node.type === 'subscript_expression';
    const binding = this.names.of(node);
    if (binding?.kind !== 'value') return false;
    const init = unwrap(binding.init);
    return binding.part ? init?.type !== 'call_expression' && init?.type !== 'identifier' : this.isText(init, depth + 1);
  }

  /** `used` collects the checked names an accepted expression rests on. */
  private known(expression: SyntaxNode | null, checked: ReadonlySet<JsBinding>, used: Set<JsBinding>, depth = 0): boolean {
    const node = unwrap(expression);
    if (!node || depth > 12) return false;
    const inside = (n: SyntaxNode | null): boolean => this.known(n, checked, used, depth + 1);
    const all = (nodes: readonly (SyntaxNode | null)[]): boolean => nodes.every((n) => n?.type === 'comment' || inside(n));
    switch (node.type) {
      case 'string': case 'number': case 'true': case 'false': case 'null': case 'undefined': case 'meta_property':
        return true;
      case 'template_string':
        return node.namedChildren.every((c) => c?.type !== 'template_substitution' || inside(c.namedChild(0)));
      case 'identifier': case 'shorthand_property_identifier':
        return this.nameIsKnown(node, checked, used, depth);
      case 'member_expression':
        return !REQUEST_NAME_RE.test(propertyOf(node)) && inside(node.childForFieldName('object'));
      case 'subscript_expression':
        return inside(node.childForFieldName('object')) && inside(node.childForFieldName('index'));
      case 'binary_expression':
        return inside(node.childForFieldName('left')) && inside(node.childForFieldName('right'));
      case 'ternary_expression':
        return inside(node.childForFieldName('consequence')) && inside(node.childForFieldName('alternative'));
      case 'spread_element': case 'array': case 'object':
        return all(node.namedChildren);
      case 'pair': {
        const key = node.childForFieldName('key');
        return (key?.type !== 'computed_property_name' || inside(key.namedChild(0))) && inside(node.childForFieldName('value'));
      }
      case 'new_expression': {
        const made = node.childForFieldName('constructor');
        return !!made && COLLECTIONS.has(made.text) && !this.names.of(made) && all(argumentsOf(node));
      }
      case 'call_expression':
        return this.answerIsKnown(node, inside) && all(argumentsOf(node));
      default:
        return false;
    }
  }

  /** `path.join(…)`, `String(…)`, an imported function: the answer depends on nothing but what is handed over. */
  private answerIsKnown(call: SyntaxNode, inside: (n: SyntaxNode | null) => boolean): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    if (callee?.type === 'identifier') {
      const binding = this.names.of(callee);
      if (REQUEST_CALL_RE.test(callee.text) || (DECODES_RE.test(callee.text) && callee.text !== 'parseInt')) return false;
      return binding ? binding.kind === 'import' : PURE_GLOBALS.has(callee.text) || callee.text === 'require';
    }
    if (callee?.type !== 'member_expression') return false;
    const owner = unwrap(callee.childForFieldName('object'));
    if (callee.text === 'process.cwd') return true;
    if (DECODES_RE.test(propertyOf(callee)) || REQUEST_CALL_RE.test(propertyOf(callee))) return false;
    return owner?.type === 'identifier' && !this.names.of(owner) && PURE_GLOBALS.has(owner.text) ? true : inside(owner);
  }

  private nameIsKnown(name: SyntaxNode, checked: ReadonlySet<JsBinding>, used: Set<JsBinding>, depth: number): boolean {
    const binding = this.names.of(name);
    if (!binding) return FIXED_GLOBALS.has(name.text);
    if (checked.has(binding)) { used.add(binding); return true; }
    if (binding.changes || REQUEST_NAME_RE.test(name.text)) return false;
    if (binding.kind === 'import') return this.keepsItsContent(binding);
    return binding.kind === 'value' && !!binding.init && this.known(binding.init, checked, used, depth + 1) && this.keepsItsContent(binding);
  }

  /**
   * Does the file put nothing unknown into what the name holds:
   * `uploads.add(req.body.id)`, `store[k] = v`? What the file made itself must
   * not be reachable under another name either.
   */
  private keepsItsContent(binding: JsBinding): boolean {
    let keeps = this.kept.get(binding);
    if (keeps === undefined) {
      this.kept.set(binding, true); // `names.push(...names)`
      const init = binding.kind === 'value' ? unwrap(binding.init) : null;
      const made = !!init && this.canBeFilled(init);
      keeps = !(init && this.filledElsewhere(init)) && binding.uses.every((use) => this.useIsHarmless(use, made, init?.type === 'call_expression'));
      this.kept.set(binding, keeps);
    }
    return keeps;
  }

  /** `export const seen = new Set()`: nothing is in it until another file puts it there. */
  private filledElsewhere(init: SyntaxNode): boolean {
    const empty = init.type === 'new_expression' ? argumentsOf(init).length === 0 : /^(?:array|object)$/.test(init.type) && init.namedChildCount === 0;
    if (!empty) return false;
    const row = this.names.parent(init);
    return this.names.parent((row && this.names.parent(row)) ?? init)?.type === 'export_statement';
  }

  /** A list, a set, an object made in this file; not a text, a number or a module. */
  private canBeFilled(init: SyntaxNode): boolean {
    if (/^(?:string|template_string|number|binary_expression|true|false|regex)$/.test(init.type)) return false;
    if (init.type !== 'call_expression') return true;
    const callee = unwrap(init.childForFieldName('function'));
    return callee?.text !== 'require' && callee?.text !== 'String' && !TEXT_METHODS.has(propertyOf(callee));
  }

  private useIsHarmless(use: SyntaxNode, made: boolean, answer: boolean): boolean {
    const fixed = (n: SyntaxNode | null): boolean => this.known(n, new Set(), new Set());
    let at = use;
    let up = this.names.parent(at);
    let indexFixed = true;
    // `store.names[k]`: up to the whole of it.
    for (;; at = up, up = this.names.parent(at)) {
      if (!up) return true;
      if (/^(?:parenthesized|non_null|as|satisfies|await)_expression$/.test(up.type)) continue;
      if (up.type !== 'member_expression' && up.type !== 'subscript_expression') break;
      if (up.childForFieldName('object')?.id !== at.id) return true; // `other[name]`
      if (up.type === 'subscript_expression') indexFixed &&= fixed(up.childForFieldName('index'));
    }
    if (up.type === 'call_expression' && up.childForFieldName('function')?.id === at.id) {
      if (at.id === use.id) return true;
      const method = propertyOf(at);
      if (/^(?:call|apply|bind)$/.test(method)) return false;
      if (!FILLS_RE.test(method)) return true;
      if (!argumentsOf(up).every(fixed)) return false;
      const next = this.names.parent(up); // `seen.add("a").add(x)`
      return next?.type !== 'member_expression' || this.useIsHarmless(up, made, answer);
    }
    if (/assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === at.id) {
      return at.id === use.id || (indexFixed && fixed(up.childForFieldName('right')));
    }
    if (/_pattern$|^(?:update_expression)$/.test(up.type)) return false;
    if (up.type === 'for_in_statement') return up.childForFieldName('left')?.id !== at.id;
    if (up.type === 'arguments') {
      const call = this.names.parent(up);
      const callee = call && unwrap(call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function'));
      // `Object.assign(names, …)`, `push.apply(names, …)`, `forEach(seen.add, seen)`
      if (/^(?:assign|definePropert(?:y|ies)|setPrototypeOf|apply|call|set)$/.test(propertyOf(callee ?? null))) return false;
      if (FILLS_RE.test(propertyOf(at))) return false;
      return !made || at.id !== use.id || (!!callee && this.onlyReads(callee));
    }
    // `Config.values.color = theme.color`: one part of a call's answer, copied into something else.
    if (answer && at.id !== use.id && up.type === 'assignment_expression' && up.childForFieldName('left')?.type === 'member_expression') return true;
    // Under another name, or kept in something else, it can be filled from there.
    if (/^(?:variable_declarator|assignment_expression|pair|array|export_specifier|return_statement|arrow_function|object|yield_expression)$/.test(up.type)) return !made;
    return true;
  }

  /** `Object.keys(list)`, `path.join(dir, …)`, `new Set(list)` do not change what they are given. */
  private onlyReads(callee: SyntaxNode): boolean {
    if (callee.type === 'identifier') return !this.names.of(callee) && (PURE_GLOBALS.has(callee.text) || COLLECTIONS.has(callee.text));
    const owner = unwrap(callee.childForFieldName('object'));
    return owner?.type === 'identifier' && (/^(?:path|fs|console)$/.test(owner.text) || (!this.names.of(owner) && PURE_GLOBALS.has(owner.text)));
  }
}

/**
 * Returns a test for a call, by the row and column it starts at (from 0) and
 * its name: are all its arguments built only from checked values and from
 * values the program sets itself? `root` is the file's JS/TS syntax tree.
 */
export function jsCheckedValues(root: SyntaxNode): (row: number, column: number | undefined, method: string) => boolean {
  let values: CheckedValues | undefined;
  return (row, column, method) => (values ??= new CheckedValues(root)).accepts(row, column, method);
}
