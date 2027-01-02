/**
 * JS/TS: a host that was looked up in a fixed list before a request (#1931, #1956).
 *
 * `if (!host || !ALLOWED.has(host)) return res.status(403).end();`: below it, in
 * the same block, `host` is one of the listed names, so a request to
 * `'https://' + host + '/data'` goes where the program wants it. The list has to
 * be fixed in the file, the branch has to leave, and the name must not get
 * another value on the way.
 *
 * The credit is for a whole row, so it is given only where the checked host is
 * all that leads the request: `fetch(alt || 'https://' + host)` gets none, and
 * neither does a row on which another name is set or another request is made.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { TaintSanitizer } from '../types/index.js';
import { callArguments, calledName, unwrapJs, type JsBinding, type JsBindings } from './js-bindings.js';

const MEMBERSHIP: ReadonlySet<string> = new Set(['has', 'includes', 'indexOf']);
const MEMBERSHIP_NAME = /has|includes|indexOf/;
const CHANGES_LIST: ReadonlySet<string> = new Set(['add', 'push', 'unshift', 'splice', 'fill', 'copyWithin']);
/** An imported name is taken for a list when it says so. */
const NAMED_ALLOWLIST = /allow|white_?list|permitted|approved|accepted|trusted/i;
const NAMED_PART = /suffix|prefix|pattern|regex/i;
/** Calls that send a request to what their first argument names. */
const REQUEST: ReadonlySet<string> = new Set([
  'fetch', 'get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'axios', 'got', 'ky', 'needle', 'superagent', 'open', 'stream', 'connect',
]);
const ADDRESS_KEY = /^['"]?(?:url|uri|href|host|hostname|baseURL)['"]?$/;
/** The parts of a URL object that say where it leads, and calls that give the text as it is. */
const HOST_PART: ReadonlySet<string> = new Set(['href', 'host', 'hostname', 'origin']);
const SAME_TEXT: ReadonlySet<string> = new Set(['toString', 'toJSON', 'toLowerCase', 'trim', 'valueOf']);
/** Functions that send nothing. */
const HARMLESS_CALL = /^(?:String|Number|Boolean|parseInt|encodeURI(?:Component)?|next)$/;
/** The parts of a URL object that do not say where it leads. */
const HARMLESS_PART: ReadonlySet<string> = new Set(['pathname', 'search', 'hash']);
const FUNCTION = /function|^arrow|^method_definition$/;
const LEAVES = /^(?:return|throw|continue|break)_statement$/;

/** One sanitizer for each row on which a checked host is used for the address of a request. */
export function jsHostAllowlistSanitizers(root: SyntaxNode, code: string, bindings: () => JsBindings): TaintSanitizer[] {
  if (!/\.\s*(?:has|includes|indexOf)\s*\(/.test(code)) return [];
  const rows = new Set<number>();
  const names = bindings();
  const tests = names.nodes().filter(({ type, node }) => type === 'if_statement' && MEMBERSHIP_NAME.test(node.childForFieldName('condition')?.text ?? ''));
  for (const { node } of tests.sort((a, b) => a.node.startIndex - b.node.startIndex)) new Guard(node, names, root).creditInto(rows);
  return [...rows].map(row => ({ type: 'js_ssrf_allowlist_guard', method: 'if', line: row + 1, sanitizes: ['ssrf', 'external_taint_escape'] }));
}

class Guard {
  constructor(private readonly node: SyntaxNode, private readonly names: JsBindings, private readonly root: SyntaxNode) {}

  creditInto(rows: Set<number>): void {
    if (!leaves(this.node.childForFieldName('consequence'))) return;
    const checked = disjuncts(unwrapJs(this.node.childForFieldName('condition'))).map(part => this.checkedName(part)).filter(b => b !== undefined);
    if (checked.length === 0) return;
    const below = this.below();
    if (!below) return;
    for (const binding of checked) {
      for (const one of [binding, ...this.sameHost(binding)]) this.creditUses(one, below, rows);
    }
  }

  /** The value that `part` finds missing in a fixed list. */
  private checkedName(part: SyntaxNode | null): JsBinding | undefined {
    const call = missing(unwrapJs(part));
    if (!call) return undefined;
    const callee = unwrapJs(call.childForFieldName('function'));
    const list = unwrapJs(callee?.childForFieldName('object'));
    const args = callArguments(call);
    if (list?.type !== 'identifier' || args.length !== 1 || !this.isFixedList(list)) return undefined;
    let value = unwrapJs(args[0]);
    if (value?.type === 'call_expression' && calledName(value) === 'toLowerCase') value = unwrapJs(unwrapJs(value.childForFieldName('function'))?.childForFieldName('object'));
    if (value?.type === 'member_expression') {
      if (!/^host(?:name)?$/.test(value.childForFieldName('property')?.text ?? '')) return undefined;
      value = unwrapJs(value.childForFieldName('object'));
      const url = value?.type === 'identifier' ? this.names.of(value) : undefined;
      return url && this.isUrl(url) ? url : undefined;
    }
    return value?.type === 'identifier' ? this.names.of(value) : undefined;
  }

  /** A URL object that only this name holds: `const u = new URL(…)`. The `host` of a request body says nothing about its `url`. */
  private isUrl(binding: JsBinding): boolean {
    if (binding.kind !== 'value' || binding.part) return false;
    const given = binding.init ? [binding.init] : [];
    for (const use of binding.uses) {
      const up = this.names.parent(use);
      if (up?.type === 'assignment_expression' && up.childForFieldName('left')?.id === use.id) {
        const right = up.childForFieldName('right');
        if (right) given.push(right);
      } else if (this.isWritten(use) || !this.isPlainUse(use, up)) return false;
    }
    return given.length > 0 && given.every(value => {
      const made = unwrapJs(value);
      return (made?.type === 'new_expression' && calledName(made) === 'URL')
        || (made?.type === 'call_expression' && /^(?:url|URL)\.parse$/.test(made.childForFieldName('function')?.text ?? ''));
    });
  }

  /** Is the object only read here, and not handed on to where it can be changed? */
  private isPlainUse(use: SyntaxNode, up: SyntaxNode | undefined): boolean {
    if (!up) return false;
    if (/^(?:template_substitution|binary_expression|unary_expression)$/.test(up.type)) return true;
    if (up.type === 'member_expression') return up.childForFieldName('object')?.id === use.id;
    if (/^(?:parenthesized|non_null|as)_expression$/.test(up.type)) return this.isPlainUse(up, this.names.parent(up));
    const call = up.type === 'arguments' ? this.names.parent(up) : undefined;
    return !!call && (REQUEST.has(calledName(call)) || /^(?:String|URL|console\.\w+)$/.test((call.childForFieldName('function') ?? call.childForFieldName('constructor'))?.text ?? ''));
  }

  private isFixedList(name: SyntaxNode): boolean {
    const binding = this.names.of(name);
    if (!binding || binding.changes) return false;
    if (binding.uses.some(use => this.mayChangeList(use))) return false;
    if (binding.kind === 'import') return NAMED_ALLOWLIST.test(name.text) && !NAMED_PART.test(name.text);
    return binding.kind === 'value' && !binding.part && this.isList(unwrapJs(binding.init), 0);
  }

  /** Another name for the list, or a function that gets it, can add to it. */
  private mayChangeList(use: SyntaxNode): boolean {
    const up = this.names.parent(use);
    if (!up || /^(?:spread_element|export_specifier|template_substitution|for_in_statement)$/.test(up.type)) return false;
    if (up.type === 'member_expression' && up.childForFieldName('object')?.id === use.id) {
      return CHANGES_LIST.has(up.childForFieldName('property')?.text ?? '') || this.isWritten(up);
    }
    if (up.type === 'subscript_expression') return this.isWritten(up);
    const call = up.type === 'arguments' ? this.names.parent(up) : undefined;
    if (call) return !/^(?:Set|Object\.freeze|Array\.from)$/.test((call.childForFieldName('function') ?? call.childForFieldName('constructor'))?.text ?? '');
    for (let at: SyntaxNode | undefined = up; at; at = this.names.parent(at)) {
      if (at.type === 'assignment_expression') return !/^(?:module\.)?exports\b/.test(at.childForFieldName('left')?.text ?? '');
      if (at.type !== 'object') break;
    }
    return true;
  }

  /** A list written out in the program, or read from its configuration. */
  private isList(node: SyntaxNode | null, depth: number): boolean {
    if (!node || depth > 8) return false;
    if (node.type === 'array') return node.namedChildren.every(c => c?.type === 'comment' || this.isFixed(unwrapJs(c), depth + 1));
    if (node.type === 'new_expression') return calledName(node) === 'Set' && callArguments(node).length === 1 && this.isList(unwrapJs(callArguments(node)[0]), depth + 1);
    if (node.type === 'identifier') {
      const binding = this.names.of(node);
      return binding?.kind === 'value' && !binding.changes && !binding.part && !binding.uses.some(use => this.mayChangeList(use))
        && this.isList(unwrapJs(binding.init), depth + 1);
    }
    if (node.type !== 'call_expression') return false;
    const callee = unwrapJs(node.childForFieldName('function'));
    const of = unwrapJs(callee?.childForFieldName('object'));
    if (callee?.text === 'Object.freeze') return this.isList(unwrapJs(callArguments(node)[0]), depth + 1);
    const name = calledName(node);
    if (name === 'split') return this.isFixed(of, depth + 1);
    return (name === 'map' || name === 'filter') && this.isOwnWork(unwrapJs(callArguments(node)[0])) && this.isList(of, depth + 1);
  }

  /** `s => s.trim()`: the function reads nothing but what it is given. */
  private isOwnWork(callback: SyntaxNode | null): boolean {
    if (callback?.type === 'identifier') return /^(?:String|Boolean)$/.test(callback.text);
    return callback?.type === 'arrow_function' && callback.descendantsOfType('identifier')
      .every(name => !name || /^(?:String|Boolean)$/.test(name.text) || this.names.of(name)?.owner?.id === callback.id || !this.names.of(name));
  }

  /** A text of the program or of its environment. */
  private isFixed(node: SyntaxNode | null, depth: number): boolean {
    if (!node || depth > 8) return false;
    if (node.type === 'string' || node.type === 'number') return true;
    if (node.type === 'template_string') return node.namedChildren.every(c => c?.type !== 'template_substitution' || this.isFixed(unwrapJs(c.namedChild(0)), depth + 1));
    if (node.type === 'identifier') {
      const binding = this.names.of(node);
      return binding?.kind === 'value' && !binding.changes && !binding.part && this.isFixed(unwrapJs(binding.init), depth + 1);
    }
    if (node.type === 'binary_expression') {
      return this.isFixed(unwrapJs(node.childForFieldName('left')), depth + 1) && this.isFixed(unwrapJs(node.childForFieldName('right')), depth + 1);
    }
    return node.type === 'member_expression' && /^process\s*\.\s*env\s*\.\s*\w+$/.test(node.text);
  }

  /** What runs only when the check has passed: the `else`, and the statements below in the same block. */
  private below(): SyntaxNode[] | undefined {
    const out: SyntaxNode[] = [];
    let at = this.node;
    for (;;) {
      const other = at.childForFieldName('alternative');
      if (other && at.id === this.node.id) out.push(other);
      const parent = this.names.parent(at);
      if (!parent) return undefined;
      if (parent.type === 'else_clause') {
        const outer = this.names.parent(parent);
        if (outer?.type !== 'if_statement' || !leaves(outer.childForFieldName('consequence'))) return undefined;
        at = outer;
        continue;
      }
      if (!/^(?:statement_block|program|switch_case|switch_default)$/.test(parent.type)) return undefined;
      // A function is there before the check, and may be called there.
      out.push(...parent.namedChildren.filter((c): c is SyntaxNode => c !== null && c.startIndex >= at.endIndex && c.type !== 'function_declaration'));
      return out;
    }
  }

  /** `const h = u.hostname`: with one checked, the other leads to the same host. */
  private sameHost(binding: JsBinding): JsBinding[] {
    const urlOf = (b: JsBinding): JsBinding | undefined => {
      const init = unwrapJs(b.init);
      if (b.changes || b.part || init?.type !== 'member_expression' || !/^host(?:name)?$/.test(init.childForFieldName('property')?.text ?? '')) return undefined;
      const object = unwrapJs(init.childForFieldName('object'));
      return object?.type === 'identifier' ? this.names.of(object) : undefined;
    };
    const url = urlOf(binding);
    if (url) return url.changes || !this.isUrl(url) || url.uses.some(use => this.changesHost(use)) ? [] : [url];
    const out: JsBinding[] = [];
    if (!this.isUrl(binding) || binding.uses.some(use => this.changesHost(use))) return out;
    for (const use of binding.uses) {
      const declarator = this.names.parent(this.names.parent(use) ?? use);
      const name = declarator?.type === 'variable_declarator' ? declarator.childForFieldName('name') : null;
      const held = name?.type === 'identifier' ? this.names.declaredAt(name) : undefined;
      if (held && urlOf(held) === binding) out.push(held);
    }
    return out;
  }

  private creditUses(binding: JsBinding, below: readonly SyntaxNode[], rows: Set<number>): void {
    const here = this.functionOf(this.node);
    const writes = binding.uses.filter(use => this.changesHost(use));
    if (writes.some(use => this.functionOf(use)?.id !== here?.id)) return;
    // Declared a second time: that is a value of which nothing is known here.
    if (binding.changes && writes.length === 0) return;
    for (const part of below) {
      if (writes.some(use => inside(use, part))) break;
      for (const use of binding.uses) {
        if (!inside(use, part) || (writes.length > 0 && this.functionOf(use)?.id !== here?.id)) continue;
        const carrier = this.carrier(use, binding);
        if (!carrier) continue;
        for (const row of new Set([use.startPosition.row, carrier.startPosition.row])) if (this.isAlone(carrier, row)) rows.add(row);
      }
    }
  }

  private functionOf(node: SyntaxNode): SyntaxNode | undefined {
    for (let at = this.names.parent(node); at; at = this.names.parent(at)) if (FUNCTION.test(at.type)) return at;
    return undefined;
  }

  /** Does this use give the name, or the host of the URL it holds, another value? */
  private changesHost(use: SyntaxNode): boolean {
    if (this.isWritten(use)) return true;
    const member = this.names.parent(use);
    return member?.type === 'member_expression' && member.childForFieldName('object')?.id === use.id
      && !HARMLESS_PART.has(member.childForFieldName('property')?.text ?? '') && this.isWritten(member);
  }

  private isWritten(node: SyntaxNode): boolean {
    let at = node;
    for (let up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      if (/^(?:augmented_)?assignment_expression$|^for_in_statement$/.test(up.type)) return up.childForFieldName('left')?.id === at.id;
      if (up.type === 'update_expression') return true;
      if (up.type === 'assignment_pattern' || up.type === 'object_assignment_pattern') {
        if (up.childForFieldName('left')?.id !== at.id) return false;
      } else if (!/^(?:object_pattern|array_pattern|rest_pattern|pair_pattern|parenthesized_expression|non_null_expression)$/.test(up.type)) return false;
    }
    return false;
  }

  /** The request that goes to the checked host, or the local that holds an address of it. */
  private carrier(use: SyntaxNode, host: JsBinding): SyntaxNode | undefined {
    let at = use;
    for (let up = this.names.parent(at); up && !/_statement$|_block$|_declaration$/.test(up.type) && !FUNCTION.test(up.type); at = up, up = this.names.parent(at)) {
      const call = up.type === 'arguments' ? this.names.parent(up) : undefined;
      if (call?.type === 'call_expression' && REQUEST.has(calledName(call))) return this.isSentTo(call, host) ? call : undefined;
      const [name, value] = up.type === 'variable_declarator' ? ['name', 'value'] : up.type === 'assignment_expression' ? ['left', 'right'] : [];
      if (name && value) {
        const held = unwrapJs(up.childForFieldName(value));
        const good = held?.type === 'object' ? this.leadsTo(held, host) && this.isRestFixed(held) : this.isAddress(held, host);
        return good && up.childForFieldName(name)?.type === 'identifier' ? up : undefined;
      }
    }
    return undefined;
  }

  private isSentTo(call: SyntaxNode, host: JsBinding): boolean {
    const [first, ...others] = callArguments(call).map(unwrapJs);
    if (!first || !(first.type === 'object' ? this.leadsTo(first, host) : this.isAddress(first, host))) return false;
    // `https.request(url, { host: other })`
    return !others.some(o => o?.type === 'object' && o.namedChildren.some(c => !!c
      && (c.type === 'spread_element' ? calledName(call) !== 'fetch' : ADDRESS_KEY.test(keyOf(c)))));
  }

  /** `{ hostname: host, path: '/a' }`: each key that names an address names this host. */
  private leadsTo(options: SyntaxNode, host: JsBinding): boolean {
    const keys = options.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');
    if (keys.some(c => c.type === 'spread_element' || c.childForFieldName('key')?.type === 'computed_property_name')) return false;
    const address = keys.filter(c => ADDRESS_KEY.test(keyOf(c))).map(c => (c.type === 'pair' ? unwrapJs(c.childForFieldName('value')) : c));
    const own = address.filter(value => this.isAddress(value, host));
    return own.length > 0 && address.every(value => own.includes(value) || isLocalPath(value));
  }

  private isRestFixed(options: SyntaxNode): boolean {
    return options.namedChildren.every(c => !c || c.type === 'comment' || ADDRESS_KEY.test(keyOf(c)) || (c.type === 'pair' && this.isFixed(unwrapJs(c.childForFieldName('value')), 0)));
  }

  /** Is `host` the host of this address, whatever else is in it: `'https://' + host + '/data/' + id`? */
  private isAddress(given: SyntaxNode | null, host: JsBinding): boolean {
    const node = unwrapJs(given);
    if (!node) return false;
    if (node.type === 'identifier' || node.type === 'shorthand_property_identifier') return this.names.of(node) === host;
    if (node.type === 'member_expression') {
      const object = unwrapJs(node.childForFieldName('object'));
      return object?.type === 'identifier' && this.names.of(object) === host && HOST_PART.has(node.childForFieldName('property')?.text ?? '');
    }
    if (node.type === 'call_expression') {
      const callee = unwrapJs(node.childForFieldName('function'));
      if (callee?.text === 'String') return this.isAddress(callArguments(node)[0] ?? null, host);
      return SAME_TEXT.has(calledName(node)) && callee?.type === 'member_expression' && this.isAddress(callee.childForFieldName('object'), host);
    }
    if (node.type === 'new_expression') {
      if (calledName(node) !== 'URL') return false;
      const [path, base] = callArguments(node);
      return base ? isLocalPath(unwrapJs(path)) && this.isAddress(base, host) : this.isAddress(path ?? null, host);
    }
    if (node.type === 'template_string') {
      const first = node.namedChildren.find(c => c?.type === 'template_substitution');
      const [from, to] = first ? [first.startIndex - node.startIndex, first.endIndex - node.startIndex] : [];
      return !!first && isWholeHost(node.text.slice(1, from), node.text.slice(to, -1)) && this.isAddress(first.namedChild(0), host);
    }
    if (node.type !== 'binary_expression' || node.childForFieldName('operator')?.text !== '+') return false;
    const parts = operands(node);
    const index = parts.findIndex(p => p.type !== 'string');
    const text = (some: readonly SyntaxNode[]): string => some.map(p => (p.type === 'string' ? p.text.slice(1, -1) : '${}')).join('');
    return index >= 0 && isWholeHost(text(parts.slice(0, index)), text(parts.slice(index + 1))) && this.isAddress(parts[index]!, host);
  }

  /** Does nothing else on the row set a name, make a request or call a function of the program? */
  private isAlone(carrier: SyntaxNode, row: number): boolean {
    const others = this.root.descendantsOfType(
      ['variable_declarator', 'assignment_expression', 'augmented_assignment_expression', 'for_in_statement', 'call_expression'],
      { row, column: 0 }, { row: row + 1, column: 0 },
    );
    return others.every(other => {
      if (!other || other.id === carrier.id || other.startPosition.row > row || other.endPosition.row < row || inside(other, this.node)) return true;
      if (inside(carrier, other)) return this.comesOf(carrier, other, row);
      if (other.type !== 'call_expression') return inside(other, carrier) && this.functionOf(other)?.id !== this.functionOf(carrier)?.id;
      if (REQUEST.has(calledName(other)) && unwrapJs(callArguments(other)[0])?.type !== 'string') return callArguments(other).length === 0;
      const callee = unwrapJs(other.childForFieldName('function'));
      return callee?.type !== 'identifier' || HARMLESS_CALL.test(callee.text) || callArguments(other).length === 0;
    });
  }

  /** Is `outer` only the way in which the answer of the carrier is taken: `const r = await fetch(…).then(…)`? */
  private comesOf(carrier: SyntaxNode, outer: SyntaxNode, row: number): boolean {
    if (outer.type === 'for_in_statement') return outer.startPosition.row !== row;
    let at = carrier;
    for (let up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      if (FUNCTION.test(up.type)) return true;
      const called = up.type === 'call_expression' && up.childForFieldName('function')?.id === at.id;
      if (up.id === outer.id) return called || up.type !== 'call_expression' || !REQUEST.has(calledName(up));
      if (outer.type !== 'call_expression' && !called && !/^(?:await|parenthesized|as|non_null|member)_expression$/.test(up.type)) return false;
    }
    return false;
  }
}

/** Fixed text before a host up to the `//`, and after it the end of the host. */
function isWholeHost(before: string, after: string): boolean {
  return /^(?:(?:https?|wss?):)?(?:\/\/)?$/.test(before) && /^(?:$|[/?#]|:\d+(?:$|[/?#]))/.test(after);
}

function operands(node: SyntaxNode): SyntaxNode[] {
  const at = unwrapJs(node) ?? node;
  if (at.type !== 'binary_expression' || at.childForFieldName('operator')?.text !== '+') return [at];
  return [at.childForFieldName('left'), at.childForFieldName('right')].flatMap(side => (side ? operands(side) : []));
}

/** `'/data'`: a path on the host that it is resolved against. */
function isLocalPath(node: SyntaxNode | null): boolean {
  return node?.type === 'string' && /^\/?[\w.-]+(?:[/?#][^\\]*)?$/.test(node.text.slice(1, -1));
}

function keyOf(property: SyntaxNode): string {
  return (property.childForFieldName('key') ?? property.childForFieldName('name') ?? property).text;
}

function inside(node: SyntaxNode, outer: SyntaxNode): boolean {
  return node.startIndex >= outer.startIndex && node.endIndex <= outer.endIndex;
}

/** The parts of a condition of which each one alone makes it true. */
function disjuncts(node: SyntaxNode | null): SyntaxNode[] {
  if (!node) return [];
  if (node.type !== 'binary_expression' || node.childForFieldName('operator')?.text !== '||') return [node];
  return [...disjuncts(unwrapJs(node.childForFieldName('left'))), ...disjuncts(unwrapJs(node.childForFieldName('right')))];
}

/** The call in `!LIST.has(x)`, `LIST.has(x) === false`, `LIST.indexOf(x) < 0`, `LIST.indexOf(x) === -1`. */
function missing(node: SyntaxNode | null): SyntaxNode | undefined {
  let call: SyntaxNode | null = null;
  let position = false;
  if (node?.type === 'unary_expression' && node.childForFieldName('operator')?.text === '!') call = unwrapJs(node.childForFieldName('argument'));
  else if (node?.type === 'binary_expression') {
    const test = `${node.childForFieldName('operator')?.text} ${node.childForFieldName('right')?.text}`;
    position = /^(?:< 0|={2,3} -1)$/.test(test);
    if (position || /^={2,3} false$/.test(test)) call = unwrapJs(node.childForFieldName('left'));
  }
  if (call?.type !== 'call_expression') return undefined;
  const name = calledName(call);
  return MEMBERSHIP.has(name) && (name === 'indexOf') === position ? call : undefined;
}

/** Does the branch leave the block: `return …;` or a block that ends with it? */
function leaves(branch: SyntaxNode | null): boolean {
  if (!branch) return false;
  if (LEAVES.test(branch.type)) return true;
  if (branch.type !== 'statement_block') return false;
  const last = branch.namedChildren.filter(c => c !== null && c.type !== 'comment').pop();
  return !!last && LEAVES.test(last.type);
}
