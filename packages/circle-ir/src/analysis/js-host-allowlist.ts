/**
 * JS/TS: a host that was looked up in a fixed list before a request (#1931, #1956).
 *
 * `if (!host || !ALLOWED.has(host)) return res.status(403).end();`: below it, in
 * the same block, `host` is one of the listed names, so a request to
 * `'https://' + host + '/data'` goes where the program wants it. The list has to
 * be fixed in the file, the branch has to leave, and the name must not get
 * another value on the way.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { TaintSanitizer } from '../types/index.js';
import { callArguments, calledName, unwrapJs, type JsBinding, type JsBindings } from './js-bindings.js';

const MEMBERSHIP: ReadonlySet<string> = new Set(['has', 'includes', 'indexOf']);
const CHANGES_LIST: ReadonlySet<string> = new Set(['add', 'push', 'unshift', 'splice', 'fill', 'copyWithin']);
/** An imported name is taken for a list when it says so. */
const NAMED_ALLOWLIST = /allow|white_?list|permitted|approved|accepted|trusted/i;
const NAMED_PART = /suffix|prefix|pattern|regex/i;
/** Calls that send a request to what their first argument names. */
const REQUEST: ReadonlySet<string> = new Set([
  'fetch', 'get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'axios', 'got', 'ky', 'needle', 'superagent', 'open', 'stream', 'connect',
]);
const ADDRESS_KEY = /^['"]?(?:url|uri|href|host|hostname|baseURL)['"]?$/;
/** The parts of a URL object that do not say where it leads. */
const HARMLESS_PART: ReadonlySet<string> = new Set(['pathname', 'search', 'hash']);
const FUNCTION = /function|^arrow|^method_definition$/;
const LEAVES = /^(?:return|throw|continue|break)_statement$/;

/** One sanitizer for each row on which a checked host is used for the address of a request. */
export function jsHostAllowlistSanitizers(root: SyntaxNode, code: string, bindings: () => JsBindings): TaintSanitizer[] {
  if (!/\.\s*(?:has|includes|indexOf)\s*\(/.test(code)) return [];
  const rows = new Set<number>();
  for (const node of root.descendantsOfType('if_statement')) {
    if (node) new Guard(node, bindings()).creditInto(rows);
  }
  return [...rows].map(row => ({ type: 'js_ssrf_allowlist_guard', method: 'if', line: row + 1, sanitizes: ['ssrf', 'external_taint_escape'] }));
}

class Guard {
  constructor(private readonly node: SyntaxNode, private readonly names: JsBindings) {}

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
    }
    return value?.type === 'identifier' ? this.names.of(value) : undefined;
  }

  private isFixedList(name: SyntaxNode): boolean {
    const binding = this.names.of(name);
    if (!binding || binding.changes) return false;
    if (binding.uses.some(use => this.changesList(use))) return false;
    if (binding.kind === 'import') return NAMED_ALLOWLIST.test(name.text) && !NAMED_PART.test(name.text);
    return binding.kind === 'value' && !binding.part && this.isList(unwrapJs(binding.init), 0);
  }

  private changesList(use: SyntaxNode): boolean {
    const member = this.names.parent(use);
    if (!member || member.childForFieldName('object')?.id !== use.id) return false;
    if (CHANGES_LIST.has(member.childForFieldName('property')?.text ?? '')) return true;
    return this.isWritten(member);
  }

  /** A list written out in the program, or read from its configuration. */
  private isList(node: SyntaxNode | null, depth: number): boolean {
    if (!node || depth > 8) return false;
    if (node.type === 'array') return node.namedChildren.every(c => c?.type === 'comment' || this.isFixed(unwrapJs(c), depth + 1));
    if (node.type === 'new_expression') return calledName(node) === 'Set' && callArguments(node).length === 1 && this.isList(unwrapJs(callArguments(node)[0]), depth + 1);
    if (node.type === 'identifier') {
      const binding = this.names.of(node);
      return binding?.kind === 'value' && !binding.changes && !binding.part && !binding.uses.some(use => this.changesList(use))
        && this.isList(unwrapJs(binding.init), depth + 1);
    }
    if (node.type !== 'call_expression') return false;
    const callee = unwrapJs(node.childForFieldName('function'));
    const of = unwrapJs(callee?.childForFieldName('object'));
    if (callee?.text === 'Object.freeze') return this.isList(unwrapJs(callArguments(node)[0]), depth + 1);
    const name = calledName(node);
    if (name === 'split') return this.isFixed(of, depth + 1);
    return (name === 'map' || name === 'filter') && this.isList(of, depth + 1);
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
    if (url) return url.changes ? [] : [url];
    const out: JsBinding[] = [];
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
    const refused = new Set<number>();
    const good = new Set<number>();
    for (const part of below) {
      if (writes.some(use => inside(use, part))) break;
      for (const use of binding.uses) {
        if (!inside(use, part) || (writes.length > 0 && this.functionOf(use)?.id !== here?.id)) continue;
        const request = this.requestAround(use);
        const ok = this.isWholeHost(use) && !this.otherRequest(use, request);
        for (const row of [use.startPosition.row, ...(request ? [request.startPosition.row] : [])]) (ok ? good : refused).add(row);
      }
    }
    for (const row of good) if (!refused.has(row)) rows.add(row);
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

  /** The request whose address the use is written in. */
  private requestAround(use: SyntaxNode): SyntaxNode | undefined {
    let at = use;
    for (let up = this.names.parent(at); up && !/_statement$|_block$|_declaration$/.test(up.type) && !FUNCTION.test(up.type); at = up, up = this.names.parent(at)) {
      const call = up.type === 'arguments' ? this.names.parent(up) : undefined;
      if (call?.type === 'call_expression' && REQUEST.has(calledName(call))) return addressHolds(call, use) ? call : undefined;
    }
    return undefined;
  }

  /** On the rows of this use, does a request go to an address that the use is not in? */
  private otherRequest(use: SyntaxNode, request: SyntaxNode | undefined): boolean {
    const rows = new Set([use.startPosition.row, request?.startPosition.row ?? use.startPosition.row]);
    return [...rows].some(row => this.names.callsOnRow(row).some(call => call.type === 'call_expression' && call.id !== request?.id
      && REQUEST.has(calledName(call)) && callArguments(call).length > 0 && !addressHolds(call, use)));
  }

  /** Is the value the whole host of the text it is put into: `'https://' + host + '/data'`? */
  private isWholeHost(use: SyntaxNode): boolean {
    let at = use;
    for (let up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      if (up.type === 'member_expression' || up.type === 'parenthesized_expression' || up.type === 'non_null_expression' || up.type === 'as_expression') continue;
      if (up.type === 'template_substitution') {
        const template = this.names.parent(up);
        if (!template) return false;
        const text = template.text;
        return isAddress(text.slice(1, up.startIndex - template.startIndex), text.slice(up.endIndex - template.startIndex, -1));
      }
      if (up.type !== 'binary_expression' || up.childForFieldName('operator')?.text !== '+') return true;
      let top = up;
      for (let next = this.names.parent(top); next?.type === 'binary_expression' && next.childForFieldName('operator')?.text === '+'; next = this.names.parent(top)) top = next;
      const parts = operands(top);
      const index = parts.findIndex(p => inside(use, p));
      const text = (from: number, to: number): string => parts.slice(from, to).map(p => (p.type === 'string' ? p.text.slice(1, -1) : '${}')).join('');
      return isAddress(text(0, index), text(index + 1, parts.length));
    }
    return true;
  }
}

/** Fixed text before a host up to the `//`, and after it the end of the host. */
function isAddress(before: string, after: string): boolean {
  return /^(?:(?:https?|wss?):)?(?:\/\/)?$/.test(before) && /^(?:$|[/?#]|:\d+(?:$|[/?#]))/.test(after);
}

function operands(node: SyntaxNode): SyntaxNode[] {
  const at = unwrapJs(node) ?? node;
  if (at.type !== 'binary_expression' || at.childForFieldName('operator')?.text !== '+') return [at];
  return [at.childForFieldName('left'), at.childForFieldName('right')].flatMap(side => (side ? operands(side) : []));
}

/** Does the address the call sends its request to contain `use`? */
function addressHolds(call: SyntaxNode, use: SyntaxNode): boolean {
  const first = unwrapJs(callArguments(call)[0]);
  if (!first) return false;
  if (first.type !== 'object') return inside(use, first);
  const keys = first.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');
  const address = keys.filter(c => c.type === 'spread_element' || ADDRESS_KEY.test((c.childForFieldName('key') ?? c).text));
  return address.length > 0 && address.every(c => inside(use, c));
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
