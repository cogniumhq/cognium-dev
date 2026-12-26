/**
 * JS/TS: is a name harmless on the path that skips an assignment to it?
 *
 *   if (!ALLOWED.includes(v)) v = 'id';     // skipped only for a listed value
 *   if (/[<>&]/.test(v)) v = escapeHtml(v); // skipped only without those
 *   if (!v) v = 'id';                       // skipped for any value
 *
 * The data-flow graph keeps the value from above such an `if` beside the
 * assigned one (cognium-dev#1840), except where the condition vouches for it.
 */

import type { Node } from 'web-tree-sitter';
import { getNodeText } from '../parser.js';

/** Calls that tell what kind of value it is, not what is in it. */
const KIND_TEST = /^(?:isArray|isString|isObject|isPlainObject|isEmpty|isNil|isDefined|isUndefined|isNull|Boolean|String|log|next)$/;
/** String methods that look at the text. */
const TEXT_TEST = /^(?:includes|indexOf|lastIndexOf|match|search|startsWith|endsWith|test)$/;
const SAME = /^===?$/;
const DIFFERENT = /^!==?$/;

const named = (node: Node): Node[] => node.namedChildren.filter((c): c is Node => c !== null && c.type !== 'comment');

function unwrap(node: Node): Node {
  let n = node;
  while (n.type === 'parenthesized_expression' && named(n)[0]) n = named(n)[0];
  return n;
}

/** Is `name` harmless whenever `condition` comes out as `holds`? */
export function conditionVouchesFor(condition: Node, name: string, holds: boolean): boolean {
  const subjects = new Set([name, ...copiedFrom(condition, name)]);
  return vouches(condition, subjects, holds);
}

function vouches(node: Node, subjects: ReadonlySet<string>, holds: boolean): boolean {
  const cond = unwrap(node);
  const is = (n: Node | null): boolean => n !== null && subjects.has(getNodeText(unwrap(n)));
  // An empty value holds nothing.
  if (is(cond)) return !holds;
  if (cond.type === 'unary_expression') {
    const inner = cond.childForFieldName('argument');
    return inner !== null && cond.childForFieldName('operator')?.text === '!' && vouches(inner, subjects, !holds);
  }
  if (cond.type === 'member_expression' && cond.childForFieldName('property')?.text === 'length' && is(cond.childForFieldName('object'))) {
    return !holds;
  }
  const left = cond.childForFieldName('left');
  const right = cond.childForFieldName('right');
  const operator = cond.childForFieldName('operator')?.text ?? '';
  if (cond.type === 'binary_expression' && left && right) {
    if (operator === '&&' || operator === '||') {
      const l = vouches(left, subjects, holds);
      const r = vouches(right, subjects, holds);
      // `a && b` is true only when both are; it is false when one of them is.
      return (operator === '&&') === holds ? l || r : l && r;
    }
    if (SAME.test(operator) || DIFFERENT.test(operator)) {
      const [value, other] = is(right) || right.type === 'unary_expression' ? [right, left] : [left, right];
      if (is(value) && isFixed(other)) return SAME.test(operator) === holds;
      if (/^typeof\b/.test(value.text) && is(value.childForFieldName('argument'))) {
        return SAME.test(operator) === holds && /^["'`](?:number|boolean|undefined|bigint)["'`]$/.test(other.text);
      }
    }
  }
  return looksInto(cond, is);
}

/** A literal, `null`, `undefined` or a constant (`DEFAULT`, `Sort.ASC`). */
function isFixed(node: Node): boolean {
  const n = unwrap(node);
  return /^(?:string|number|null|undefined|true|false)$/.test(n.type) || /^(?:\w+\.)*[A-Z][A-Z0-9_]*$/.test(n.text);
}

/** Does the expression look the value up, or test its text? */
function looksInto(node: Node, is: (n: Node | null) => boolean): boolean {
  const open = [node];
  for (let n = open.pop(); n; n = open.pop()) {
    if (n.type === 'call_expression') {
      const callee = n.childForFieldName('function');
      const method = (callee?.childForFieldName('property') ?? callee)?.text ?? '';
      const args = n.childForFieldName('arguments');
      if (!KIND_TEST.test(method) && args && named(args).some(is)) return true;
      if (TEXT_TEST.test(method) && is(callee?.childForFieldName('object') ?? null)) return true;
    }
    if (n.type === 'subscript_expression' && is(n.childForFieldName('index'))) return true;
    if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === 'in' && is(n.childForFieldName('left'))) return true;
    open.push(...named(n));
  }
  return false;
}

/** The expressions that `name` was copied from, as in `let v = req.query.sort;`. */
function copiedFrom(from: Node, name: string): string[] {
  const out: string[] = [];
  let budget = 200;
  for (let at: Node | null = from; at && !/function|method_definition|^program$/.test(at.type); at = at.parent) {
    for (let s = at.previousNamedSibling; s && budget-- > 0; s = s.previousNamedSibling) {
      const holders = /_declaration$/.test(s.type) ? named(s) : s.type === 'expression_statement' ? named(s).slice(0, 1) : [];
      for (const h of holders) {
        const target = h.childForFieldName('name') ?? h.childForFieldName('left');
        let value = h.childForFieldName('value') ?? h.childForFieldName('right');
        if (target?.text !== name || !value) continue;
        // `x || 'id'`, `x ?? 'id'`
        const fallback = unwrap(value);
        if (fallback.type === 'binary_expression' && /^(?:\|\||\?\?)$/.test(fallback.childForFieldName('operator')?.text ?? '')
          && isFixed(fallback.childForFieldName('right')!)) value = fallback.childForFieldName('left');
        if (value && /^(?:identifier|member_expression|subscript_expression)$/.test(value.type)) out.push(value.text);
        return out;
      }
    }
  }
  return out;
}

/** Does the statement never go on to the one after it: `return`, `throw`, `continue`? */
export function alwaysLeaves(node: Node | null): boolean {
  if (!node) return false;
  if (/^(?:return|throw|continue)_statement$/.test(node.type)) return true;
  if (node.type === 'statement_block' || node.type === 'else_clause') return alwaysLeaves(named(node).pop() ?? null);
  return node.type === 'if_statement' && alwaysLeaves(node.childForFieldName('consequence'))
    && alwaysLeaves(node.childForFieldName('alternative'));
}

/** `x = v` in an arm whose condition vouches for `v`: the arm assigns a harmless value. */
export function assignsVouchedValue(arm: Node, condition: Node, holds: boolean): boolean {
  const statement = arm.type === 'statement_block' && named(arm).length === 1 ? named(arm)[0] : arm;
  const expr = statement.type === 'expression_statement' ? named(statement)[0] : null;
  const value = expr?.type === 'assignment_expression' ? expr.childForFieldName('right') : null;
  return value !== null && /^(?:identifier|member_expression)$/.test(value.type)
    && vouches(condition, new Set([value.text]), holds);
}
