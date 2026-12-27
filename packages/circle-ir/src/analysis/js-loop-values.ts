/**
 * #1955: the names a `for … of` / `for … in` header binds to values of the
 * request: `for (const id of req.query.ids)`, `for (const [k, v] of
 * Object.entries(req.body))`. The loop has no `=`, so the sources of
 * assignments do not see it.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { SourceType } from '../types/index.js';
import { callArguments, calledName, patternNames, unwrapJs } from './js-bindings.js';
import { jsValueIsConverted } from './js-operand-text.js';

/** A reading of the request, by the pattern that names it. */
export interface JsReadPattern {
  pattern: RegExp;
  type: SourceType;
}

export interface JsLoopValue {
  name: string;
  line: number;
  type: SourceType;
  /** The loop's right side. */
  text: string;
}

/** What a page or the environment holds is not what a client sends. */
const NOT_SENT = new Set<SourceType>(['dom_input', 'env_input']);
/** `x.split(',')`: gives back what `x` holds, whole or in parts. */
const KEEPS = /^(?:split|slice|trim|trimStart|trimEnd|toString|valueOf|toLowerCase|toUpperCase|substring|substr|concat|reverse|toReversed|sort|toSorted|flat|splice|values|keys|entries|matchAll|match|normalize)$/;
/** `Object.keys(x)`, `Array.from(x)`, `new Set(x)`: gives back what the argument holds. */
const HANDS_ON = /^(?:Object\.(?:keys|values|entries)|Array\.(?:from|of)|JSON\.parse|String|Array|Set|Map|URLSearchParams)$/;

/** The loop variables of `loops` (`for_in_statement` nodes) that hold a value of the request. */
export function jsLoopValues(loops: readonly SyntaxNode[], patterns: readonly JsReadPattern[]): JsLoopValue[] {
  const sent = patterns.filter(p => !NOT_SENT.has(p.type));
  return loops.flatMap(loop => {
    const right = loop.childForFieldName('right');
    const type = right ? readType(right, sent) : undefined;
    if (!right || !type) return [];
    return patternNames(loop.childForFieldName('left')).map(name => ({
      name: name.text, line: name.startPosition.row + 1, type, text: right.text.replace(/\s+/g, ' '),
    }));
  });
}

/** What the value of `node` reads of the request; not what is only handed to a function that makes it. */
function readType(given: SyntaxNode | null, patterns: readonly JsReadPattern[]): SourceType | undefined {
  const first = (nodes: readonly (SyntaxNode | null)[]): SourceType | undefined => {
    for (const n of nodes) {
      const type = n && readType(n, patterns);
      if (type) return type;
    }
    return undefined;
  };
  const node = unwrapJs(given);
  switch (node?.type) {
    case 'member_expression':
      return patterns.find(p => p.pattern.test(memberText(node)))?.type ?? readType(node.childForFieldName('object'), patterns);
    case 'subscript_expression':
      return readType(node.childForFieldName('object'), patterns);
    case 'binary_expression':
      return /^(?:\|\||\?\?|&&|\+)$/.test(node.childForFieldName('operator')?.text ?? '') ? first([node.childForFieldName('left'), node.childForFieldName('right')]) : undefined;
    case 'ternary_expression':
      return first([node.childForFieldName('consequence'), node.childForFieldName('alternative')]);
    case 'array':
    case 'spread_element':
      return first(node.namedChildren);
    case 'template_string':
      return first(node.namedChildren.filter(c => c?.type === 'template_substitution').map(c => c!.namedChild(0)));
    case 'call_expression':
    case 'new_expression': {
      const callee = unwrapJs(node.childForFieldName(node.type === 'new_expression' ? 'constructor' : 'function'));
      if (HANDS_ON.test(callee?.text ?? '')) return madeOf(node, 1) ? readType(callArguments(node)[0] ?? null, patterns) : undefined;
      if (callee?.type !== 'member_expression') return undefined;
      const name = calledName(node);
      if (!KEEPS.test(name) && !((name === 'map' || name === 'flatMap' || name === 'filter') && madeOf(node, 0))) return undefined;
      return readType(callee.childForFieldName('object'), patterns) ?? (name === 'concat' ? first(callArguments(node)) : undefined);
    }
  }
  return undefined;
}

/** `req.query.ids` without spaces, line breaks and `?`. */
function memberText(node: SyntaxNode): string {
  return /[([]/.test(node.text) ? '' : node.text.replace(/\s+/g, '').replaceAll('?.', '.');
}

/**
 * Does the function given as argument `at` of `list.map(…)` or `Array.from(list, …)`
 * hand its elements on (`x => x.trim()`, `x => x.name`)? One that calls something
 * else may convert, escape or check them. No function there changes nothing.
 */
function madeOf(call: SyntaxNode, at: number): boolean {
  const fn = callArguments(call)[at];
  if (!fn) return true;
  if (fn.type === 'identifier') return fn.text === 'String' || fn.text === 'Boolean' && calledName(call) === 'filter';
  if (fn.type !== 'arrow_function') return false;
  const body = fn.childForFieldName('body');
  if (!body || body.type === 'statement_block' || jsValueIsConverted(body.text)) return false;
  if (calledName(call) === 'filter') return body.type === 'identifier' || body.descendantsOfType(['call_expression', 'subscript_expression', 'binary_expression']).length === 0;
  const calls = body.descendantsOfType('call_expression').filter((c): c is SyntaxNode => c !== null);
  return calls.every(c => KEEPS.test(calledName(c))) && patternNames(fn.childForFieldName('parameter') ?? fn.childForFieldName('parameters'))
    .some(p => body.descendantsOfType('identifier').some(i => i?.text === p.text));
}
