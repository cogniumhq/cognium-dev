/**
 * cognium-dev#1768: JS/TS callbacks that an array method runs before it
 * returns (`items.forEach((v) => { … })`), and the names they share with the
 * functions around them. Used by the DFG builder and by constant propagation.
 */
import type { Node } from 'web-tree-sitter';
import { getNodeText } from '../parser.js';

/**
 * #1768: array methods that call a callback passed as their first argument
 * synchronously, before they return.
 */
export const JS_SYNC_CALLBACK_METHODS: ReadonlySet<string> = new Set([
  'forEach', 'map', 'filter', 'reduce', 'reduceRight', 'some', 'every', 'find', 'findIndex',
  'findLast', 'findLastIndex', 'flatMap', 'sort',
]);

export const JS_FUNCTION_NODES: ReadonlySet<string> = new Set([
  'arrow_function', 'function_expression', 'function', 'generator_function', 'function_declaration',
  'method_definition', 'generator_function_declaration',
]);

export function sameNode(a: Node | null | undefined, b: Node | null | undefined): boolean {
  return !!a && !!b && a.startIndex === b.startIndex && a.endIndex === b.endIndex && a.type === b.type;
}

/** The nearest function node that encloses `node` (not `node` itself), or null at the top level. */
export function jsEnclosingFunction(node: Node): Node | null {
  for (let p = node.parent; p; p = p.parent) if (JS_FUNCTION_NODES.has(p.type)) return p;
  return null;
}

/**
 * #1768: the call a JS/TS function is passed to inline, as the first argument
 * of a synchronous array method (`items.forEach((v) => { … })`), or null.
 */
export function jsSyncCallbackCall(fn: Node): Node | null {
  if (fn.type !== 'arrow_function' && fn.type !== 'function_expression' && fn.type !== 'function') return null;
  const args = fn.parent;
  if (args?.type !== 'arguments' || !sameNode(args.namedChild(0), fn)) return null;
  const call = args.parent;
  if (call?.type !== 'call_expression') return null;
  const callee = call.childForFieldName('function');
  if (callee?.type !== 'member_expression') return null;
  const prop = callee.childForFieldName('property');
  return prop && JS_SYNC_CALLBACK_METHODS.has(getNodeText(prop)) ? call : null;
}

/** Identifiers a binding pattern declares (`a`, `{ a, b: c }`, `[a, ...b]`), without default values. */
export function jsPatternNames(pattern: Node, out: Set<string>): void {
  switch (pattern.type) {
    case 'identifier':
    case 'shorthand_property_identifier_pattern':
      out.add(getNodeText(pattern));
      return;
    case 'assignment_pattern':
    case 'object_assignment_pattern': {
      const left = pattern.childForFieldName('left') ?? pattern.namedChild(0);
      if (left) jsPatternNames(left, out);
      return;
    }
    case 'pair_pattern': {
      const value = pattern.childForFieldName('value');
      if (value) jsPatternNames(value, out);
      return;
    }
    case 'required_parameter':
    case 'optional_parameter': {
      const inner = pattern.childForFieldName('pattern') ?? pattern.namedChild(0);
      if (inner) jsPatternNames(inner, out);
      return;
    }
    default:
      if (pattern.type.endsWith('pattern') || pattern.type === 'formal_parameters' || pattern.type === 'rest_pattern') {
        for (const child of pattern.namedChildren) if (child) jsPatternNames(child, out);
      }
  }
}

/** Names a JS/TS function declares itself: its parameters and the bindings in its body outside nested functions. */
function jsDeclaredNames(fn: Node): Set<string> {
  const names = new Set<string>();
  const params = fn.childForFieldName('parameters') ?? fn.childForFieldName('parameter');
  if (params) jsPatternNames(params, names);
  const visit = (node: Node): void => {
    for (const child of node.namedChildren) {
      if (!child) continue;
      if (child.type === 'variable_declarator') {
        const name = child.childForFieldName('name');
        if (name) jsPatternNames(name, names);
      } else if ((child.type === 'function_declaration' || child.type === 'class_declaration' ||
          child.type === 'generator_function_declaration')) {
        const name = child.childForFieldName('name');
        if (name) names.add(getNodeText(name));
        continue;
      } else if (child.type === 'catch_clause') {
        const param = child.childForFieldName('parameter');
        if (param) jsPatternNames(param, names);
      } else if ((child.type === 'for_in_statement' || child.type === 'for_of_statement')) {
        const left = child.childForFieldName('left');
        if (left && child.childForFieldName('kind')) jsPatternNames(left, names);
      }
      if (JS_FUNCTION_NODES.has(child.type) || child.type === 'class' || child.type === 'class_body') continue;
      visit(child);
    }
  };
  const body = fn.childForFieldName('body');
  if (body) {
    if (body.type === 'statement_block') visit(body);
  }
  return names;
}
/** Declared names per function, by tree: tree-sitter hands out a new `Node` object on each visit. */
const jsDeclaredNamesCache = new WeakMap<object, Map<number, Set<string>>>();
export function jsDeclares(fn: Node, name: string): boolean {
  let byFn = jsDeclaredNamesCache.get(fn.tree);
  if (!byFn) { byFn = new Map(); jsDeclaredNamesCache.set(fn.tree, byFn); }
  let names = byFn.get(fn.startIndex);
  if (!names) { names = jsDeclaredNames(fn); byFn.set(fn.startIndex, names); }
  return names.has(name);
}

/** True when an enclosing function of `fn` (or the program) declares `name`. */
export function jsCapturedName(fn: Node, name: string): boolean {
  for (let outer = jsEnclosingFunction(fn); outer; outer = jsEnclosingFunction(outer)) {
    if (jsDeclares(outer, name)) return true;
  }
  return false;
}

/**
 * #1768: `parts.push(p)` inside a synchronous callback, where `parts` is
 * declared by an enclosing function: an array write, not a call on some
 * global object such as `window.history`.
 */
export function jsCapturedInSyncCallback(expr: Node, name: string): boolean {
  const fn = jsEnclosingFunction(expr);
  return !!fn && jsSyncCallbackCall(fn) !== null && !jsDeclares(fn, name) && jsCapturedName(fn, name);
}
