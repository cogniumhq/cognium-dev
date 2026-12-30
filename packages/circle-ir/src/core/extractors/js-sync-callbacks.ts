/**
 * cognium-dev#1768: JS/TS callbacks that an array method runs before it
 * returns (`items.forEach((v) => { … })`), and the names they share with the
 * functions around them. Used by the DFG builder and by constant propagation.
 */
import type { Node, Tree } from 'web-tree-sitter';
import { getNodeText, parentOf } from '../parser.js';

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

interface FunctionRange { start: number; end: number; node: Node; outer: number }

/** Per tree: its functions in the order they start, each with the index of the one around it (`jsEnclosingFunction`). */
const functionsByTree = new WeakMap<Tree, FunctionRange[]>();

function functionsOf(tree: Tree): FunctionRange[] {
  let found = functionsByTree.get(tree);
  if (found) return found;
  found = [];
  // One walk with a cursor, which makes a `Node` for the functions only: a
  // `Node` for each part of the file keeps the whole tree in memory (#1921).
  const isFunction = new Map<number, boolean>();
  const open: number[] = [];
  const cursor = tree.walk();
  for (let down = true; ;) {
    if (down) {
      const id = cursor.nodeTypeId;
      let is = isFunction.get(id);
      if (is === undefined) isFunction.set(id, is = JS_FUNCTION_NODES.has(cursor.nodeType));
      if (is) {
        const node = cursor.currentNode;
        while (open.length > 0 && found[open[open.length - 1]!]!.end <= node.startIndex) open.pop();
        found.push({ start: node.startIndex, end: node.endIndex, node, outer: open[open.length - 1] ?? -1 });
        open.push(found.length - 1);
      }
      if (cursor.gotoFirstChild()) continue;
    }
    if (cursor.gotoNextSibling()) { down = true; continue; }
    if (!cursor.gotoParent()) break;
    down = false;
  }
  cursor.delete();
  functionsByTree.set(tree, found);
  return found;
}

/**
 * The nearest function node that encloses `node` (not `node` itself), or null
 * at the top level. Found by position among the functions of the tree: going
 * up through `parent` costs a walk down from the root for each step, which
 * made a long `else if` chain cubic (cognium-dev#1888).
 */
export function jsEnclosingFunction(node: Node): Node | null {
  const start = node.startIndex;
  const end = node.endIndex;
  if (start === end) {
    // A token the parser put in: at the edge of a function, its position does not say on which side.
    for (let p = parentOf(node); p; p = parentOf(p)) if (JS_FUNCTION_NODES.has(p.type)) return p;
    return null;
  }
  const functions = functionsOf(node.tree);
  let low = -1;
  let high = functions.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (functions[mid]!.start <= start) low = mid; else high = mid - 1;
  }
  while (low >= 0) {
    const f = functions[low]!;
    // A function of the same extent is `node` itself or stands inside it.
    if (f.end >= end && (f.start < start || f.end > end)) return f.node;
    low = f.outer;
  }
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

/**
 * #1768: array methods whose result holds entries of their receiver and
 * nothing else; what their callback reads does not become an entry.
 */
export const JS_PASS_THROUGH_STEPS: ReadonlySet<string> = new Set([
  'filter', 'sort', 'find', 'findLast', 'slice', 'reverse', 'toSorted', 'toReversed',
]);

/** #1768: array methods whose result holds what their callback returns. */
export const JS_RETURNING_STEPS: ReadonlySet<string> = new Set(['map', 'flatMap', 'reduce', 'reduceRight']);

/**
 * #1768: the positions of the parameters that receive the entries of the
 * array, for a callback passed to `method`: the second for `reduce` (the
 * first is the accumulator), both for `sort`, the first otherwise. The index
 * and the array itself are never among them.
 */
export function jsElementParamPositions(method: string): readonly number[] {
  if (method === 'reduce' || method === 'reduceRight') return [1];
  if (method === 'sort') return [0, 1];
  return [0];
}

function unwrapExpression(node: Node | null): Node | null {
  let at = node;
  while (at && (at.type === 'parenthesized_expression' || at.type === 'non_null_expression' ||
      at.type === 'as_expression' || at.type === 'satisfies_expression' || at.type === 'await_expression')) {
    at = at.namedChild(0);
  }
  return at;
}

/** The values a function returns: its expression body, or the arguments of its own `return`s. */
function returnedValues(fn: Node): Node[] {
  const body = fn.childForFieldName('body');
  if (!body) return [];
  if (body.type !== 'statement_block') return [body];
  const out: Node[] = [];
  const visit = (node: Node): void => {
    for (const child of node.namedChildren) {
      if (!child || JS_FUNCTION_NODES.has(child.type) || child.type === 'class' || child.type === 'class_body') continue;
      if (child.type === 'return_statement') {
        const value = child.namedChild(0);
        if (value) out.push(value);
      } else visit(child);
    }
  };
  visit(body);
  return out;
}

/**
 * #1768: where the entries a synchronous callback receives come from. Past
 * steps that pass entries through (`FIELDS.filter((f) => f in req.body)`)
 * this is the root of the receiver chain, `FIELDS`; after a `map` /
 * `flatMap` / `reduce` step it is what that step's callback returns
 * (`escapeHtml(v)` in `.map((v) => escapeHtml(v))`), or the whole step when
 * the callback is passed by name (`items.map(escapeHtml)`). `returns` is set
 * in the last two cases. Names read inside the callbacks of the steps that
 * were passed are not part of it.
 */
export function jsElementSource(call: Node): { nodes: Node[]; returns: boolean } | null {
  let at = unwrapExpression(call.childForFieldName('function')?.childForFieldName('object') ?? null);
  while (at && at.type === 'call_expression') {
    const callee = at.childForFieldName('function');
    if (callee?.type !== 'member_expression') break;
    const name = getNodeText(callee.childForFieldName('property') ?? callee);
    if (JS_PASS_THROUGH_STEPS.has(name)) {
      at = unwrapExpression(callee.childForFieldName('object'));
      continue;
    }
    if (!JS_RETURNING_STEPS.has(name)) break;
    const fn = at.childForFieldName('arguments')?.namedChild(0) ?? null;
    if (fn && (fn.type === 'arrow_function' || fn.type === 'function_expression' || fn.type === 'function')) {
      return { nodes: returnedValues(fn), returns: true };
    }
    return { nodes: [at], returns: true };
  }
  return at ? { nodes: [at], returns: false } : null;
}
