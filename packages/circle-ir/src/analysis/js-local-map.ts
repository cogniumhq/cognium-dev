/**
 * JS/TS `named.set(key, value)`: is `named`, where it is written, a `Map` that
 * is gone when its function returns (cognium-dev#1876)?
 *
 *   function a(req) { const named = new Map(); named.set('k', req.query.v); }
 *   function b(named) { return named; }     // another `named`
 *
 * The name is looked up in the scopes around the write. The answer is yes only
 * for a Map made in the function and not given to anything that can keep it;
 * a Map of the module, one from elsewhere, and one that is written by a function
 * that can run later stay a shared cache.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { JS_SYNC_CALLBACK_METHODS } from '../core/extractors/js-sync-callbacks.js';
import { callArguments, calledName, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';

const FUNCTIONS = /^(?:arrow_function|function_expression|function|function_declaration|method_definition|generator_function|generator_function_declaration)$/;
/** Containers that hold what is `set` in memory, in this object only. */
const CONTAINERS = /^(?:Map|WeakMap|Headers|URLSearchParams|FormData)$/;
/** Calls that read or copy a Map they are given. */
const READERS = /^(?:(?:globalThis\.)?(?:Array\.from|Object\.fromEntries|JSON\.stringify|structuredClone|String)|console\.\w+)$/;
const RUNS_CALLBACK_NOW = /^(?:then|catch|finally)$/;

/** The function around a node; undefined at the top of the module. */
function functionAround(names: JsBindings, node: SyntaxNode): SyntaxNode | undefined {
  let at = names.parent(node);
  while (at && !FUNCTIONS.test(at.type)) at = names.parent(at);
  return at;
}

export function isLocalMapWrite(names: JsBindings, call: SyntaxNode): boolean {
  const callee = unwrap(call.childForFieldName('function'));
  const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
  const binding = owner?.type === 'identifier' ? names.of(owner) : undefined;
  if (!binding) return false;
  if (binding.kind === 'param') return isGivenLocalMaps(names, binding, call);
  return isLocalContainer(names, binding, call);
}

/**
 * Declared in a function that `write` belongs to, set to new containers only,
 * and kept by nothing else. `write` is the `set` call, or the call that is
 * given the Map.
 */
function isLocalContainer(names: JsBindings, binding: JsBinding, write: SyntaxNode): boolean {
  if (binding.kind !== 'value' || binding.part || binding.owner) return false;
  const made = [binding.init, ...binding.uses.map((use) => assignedTo(names, use))].filter((n): n is SyntaxNode => !!n);
  // Set again in a way that is not read here, as in `[named] = list`.
  if (binding.changes && made.length < 2 && binding.init) return false;
  if (made.length === 0 || !made.every((node) => unwrap(node)?.type === 'new_expression' && CONTAINERS.test(calledName(unwrap(node)!)))) return false;
  const home = declaringFunction(names, binding);
  const ownArgument = (use: SyntaxNode): boolean => names.parent(use)?.type === 'arguments' && names.parent(names.parent(use)!)?.id === write.id;
  return home !== undefined && runsWithin(names, write, home) && binding.uses.every((use) => ownArgument(use) || !canBeKept(names, use));
}

/** `right` for the use of the name in `name = right`. */
function assignedTo(names: JsBindings, use: SyntaxNode): SyntaxNode | null {
  const around = names.parent(use);
  return around?.type === 'assignment_expression' && around.childForFieldName('left')?.id === use.id ? around.childForFieldName('right') : null;
}

/** The function that a name is declared in; undefined for the module. */
function declaringFunction(names: JsBindings, binding: JsBinding): SyntaxNode | undefined {
  return FUNCTIONS.test(binding.scope.type) ? binding.scope : functionAround(names, binding.scope);
}

/**
 * Does `node` run before `home` returns: in it, or in callbacks and helpers
 * that it runs itself? `helpers` holds the ones already looked at: true when
 * run at once, false while its calls are being followed, so a helper that
 * calls itself counts as run later. Each one is followed once.
 */
function runsWithin(names: JsBindings, node: SyntaxNode, home: SyntaxNode, helpers: Map<number, boolean> = new Map()): boolean {
  let at = functionAround(names, node);
  for (; at && at.id !== home.id; at = functionAround(names, at)) if (!isRunAtOnce(names, at, home, helpers)) return false;
  return at !== undefined;
}

/** Is `fn` run before `home` returns, wherever it is called? */
function isRunAtOnce(names: JsBindings, fn: SyntaxNode, home: SyntaxNode, helpers: Map<number, boolean>): boolean {
  let up = names.parent(fn);
  while (up?.type === 'parenthesized_expression') up = names.parent(up);
  if (up?.type === 'call_expression') return true; // `(() => { … })()`
  if (up?.type === 'arguments') {
    const call = names.parent(up)!;
    const name = calledName(call);
    if (call.type === 'new_expression') return name === 'Promise';
    return unwrap(call.childForFieldName('function'))?.type === 'member_expression'
      && (JS_SYNC_CALLBACK_METHODS.has(name) || RUNS_CALLBACK_NOW.test(name));
  }
  // `const add = (k, v) => named.set(k, v); add('a', x);`: a helper that is
  // only called, and only where `home` runs it itself (not from a request
  // handler that `home` registers).
  const known = helpers.get(fn.id);
  if (known !== undefined) return known;
  const name = up?.type === 'variable_declarator' ? up.childForFieldName('name') : fn.type.endsWith('_declaration') ? fn.childForFieldName('name') : null;
  const binding = name?.type === 'identifier' ? names.declaredAt(name) : undefined;
  const calls = binding && !binding.changes && !isExported(names, fn) ? directCalls(names, binding) : undefined;
  helpers.set(fn.id, false);
  const atOnce = !!calls && calls.every((call) => runsWithin(names, call, home, helpers));
  helpers.set(fn.id, atOnce);
  return atOnce;
}

/** `export function f() {}`, `export const f = () => {}`. */
function isExported(names: JsBindings, fn: SyntaxNode): boolean {
  const up = names.parent(fn);
  const statement = up?.type === 'variable_declarator' ? names.parent(names.parent(up)!) : up;
  return statement?.type === 'export_statement';
}

/**
 * The calls of a function's name, when every use of the name is a direct call;
 * undefined when it is also used another way (`track.bind(null, m)`,
 * `register(track)`, `module.exports = track`, `export { track }`, `.call` /
 * `.apply`), as then not every caller is seen.
 */
function directCalls(names: JsBindings, binding: JsBinding): SyntaxNode[] | undefined {
  const calls: SyntaxNode[] = [];
  for (const use of binding.uses) {
    const around = names.parent(use);
    if (around?.type !== 'call_expression' || around.childForFieldName('function')?.id !== use.id) return undefined;
    calls.push(around);
  }
  return calls;
}

/**
 * Can something that outlives the function get hold of the Map through this use
 * of its name, or through this call that returns it? `returning` holds the
 * functions whose results have been followed: one that keeps it ends the search.
 */
function canBeKept(names: JsBindings, use: SyntaxNode, returning: Set<number> = new Set()): boolean {
  let node = use;
  for (let around = names.parent(node); around; node = around, around = names.parent(node)) {
    if (/^(?:object|array|pair|parenthesized_expression|as_expression|satisfies_expression|non_null_expression|ternary_expression|binary_expression|await_expression)$/.test(around.type)) continue;
    if (around.type === 'member_expression') {
      const call = names.parent(around);
      const called = call?.type === 'call_expression' && call.childForFieldName('function')?.id === around.id;
      const member = around.childForFieldName('property')?.text ?? '';
      // `make(req).then((m) => { … })` gives it to the callback.
      if (use.type === 'call_expression' && RUNS_CALLBACK_NOW.test(member)) return true;
      // `last = named.set(k, v)`: `set` returns the Map.
      if (called && member === 'set') { around = call; continue; }
      return false;
    }
    // `[...named]` copies what is in it.
    if (around.type === 'spread_element' || around.type === 'subscript_expression') return false;
    if (around.type === 'return_statement' || (around.type === 'arrow_function' && around.childForFieldName('body')?.id === node.id)) {
      return resultCanBeKept(names, functionAround(names, node), returning);
    }
    if (use.type === 'call_expression' && around.type === 'variable_declarator') {
      const name = around.childForFieldName('name');
      const held = name?.type === 'identifier' ? names.declaredAt(name) : undefined;
      return !held || !!held.changes || !declaringFunction(names, held) || held.uses.some((other) => canBeKept(names, other, returning));
    }
    if (around.type === 'arguments') {
      const call = names.parent(around)!;
      const callee = call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function')?.text ?? '';
      return !(call.type === 'new_expression' ? /^(?:Map|Set|Headers|URLSearchParams)$/ : READERS).test(callee);
    }
    // `[named] = list`, `for (named of list)`: it holds something else from here on.
    if (around.type.endsWith('_pattern')) return true;
    if (/^(?:assignment_expression|for_in_statement)$/.test(around.type) && node.id === use.id && around.childForFieldName('left')?.id === use.id) return around.type === 'for_in_statement';
    if (around.type === 'assignment_expression') return true;
    return around.type === 'variable_declarator' || around.type === 'yield_expression' || around.type === 'augmented_assignment_expression';
  }
  return false;
}

/** Is a Map that `fn` returns kept by a caller? Yes, when not every caller is seen. */
function resultCanBeKept(names: JsBindings, fn: SyntaxNode | undefined, returning: Set<number>): boolean {
  if (!fn) return true;
  if (returning.has(fn.id)) return false;
  const up = names.parent(fn);
  const name = fn.type.endsWith('_declaration') ? fn.childForFieldName('name') : up?.type === 'variable_declarator' ? up.childForFieldName('name') : null;
  const binding = name?.type === 'identifier' ? names.declaredAt(name) : undefined;
  const statement = up?.type === 'variable_declarator' ? names.parent(names.parent(up)!) : up;
  if (!binding || binding.changes || binding.uses.length === 0 || statement?.type === 'export_statement') return true;
  returning.add(fn.id);
  return binding.uses.some((use) => {
    const call = names.parent(use);
    return call?.type !== 'call_expression' || call.childForFieldName('function')?.id !== use.id || canBeKept(names, call, returning);
  });
}

/**
 * A parameter is another name than a Map of the module it hides. It holds what
 * the calls in the file give it; without a call, its name or its type can still
 * say that it is a cache.
 */
function isGivenLocalMaps(names: JsBindings, binding: JsBinding, write: SyntaxNode): boolean {
  const fn = binding.owner;
  if (!fn || !FUNCTIONS.test(fn.type) || binding.changes) return false;
  const params = (fn.childForFieldName('parameters')?.namedChildren ?? []).filter((p): p is SyntaxNode => !!p && p.type !== 'comment');
  const nameOf = (p: SyntaxNode): SyntaxNode => p.childForFieldName('pattern') ?? p;
  const at = params.findIndex((p) => nameOf(p).type === 'identifier' && names.declaredAt(nameOf(p)) === binding);
  if (at < 0 || !runsWithin(names, write, fn) || binding.uses.some((use) => canBeKept(names, use))) return false;
  const up = names.parent(fn);
  if (up?.type === 'arguments') return false;
  const name = fn.childForFieldName('name') ?? (up?.type === 'variable_declarator' ? up.childForFieldName('name') : null);
  // Used other than by a direct call, or exported: not every caller is seen.
  const declared = name?.type === 'identifier' ? names.declaredAt(name) : undefined;
  if (isExported(names, fn) || (declared && (declared.changes || !directCalls(names, declared)))) return false;
  const calls = name ? names.callsNamed(name.text) : [];
  if (calls.length === 0) return !/cache/i.test(nameOf(params[at]!).text) && !/:\s*(?:Readonly)?(?:Weak)?Map\b/.test(params[at]!.text);
  return calls.every((call) => {
    const args = callArguments(call);
    const given = unwrap(args[at]);
    if (!given || args.slice(0, at).some((a) => a.type === 'spread_element')) return false;
    if (given.type === 'new_expression') return CONTAINERS.test(calledName(given));
    const passed = given.type === 'identifier' ? names.of(given) : undefined;
    return !!passed && isLocalContainer(names, passed, call);
  });
}
