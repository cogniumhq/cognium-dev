/**
 * cognium-dev#1793: a JS/TS flow is matched to its source variable by name, so
 * a block local or callback parameter that shadows a request value of the same
 * name was reported as the request value:
 *
 *   const name = req.query.name;
 *   ['a', 'b'].forEach((name) => { db.query('SELECT ' + name); });
 *   { const name = 'fixed'; db.query('SELECT ' + name); }
 *
 * The name match is also what joins a closure's parameter to its call
 * argument (`const run = (file) => exec('cat ' + file); run(file)`), so the
 * rule is narrow and positive. A flow is cleared only when every identifier the
 * sink call reads, over its whole span, is one of:
 *
 * - a binding proven to hold no request data, which is only
 *   (a) a `const` initialised with a primitive literal or a template without
 *       `${…}`, or
 *   (b) the only parameter, a plain identifier with no default and no rest, of
 *       an anonymous arrow or function passed inline to an element method
 *       (`forEach`, `map`, …) of an inline array of primitive literals, or the
 *       plain `const` / `let` variable of a `for…of` over such an array; in
 *       both cases with no other declaration of, or assignment to, that name
 *       anywhere in the function or loop body;
 * - the receiver of a method called in the span, when that receiver is a
 *   global, an import, a `require` or a parameter of the route handler
 *   (`db` in `db.query(…)`, `res` in `res.send(…)`);
 * - a sink call written as a bare global, imported or required function
 *   (`exec(…)` from `require('child_process')`).
 *
 * Anything else keeps the flow: any other binding kind (`let`, `catch`,
 * another parameter, a helper function's parameter), a local receiver, any
 * other function called in the span, `this`, `super`, `arguments`, an
 * enclosing function that reads `arguments`, a file with `eval` or `with`, and
 * a sink line with a sink of the flow's type that is not one of the examined
 * calls.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';

const FUNCTION_TYPES = new Set([
  'arrow_function', 'function_expression', 'function', 'function_declaration',
  'generator_function', 'generator_function_declaration', 'method_definition',
]);
const FUNCTION_DECLARATIONS = new Set(['function_declaration', 'generator_function_declaration']);
const ELEMENT_CALLBACK_METHODS = new Set([
  'forEach', 'map', 'flatMap', 'filter', 'find', 'findIndex', 'findLast', 'findLastIndex', 'some', 'every',
]);
/** Methods that register a route handler: `app.get('/x', (req, res) => …)`. */
const ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all', 'use', 'head', 'options']);
const PATTERN_TYPES = new Set(['object_pattern', 'array_pattern', 'pair_pattern', 'assignment_pattern', 'object_assignment_pattern', 'rest_pattern', 'required_parameter', 'optional_parameter']);
/** Nodes that read a value the proof cannot follow. */
const OPAQUE_TYPES = new Set(['this', 'super', 'meta_property', 'with_statement']);
const IDENT_RE = /^[A-Za-z_$][\w$]*$/;

type Binding =
  | { kind: 'lexical'; declarator: SyntaxNode; declaration: SyntaxNode }
  | { kind: 'param'; fn: SyntaxNode; index: number; param: SyntaxNode }
  | { kind: 'loop'; loop: SyntaxNode }
  | { kind: 'import' }
  | { kind: 'other' };

function named(n: SyntaxNode): SyntaxNode[] {
  return n.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');
}

/** A primitive literal, or a template with no `${…}`. Arrays and objects can be changed later. */
function isPrimitiveValue(n: SyntaxNode | null): boolean {
  if (!n) return false;
  switch (n.type) {
    case 'string': case 'number': case 'true': case 'false': case 'null': case 'undefined':
      return true;
    case 'template_string':
      return !named(n).some((c) => c.type === 'template_substitution');
    case 'parenthesized_expression':
      return isPrimitiveValue(named(n)[0] ?? null);
    case 'unary_expression':
      return n.childForFieldName('operator')?.type === '-' && n.childForFieldName('argument')?.type === 'number';
    default:
      return false;
  }
}

/** An array written in place whose elements are all primitive literals. */
function isInlinePrimitiveArray(n: SyntaxNode | null): boolean {
  return n?.type === 'array' && named(n).every((c) => isPrimitiveValue(c));
}

/** The names a parameter or declaration pattern binds. */
function patternNames(n: SyntaxNode | null, out: Set<string> = new Set()): Set<string> {
  if (!n) return out;
  switch (n.type) {
    case 'identifier': case 'shorthand_property_identifier_pattern':
      out.add(n.text);
      break;
    case 'pair_pattern':
      patternNames(n.childForFieldName('value'), out);
      break;
    case 'assignment_pattern': case 'object_assignment_pattern':
      patternNames(n.childForFieldName('left'), out);
      break;
    case 'required_parameter': case 'optional_parameter':
      patternNames(n.childForFieldName('pattern'), out);
      break;
    case 'object_pattern': case 'array_pattern': case 'rest_pattern':
      for (const c of named(n)) patternNames(c, out);
      break;
  }
  return out;
}

function params(fn: SyntaxNode): SyntaxNode[] {
  const single = fn.childForFieldName('parameter');
  if (single) return [single];
  const list = fn.childForFieldName('parameters');
  return list ? named(list) : [];
}

/** Does `n` (an identifier) stand where a name is bound, not read? */
function isBindingPosition(n: SyntaxNode): boolean {
  let child = n;
  for (let p = n.parent; p; child = p, p = p.parent) {
    if (p.type === 'pair_pattern' && p.childForFieldName('value')?.id !== child.id) return false;
    if ((p.type === 'assignment_pattern' || p.type === 'object_assignment_pattern') && p.childForFieldName('left')?.id !== child.id) return false;
    if ((p.type === 'required_parameter' || p.type === 'optional_parameter') && p.childForFieldName('pattern')?.id !== child.id) return false;
    if (PATTERN_TYPES.has(p.type)) continue;
    if (p.type === 'formal_parameters') return true;
    if (p.type === 'variable_declarator') return p.childForFieldName('name')?.id === child.id;
    if (p.type === 'arrow_function') return p.childForFieldName('parameter')?.id === child.id;
    if (p.type === 'catch_clause') return p.childForFieldName('parameter')?.id === child.id;
    if (p.type === 'for_in_statement') return p.childForFieldName('left')?.id === child.id && p.childForFieldName('kind') !== null;
    if (FUNCTION_TYPES.has(p.type) || p.type === 'class_declaration') return p.childForFieldName('name')?.id === child.id;
    return false;
  }
  return false;
}

/** Walk a subtree, not entering nested functions unless `deep`. */
function walk(n: SyntaxNode, visit: (n: SyntaxNode) => void, deep: boolean, root = n): void {
  visit(n);
  if (!deep && n.id !== root.id && FUNCTION_TYPES.has(n.type)) return;
  for (const c of n.namedChildren) if (c) walk(c, visit, deep, root);
}

/** Is `name` assigned (`=`, `+=`, `++`, a destructuring, `for (name of …)`) anywhere under `scope`? */
function assigns(scope: SyntaxNode, name: string): boolean {
  return cached(runCache?.assigned, scope, assignedNames).has(name);
}

function assignedNames(scope: SyntaxNode): Set<string> {
  const names = new Set<string>();
  walk(scope, (n) => {
    if (n.type === 'assignment_expression' || n.type === 'augmented_assignment_expression') {
      const left = n.childForFieldName('left');
      // `a.b = 1` assigns no name.
      if (left?.type === 'identifier') names.add(left.text);
      else patternNames(left, names);
    } else if (n.type === 'update_expression') {
      const argument = n.childForFieldName('argument');
      if (argument) names.add(argument.text);
    } else if (n.type === 'for_in_statement' && n.childForFieldName('kind') === null) {
      const left = n.childForFieldName('left');
      if (left) names.add(left.text);
      patternNames(left, names);
    }
  }, true);
  return names;
}

/** Is `name` declared anywhere under `scope` (a `var`, `let`, `const`, function, class, parameter or `catch` binding)? */
function declares(scope: SyntaxNode, name: string): boolean {
  let found = false;
  walk(scope, (n) => {
    if (found) return;
    if ((n.type === 'identifier' && n.text === name && isBindingPosition(n)) ||
      (n.type === 'shorthand_property_identifier_pattern' && n.text === name)) found = true;
  }, true);
  return found;
}

const HOISTED: Binding = { kind: 'other' };

/** Each `var`, and each function declared in a nested block, hoisted to the function or file `scope`. */
function hoistedNames(scope: SyntaxNode): Set<string> {
  const names = new Set<string>();
  walk(scope, (n) => {
    if (n.type === 'variable_declaration') {
      for (const d of named(n)) if (d.type === 'variable_declarator') patternNames(d.childForFieldName('name'), names);
    } else if (FUNCTION_DECLARATIONS.has(n.type) && n.id !== scope.id) {
      const name = n.childForFieldName('name')?.text;
      if (name) names.add(name);
    }
  }, false);
  return names;
}

function hoists(scope: SyntaxNode, name: string): boolean {
  return cached(runCache?.hoisted, scope, hoistedNames).has(name);
}

/**
 * What a run has read of the file, by node id: the names a scope hoists or
 * assigns, what a block declares, and the calls by line. Every flow and every
 * receiver resolves names up to the file's top level, which is otherwise walked
 * again for each lookup.
 */
interface RunCache {
  hoisted: Map<number, Set<string>>;
  assigned: Map<number, Set<string>>;
  blocks: Map<number, Map<string, Binding>>;
  calls?: Map<number, SyntaxNode[]>;
}
let runCache: RunCache | null = null;

function cached<T>(known: Map<number, T> | undefined, scope: SyntaxNode, compute: (scope: SyntaxNode) => T): T {
  if (!known) return compute(scope);
  let value = known.get(scope.id);
  if (value === undefined) known.set(scope.id, value = compute(scope));
  return value;
}

/** The bindings among the statements of block `p`, by name; the first statement to bind a name counts. */
function blockBindings(p: SyntaxNode): Map<string, Binding> {
  const bindings = new Map<string, Binding>();
  const add = (name: string, binding: Binding): void => {
    if (!bindings.has(name)) bindings.set(name, binding);
  };
  const stmts = p.type === 'switch_body' ? named(p).flatMap((c) => named(c)) : named(p);
  for (const s of stmts) {
    const decl = s.type === 'export_statement' ? s.childForFieldName('declaration') : s;
    if (!decl) continue;
    if (decl.type === 'lexical_declaration') {
      for (const d of named(decl)) {
        if (d.type !== 'variable_declarator') continue;
        for (const name of patternNames(d.childForFieldName('name'))) add(name, { kind: 'lexical', declarator: d, declaration: decl });
      }
    } else if (FUNCTION_DECLARATIONS.has(decl.type) || decl.type === 'class_declaration') {
      const name = decl.childForFieldName('name')?.text;
      if (name) add(name, HOISTED);
    } else if (decl.type === 'import_statement') {
      walk(decl, (n) => { if (n.type === 'identifier') add(n.text, { kind: 'import' }); }, true);
    }
  }
  return bindings;
}

/** The binding `name` has among the statements of block `p` (and, for the file, its hoisted names); null when none. */
function blockBinding(p: SyntaxNode, name: string): Binding | null {
  return cached(runCache?.blocks, p, blockBindings).get(name) ?? (p.type === 'program' && hoists(p, name) ? HOISTED : null);
}

/** The binding a read of `name` at `id` resolves to; null when the file does not declare it. */
function resolve(id: SyntaxNode, name: string): Binding | null {
  let child = id;
  for (let p = id.parent; p; child = p, p = p.parent) {
    if (FUNCTION_TYPES.has(p.type)) {
      const ps = params(p);
      for (let i = 0; i < ps.length; i++) {
        if (patternNames(ps[i]).has(name)) return { kind: 'param', fn: p, index: i, param: ps[i] };
      }
      if (p.type !== 'arrow_function' && !FUNCTION_DECLARATIONS.has(p.type) && p.childForFieldName('name')?.text === name) return { kind: 'other' };
      const body = p.childForFieldName('body');
      if (body && hoists(body, name)) return { kind: 'other' };
    } else if (p.type === 'statement_block' || p.type === 'program' || p.type === 'switch_body' || p.type === 'class_body') {
      const found = blockBinding(p, name);
      if (found) return found;
    } else if (p.type === 'for_in_statement') {
      const left = p.childForFieldName('left');
      if (p.childForFieldName('right')?.id !== child.id && p.childForFieldName('kind') !== null && left && patternNames(left).has(name)) {
        return { kind: 'loop', loop: p };
      }
    } else if (p.type === 'for_statement') {
      const init = p.childForFieldName('initializer');
      if (init && init.id !== child.id && init.type === 'lexical_declaration' &&
        named(init).some((d) => patternNames(d.childForFieldName('name')).has(name))) return { kind: 'other' };
    } else if (p.type === 'catch_clause') {
      if (patternNames(p.childForFieldName('parameter')).has(name)) return { kind: 'other' };
    }
  }
  return null;
}

/** Is `fn` the first argument of an element method call on an inline array of primitive literals? */
function overInlinePrimitiveArray(fn: SyntaxNode): boolean {
  const args = fn.parent;
  const call = args?.parent;
  if (args?.type !== 'arguments' || call?.type !== 'call_expression' || named(args)[0]?.id !== fn.id) return false;
  const callee = call.childForFieldName('function');
  if (callee?.type !== 'member_expression') return false;
  return ELEMENT_CALLBACK_METHODS.has(callee.childForFieldName('property')?.text ?? '') &&
    isInlinePrimitiveArray(callee.childForFieldName('object'));
}

/** A plain identifier parameter: no pattern, default or rest (a TypeScript type annotation is allowed). */
function isPlainParam(p: SyntaxNode): boolean {
  if (p.type === 'identifier') return true;
  return p.type === 'required_parameter' && p.childForFieldName('pattern')?.type === 'identifier' &&
    p.childForFieldName('value') === null;
}

/** Is the binding proven to hold no request data for `name`? */
function provenClean(b: Binding | null, name: string): boolean {
  if (!b) return false;
  switch (b.kind) {
    case 'lexical':
      // (a) a `const` with a primitive literal value.
      return b.declaration.text.startsWith('const') && b.declarator.childForFieldName('name')?.type === 'identifier' &&
        isPrimitiveValue(b.declarator.childForFieldName('value'));
    case 'param': {
      // (b) the only, plain parameter of an anonymous inline element callback over literals.
      if (b.fn.type !== 'arrow_function' && b.fn.type !== 'function_expression' && b.fn.type !== 'function') return false;
      if (b.fn.childForFieldName('name')) return false;
      const ps = params(b.fn);
      if (ps.length !== 1 || !isPlainParam(ps[0]!)) return false;
      if (!overInlinePrimitiveArray(b.fn)) return false;
      const body = b.fn.childForFieldName('body');
      return !!body && !assigns(body, name) && !declares(body, name);
    }
    case 'loop': {
      // (b) for `for…of`: a plain `const` / `let` variable over literals.
      const left = b.loop.childForFieldName('left');
      const kind = b.loop.childForFieldName('kind')?.text;
      if (left?.type !== 'identifier' || (kind !== 'const' && kind !== 'let')) return false;
      if (b.loop.childForFieldName('operator')?.text !== 'of') return false;
      if (!isInlinePrimitiveArray(b.loop.childForFieldName('right'))) return false;
      const body = b.loop.childForFieldName('body');
      return !!body && !assigns(body, name) && !declares(body, name);
    }
    default:
      return false;
  }
}

/** A name the file takes from elsewhere: a global, an import, or a `const` bound to a `require`. */
function fromElsewhere(id: SyntaxNode): boolean {
  const b = resolve(id, id.text);
  if (!b || b.kind === 'import') return true;
  if (b.kind !== 'lexical') return false;
  const value = b.declarator.childForFieldName('value');
  return b.declaration.text.startsWith('const') && value?.type === 'call_expression' &&
    value.childForFieldName('function')?.text === 'require' && isPrimitiveValue(named(value.childForFieldName('arguments') ?? value)[0] ?? null);
}

/** Is `fn` a route handler: a function passed to `app.get(…)`, `router.post(…)`, …? */
function isRouteHandler(fn: SyntaxNode): boolean {
  const args = fn.parent;
  const call = args?.parent;
  if (args?.type !== 'arguments' || call?.type !== 'call_expression') return false;
  const callee = call.childForFieldName('function');
  return callee?.type === 'member_expression' && ROUTE_METHODS.has(callee.childForFieldName('property')?.text ?? '');
}

/** A receiver that may be exempt: a global, an import, a `require`, or an unassigned parameter of the route handler. */
function isExemptReceiver(id: SyntaxNode): boolean {
  if (fromElsewhere(id)) return true;
  const b = resolve(id, id.text);
  if (b?.kind !== 'param' || !isRouteHandler(b.fn) || !isPlainParam(b.param)) return false;
  const body = b.fn.childForFieldName('body');
  return !!body && !assigns(body, id.text);
}

/** The leftmost identifier of a member callee chain: `res` in `res.status(200).send`; null for a bare callee. */
function receiverRoot(callee: SyntaxNode | null): SyntaxNode | null {
  let n = callee;
  while (n) {
    if (n.type === 'member_expression') n = n.childForFieldName('object');
    else if (n.type === 'call_expression') n = n.childForFieldName('function');
    else if (n.type === 'parenthesized_expression' || n.type === 'non_null_expression') n = named(n)[0] ?? null;
    else break;
  }
  return n?.type === 'identifier' && n.id !== callee?.id ? n : null;
}

/** The name a callee ends in: `query` in `db.query`, `exec` in `exec`. */
function calleeName(callee: SyntaxNode | null): string | undefined {
  if (!callee) return undefined;
  if (callee.type === 'identifier') return callee.text;
  if (callee.type === 'member_expression') return callee.childForFieldName('property')?.text;
  return undefined;
}

function calleeOf(call: SyntaxNode): SyntaxNode | null {
  return call.childForFieldName('function') ?? call.childForFieldName('constructor');
}

/** Calls and `new` expressions starting on `line` (1-based) whose callee ends in one of `methods`. */
function sinkCalls(root: SyntaxNode, line: number, methods: Set<string>): SyntaxNode[] {
  let byLine = runCache?.calls;
  if (!byLine) {
    byLine = new Map();
    if (runCache) runCache.calls = byLine;
    const calls = byLine;
    walk(root, (n) => {
      if (n.type !== 'call_expression' && n.type !== 'new_expression') return;
      const row = calls.get(n.startPosition.row + 1);
      if (row) row.push(n);
      else calls.set(n.startPosition.row + 1, [n]);
    }, true);
  }
  return (byLine.get(line) ?? []).filter((n) => {
    const m = calleeName(calleeOf(n));
    return !!m && methods.has(m);
  });
}

/** Is `sink` one of the examined `calls` (by method name, and by start column when the sink has one)? */
function sinkIsExamined(sink: TaintSink, calls: readonly SyntaxNode[]): boolean {
  const method = sink.method?.replace(/\(\)$/, '').split('.').pop();
  if (!method) return false;
  return calls.some((c) => {
    const callee = calleeOf(c);
    if (calleeName(callee) !== method) return false;
    if (sink.callColumn === undefined) return true;
    const property = callee?.type === 'member_expression' ? callee.childForFieldName('property') : callee;
    return sink.callColumn === c.startPosition.column || sink.callColumn === property?.startPosition.column;
  });
}

/** Does an enclosing function of `n` read `arguments`? */
function readsArguments(n: SyntaxNode, cache: Map<number, boolean>): boolean {
  for (let p = n.parent; p; p = p.parent) {
    if (!FUNCTION_TYPES.has(p.type) || p.type === 'arrow_function') continue;
    let hit = cache.get(p.id);
    if (hit === undefined) {
      hit = false;
      walk(p, (c) => { if (c.type === 'identifier' && c.text === 'arguments') hit = true; }, true);
      cache.set(p.id, hit);
    }
    if (hit) return true;
  }
  return false;
}

/**
 * Is every value the sink call reads proven to hold no request data, and every
 * function it calls a method of an exempt receiver (or, for the sink call
 * itself, a bare global, imported or required function)?
 */
function callReadsOnlyCleanValues(sinkCall: SyntaxNode): boolean {
  const allowed = new Set<number>(); // identifier ids exempt as a receiver or a bare sink callee
  let clean = true;
  walk(sinkCall, (n) => {
    if (!clean) return;
    if (n.type !== 'call_expression' && n.type !== 'new_expression') return;
    const callee = calleeOf(n);
    const root = receiverRoot(callee);
    if (root && isExemptReceiver(root)) { allowed.add(root.id); return; }
    if (n.id === sinkCall.id && callee?.type === 'identifier' && fromElsewhere(callee)) { allowed.add(callee.id); return; }
    clean = false;
  }, true);
  if (!clean) return false;
  walk(sinkCall, (n) => {
    if (!clean) return;
    if (OPAQUE_TYPES.has(n.type)) { clean = false; return; }
    if (n.type !== 'identifier' && n.type !== 'shorthand_property_identifier') return;
    if (n.text === 'arguments') { clean = false; return; }
    if (n.type === 'identifier' && isBindingPosition(n)) return;
    if (allowed.has(n.id)) return;
    if (!provenClean(resolve(n, n.text), n.text)) clean = false;
  }, true);
  return clean;
}

/**
 * Drop the JS/TS flows whose sink call reads nothing but values proven to
 * hold no request data, though it reads a same-named binding of the source's
 * variable.
 */
export function dropJsShadowedNameFlows(
  flows: TaintFlowInfo[],
  sources: readonly TaintSource[],
  sinks: readonly TaintSink[],
  root: SyntaxNode,
): TaintFlowInfo[] {
  const sourcesByLine = new Map<number, TaintSource[]>();
  for (const s of sources) {
    const list = sourcesByLine.get(s.line);
    if (list) list.push(s); else sourcesByLine.set(s.line, [s]);
  }
  const nameOf = (f: TaintFlowInfo): string | null => {
    const vars = new Set((sourcesByLine.get(f.source_line) ?? []).filter((s) => s.type === f.source_type && s.variable).map((s) => s.variable!));
    if (vars.size !== 1) return null;
    const [v] = vars;
    return IDENT_RE.test(v) ? v : null;
  };
  const candidates = flows.filter((f) => f.sink_line !== f.source_line && nameOf(f) !== null);
  if (candidates.length === 0) return flows;
  // `eval` and `with` can rebind any name.
  let opaqueFile = false;
  walk(root, (n) => { if (n.type === 'with_statement' || (n.type === 'identifier' && n.text === 'eval')) opaqueFile = true; }, true);
  if (opaqueFile) return flows;

  const argumentsCache = new Map<number, boolean>();
  runCache = { hoisted: new Map(), assigned: new Map(), blocks: new Map() };
  try {
    return filterCleared(flows, candidates, sinks, root, nameOf, argumentsCache);
  } finally {
    runCache = null;
  }
}

function filterCleared(
  flows: TaintFlowInfo[],
  candidates: readonly TaintFlowInfo[],
  sinks: readonly TaintSink[],
  root: SyntaxNode,
  nameOf: (f: TaintFlowInfo) => string | null,
  argumentsCache: Map<number, boolean>,
): TaintFlowInfo[] {
  const callsByLine = new Map<string, SyntaxNode[]>();
  const cleanCalls = new Map<number, boolean>();
  const sinksByLine = new Map<number, TaintSink[]>();
  for (const s of sinks) {
    const list = sinksByLine.get(s.line);
    if (list) list.push(s); else sinksByLine.set(s.line, [s]);
  }
  const cleared = (f: TaintFlowInfo): boolean => {
    const name = nameOf(f)!;
    const lineSinks = (sinksByLine.get(f.sink_line) ?? []).filter((s) => s.type === f.sink_type);
    const methods = new Set(lineSinks.filter((s) => s.method).map((s) => s.method!.replace(/\(\)$/, '').split('.').pop()!));
    if (methods.size === 0) return false;
    const callsKey = `${f.sink_line}|${[...methods].sort().join(',')}`;
    let calls = callsByLine.get(callsKey);
    if (!calls) callsByLine.set(callsKey, calls = sinkCalls(root, f.sink_line, methods));
    if (calls.length === 0) return false;
    // Every sink of this type on the line must be one of the calls examined.
    if (!lineSinks.every((s) => sinkIsExamined(s, calls))) return false;
    for (const call of calls) {
      let readsName = false;
      walk(call, (n) => { if ((n.type === 'identifier' || n.type === 'shorthand_property_identifier') && n.text === name && !isBindingPosition(n)) readsName = true; }, true);
      if (!readsName || readsArguments(call, argumentsCache)) return false;
      let clean = cleanCalls.get(call.id);
      if (clean === undefined) cleanCalls.set(call.id, clean = callReadsOnlyCleanValues(call));
      if (!clean) return false;
    }
    return true;
  };
  const isCandidate = new Set(candidates);
  return flows.filter((f) => !isCandidate.has(f) || !cleared(f));
}
