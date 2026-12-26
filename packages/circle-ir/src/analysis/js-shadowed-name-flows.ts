/**
 * cognium-dev#1793: a JS/TS flow is matched to its source variable by name, so
 * a parameter or block local that shadows a request value of the same name
 * was reported as the request value:
 *
 *   const name = req.query.name;
 *   ['a', 'b'].forEach((name) => { db.query('SELECT ' + name); });
 *   { const name = 'fixed'; db.query('SELECT ' + name); }
 *
 * The name match is also what joins a closure's parameter to its call
 * argument (`const run = (file) => exec('cat ' + file); run(file)`), so a
 * shadowing binding is not enough to drop a flow. The rule is positive: a flow
 * is dropped only when EVERY identifier the sink call reads, over its whole
 * span, is one of
 *
 * - the sink's receiver (`db` in `db.query(…)`);
 * - a function being called that is a global, an import or a `require`;
 * - a binding proven to hold no request data:
 *   - a `const` with a primitive literal value, or a `let` with one that is
 *     never assigned again;
 *   - a `catch` binding;
 *   - a `for…of` variable, or an element-callback parameter, over an inline
 *     array of primitive literals;
 *   - a parameter of a `const` or declared function whose every reference is
 *     a call with a primitive literal (or no) argument in that place.
 *
 * Anything else keeps the flow: another binding, `this`, `super`,
 * `arguments`, an unknown node, an enclosing function that reads `arguments`,
 * and any file with `eval` or `with`.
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
const PATTERN_TYPES = new Set(['object_pattern', 'array_pattern', 'pair_pattern', 'assignment_pattern', 'object_assignment_pattern', 'rest_pattern', 'required_parameter', 'optional_parameter']);
/** Nodes that read a value the proof cannot follow. */
const OPAQUE_TYPES = new Set(['this', 'super', 'meta_property', 'with_statement']);
const IDENT_RE = /^[A-Za-z_$][\w$]*$/;

type Binding =
  | { kind: 'lexical'; declarator: SyntaxNode; declaration: SyntaxNode; scope: SyntaxNode }
  | { kind: 'param'; fn: SyntaxNode; index: number; param: SyntaxNode }
  | { kind: 'loop'; loop: SyntaxNode }
  | { kind: 'catch' }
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

/** The default value of a parameter, if it has one. */
function paramDefault(p: SyntaxNode): SyntaxNode | null {
  if (p.type === 'assignment_pattern') return p.childForFieldName('right');
  if (p.type === 'required_parameter' || p.type === 'optional_parameter') return p.childForFieldName('value');
  return null;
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
  let found = false;
  walk(scope, (n) => {
    if (found) return;
    if (n.type === 'assignment_expression' || n.type === 'augmented_assignment_expression') {
      const left = n.childForFieldName('left');
      if (left && (left.type === 'identifier' ? left.text === name : patternNames(left).has(name))) found = true;
    } else if (n.type === 'update_expression') {
      if (n.childForFieldName('argument')?.text === name) found = true;
    } else if (n.type === 'for_in_statement' && n.childForFieldName('kind') === null) {
      const left = n.childForFieldName('left');
      if (left && (left.text === name || patternNames(left).has(name))) found = true;
    }
  }, true);
  return found;
}

/** A `var`, or a function declared in a nested block, hoisted to the function or file `scope`. */
function hoists(scope: SyntaxNode, name: string): boolean {
  let found = false;
  walk(scope, (n) => {
    if (found) return;
    if (n.type === 'variable_declaration') {
      for (const d of named(n)) if (d.type === 'variable_declarator' && patternNames(d.childForFieldName('name')).has(name)) found = true;
    } else if (FUNCTION_DECLARATIONS.has(n.type) && n.id !== scope.id && n.childForFieldName('name')?.text === name) {
      found = true;
    }
  }, false);
  return found;
}

/** Does an `import` statement bind `name`? */
function importsName(decl: SyntaxNode, name: string): boolean {
  let found = false;
  walk(decl, (n) => { if (n.type === 'identifier' && n.text === name) found = true; }, true);
  return found;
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
      const stmts = p.type === 'switch_body' ? named(p).flatMap((c) => named(c)) : named(p);
      for (const s of stmts) {
        const decl = s.type === 'export_statement' ? s.childForFieldName('declaration') : s;
        if (!decl) continue;
        if (decl.type === 'lexical_declaration') {
          for (const d of named(decl)) {
            if (d.type === 'variable_declarator' && patternNames(d.childForFieldName('name')).has(name)) {
              return { kind: 'lexical', declarator: d, declaration: decl, scope: p };
            }
          }
        } else if ((FUNCTION_DECLARATIONS.has(decl.type) || decl.type === 'class_declaration') && decl.childForFieldName('name')?.text === name) {
          return { kind: 'other' };
        } else if (decl.type === 'import_statement' && importsName(decl, name)) {
          return { kind: 'import' };
        }
      }
      if (p.type === 'program' && hoists(p, name)) return { kind: 'other' };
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
      if (patternNames(p.childForFieldName('parameter')).has(name)) return { kind: 'catch' };
    }
  }
  return null;
}

/** Is `fn` the first argument of an element callback call on an inline array of primitive literals? */
function overInlinePrimitiveArray(fn: SyntaxNode): boolean {
  const args = fn.parent;
  const call = args?.parent;
  if (args?.type !== 'arguments' || call?.type !== 'call_expression' || named(args)[0]?.id !== fn.id) return false;
  const callee = call.childForFieldName('function');
  if (callee?.type !== 'member_expression') return false;
  return ELEMENT_CALLBACK_METHODS.has(callee.childForFieldName('property')?.text ?? '') &&
    isInlinePrimitiveArray(callee.childForFieldName('object'));
}

/** The function body or file a declaration of `n` is visible in. */
function enclosingScope(n: SyntaxNode): SyntaxNode | null {
  for (let p = n.parent; p; p = p.parent) {
    if (p.type === 'program') return p;
    if (FUNCTION_TYPES.has(p.type)) return p.childForFieldName('body');
  }
  return null;
}

/**
 * Is `fn` bound to a name whose every reference is a direct call with a
 * primitive literal (or no) argument at `index`?
 */
function onlyCalledWithLiterals(fn: SyntaxNode, index: number): boolean {
  let fname: string | undefined;
  let scope: SyntaxNode | null;
  if (FUNCTION_DECLARATIONS.has(fn.type)) {
    if (fn.parent?.type === 'export_statement') return false;
    fname = fn.childForFieldName('name')?.text;
    // A function declared in a block is also visible after it (sloppy mode).
    scope = enclosingScope(fn);
  } else {
    const decl = fn.parent;
    const lex = decl?.parent;
    if (decl?.type !== 'variable_declarator' || decl.childForFieldName('value')?.id !== fn.id ||
      lex?.type !== 'lexical_declaration' || !lex.text.startsWith('const')) return false;
    const n = decl.childForFieldName('name');
    if (n?.type !== 'identifier') return false;
    fname = n.text;
    scope = lex.parent;
  }
  if (!fname || !scope || scope.type === 'export_statement') return false;
  let ok = true;
  walk(scope, (n) => {
    if (!ok || n.text !== fname) return;
    if (n.type === 'shorthand_property_identifier') { ok = false; return; }
    if (n.type !== 'identifier' || isBindingPosition(n)) return;
    const call = n.parent;
    if (call?.type !== 'call_expression' || call.childForFieldName('function')?.id !== n.id) { ok = false; return; }
    const args = call.childForFieldName('arguments');
    const list = args ? named(args) : [];
    if (list.slice(0, index + 1).some((a) => a.type === 'spread_element')) { ok = false; return; }
    const arg = list[index];
    if (arg && !isPrimitiveValue(arg)) ok = false;
  }, true);
  return ok;
}

/** Is the binding proven to hold no request data for `name`? */
function provenClean(b: Binding | null, name: string): boolean {
  if (!b) return false;
  switch (b.kind) {
    case 'catch':
      return true;
    case 'lexical':
      if (!isPrimitiveValue(b.declarator.childForFieldName('value'))) return false;
      return b.declaration.text.startsWith('const') || !assigns(b.scope, name);
    case 'loop': {
      if (!isInlinePrimitiveArray(b.loop.childForFieldName('right'))) return false;
      const kind = b.loop.childForFieldName('kind')?.text;
      return kind === 'const' || (kind === 'let' && !assigns(b.loop.childForFieldName('body') ?? b.loop, name));
    }
    case 'param': {
      const body = b.fn.childForFieldName('body');
      if (body && assigns(body, name)) return false;
      // `[undefined].forEach((name = req.query.x) => …)` takes the default.
      const dflt = paramDefault(b.param);
      if (dflt && !isPrimitiveValue(dflt)) return false;
      return overInlinePrimitiveArray(b.fn) || onlyCalledWithLiterals(b.fn, b.index);
    }
    default:
      return false;
  }
}

/** A function being called that the file takes from elsewhere: a global, an import, a `require`. */
function calleeFromElsewhere(id: SyntaxNode): boolean {
  const b = resolve(id, id.text);
  if (!b || b.kind === 'import') return true;
  if (b.kind !== 'lexical') return false;
  const value = b.declarator.childForFieldName('value');
  return b.declaration.text.startsWith('const') && value?.type === 'call_expression' &&
    value.childForFieldName('function')?.text === 'require' && isPrimitiveValue(named(value.childForFieldName('arguments') ?? value)[0] ?? null);
}

/** The leftmost identifier of a callee chain: `res` in `res.status(200).send`. */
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

/** Calls and `new` expressions starting on `line` (1-based) whose callee ends in one of `methods`. */
function sinkCalls(root: SyntaxNode, line: number, methods: Set<string>): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  const visit = (n: SyntaxNode): void => {
    if (n.startPosition.row + 1 > line || n.endPosition.row + 1 < line) return;
    if ((n.type === 'call_expression' || n.type === 'new_expression') && n.startPosition.row + 1 === line) {
      const callee = n.childForFieldName('function') ?? n.childForFieldName('constructor');
      const m = calleeName(callee);
      if (m && methods.has(m)) out.push(n);
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(root);
  return out;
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

/** Is every identifier the sink call reads proven to hold no request data? */
function callReadsOnlyCleanValues(call: SyntaxNode): boolean {
  const callee = call.childForFieldName('function') ?? call.childForFieldName('constructor');
  const receiver = receiverRoot(callee);
  let clean = true;
  walk(call, (n) => {
    if (!clean) return;
    if (OPAQUE_TYPES.has(n.type)) { clean = false; return; }
    if (n.type !== 'identifier' && n.type !== 'shorthand_property_identifier') return;
    if (n.text === 'arguments') { clean = false; return; }
    if (n.type === 'identifier' && isBindingPosition(n)) return;
    if (receiver && n.id === receiver.id) return;
    const parent = n.parent;
    if (n.type === 'identifier' && parent?.type === 'call_expression' && parent.childForFieldName('function')?.id === n.id) {
      if (!calleeFromElsewhere(n)) clean = false;
      return;
    }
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
  const nameOf = (f: TaintFlowInfo): string | null => {
    const vars = new Set(sources.filter((s) => s.line === f.source_line && s.type === f.source_type && s.variable).map((s) => s.variable!));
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
  const cleared = (f: TaintFlowInfo): boolean => {
    const name = nameOf(f)!;
    const methods = new Set(sinks.filter((s) => s.line === f.sink_line && s.type === f.sink_type && s.method).map((s) => s.method!.replace(/\(\)$/, '').split('.').pop()!));
    if (methods.size === 0) return false;
    const calls = sinkCalls(root, f.sink_line, methods);
    if (calls.length === 0) return false;
    for (const call of calls) {
      let readsName = false;
      walk(call, (n) => { if ((n.type === 'identifier' || n.type === 'shorthand_property_identifier') && n.text === name && !isBindingPosition(n)) readsName = true; }, true);
      if (!readsName || readsArguments(call, argumentsCache) || !callReadsOnlyCleanValues(call)) return false;
    }
    return true;
  };
  return flows.filter((f) => !candidates.includes(f) || !cleared(f));
}
