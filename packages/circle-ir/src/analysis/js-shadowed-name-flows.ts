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
 * shadowing binding is not enough to drop a flow. A flow is dropped only when
 * every read of the source's name on the sink line resolves to a binding that
 * is proven to hold no request data:
 *
 * - a `const` with a literal value, or a `let` with one that is never assigned
 *   again;
 * - a `catch` binding;
 * - a `for…of` / `for…in` variable over a literal array;
 * - a parameter of an element callback (`forEach`, `map`, …) over a literal
 *   array;
 * - a parameter of a `const` or declared function whose every reference is a
 *   call with a literal (or no) argument in that place.
 *
 * Nothing else the sink line reads may carry the source's value either.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { DFG, TaintFlowInfo, TaintSource } from '../types/index.js';

const FUNCTION_TYPES = new Set([
  'arrow_function', 'function_expression', 'function', 'function_declaration',
  'generator_function', 'generator_function_declaration', 'method_definition',
]);
const ELEMENT_CALLBACK_METHODS = new Set([
  'forEach', 'map', 'flatMap', 'filter', 'find', 'findIndex', 'findLast', 'findLastIndex', 'some', 'every',
]);
const PATTERN_TYPES = new Set(['object_pattern', 'array_pattern', 'pair_pattern', 'assignment_pattern', 'rest_pattern', 'required_parameter', 'optional_parameter']);
const IDENT_RE = /^[A-Za-z_$][\w$]*$/;

type Binding =
  | { kind: 'lexical'; declarator: SyntaxNode; declaration: SyntaxNode; scope: SyntaxNode }
  | { kind: 'param'; fn: SyntaxNode; index: number; param: SyntaxNode }
  | { kind: 'loop'; loop: SyntaxNode }
  | { kind: 'catch' }
  | { kind: 'other' };

function named(n: SyntaxNode): SyntaxNode[] {
  return n.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');
}

/** A value built from literals only: `'a'`, `1`, `['a', 'b']`, `{ name: 'a' }`. */
function isLiteralValue(n: SyntaxNode | null): boolean {
  if (!n) return false;
  switch (n.type) {
    case 'string': case 'number': case 'true': case 'false': case 'null': case 'undefined':
      return true;
    case 'template_string':
      return !named(n).some((c) => c.type === 'template_substitution');
    case 'array':
      return named(n).every((c) => isLiteralValue(c));
    case 'object':
      return named(n).every((c) => c.type === 'pair' && c.childForFieldName('key')?.type !== 'computed_property_name' && isLiteralValue(c.childForFieldName('value')));
    case 'parenthesized_expression': case 'as_expression': case 'satisfies_expression':
      return isLiteralValue(named(n)[0] ?? null);
    case 'unary_expression':
      return (n.childForFieldName('operator')?.type === '-') && isLiteralValue(n.childForFieldName('argument'));
    default:
      return false;
  }
}

/** The names a parameter or declaration pattern binds. */
function patternNames(n: SyntaxNode | null, out: Set<string>): Set<string> {
  if (!n) return out;
  switch (n.type) {
    case 'identifier': case 'shorthand_property_identifier_pattern':
      out.add(n.text);
      break;
    case 'pair_pattern':
      patternNames(n.childForFieldName('value'), out);
      break;
    case 'assignment_pattern':
      patternNames(n.childForFieldName('left'), out);
      break;
    case 'required_parameter': case 'optional_parameter':
      patternNames(n.childForFieldName('pattern'), out);
      break;
    case 'object_pattern': case 'array_pattern': case 'rest_pattern':
      for (const c of named(n)) patternNames(c, out);
      break;
    case 'object_assignment_pattern':
      patternNames(n.childForFieldName('left'), out);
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
    if (p.type === 'assignment_pattern' && p.childForFieldName('left')?.id !== child.id) return false;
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

/** Is `name` assigned (`=`, `+=`, `++`, `for (name of …)`) anywhere under `scope`? */
function assigns(scope: SyntaxNode, name: string): boolean {
  let found = false;
  walk(scope, (n) => {
    if (found) return;
    if (n.type === 'assignment_expression' || n.type === 'augmented_assignment_expression') {
      const left = n.childForFieldName('left');
      if (left && (left.type === 'identifier' ? left.text === name : patternNames(left, new Set()).has(name))) found = true;
    } else if (n.type === 'update_expression') {
      if (n.childForFieldName('argument')?.text === name) found = true;
    } else if (n.type === 'for_in_statement' && n.childForFieldName('kind') === null) {
      const left = n.childForFieldName('left');
      if (left && (left.text === name || patternNames(left, new Set()).has(name))) found = true;
    }
  }, true);
  return found;
}

/** A `var` or function declaration of `name` hoisted to the function or file `scope`. */
function hoists(scope: SyntaxNode, name: string): boolean {
  let found = false;
  walk(scope, (n) => {
    if (found) return;
    if (n.type === 'variable_declaration') {
      for (const d of named(n)) if (d.type === 'variable_declarator' && patternNames(d.childForFieldName('name'), new Set()).has(name)) found = true;
    }
  }, false);
  return found;
}

/** The binding a read of `name` at `id` resolves to. */
function resolve(id: SyntaxNode, name: string): Binding | null {
  let child = id;
  for (let p = id.parent; p; child = p, p = p.parent) {
    if (FUNCTION_TYPES.has(p.type)) {
      const ps = params(p);
      for (let i = 0; i < ps.length; i++) {
        if (patternNames(ps[i], new Set()).has(name)) return { kind: 'param', fn: p, index: i, param: ps[i] };
      }
      if (p.type !== 'arrow_function' && p.type !== 'function_declaration' && p.childForFieldName('name')?.text === name) return { kind: 'other' };
      const body = p.childForFieldName('body');
      if (body && hoists(body, name)) return { kind: 'other' };
    } else if (p.type === 'statement_block' || p.type === 'program' || p.type === 'switch_body' || p.type === 'class_body') {
      const stmts = p.type === 'switch_body' ? named(p).flatMap((c) => named(c)) : named(p);
      for (const s of stmts) {
        const decl = s.type === 'export_statement' ? s.childForFieldName('declaration') : s;
        if (!decl) continue;
        if (decl.type === 'lexical_declaration') {
          for (const d of named(decl)) {
            if (d.type === 'variable_declarator' && patternNames(d.childForFieldName('name'), new Set()).has(name)) {
              return { kind: 'lexical', declarator: d, declaration: decl, scope: p };
            }
          }
        } else if ((decl.type === 'function_declaration' || decl.type === 'generator_function_declaration' || decl.type === 'class_declaration') &&
          decl.childForFieldName('name')?.text === name) {
          return { kind: 'other' };
        }
      }
      if (p.type === 'program' && hoists(p, name)) return { kind: 'other' };
    } else if (p.type === 'for_in_statement') {
      const left = p.childForFieldName('left');
      if (p.childForFieldName('right')?.id !== child.id && p.childForFieldName('kind') !== null && left && patternNames(left, new Set()).has(name)) {
        return { kind: 'loop', loop: p };
      }
    } else if (p.type === 'for_statement') {
      const init = p.childForFieldName('initializer');
      if (init && init.id !== child.id && init.type === 'lexical_declaration' &&
        named(init).some((d) => patternNames(d.childForFieldName('name'), new Set()).has(name))) return { kind: 'other' };
    } else if (p.type === 'catch_clause') {
      if (patternNames(p.childForFieldName('parameter'), new Set()).has(name)) return { kind: 'catch' };
    }
  }
  return null;
}

/** The literal-array receiver of an element callback `fn`, or null. */
function overLiteralArray(fn: SyntaxNode): boolean {
  const args = fn.parent;
  const call = args?.parent;
  if (args?.type !== 'arguments' || call?.type !== 'call_expression' || named(args)[0]?.id !== fn.id) return false;
  const callee = call.childForFieldName('function');
  if (callee?.type !== 'member_expression') return false;
  const method = callee.childForFieldName('property')?.text ?? '';
  const receiver = callee.childForFieldName('object');
  return ELEMENT_CALLBACK_METHODS.has(method) && receiver?.type === 'array' && isLiteralValue(receiver);
}

/**
 * Is `fn` bound to a name whose every reference is a direct call with a
 * literal (or no) argument at `index`?
 */
function onlyCalledWithLiterals(fn: SyntaxNode, index: number): boolean {
  let fname: string | undefined;
  let scope: SyntaxNode | null;
  if (fn.type === 'function_declaration' || fn.type === 'generator_function_declaration') {
    fname = fn.childForFieldName('name')?.text;
    scope = fn.parent;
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
    if (arg && !isLiteralValue(arg)) ok = false;
  }, true);
  return ok;
}

/** Is the binding proven to hold no request data for `name`? */
function provenClean(b: Binding | null, name: string): boolean {
  if (!b) return false;
  switch (b.kind) {
    case 'catch':
      return true;
    case 'lexical': {
      if (!isLiteralValue(b.declarator.childForFieldName('value'))) return false;
      return b.declaration.text.startsWith('const') || !assigns(b.scope, name);
    }
    case 'loop': {
      const right = b.loop.childForFieldName('right');
      if (right?.type !== 'array' || !isLiteralValue(right)) return false;
      const kind = b.loop.childForFieldName('kind')?.text;
      return kind === 'const' || (kind === 'let' && !assigns(b.loop.childForFieldName('body') ?? b.loop, name));
    }
    case 'param': {
      const body = b.fn.childForFieldName('body');
      if (body && assigns(body, name)) return false;
      if (overLiteralArray(b.fn)) return true;
      const dflt = paramDefault(b.param);
      if (dflt && !isLiteralValue(dflt)) return false;
      return onlyCalledWithLiterals(b.fn, b.index);
    }
    default:
      return false;
  }
}

/** Identifier reads by line (1-based). */
function readsByLine(root: SyntaxNode, lines: Set<number>): Map<number, SyntaxNode[]> {
  const out = new Map<number, SyntaxNode[]>();
  const visit = (n: SyntaxNode): void => {
    const first = n.startPosition.row + 1;
    const last = n.endPosition.row + 1;
    let any = false;
    for (const l of lines) if (l >= first && l <= last) { any = true; break; }
    if (!any) return;
    if (n.type === 'identifier' || n.type === 'shorthand_property_identifier' || n.type === 'this') {
      if (n.type === 'this' || !isBindingPosition(n)) {
        const arr = out.get(first) ?? [];
        arr.push(n);
        out.set(first, arr);
      }
      return;
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(root);
  return out;
}

/**
 * Drop the JS/TS flows whose source variable reaches the sink line only
 * through same-named bindings proven to hold no request data.
 */
export function dropJsShadowedNameFlows(
  flows: TaintFlowInfo[],
  sources: readonly TaintSource[],
  root: SyntaxNode,
  dfg: DFG,
): TaintFlowInfo[] {
  const nameOf = (f: TaintFlowInfo): string | null => {
    const vars = new Set(sources.filter((s) => s.line === f.source_line && s.type === f.source_type && s.variable).map((s) => s.variable!));
    if (vars.size !== 1) return null;
    const [v] = vars;
    return IDENT_RE.test(v) ? v : null;
  };
  const candidates = flows.filter((f) => f.sink_line !== f.source_line && nameOf(f) !== null);
  if (candidates.length === 0) return flows;
  const reads = readsByLine(root, new Set(candidates.map((f) => f.sink_line)));
  const candidateSet = new Set(candidates);

  const usesAt = new Map<string, number[]>();
  for (const u of dfg.uses) {
    if (u.def_id === null) continue;
    const k = `${u.line}:${u.column}`;
    usesAt.set(k, [...(usesAt.get(k) ?? []), u.def_id]);
  }
  const next = new Map<number, number[]>();
  for (const c of dfg.chains ?? []) next.set(c.from_def, [...(next.get(c.from_def) ?? []), c.to_def]);
  const reached = (seed: number[]): Set<number> => {
    const seen = new Set(seed);
    const stack = [...seed];
    while (stack.length > 0) {
      for (const d of next.get(stack.pop()!) ?? []) if (!seen.has(d)) { seen.add(d); stack.push(d); }
    }
    return seen;
  };

  const cleared = (f: TaintFlowInfo): boolean => {
    const name = nameOf(f)!;
    const onLine = reads.get(f.sink_line) ?? [];
    const own = onLine.filter((n) => n.text === name);
    if (own.length === 0) return false;
    if (!own.every((n) => provenClean(resolve(n, name), name))) return false;
    // What else the line reads must not carry the source's value.
    if (onLine.some((n) => n.type === 'this')) return false;
    const seed = dfg.defs.filter((d) => d.line === f.source_line && d.variable === name).map((d) => d.id);
    if (seed.length === 0) return false;
    const tainted = reached(seed);
    for (const n of onLine) {
      if (n.text === name) continue;
      const defs = usesAt.get(`${f.sink_line}:${n.startPosition.column}`) ?? [];
      if (defs.some((d) => tainted.has(d))) return false;
    }
    return true;
  };
  return flows.filter((f) => !candidateSet.has(f) || !cleared(f));
}
