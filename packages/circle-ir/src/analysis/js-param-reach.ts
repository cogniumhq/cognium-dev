/**
 * JS/TS: can a parameter of a function, or a value built from it, be what a
 * sink call inside the function receives? (cognium-dev#1823)
 *
 * A request value passed to a local helper used to credit every sink in the
 * helper. `readFixes(key)` that only filters a directory listing with `key`
 * (`if (file.startsWith(key)) fs.readFileSync(`${DIR}/${file}`)`) does not let
 * the request choose the path.
 *
 * The answer is "no" only when every name the sink's arguments (and its
 * receiver) read is known not to carry the parameter:
 *  - a name declared in the function that nothing derived from the parameter
 *    is written to (flow-insensitive: any write anywhere in the function counts);
 *  - an import, or a module constant set once to a primitive value
 *    (`const DIR = 'data'`, `const DIR = path.join(__dirname, 'd')`);
 *  - a well-known global (`__dirname`, `process`, `JSON`, ...).
 * Anything else (a field read through `this`, a module `let`, a function call
 * whose result could hold the value, a name the file does not declare) cannot
 * be judged, and the sink is kept. So is a sink whose call is not found, and a
 * function that reads `arguments`, calls `eval` or uses `with`.
 *
 * Values become derived through declarations and assignments whose right side
 * reads a derived value, `for … of` / `for … in` over one, the parameters of a
 * callback given one (`key.split(',').map(f => …)`, `fs.readFile(key, (e, d) => …)`),
 * the parameters of a function of the file called with one, and the receiver
 * and the other arguments of a call that is given one, unless the call is
 * known to only read them (`file.startsWith(key)`, `path.join(DIR, key)`), and
 * the error a `catch` gets, when its `try` block throws one or gives one to such
 * a call or to `JSON.parse` (`throw new Error(cmd)`, `run(cmd)`).
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs, type JsBinding, type JsBindings } from './js-bindings.js';

const FUNCTIONS = new Set(['arrow_function', 'function_expression', 'function', 'function_declaration', 'method_definition', 'generator_function', 'generator_function_declaration']);
const NAMES = new Set(['identifier', 'shorthand_property_identifier']);

/** Methods that read their receiver and arguments without changing them. */
const READ_ONLY_METHODS = new Set([
  'startsWith', 'endsWith', 'includes', 'indexOf', 'lastIndexOf', 'test', 'exec', 'match', 'matchAll', 'search',
  'has', 'get', 'getItem', 'equals', 'localeCompare', 'some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex',
  'filter', 'map', 'flatMap', 'forEach', 'reduce', 'reduceRight', 'slice', 'substring', 'substr', 'split', 'replace',
  'replaceAll', 'trim', 'trimStart', 'trimEnd', 'padStart', 'padEnd', 'concat', 'join', 'toString', 'toLowerCase',
  'toUpperCase', 'at', 'charAt', 'charCodeAt', 'codePointAt', 'normalize', 'repeat', 'keys', 'values', 'entries',
  'stringify', 'parse', 'log', 'warn', 'error', 'info', 'debug', 'trace', 'resolve', 'basename', 'dirname', 'extname',
  'relative', 'isAbsolute', 'format', 'isArray', 'isInteger', 'isFinite', 'isNaN', 'existsSync', 'statSync', 'lstatSync',
]);
/** Methods whose result is entries of the receiver (or a test of them), chosen by their callback. */
const PICKING_METHODS = new Set(['filter', 'find', 'findLast', 'some', 'every', 'findIndex', 'findLastIndex', 'sort', 'toSorted']);
/** Functions called without a receiver that only read their arguments. */
const READ_ONLY_FUNCTIONS = new Set([
  'String', 'Number', 'Boolean', 'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent',
  'decodeURIComponent', 'encodeURI', 'decodeURI', 'escape', 'unescape', 'require',
]);
/** Globals whose value no parameter can set. */
const KNOWN_GLOBALS = new Set([
  '__dirname', '__filename', 'process', 'JSON', 'Math', 'Object', 'Array', 'String', 'Number', 'Boolean', 'Date',
  'Buffer', 'URL', 'URLSearchParams', 'encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI',
  'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'undefined', 'NaN', 'Infinity', 'console', 'require', 'module',
  'Promise', 'RegExp', 'Symbol', 'Error', 'Map', 'Set', 'path', 'fs', 'os',
]);

export interface JsParamReachFunction {
  startLine: number;
  endLine: number;
}

export interface JsParamReachSink {
  line: number;
  method?: string;
  callColumn?: number;
  argPositions?: number[];
}

/**
 * The judge, for one file. `positions` are the parameter positions given a
 * tainted value (empty: all of them). Returns false only when the parameter
 * cannot reach the sink.
 */
export type JsParamReach = (fn: JsParamReachFunction, positions: readonly number[], sink: JsParamReachSink) => boolean;

export function jsParamReach(root: SyntaxNode, bindings: () => JsBindings): JsParamReach {
  let functionsByRow: Map<number, SyntaxNode[]> | undefined;
  const functionsOn = (row: number): SyntaxNode[] => {
    if (!functionsByRow) {
      functionsByRow = new Map();
      const stack: SyntaxNode[] = [root];
      while (stack.length > 0) {
        const node = stack.pop()!;
        if (FUNCTIONS.has(node.type)) {
          const at = functionsByRow.get(node.startPosition.row);
          if (at) at.push(node); else functionsByRow.set(node.startPosition.row, [node]);
        }
        for (const child of node.namedChildren) if (child) stack.push(child);
      }
    }
    return functionsByRow.get(row) ?? [];
  };

  return (fn, positions, sink) => {
    const names = bindings();
    const candidates = functionsOn(fn.startLine - 1).filter(f =>
      f.endPosition.row === fn.endLine - 1 && f.startPosition.row <= sink.line - 1 && sink.line - 1 <= f.endPosition.row);
    if (candidates.length !== 1) return true;
    const func = candidates[0];
    const call = sinkCall(names, func, sink);
    if (!call) return true;
    return reaches(names, func, positions, call, sink.argPositions);
  };
}

/** The sink call: on the sink's row, inside `func`, of the sink's method (and at its column when known). */
function sinkCall(names: JsBindings, func: SyntaxNode, sink: JsParamReachSink): SyntaxNode | null {
  const method = sink.method?.replace(/\(\)$/, '').split('.').pop();
  if (!method) return null;
  const found = names.callsOnRow(sink.line - 1).filter(c => {
    if (c.type !== 'call_expression' || calledName(c) !== method) return false;
    if (c.startIndex < func.startIndex || c.endIndex > func.endIndex) return false;
    if (sink.callColumn === undefined) return true;
    const callee = unwrapJs(c.childForFieldName('function'));
    const property = callee?.type === 'member_expression' ? callee.childForFieldName('property') : callee;
    return sink.callColumn === c.startPosition.column || sink.callColumn === property?.startPosition.column;
  });
  return found.length === 1 ? found[0] : null;
}

function inside(node: SyntaxNode, outer: SyntaxNode): boolean {
  return node.startIndex >= outer.startIndex && node.endIndex <= outer.endIndex;
}

/** The names a pattern binds or sets (defaults are read, not set). */
function patternNames(pattern: SyntaxNode | null, out: SyntaxNode[] = []): SyntaxNode[] {
  if (!pattern) return out;
  if (pattern.type === 'identifier' || pattern.type === 'shorthand_property_identifier_pattern') out.push(pattern);
  else if (pattern.type === 'assignment_pattern' || pattern.type === 'object_assignment_pattern') patternNames(pattern.childForFieldName('left'), out);
  else if (pattern.type === 'pair_pattern') patternNames(pattern.childForFieldName('value'), out);
  else if (pattern.type === 'required_parameter' || pattern.type === 'optional_parameter') patternNames(pattern.childForFieldName('pattern'), out);
  else if (/^(?:object_pattern|array_pattern|rest_pattern|parenthesized_expression|non_null_expression)$/.test(pattern.type)) {
    for (const child of pattern.namedChildren) patternNames(child, out);
  }
  return out;
}

function parametersOf(func: SyntaxNode): SyntaxNode[] {
  const params = func.childForFieldName('parameters') ?? func.childForFieldName('parameter');
  if (!params) return [];
  if (params.type !== 'formal_parameters') return [params];
  return params.namedChildren.filter((p): p is SyntaxNode => !!p && p.type !== 'comment');
}

/** The names that the `catch` clauses around `node`, inside `func`, give to an error thrown there. */
function caughtBy(node: SyntaxNode, func: SyntaxNode): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  for (let at = node, up = node.parent; up && at.id !== func.id; at = up, up = up.parent) {
    if (up.type === 'try_statement' && up.childForFieldName('body')?.id === at.id) {
      patternNames(up.childForFieldName('handler')?.childForFieldName('parameter') ?? null, out);
    }
  }
  return out;
}

/** The object a write lands on: `a` for `a.b[c] = …`, `this` for `this.x = …`. */
function rootOf(node: SyntaxNode | null): SyntaxNode | null {
  let at = unwrapJs(node);
  while (at && (at.type === 'member_expression' || at.type === 'subscript_expression')) at = unwrapJs(at.childForFieldName('object'));
  return at;
}

function reaches(
  names: JsBindings,
  func: SyntaxNode,
  positions: readonly number[],
  call: SyntaxNode,
  argPositions: readonly number[] | undefined,
): boolean {
  const derived = new Set<JsBinding>();
  const derivedGlobals = new Set<string>();
  let thisDerived = false;

  // Writes: the targets set from a value.
  const writes: Array<{ from: SyntaxNode[]; to: SyntaxNode[] }> = [];
  const params = parametersOf(func);
  params.forEach((p, i) => {
    const rest = p.type === 'rest_pattern';
    if (positions.length === 0 || positions.includes(i) || (rest && positions.some(x => x >= i))) {
      for (const n of patternNames(p)) {
        const b = names.declaredAt(n);
        if (b) derived.add(b);
      }
    }
  });

  let judgeable = true;
  const stack: SyntaxNode[] = [func];
  while (stack.length > 0 && judgeable) {
    const node = stack.pop()!;
    for (const child of node.namedChildren) if (child) stack.push(child);
    switch (node.type) {
      case 'identifier':
        if (node.text === 'arguments') judgeable = false;
        break;
      case 'with_statement':
        judgeable = false;
        break;
      case 'variable_declarator': {
        const value = node.childForFieldName('value');
        if (value) writes.push({ from: [value], to: patternNames(node.childForFieldName('name')) });
        break;
      }
      case 'assignment_expression':
      case 'augmented_assignment_expression': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        const target = left && (left.type === 'object_pattern' || left.type === 'array_pattern') ? patternNames(left) : [rootOf(left)];
        if (right) writes.push({ from: [right], to: target.filter((t): t is SyntaxNode => !!t) });
        break;
      }
      case 'for_in_statement': {
        const right = node.childForFieldName('right');
        const left = node.childForFieldName('left');
        if (right && left) writes.push({ from: [right], to: patternNames(left) });
        break;
      }
      case 'throw_statement':
        writes.push({ from: node.namedChildren.filter((c): c is SyntaxNode => !!c), to: caughtBy(node, func) });
        break;
      case 'call_expression':
      case 'new_expression': {
        const callee = unwrapJs(node.childForFieldName(node.type === 'new_expression' ? 'constructor' : 'function'));
        if (callee?.type === 'identifier' && callee.text === 'eval') { judgeable = false; break; }
        const args = callArguments(node);
        const receiver = callee?.type === 'member_expression' ? callee.childForFieldName('object') : null;
        const values = args.filter(a => !FUNCTIONS.has(unwrapJs(a)?.type ?? ''));
        const from = receiver ? [receiver, ...values] : values;
        // Callbacks given the call's values: `key.split(',').map(f => …)`.
        for (const a of args) {
          const f = unwrapJs(a);
          if (f && FUNCTIONS.has(f.type)) writes.push({ from, to: parametersOf(f).flatMap(p => patternNames(p)) });
        }
        // A function of the file called with a derived value.
        if (callee?.type === 'identifier') {
          const b = names.of(callee);
          const init = b?.kind === 'function' ? functionDeclaredBy(b, callee.text) : unwrapJs(b?.init);
          if (init && FUNCTIONS.has(init.type)) writes.push({ from: values, to: parametersOf(init).flatMap(p => patternNames(p)) });
        }
        // The receiver and the other arguments may be changed by the call.
        const name = calledName(node);
        const readOnly = callee?.type === 'member_expression' ? READ_ONLY_METHODS.has(name) : READ_ONLY_FUNCTIONS.has(name);
        if (!readOnly) {
          const to = [receiver, ...values].map(rootOf).filter((t): t is SyntaxNode => !!t && (NAMES.has(t.type) || t.type === 'this'));
          writes.push({ from, to });
        }
        // #1958: a call may also throw what it was given; `JSON.parse` quotes it.
        if (!readOnly || name === 'parse') writes.push({ from, to: caughtBy(node, func) });
        break;
      }
    }
  }
  if (!judgeable) return true;

  const mentions = (expr: SyntaxNode): boolean => {
    const todo: SyntaxNode[] = [expr];
    while (todo.length > 0) {
      const n = todo.pop()!;
      if (n.type === 'this') { if (thisDerived) return true; }
      else if (NAMES.has(n.type)) {
        const b = names.of(n);
        if (b ? derived.has(b) : derivedGlobals.has(n.text)) return true;
      }
      // `files.filter(f => f.startsWith(key))` holds entries of `files`: what
      // the callback reads decides which, and is not in the result.
      const picks = n.type === 'call_expression' && PICKING_METHODS.has(calledName(n));
      for (const c of n.namedChildren) {
        if (!c) continue;
        if (picks && c.type === 'arguments') {
          for (const a of callArguments(n)) if (!FUNCTIONS.has(unwrapJs(a)?.type ?? '')) todo.push(a);
        } else todo.push(c);
      }
    }
    return false;
  };
  const mark = (t: SyntaxNode): boolean => {
    if (t.type === 'this') { if (thisDerived) return false; thisDerived = true; return true; }
    const b = names.of(t) ?? names.declaredAt(t);
    if (b) { if (derived.has(b)) return false; derived.add(b); return true; }
    if (derivedGlobals.has(t.text)) return false;
    derivedGlobals.add(t.text);
    return true;
  };
  for (let changed = true, round = 0; changed && round < 50; round++) {
    changed = false;
    for (const w of writes) {
      if (w.to.length === 0 || !w.from.some(mentions)) continue;
      for (const t of w.to) if (mark(t)) changed = true;
    }
  }

  // What the sink reads: its receiver and its dangerous arguments.
  const callee = unwrapJs(call.childForFieldName('function'));
  const read: SyntaxNode[] = [];
  if (callee?.type === 'member_expression') {
    const object = callee.childForFieldName('object');
    if (object) read.push(object);
  }
  callArguments(call).forEach((a, i) => {
    if (!argPositions || argPositions.length === 0 || argPositions.includes(i)) read.push(a);
  });
  for (const expr of read) {
    const todo: SyntaxNode[] = [expr];
    while (todo.length > 0) {
      const n = todo.pop()!;
      for (const c of n.namedChildren) if (c) todo.push(c);
      if (n.type === 'this') return true;
      if (!NAMES.has(n.type)) continue;
      const b = names.of(n) ?? names.declaredAt(n);
      if (!b) {
        if (derivedGlobals.has(n.text) || !KNOWN_GLOBALS.has(n.text)) return true;
        continue;
      }
      if (derived.has(b)) return true;
      if (inside(b.scope, func) || (b.owner && inside(b.owner, func))) continue;
      if (!settledModuleValue(names, b)) return true;
    }
  }
  return false;
}

/** The function declaration a `function` binding names: a statement of the scope it is declared in. */
function functionDeclaredBy(b: JsBinding, name: string): SyntaxNode | null {
  for (const child of b.scope.namedChildren) {
    const decl = child?.type === 'export_statement' ? child.childForFieldName('declaration') : child;
    if (decl && (decl.type === 'function_declaration' || decl.type === 'generator_function_declaration')
      && decl.childForFieldName('name')?.text === name) return decl;
  }
  return null;
}

/**
 * An import, or a name set once, outside the function, to a primitive value no
 * call made with the parameter can change: literals, well-known globals, other
 * such names, and calls on them (`path.join(__dirname, 'data')`, `require('x')`).
 */
function settledModuleValue(names: JsBindings, b: JsBinding, depth = 0): boolean {
  if (b.kind === 'import') return true;
  if (b.kind !== 'value' || b.changes || b.part || !b.init || depth > 4) return false;
  const todo: SyntaxNode[] = [b.init];
  while (todo.length > 0) {
    const n = todo.pop()!;
    if (/^(?:object|array|new_expression|class|this)$/.test(n.type) || FUNCTIONS.has(n.type)) return false;
    if (NAMES.has(n.type)) {
      const inner = names.of(n);
      if (!inner) { if (!KNOWN_GLOBALS.has(n.text)) return false; }
      else if (inner === b || !settledModuleValue(names, inner, depth + 1)) return false;
    }
    if (n.type === 'call_expression') {
      const callee = unwrapJs(n.childForFieldName('function'));
      const root = rootOf(callee);
      if (!root || root.type !== 'identifier') return false;
      const rb = names.of(root);
      if (rb ? rb.kind !== 'import' && !(rb.kind === 'value' && isRequire(rb.init)) : !KNOWN_GLOBALS.has(root.text)) return false;
    }
    for (const c of n.namedChildren) if (c) todo.push(c);
  }
  return true;
}

function isRequire(init: SyntaxNode | undefined): boolean {
  const at = unwrapJs(init);
  return !!at && at.type === 'call_expression' && unwrapJs(at.childForFieldName('function'))?.text === 'require';
}
