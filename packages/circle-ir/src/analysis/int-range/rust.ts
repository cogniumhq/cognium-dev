/** Rust side of the integer range walk: axum and actix extractors, and the texts read from a request. */

import type { Node } from 'web-tree-sitter';
import {
  TEXT, TEXTS, TRUSTED, binary, bounded, constant, convert, fullRange, joinValues,
  type IntType, type IntValue, type Value,
} from './values.js';
import { RangeWalker, declarations, operatorOf, parts, type Branches, type Env } from './walker.js';

const INT_TYPES: Readonly<Record<string, IntType>> = {
  u8: { width: 8, signed: false }, u16: { width: 16, signed: false }, u32: { width: 32, signed: false },
  u64: { width: 64, signed: false }, u128: { width: 128, signed: false }, usize: { width: 64, signed: false },
  i8: { width: 8, signed: true }, i16: { width: 16, signed: true }, i32: { width: 32, signed: true },
  i64: { width: 64, signed: true }, i128: { width: 128, signed: true }, isize: { width: 64, signed: true },
};
/** Casts to these are reported (#2058). */
const NARROW_TYPES: ReadonlySet<string> = new Set(['u8', 'u16', 'u32', 'i8', 'i16', 'i32', 'usize', 'isize']);
const FILE_ITEMS: ReadonlySet<string> = new Set(['struct_item', 'const_item']);
const EXTRACTORS: ReadonlySet<string> = new Set(['Query', 'Path', 'Form', 'Json']);
const TEXT_TYPES: ReadonlySet<string> = new Set(['String', 'str', 'Cow']);
const MAP_TYPES: ReadonlySet<string> = new Set(['HashMap', 'BTreeMap', 'IndexMap']);
const WRAPPERS: ReadonlySet<string> = new Set(['Option', 'Result', 'Box', 'Arc', 'Query', 'Path', 'Form', 'Json']);
const CONTAINERS: ReadonlySet<string> = new Set([
  'Vec', 'String', 'HashMap', 'HashSet', 'VecDeque', 'BinaryHeap', 'BytesMut', 'IndexMap',
]);
/** Calls that hand on what they are called on. */
const SAME: ReadonlySet<string> = new Set([
  'unwrap', 'expect', 'unwrap_or_default', 'unwrap_or_else', 'ok', 'ok_or', 'ok_or_else', 'map_err', 'cloned', 'copied',
  'clone', 'to_owned', 'into_inner', 'as_ref', 'as_deref', 'borrow', 'get_ref', 'or_else', 'transpose',
]);
const SAME_TEXT: ReadonlySet<string> = new Set(['trim', 'trim_start', 'trim_end', 'as_str', 'to_string', 'into', 'to_lowercase', 'to_uppercase']);
const REQUEST_READS: Readonly<Record<string, Value>> = {
  query_string: TEXT, match_info: TEXTS, headers: TEXTS, uri: { kind: 'handle', name: 'request' }, query: TEXT, path: TEXT,
};
const ARITHMETIC: Readonly<Record<string, string>> = { mul: '*', add: '+', sub: '-', shl: '<<', div: '/' };
/** Arithmetic that says what happens at the end of the type. */
const SAFE_ARITHMETIC_RE = /^(?:checked|saturating|wrapping)_(mul|add|sub|shl|div)$/;
const ENDING_MACROS: ReadonlySet<string> = new Set(['panic', 'bail', 'unreachable', 'todo', 'unimplemented']);
const CHECKING_MACROS: ReadonlySet<string> = new Set(['assert', 'ensure']);
const LITERAL_RE = /^(0x[0-9a-f]+|0o[0-7]+|0b[01]+|[0-9]+)(?:[ui](?:8|16|32|64|128|size))?$/i;

function literal(text: string): Value | undefined {
  const m = LITERAL_RE.exec(text.replace(/_/g, ''));
  return m ? constant(Number(m[1])) : undefined;
}

/** `web::Query` → `Query`. */
function lastName(node: Node | null): string {
  if (!node) return '';
  if (node.type === 'generic_type' || node.type === 'generic_function') {
    return lastName(node.childForFieldName(node.type === 'generic_type' ? 'type' : 'function'));
  }
  return node.childForFieldName('name')?.text ?? (node.childCount === 0 ? node.text : '');
}

export class RustRangeWalker extends RangeWalker {
  /** Field types of the structs of the file. */
  private readonly structs = new Map<string, Map<string, Node>>();

  protected readonly handlers: Readonly<Record<string, (node: Node) => Value | undefined>> = {
    integer_literal: (n) => literal(n.text),
    identifier: (n) => this.lookup(n.text),
    scoped_identifier: (n) => this.typeLimit(n),
    parenthesized_expression: (n) => this.visit(parts(n)[0] ?? null),
    unary_expression: (n) => this.unary(n),
    reference_expression: (n) => this.visit(n.childForFieldName('value')),
    try_expression: (n) => this.propagated(n),
    await_expression: (n) => this.visit(parts(n)[0] ?? null),
    binary_expression: (n) => this.operation(n),
    type_cast_expression: (n) => this.cast(n),
    field_expression: (n) => this.field(n),
    index_expression: (n) => this.index(n),
    call_expression: (n) => this.call(n),
    macro_invocation: (n) => this.macro(n),
    closure_expression: (n) => this.closure(n, undefined),
    block: (n) => this.scoped(() => this.blockValue(n)),
    unsafe_block: (n) => this.visit(parts(n)[0] ?? null),
    expression_statement: (n) => this.statement(n),
    let_declaration: (n) => this.letDeclaration(n),
    const_item: (n) => { this.declare(n.childForFieldName('name')!.text, this.visit(n.childForFieldName('value'))); return undefined; },
    assignment_expression: (n) => this.assignment(n),
    compound_assignment_expr: (n) => this.assignment(n),
    if_expression: (n) => this.ifExpression(n),
    else_clause: (n) => this.visit(parts(n)[0] ?? null),
    match_expression: (n) => this.matchExpression(n),
    loop_expression: (n) => this.repeat(n, () => ({ yes: this.env, no: null })),
    while_expression: (n) => this.repeat(n, () => this.condition(n.childForFieldName('condition')!)),
    for_expression: (n) => this.forExpression(n),
    return_expression: (n) => this.leave(n),
    continue_expression: (n) => this.leave(n),
    break_expression: (n) => { this.visitAll(parts(n)); this.leaveLoop(); return undefined; },
    // Read on its own, not where it is written.
    function_item: () => undefined,
  };

  /** Notes the structs of the file before its functions are read. */
  private struct(node: Node): void {
    const body = node.childForFieldName('body');
    const name = node.childForFieldName('name')?.text;
    if (!name || body?.type !== 'field_declaration_list') return;
    const fields = new Map<string, Node>();
    for (const f of parts(body)) {
      const field = f.childForFieldName('name');
      const type = f.childForFieldName('type');
      if (field && type) fields.set(field.text, type);
    }
    this.structs.set(name, fields);
  }

  readFile(root: Node): void {
    const { functions, others } = declarations(root, FILE_ITEMS);
    others.filter((n) => n.type === 'struct_item').forEach((s) => this.struct(s));
    others.filter((n) => n.type === 'const_item').forEach((c) => this.visit(c));
    functions.forEach((f) => this.readFunction(f));
  }

  protected function(node: Node): void {
    for (const p of parts(node.childForFieldName('parameters')!)) {
      const pattern = p.childForFieldName('pattern');
      const type = p.childForFieldName('type');
      if (pattern && type) this.bind(pattern, this.parameter(type));
    }
    this.visit(node.childForFieldName('body'));
  }

  protected keyOf(node: Node): string | undefined {
    if (node.type === 'identifier') return node.text;
    if (node.type === 'field_expression') {
      const base = this.keyOf(node.childForFieldName('value')!);
      return base && `${base}.${node.childForFieldName('field')!.text}`;
    }
    if (node.type === 'type_cast_expression' || node.type === 'reference_expression') return this.keyOf(node.childForFieldName('value')!);
    if (node.type === 'parenthesized_expression') return this.keyOf(parts(node)[0]!);
    return node.type === 'unary_expression' && node.child(0)?.type === '*' ? this.keyOf(parts(node)[0]!) : undefined;
  }

  private parameter(type: Node): Value | undefined {
    const bare = type.type === 'reference_type' ? type.childForFieldName('type')! : type;
    const name = lastName(bare);
    if (name === 'HttpRequest' || name === 'Request') return { kind: 'handle', name: 'request' };
    return bare.type === 'generic_type' && EXTRACTORS.has(name) ? this.ofType(bare) : undefined;
  }

  /** A value of this type, all of it from the request. */
  private ofType(type: Node, depth = 0): Value | undefined {
    if (depth > 5) return undefined;
    if (type.type === 'reference_type') return this.ofType(type.childForFieldName('type')!, depth + 1);
    if (type.type === 'tuple_type') return { kind: 'tuple', items: parts(type).map((t) => this.ofType(t, depth + 1)) };
    const name = lastName(type);
    if (INT_TYPES[name]) return fullRange(INT_TYPES[name]!);
    if (TEXT_TYPES.has(name)) return TEXT;
    if (MAP_TYPES.has(name)) return TEXTS;
    if (type.type === 'generic_type' && WRAPPERS.has(name)) {
      const inner = parts(type.childForFieldName('type_arguments')!).find((t) => t.type !== 'lifetime');
      return inner && this.ofType(inner, depth + 1);
    }
    return this.structs.has(name) ? { kind: 'record', type: name } : undefined;
  }

  /** `value` where the source writes the type it must have. */
  private typed(value: Value | undefined, type: Node | null): Value | undefined {
    if (value?.kind !== 'number') return value;
    const int = type ? INT_TYPES[this.innerTypeName(type)] : undefined;
    return int ? fullRange(int) : undefined;
  }

  private innerTypeName(type: Node): string {
    const name = lastName(type);
    if (type.type !== 'generic_type' || !WRAPPERS.has(name)) return name;
    const inner = parts(type.childForFieldName('type_arguments')!)[0];
    return inner ? lastName(inner) : name;
  }

  private bind(pattern: Node, value: Value | undefined): void {
    switch (pattern.type) {
      case 'identifier':
      case 'shorthand_field_identifier':
        this.declare(pattern.text, value);
        return;
      case 'tuple_struct_pattern': {
        const inner = parts(pattern).slice(1);
        const failed = lastName(pattern.childForFieldName('type')) === 'Err';
        inner.forEach((p) => this.bind(p, failed ? undefined : value));
        return;
      }
      case 'tuple_pattern':
        parts(pattern).forEach((p, i) => this.bind(p, value?.kind === 'tuple' ? value.items[i] : undefined));
        return;
      case 'struct_pattern':
        parts(pattern).filter((p) => p.type === 'field_pattern').forEach((p) => this.bindField(p, value));
        return;
      case 'captured_pattern':
        this.bind(parts(pattern)[0]!, this.within(value, parts(pattern)[1]!));
        return;
      case 'mut_pattern':
      case 'ref_pattern':
      case 'reference_pattern':
      case 'match_pattern': {
        const inner = parts(pattern).find((p) => p.type !== 'mutable_specifier');
        if (inner) this.bind(inner, value);
      }
    }
  }

  private bindField(pattern: Node, value: Value | undefined): void {
    const name = pattern.childForFieldName('name')!;
    const member = value?.kind === 'record' ? this.member(value.type, name.text) : undefined;
    this.bind(pattern.childForFieldName('pattern') ?? name, member);
  }

  private member(struct: string, field: string): Value | undefined {
    const type = this.structs.get(struct)?.get(field);
    return type && this.ofType(type);
  }

  /** `value` known to match a literal or range pattern. */
  private within(value: Value | undefined, pattern: Node): Value | undefined {
    if (value?.kind !== 'int') return value;
    if (pattern.type === 'integer_literal') return literal(pattern.text);
    if (pattern.type !== 'range_pattern') return value;
    const low = pattern.childForFieldName('left');
    const high = pattern.childForFieldName('right');
    const atLeast = low ? bounded(value, 'lower', this.visit(low), false) : value;
    if (!high || atLeast.kind !== 'int') return atLeast;
    return bounded(atLeast, 'upper', this.visit(high), pattern.children.some((c) => c?.type === '..'));
  }

  private statement(node: Node): Value | undefined {
    const value = this.visit(parts(node)[0] ?? null);
    return node.child(node.childCount - 1)?.type === ';' ? undefined : value;
  }

  private blockValue(node: Node): Value | undefined {
    let value: Value | undefined;
    for (const child of parts(node)) {
      if (!this.env) return undefined;
      value = this.visit(child);
    }
    return value;
  }

  private leave(node: Node): undefined {
    this.visitAll(parts(node));
    this.stop();
    return undefined;
  }

  private unary(node: Node): Value | undefined {
    const value = this.visit(parts(node)[0] ?? null);
    const op = node.child(0)?.type;
    if (op === '-' && value?.kind === 'const') return constant(-value.value);
    return op === '*' ? value : undefined;
  }

  /** `validate(n)?` goes on only when the check passed. */
  private propagated(node: Node): Value | undefined {
    const value = this.visit(parts(node)[0] ?? null);
    this.trustChecked(value);
    return value?.kind === 'check' ? undefined : value;
  }

  private cast(node: Node): Value | undefined {
    const from = node.childForFieldName('value')!;
    const value = this.visit(from);
    const name = node.childForFieldName('type')!.text;
    const type = INT_TYPES[name];
    return type ? this.conversion(node, from, value, type, NARROW_TYPES.has(name) ? `as ${name}` : undefined) : undefined;
  }

  /** `u32::MAX`. */
  private typeLimit(node: Node): Value | undefined {
    const type = INT_TYPES[lastName(node.childForFieldName('path'))];
    if (!type) return undefined;
    const name = node.childForFieldName('name')!.text;
    if (name === 'MAX') return constant(2 ** (type.signed ? type.width - 1 : type.width) - 1);
    return name === 'MIN' ? constant(type.signed ? -(2 ** (type.width - 1)) : 0) : undefined;
  }

  private field(node: Node): Value | undefined {
    const value = this.visit(node.childForFieldName('value'));
    const key = this.keyOf(node);
    const known = key ? this.lookup(key) : undefined;
    if (known) return known;
    const name = node.childForFieldName('field')!.text;
    if (value?.kind === 'record') return this.member(value.type, name);
    if (value?.kind === 'tuple') return value.items[Number(name)];
    // The `.0` of an extractor is what it holds.
    return name === '0' ? value : undefined;
  }

  private index(node: Node): Value | undefined {
    const [value] = this.visitAll(parts(node));
    return value?.kind === 'texts' ? TEXT : undefined;
  }

  private call(node: Node): Value | undefined {
    let fn = node.childForFieldName('function')!;
    const turbofish = fn.type === 'generic_function' ? fn.childForFieldName('type_arguments') : null;
    if (fn.type === 'generic_function') fn = fn.childForFieldName('function')!;
    const args = parts(node.childForFieldName('arguments')!);
    if (fn.type === 'field_expression') return this.methodCall(fn, args, turbofish);
    const values = this.visitAll(args);
    if (!this.env) return undefined;
    return this.freeCall(node, fn, args, values);
  }

  private freeCall(node: Node, fn: Node, args: Node[], values: Array<Value | undefined>): Value | undefined {
    const name = lastName(fn);
    const owner = lastName(fn.childForFieldName('path'));
    if (name === 'with_capacity' && CONTAINERS.has(owner)) {
      this.allocation(node, values[0], 'with_capacity');
      return undefined;
    }
    if (name === 'Some' || name === 'Ok') return values[0];
    if (name === 'Err') return undefined;
    if (name === 'min' && args.length === 2) return this.smaller(values);
    if (name === 'max' && args.length === 2) return this.larger(values);
    if (INT_TYPES[owner]) return this.madeInt(INT_TYPES[owner]!, name, values[0]);
    return this.unknownCall(args, values);
  }

  /** `u32::try_from(n)`, `usize::from(n)`, `u64::from_str_radix(s, 16)`: a value that fits the type. */
  private madeInt(type: IntType, name: string, value: Value | undefined): Value | undefined {
    if (value?.kind === 'text') return name.startsWith('from_str') ? fullRange(type) : undefined;
    if (value?.kind !== 'int' || (name !== 'try_from' && name !== 'from')) return undefined;
    return convert({ ...value, nonNegative: value.nonNegative || !type.signed }, type).value;
  }

  private methodCall(fn: Node, args: Node[], turbofish: Node | null): Value | undefined {
    const target = fn.childForFieldName('value')!;
    const method = fn.childForFieldName('field')!.text;
    const receiver = this.visit(target);
    const closure = args.find((a) => a.type === 'closure_expression');
    const values = args.map((a) => (a === closure ? undefined : this.visit(a)));
    if (!this.env) return undefined;
    if (closure) return this.closureCall(method, closure, receiver, values);
    if (!receiver) return this.unknownCall(args, values);
    if (method === 'unwrap_or') return joinValues(receiver, values[0]);
    if (SAME.has(method)) return receiver;
    if (receiver.kind === 'int') return this.intMethod(target, receiver, method, values);
    return this.readMethod(receiver, method, turbofish);
  }

  /** Methods of texts, maps of texts and the request. */
  private readMethod(receiver: Value, method: string, turbofish: Node | null): Value | undefined {
    if (receiver.kind === 'text') {
      if (method !== 'parse') return SAME_TEXT.has(method) ? TEXT : undefined;
      return turbofish ? this.typed({ kind: 'number' }, parts(turbofish)[0] ?? null) : { kind: 'number' };
    }
    if (receiver.kind === 'texts') return method === 'get' || method === 'query' ? TEXT : undefined;
    return receiver.kind === 'handle' ? REQUEST_READS[method] : undefined;
  }

  private intMethod(target: Node, value: IntValue, method: string, values: Array<Value | undefined>): Value | undefined {
    if (method === 'min') return this.smaller([value, values[0]]);
    if (method === 'max') return this.larger([value, values[0]]);
    if (method === 'clamp') return this.smaller([value, values[1]]);
    if (method === 'pow') return values[0]?.kind === 'const' ? power(value, values[0].value) : TRUSTED;
    const op = ARITHMETIC[SAFE_ARITHMETIC_RE.exec(method)?.[1] ?? ''];
    if (op) {
      const result = binary(op, value, values[0]);
      return result?.kind === 'int' ? { ...result, wraps: value.wraps } : result;
    }
    const key = this.testedKey(target);
    return key ? { kind: 'check', keys: [key] } : undefined;
  }

  /** `n.checked_mul(8).is_none()` is a test of `n`. */
  private testedKey(target: Node): string | undefined {
    let node = target;
    while (node.type === 'call_expression') {
      const fn = node.childForFieldName('function')!;
      if (fn.type !== 'field_expression') return undefined;
      node = fn.childForFieldName('value')!;
    }
    return this.keyOf(node);
  }

  /** `opt.map(|v| …)`, `.and_then`, `.filter`: the closure gets the value inside. */
  private closureCall(method: string, closure: Node, receiver: Value | undefined, values: Array<Value | undefined>): Value | undefined {
    if (SAME.has(method)) {
      this.closure(closure, undefined);
      return receiver;
    }
    if (method === 'filter') return this.filtered(closure, receiver);
    const result = this.closure(closure, receiver);
    if (method === 'map_or') return joinValues(result, values[0]);
    return method === 'map' || method === 'and_then' || method === 'map_or_else' ? result : undefined;
  }

  private closure(node: Node, argument: Value | undefined): Value | undefined {
    return this.isolated(() => {
      const [first, ...rest] = parts(node.childForFieldName('parameters')!);
      if (first) this.bind(closurePattern(first), argument);
      rest.forEach((p) => this.bind(closurePattern(p), undefined));
      return this.visit(node.childForFieldName('body'));
    });
  }

  private filtered(node: Node, receiver: Value | undefined): Value | undefined {
    return this.isolated(() => {
      const first = parts(node.childForFieldName('parameters')!)[0];
      const pattern = first && closurePattern(first);
      if (!pattern) return receiver;
      this.bind(pattern, receiver);
      const name = pattern.type === 'identifier' ? pattern.text : parts(pattern)[0]?.text ?? '';
      const body = node.childForFieldName('body')!;
      if (body.type === 'block') return TRUSTED;
      return this.condition(body).yes?.get(name);
    });
  }

  private letDeclaration(node: Node): undefined {
    const pattern = node.childForFieldName('pattern')!;
    const value = this.typed(this.visit(node.childForFieldName('value')), node.childForFieldName('type'));
    const otherwise = node.childForFieldName('alternative');
    if (otherwise && this.env) {
      const { yes, no } = this.both();
      this.branches([{ from: yes, run: () => undefined }, { from: no, run: () => this.visit(otherwise) }]);
    }
    this.bind(pattern, value);
    return undefined;
  }

  private assignment(node: Node): undefined {
    const left = node.childForFieldName('left')!;
    const right = this.visit(node.childForFieldName('right'));
    const old = this.visit(left);
    const key = this.keyOf(left);
    const op = operatorOf(node);
    if (key) this.assign(key, (op.length > 1 ? binary(op.slice(0, -1), old, right) : right) ?? TRUSTED);
    return undefined;
  }

  protected override condition(node: Node): Branches {
    if (node.type === 'let_condition') {
      const value = this.visit(node.childForFieldName('value'));
      const out = this.both();
      this.env = out.yes;
      if (this.env) this.bind(node.childForFieldName('pattern')!, value);
      return { yes: this.env, no: out.no };
    }
    if (node.type !== 'let_chain') return super.condition(node);
    let no: Env | null = null;
    for (const c of parts(node)) {
      if (!this.env) break;
      const next = this.condition(c);
      no = no ?? next.no;
      this.env = next.yes;
    }
    return { yes: this.env, no };
  }

  private ifExpression(node: Node): Value | undefined {
    return this.scoped(() => {
      const { yes, no } = this.condition(node.childForFieldName('condition')!);
      return this.branches([
        { from: yes, run: () => this.visit(node.childForFieldName('consequence')) },
        { from: no, run: () => this.visit(node.childForFieldName('alternative')) },
      ]);
    });
  }

  private matchExpression(node: Node): Value | undefined {
    const subject = node.childForFieldName('value')!;
    const value = this.visit(subject);
    const key = this.keyOf(subject);
    let rest = this.env;
    const runs: Array<{ from: Env | null; run: () => Value | undefined }> = [];
    for (const arm of parts(node.childForFieldName('body')!)) {
      const pattern = arm.childForFieldName('pattern');
      if (!rest || !pattern) continue;
      const { from, next } = this.arm(rest, pattern, key, value);
      rest = next;
      runs.push({ from, run: () => this.scoped(() => this.visit(arm.childForFieldName('value'))) });
    }
    return this.branches(runs);
  }

  /** The state inside one arm, and the one the next arm starts from. */
  private arm(before: Env, pattern: Node, key: string | undefined, value: Value | undefined): { from: Env | null; next: Env | null } {
    const guard = pattern.childForFieldName('condition');
    const shape = parts(pattern).find((p) => p.id !== guard?.id);
    const next = new Map(before);
    this.env = before;
    if (key && shape) this.assign(key, this.within(value, shape));
    if (shape) this.bind(shape, value);
    if (!guard) return { from: this.env, next };
    const { yes, no } = this.condition(guard);
    // `n if n > MAX => return …`: the arms after it see what the guard let through.
    const name = shape?.type === 'identifier' ? shape.text : undefined;
    const left = name && no?.get(name);
    if (key && left) next.set(key, left);
    return { from: yes, next };
  }

  private repeat(node: Node, head: () => Branches): undefined {
    this.scoped(() => this.loop(head, () => { this.visit(node.childForFieldName('body')); }));
    return undefined;
  }

  private forExpression(node: Node): undefined {
    this.visit(node.childForFieldName('value'));
    return this.repeat(node, () => {
      const out = this.both();
      if (out.yes) this.bind(node.childForFieldName('pattern')!, undefined);
      return out;
    });
  }

  private macro(node: Node): undefined {
    const name = lastName(node.childForFieldName('macro'));
    const tokens = (parts(node).find((c) => c.type === 'token_tree')?.children ?? []).filter((c): c is Node => c !== null).slice(1, -1);
    if (name === 'vec') this.vec(node, tokens);
    else if (ENDING_MACROS.has(name)) this.stop();
    else if (CHECKING_MACROS.has(name)) this.checkTokens(tokens);
    return undefined;
  }

  /** `vec![value; size]`. */
  private vec(node: Node, tokens: Node[]): void {
    const at = tokens.findIndex((t) => t.type === ';');
    if (at >= 0) this.allocation(node, this.tokenValue(tokens.slice(at + 1)), 'vec![v; size]');
  }

  /** `assert!(n <= MAX && …, "message")`. */
  private checkTokens(tokens: Node[]): void {
    const end = tokens.findIndex((t) => t.type === ',');
    const tests = end < 0 ? tokens : tokens.slice(0, end);
    if (tests.some((t) => t.type === '||')) return;
    for (const test of split(tests, (t) => t === '&&')) {
      const at = test.findIndex((t) => /^(?:[<>]=?|==)$/.test(t.type));
      if (at < 0) continue;
      const side = (part: Node[]): { key?: string; value?: Value } => ({ key: tokenKey(part), value: this.tokenValue(part) });
      this.env = this.compare(test[at]!.type, side(test.slice(0, at)), side(test.slice(at + 1))).yes;
    }
  }

  /** The value of an expression inside a macro, which the grammar leaves as tokens. */
  private tokenValue(tokens: Node[]): Value | undefined {
    for (const ops of ['<<', '+', '*']) {
      const operands = split(tokens, (t) => t === ops);
      if (operands.length > 1) return operands.map((o) => this.tokenValue(o)).reduce((a, b) => binary(ops, a, b));
    }
    const as = tokens.findIndex((t) => t.type === 'as');
    if (as > 0) {
      const type = INT_TYPES[tokens[as + 1]?.text ?? ''];
      const value = this.tokenValue(tokens.slice(0, as));
      return type && value?.kind === 'int' ? convert(value, type).value : value;
    }
    const only = tokens.length === 1 ? tokens[0]! : undefined;
    if (only?.type === 'integer_literal') return literal(only.text);
    if (only?.type === 'token_tree') return this.tokenValue(only.children.filter((c): c is Node => c !== null).slice(1, -1));
    const key = tokenKey(tokens);
    return key ? this.path(key) : undefined;
  }

  private path(key: string): Value | undefined {
    const known = this.lookup(key);
    if (known || !key.includes('.')) return known;
    const [base, field] = key.split('.') as [string, string];
    const owner = this.lookup(base);
    return owner?.kind === 'record' ? this.member(owner.type, field) : undefined;
  }
}

function closurePattern(node: Node): Node {
  return node.type === 'parameter' ? node.childForFieldName('pattern')! : node;
}

function power(value: IntValue, exponent: number): Value | undefined {
  let out: Value | undefined = value;
  for (let i = 1; i < Math.min(exponent, 130); i++) out = binary('*', out, value);
  return out;
}

function split(tokens: Node[], at: (type: string) => boolean): Node[][] {
  const out: Node[][] = [[]];
  for (const t of tokens) {
    if (at(t.type)) out.push([]);
    else out[out.length - 1]!.push(t);
  }
  return out;
}

/** `n` or `p.count`. */
function tokenKey(tokens: Node[]): string | undefined {
  const names = tokens.filter((t) => t.type !== '.');
  const plain = tokens.length === names.length * 2 - 1 && names.length <= 2 && names.every((t) => t.type === 'identifier');
  return plain ? names.map((t) => t.text).join('.') : undefined;
}
