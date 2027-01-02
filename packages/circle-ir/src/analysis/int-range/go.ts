/** Go side of the integer range walk: `net/http`, gorilla, chi, gin, echo and fiber handlers. */

import type { Node } from 'web-tree-sitter';
import { TEXT, TEXTS, binary, constant, fullRange, joinValues, type IntType, type Value } from './values.js';
import { RangeWalker, declarations, operatorOf, parts, type Branches } from './walker.js';

const INT_TYPES: Readonly<Record<string, IntType>> = {
  int: { width: 64, signed: true }, int8: { width: 8, signed: true }, int16: { width: 16, signed: true },
  int32: { width: 32, signed: true }, int64: { width: 64, signed: true },
  uint: { width: 64, signed: false }, uint8: { width: 8, signed: false }, uint16: { width: 16, signed: false },
  uint32: { width: 32, signed: false }, uint64: { width: 64, signed: false }, uintptr: { width: 64, signed: false },
  rune: { width: 32, signed: true }, byte: { width: 8, signed: false },
};
/** Conversions to these are reported (#2058). */
const NARROW_TYPES: ReadonlySet<string> = new Set(['int8', 'int16', 'int32', 'uint8', 'uint16', 'uint32', 'uint']);
/** `byte(n)` and `rune(n)` cut a number down on purpose more often than not. */
const QUIET_TYPES: ReadonlySet<string> = new Set(['byte', 'rune']);

const PARAM_HANDLES: Readonly<Record<string, string>> = {
  'http.Request': 'request', 'gin.Context': 'context', 'echo.Context': 'context', 'fiber.Ctx': 'context',
};
const FIELDS: Readonly<Record<string, Value>> = {
  'request.URL': { kind: 'handle', name: 'url' }, 'request.Form': TEXTS, 'request.PostForm': TEXTS, 'request.Header': TEXTS, 'request.Body': { kind: 'handle', name: 'body' },
  'url.RawQuery': TEXT, 'url.Path': TEXT, 'context.Request': { kind: 'handle', name: 'request' },
};
const TEXT_METHODS: ReadonlySet<string> = new Set([
  'request.FormValue', 'request.PostFormValue', 'request.PathValue', 'texts.Get',
  'context.Query', 'context.DefaultQuery', 'context.GetQuery', 'context.Param', 'context.PostForm', 'context.DefaultPostForm',
  'context.GetPostForm', 'context.GetHeader', 'context.QueryParam', 'context.FormValue', 'context.Params', 'context.Get',
]);
const METHODS: Readonly<Record<string, Value>> = {
  'url.Query': TEXTS, 'context.Request': { kind: 'handle', name: 'request' }, 'context.QueryParams': TEXTS,
  'context.QueryInt': fullRange({ width: 64, signed: true }), 'context.ParamsInt': fullRange({ width: 64, signed: true }),
};
const MATH: Readonly<Record<string, number>> = {
  MaxInt8: 127, MaxInt16: 32767, MaxInt32: 2147483647, MaxInt64: 2 ** 63, MaxInt: 2 ** 63,
  MaxUint8: 255, MaxUint16: 65535, MaxUint32: 4294967295, MaxUint64: 2 ** 64, MaxUint: 2 ** 64,
  MinInt8: -128, MinInt16: -32768, MinInt32: -2147483648, MinInt64: -(2 ** 63), MinInt: -(2 ** 63),
};
const CONSTANTS: ReadonlySet<string> = new Set(['const_declaration']);
/** Calls that do not come back. */
const ENDS: ReadonlySet<string> = new Set(['panic', 'os.Exit', 'log.Fatal', 'log.Fatalf', 'log.Fatalln', 'log.Panic', 'log.Panicf', 'log.Panicln', 'runtime.Goexit']);

function literal(text: string): Value | undefined {
  const plain = text.replace(/_/g, '');
  const value = Number(/^0[0-7]+$/.test(plain) ? `0o${plain.slice(1)}` : plain);
  return Number.isFinite(value) ? constant(value) : undefined;
}

export class GoRangeWalker extends RangeWalker {
  protected readonly handlers: Readonly<Record<string, (node: Node) => Value | undefined>> = {
    int_literal: (n) => literal(n.text),
    float_literal: (n) => literal(n.text),
    identifier: (n) => this.lookup(n.text),
    parenthesized_expression: (n) => this.visit(parts(n)[0] ?? null),
    unary_expression: (n) => this.unary(n),
    binary_expression: (n) => this.operation(n),
    selector_expression: (n) => this.selector(n),
    index_expression: (n) => this.index(n),
    call_expression: (n) => this.call(n),
    func_literal: (n) => this.functionLiteral(n),
    block: (n) => this.scoped(() => this.sequence(n)),
    statement_list: (n) => this.sequence(n),
    short_var_declaration: (n) => this.assignment(n, true),
    assignment_statement: (n) => this.assignment(n, false),
    var_spec: (n) => this.valueSpec(n),
    const_spec: (n) => this.valueSpec(n),
    inc_statement: (n) => this.step(n, '+'),
    dec_statement: (n) => this.step(n, '-'),
    if_statement: (n) => this.scoped(() => this.ifStatement(n)),
    for_statement: (n) => this.scoped(() => this.forStatement(n)),
    expression_switch_statement: (n) => this.scoped(() => this.switchStatement(n)),
    type_switch_statement: (n) => this.scoped(() => this.caseBranches(n)),
    select_statement: (n) => this.scoped(() => this.caseBranches(n)),
    return_statement: (n) => this.leave(n),
    goto_statement: (n) => this.leave(n),
    continue_statement: (n) => this.leave(n),
    break_statement: () => { this.leaveLoop(); return undefined; },
  };

  readFile(root: Node): void {
    const { functions, others } = declarations(root, CONSTANTS);
    others.forEach((c) => this.visit(c));
    functions.forEach((f) => this.readFunction(f));
  }

  protected function(node: Node): void {
    this.parameters(node);
    this.visit(node.childForFieldName('body'));
  }

  protected keyOf(node: Node): string | undefined {
    if (node.type === 'identifier') return node.text;
    if (node.type === 'parenthesized_expression') return this.keyOf(parts(node)[0]!);
    if (node.type !== 'call_expression') return undefined;
    // `int64(n) > max` is a check of `n`.
    const fn = node.childForFieldName('function');
    const arg = parts(node.childForFieldName('arguments')!)[0];
    return fn?.type === 'identifier' && INT_TYPES[fn.text] && arg ? this.keyOf(arg) : undefined;
  }

  private parameters(node: Node): void {
    for (const p of parts(node.childForFieldName('parameters')!)) {
      const type = p.childForFieldName('type')?.text.replace(/^\*/, '') ?? '';
      const handle = PARAM_HANDLES[type];
      for (const name of p.childrenForFieldName('name')) {
        if (name) this.declare(name.text, handle ? { kind: 'handle', name: handle } : undefined);
      }
    }
  }

  private functionLiteral(node: Node): undefined {
    this.isolated(() => this.function(node));
    return undefined;
  }

  private sequence(node: Node): undefined {
    for (const child of parts(node)) {
      if (!this.env) break;
      this.visit(child);
    }
    return undefined;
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
    return op === '+' ? value : undefined;
  }

  private selector(node: Node): Value | undefined {
    const operand = node.childForFieldName('operand')!;
    const field = node.childForFieldName('field')!.text;
    const value = this.visit(operand);
    if (value?.kind === 'handle') return FIELDS[`${value.name}.${field}`];
    if (!value && operand.type === 'identifier' && operand.text === 'math' && MATH[field] !== undefined) return constant(MATH[field]!);
    return undefined;
  }

  private index(node: Node): Value | undefined {
    const value = this.visit(node.childForFieldName('operand'));
    this.visit(node.childForFieldName('index'));
    return value?.kind === 'texts' || value?.kind === 'text' ? TEXT : undefined;
  }

  private call(node: Node): Value | undefined {
    const fn = node.childForFieldName('function')!;
    const args = parts(node.childForFieldName('arguments')!);
    const receiver = fn.type === 'selector_expression' ? this.visit(fn.childForFieldName('operand')) : undefined;
    if (fn.type !== 'selector_expression' && fn.type !== 'identifier') this.visit(fn);
    const values = this.visitAll(args);
    if (!this.env) return undefined;
    const method = fn.childForFieldName('field')?.text;
    if (receiver && method) return this.method(receiver, method);
    const name = fn.type === 'identifier' || fn.type === 'selector_expression' ? fn.text : '';
    if (ENDS.has(name)) { this.stop(); return undefined; }
    return this.namedCall(node, name, args, values);
  }

  private method(receiver: Value, method: string): Value | undefined {
    const owner = receiver.kind === 'handle' ? receiver.name : receiver.kind;
    return TEXT_METHODS.has(`${owner}.${method}`) ? TEXT : METHODS[`${owner}.${method}`];
  }

  protected namedCall(node: Node, name: string, args: Node[], values: Array<Value | undefined>): Value | undefined {
    if (name === 'make') return this.make(node, args, values);
    const type = args.length === 1 ? INT_TYPES[name] : undefined;
    if (type) {
      if (QUIET_TYPES.has(name)) return undefined;
      return this.conversion(node, args[0]!, values[0], type, NARROW_TYPES.has(name) ? `${name}(...)` : undefined);
    }
    if (name === 'min') return this.smaller(values);
    if (name === 'max') return this.larger(values);
    if (name.startsWith('strconv.')) return this.parsed(name.slice('strconv.'.length), args, values);
    if (name.startsWith('strings.')) return values.some((v) => v?.kind === 'text') ? TEXT : undefined;
    if (name === 'mux.Vars') return values[0]?.kind === 'handle' ? TEXTS : undefined;
    if (name === 'chi.URLParam') return values[0]?.kind === 'handle' ? TEXT : undefined;
    return this.unknownCall(args, values);
  }

  /** `strconv` calls. The bit size given to them is already a range check. */
  private parsed(name: string, args: Node[], values: Array<Value | undefined>): Value | undefined {
    if (values[0]?.kind !== 'text') return undefined;
    if (name === 'Atoi') return fullRange(INT_TYPES.int!);
    if (name !== 'ParseInt' && name !== 'ParseUint') return undefined;
    const size = args[2]?.text === 'strconv.IntSize' ? 64 : values[2]?.kind === 'const' ? values[2].value || 64 : undefined;
    if (size === undefined) return undefined;
    const value = fullRange({ width: 64, signed: name === 'ParseInt' });
    return { ...value, bits: Math.min(value.bits, value.signed ? size - 1 : size) };
  }

  private make(node: Node, args: Node[], values: Array<Value | undefined>): undefined {
    if (args[0]?.type !== 'slice_type') return undefined;
    const api = args.length > 2 ? 'make([]T, len, cap)' : 'make([]T, size)';
    for (const size of values.slice(1)) this.allocation(node, size, api);
    return undefined;
  }

  private assignment(node: Node, declares: boolean): undefined {
    const left = parts(node.childForFieldName('left')!);
    const right = parts(node.childForFieldName('right')!);
    const op = operatorOf(node);
    if (op.length > 1) {
      this.store(left[0]!, binary(op.slice(0, -1), this.visit(left[0]!), this.visit(right[0]!)), false);
      return undefined;
    }
    const values = this.visitAll(right);
    left.forEach((target, i) => this.store(target, left.length === right.length || i === 0 ? values[i] : this.companion(values[0]), declares));
    return undefined;
  }

  /** The second result of a call: `ok` or `err` of a check is the check too. */
  private companion(first: Value | undefined): Value | undefined {
    return first?.kind === 'check' ? first : undefined;
  }

  private store(target: Node, value: Value | undefined, declares: boolean): void {
    if (target.type !== 'identifier') this.visit(target);
    else if (declares) this.declare(target.text, value);
    else this.assign(target.text, value);
  }

  private valueSpec(node: Node): undefined {
    const values = node.childForFieldName('value');
    const read = values ? this.visitAll(parts(values)) : [];
    const names = node.childrenForFieldName('name').filter((n) => n?.type === 'identifier');
    names.forEach((name, i) => this.declare(name!.text, read[i]));
    return undefined;
  }

  private step(node: Node, op: string): undefined {
    const target = parts(node)[0]!;
    const value = this.visit(target);
    if (value) this.store(target, binary(op, value, constant(1)), false);
    return undefined;
  }

  private ifStatement(node: Node): undefined {
    this.visit(node.childForFieldName('initializer'));
    if (!this.env) return undefined;
    const { yes, no } = this.condition(node.childForFieldName('condition')!);
    this.branches([
      { from: yes, run: () => this.visit(node.childForFieldName('consequence')) },
      { from: no, run: () => this.visit(node.childForFieldName('alternative')) },
    ]);
    return undefined;
  }

  private forStatement(node: Node): undefined {
    const body = node.childForFieldName('body');
    const head = parts(node).find((c) => c.id !== body?.id);
    const clause = head?.type === 'for_clause' ? head : undefined;
    if (clause) this.visit(clause.childForFieldName('initializer'));
    else if (head?.type === 'range_clause') this.rangeClause(head);
    const condition = clause ? clause.childForFieldName('condition') : head?.type === 'range_clause' ? null : head;
    const test = (): Branches => {
      if (condition) return this.condition(condition);
      // `for { }` ends only by a `break`; a range may not run at all.
      return head?.type === 'range_clause' ? this.both() : { yes: this.env, no: null };
    };
    this.loop(test, () => {
      this.visit(body);
      if (clause) this.visit(clause.childForFieldName('update'));
    });
    return undefined;
  }

  private rangeClause(node: Node): void {
    const value = this.visit(node.childForFieldName('right'));
    const names = node.childForFieldName('left');
    const item = value?.kind === 'texts' || value?.kind === 'text' ? TEXT : undefined;
    if (names) parts(names).forEach((n) => this.store(n, item, true));
  }

  private switchStatement(node: Node): undefined {
    this.visit(node.childForFieldName('initializer'));
    const subject = node.childForFieldName('value');
    const value = this.visit(subject);
    const key = subject ? this.keyOf(subject) : undefined;
    this.breakable(() => {
      let rest = this.env;
      const runs: Array<{ from: Branches['yes']; run: () => undefined }> = [];
      let fallback: Node | undefined;
      for (const c of parts(node)) {
        if (c.type === 'default_case') fallback = c;
        if (c.type !== 'expression_case') continue;
        this.env = rest;
        const { yes, no } = this.caseTest(c, subject !== null, key, value);
        rest = no;
        runs.push({ from: yes, run: () => this.caseBody(c) });
      }
      runs.push({ from: rest, run: () => (fallback ? this.caseBody(fallback) : undefined) });
      this.branches(runs);
    });
    return undefined;
  }

  private caseTest(node: Node, hasSubject: boolean, key: string | undefined, value: Value | undefined): Branches {
    const tests = parts(node.childForFieldName('value')!);
    if (!this.env) return { yes: null, no: null };
    if (!hasSubject) return tests.length === 1 ? this.condition(tests[0]!) : this.both();
    const cases = this.visitAll(tests);
    const bound = cases.reduce((a, b) => joinLargest(a, b));
    return this.compare('==', { key, value }, { value: bound });
  }

  private caseBody(node: Node): undefined {
    const body = parts(node).find((c) => c.type === 'statement_list');
    if (body) this.scoped(() => this.visit(body));
    return undefined;
  }

  /** `select` and type switches: any one case runs. */
  private caseBranches(node: Node): undefined {
    const cases = parts(node).filter((c) => c.type.endsWith('_case'));
    parts(node).filter((c) => !cases.includes(c)).forEach((c) => this.visit(c));
    this.breakable(() => {
      const from = this.env;
      const fallback = cases.some((c) => c.type === 'default_case') || node.type === 'select_statement';
      const runs = cases.map((c) => ({ from: from && new Map(from), run: () => this.scoped(() => { this.visitAll(parts(c)); return undefined; }) }));
      if (!fallback || runs.length === 0) runs.push({ from, run: () => undefined });
      this.branches(runs);
    });
    return undefined;
  }
}

/** The largest of several written case values; anything else is not read. */
function joinLargest(a: Value | undefined, b: Value | undefined): Value | undefined {
  if (a?.kind === 'const' && b?.kind === 'const') return a.value > b.value ? a : b;
  return joinValues(a, b);
}
