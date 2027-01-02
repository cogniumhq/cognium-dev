/**
 * Request-sized allocations (`uncontrolled-resource-consumption`, CWE-400):
 * the integer range walk for JavaScript / TypeScript, Python, Java and C#, whose
 * grammars name most nodes and fields alike, and its use for Go.
 */

import type { Node } from 'web-tree-sitter';
import { GoRangeWalker } from './go.js';
import { TEXT, TEXTS, TRUSTED, binary, constant, convert, fullRange, joinValues, type IntType, type Value } from './values.js';
import { RangeWalker, joinEnvs, parts, type Branches, type Env } from './walker.js';

/** From 2^28 elements on, one request can take the memory of a service. */
const LARGE_BITS = 28;

function isLarge(size: Value | undefined): boolean {
  return size?.kind === 'int' && size.bits > LARGE_BITS;
}

const ANY_NUMBER: IntType = { width: 64, signed: true };
const int = (width: number, signed = true): IntType => ({ width, signed });

interface SizeLanguage {
  /** Paths whose members come from the request. */
  inputs: RegExp;
  /** Calls that return request text, as `receiver.method`. */
  inputCalls?: RegExp;
  /** Parameter annotations that bind a request value. */
  annotations?: ReadonlySet<string>;
  /** Parsers by name, with the type they return. */
  parsers: Readonly<Record<string, IntType>>;
  /** Allocating calls: name to label. The first argument is the size. */
  allocators: Readonly<Record<string, string>>;
  /** Allocators that take a request text unconverted (a JSON number). */
  raw?: RegExp;
  /** `new X(n)`. */
  constructors?: Readonly<Record<string, string>>;
  /** Names of the whole function, not of the block. */
  functionScope?: boolean;
}

const same = (names: string[], type: IntType): Record<string, IntType> => Object.fromEntries(names.map((n) => [n, type]));

const TYPED_ARRAYS = ['Uint8Array', 'Uint8ClampedArray', 'Uint16Array', 'Uint32Array', 'Int8Array', 'Int16Array', 'Int32Array', 'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array'];

const JAVASCRIPT: SizeLanguage = {
  inputs: /^(?:req|request|ctx|ctx\.request)\.(?:query|body|params|headers)$/,
  inputCalls: /^(?:req|request)\.(?:param|get|header)$/,
  parsers: same(['Number', 'parseInt', 'parseFloat', 'Number.parseInt', 'Number.parseFloat', 'Math.floor', 'Math.ceil', 'Math.round', 'Math.trunc', 'Math.abs'], ANY_NUMBER),
  allocators: {
    'Buffer.alloc': 'Buffer.alloc', 'Buffer.allocUnsafe': 'Buffer.allocUnsafe', 'Buffer.allocUnsafeSlow': 'Buffer.allocUnsafeSlow',
    Array: 'new Array', repeat: 'String.prototype.repeat',
  },
  raw: /^(?:Buffer\.|String\.)/,
  constructors: { Array: 'new Array', ArrayBuffer: 'new ArrayBuffer', ...Object.fromEntries(TYPED_ARRAYS.map((n) => [n, `new ${n}`])) },
};

const PYTHON: SizeLanguage = {
  inputs: /^(?:self\.|flask\.)?request\.(?:args|form|values|json|GET|POST|query_params|headers|view_args)$/,
  parsers: same(['int', 'float', 'round', 'abs', 'math.floor', 'math.ceil', 'math.trunc'], ANY_NUMBER),
  allocators: { bytearray: 'bytearray', bytes: 'bytes' },
  functionScope: true,
};

const JAVA: SizeLanguage = {
  inputs: /^(?!)/,
  inputCalls: /^(?:req|request)\.(?:getParameter|getHeader|getQueryString)$/,
  annotations: new Set(['RequestParam', 'PathVariable', 'RequestHeader', 'QueryParam', 'PathParam']),
  parsers: {
    ...same(['Integer.parseInt', 'Integer.valueOf', 'Integer.decode', 'Integer.parseUnsignedInt'], int(32)),
    ...same(['Long.parseLong', 'Long.valueOf', 'Long.decode'], int(64)),
    ...same(['Short.parseShort', 'Short.valueOf'], int(16)), ...same(['Byte.parseByte', 'Byte.valueOf'], int(8)),
  },
  allocators: { 'ByteBuffer.allocate': 'ByteBuffer.allocate', 'ByteBuffer.allocateDirect': 'ByteBuffer.allocateDirect' },
};

const CSHARP: SizeLanguage = {
  inputs: /^(?:this\.)?(?:HttpContext\.|context\.|httpContext\.)?Request\.(?:Query|Form|Headers|RouteValues)$/,
  annotations: new Set(['FromQuery', 'FromRoute', 'FromForm', 'FromHeader']),
  parsers: {
    ...same(['int.Parse', 'Int32.Parse', 'Convert.ToInt32', 'int.TryParse', 'Int32.TryParse'], int(32)),
    ...same(['long.Parse', 'Int64.Parse', 'Convert.ToInt64', 'long.TryParse', 'Int64.TryParse'], int(64)),
    ...same(['uint.Parse', 'Convert.ToUInt32', 'uint.TryParse'], int(32, false)),
    ...same(['short.Parse', 'short.TryParse', 'Convert.ToInt16'], int(16)), ...same(['ushort.Parse', 'ushort.TryParse', 'Convert.ToUInt16'], int(16, false)),
    ...same(['byte.Parse', 'byte.TryParse', 'Convert.ToByte'], int(8, false)),
  },
  allocators: {},
};

const LANGUAGES: Readonly<Record<string, SizeLanguage>> = {
  javascript: JAVASCRIPT, typescript: JAVASCRIPT, tsx: JAVASCRIPT, python: PYTHON, java: JAVA, csharp: CSHARP,
};

/** Integer types written in Java and C# source. */
const TYPES: Readonly<Record<string, IntType>> = {
  int: int(32), long: int(64), short: int(16), byte: int(8), uint: int(32, false), ulong: int(64, false), ushort: int(16, false), sbyte: int(8),
  Integer: int(32), Long: int(64), Short: int(16), Byte: int(8), 'int?': int(32), 'long?': int(64),
};
const MIN_RE = /^(?:Math\.[mM]in|min|_\.min)$/;
const MAX_RE = /^(?:Math\.[mM]ax|max|_\.max)$/;
const CLAMP_RE = /^(?:(?:Math|_|lodash|np)\.)?(?:[cC]lamp|clip)$/;
/** Tests that say nothing of the size. */
const NO_CAP_RE = /^(?:(?:Number\.)?(?:isNaN|isFinite|isInteger|isSafeInteger)|isinstance|type|typeof|len|str|String|print|console\.\w+|Objects\.\w+)$/;
/** Helpers that stop the request when a value is out of range. */
const CHECK_RE = /(?:^|\.)(?:check|validate|assert|ensure|require|verify)\w*$/i;
/** Annotations that bound a bound parameter. */
const BOUND_ANNOTATIONS: ReadonlySet<string> = new Set(['Max', 'Range', 'DecimalMax', 'Size']);
const ENDS: ReadonlySet<string> = new Set(['process.exit', 'sys.exit', 'abort', 'flask.abort', 'System.exit', 'Environment.Exit']);
/** Methods and properties that hand on the value they belong to. */
const SAME: ReadonlySet<string> = new Set([
  'trim', 'strip', 'Trim', 'toString', 'ToString', 'FirstOrDefault', 'First', 'Single', 'Value', 'value', 'intValue', 'longValue', 'valueOf', 'GetValueOrDefault',
]);
/** Members of a request value that are not the value. */
const MEASURES: ReadonlySet<string> = new Set(['length', 'size', 'byteLength', 'Length', 'Count']);
const READ_METHODS: ReadonlySet<string> = new Set(['get', 'pop', 'TryGetValue']);

const OPERATORS: Readonly<Record<string, string>> = { '===': '==', '!==': '!=', '>>>': '>>', '//': '/', and: '&&', or: '||' };
const NOT: ReadonlySet<string> = new Set(['!', 'not']);

/** The first of these fields the node has. */
function field(node: Node, ...names: string[]): Node | null {
  for (const name of names) {
    const child = node.childForFieldName(name);
    if (child) return child;
  }
  return null;
}

function operatorText(node: Node): string {
  const text = field(node, 'operator', 'operators')?.type ?? '';
  return OPERATORS[text] ?? text;
}

/** `a.b.c` for names joined by dots, else undefined. */
function pathOf(node: Node | null, depth = 0): string | undefined {
  if (!node || depth > 4) return undefined;
  if (node.type === 'identifier' || node.type === 'predefined_type' || node.type === 'this' || node.type === 'type_identifier') return node.text;
  const base = MEMBERS.has(node.type) ? pathOf(field(node, 'object', 'expression'), depth + 1) : undefined;
  return base && `${base}.${field(node, 'property', 'attribute', 'field', 'name')?.text ?? '?'}`;
}

const MEMBERS: ReadonlySet<string> = new Set(['member_expression', 'member_access_expression', 'attribute', 'field_access']);

export class SizeWalker extends RangeWalker {
  constructor(private readonly language: SizeLanguage) {
    super();
  }

  protected readonly handlers: Readonly<Record<string, (node: Node) => Value | undefined>> = {
    ...each(['number', 'integer', 'float', 'decimal_integer_literal', 'hex_integer_literal', 'integer_literal'], literal),
    ...each(['identifier'], (n) => this.lookup(n.text)),
    ...each(['parenthesized_expression', 'await_expression', 'await', 'as_expression', 'satisfies_expression', 'non_null_expression', 'checked_expression', 'expression_statement', 'argument'],
      (n) => this.visit(parts(n)[n.type === 'argument' ? parts(n).length - 1 : 0] ?? null)),
    ...each(['cast_expression'], (n) => this.cast(n)),
    ...each(['unary_expression', 'prefix_unary_expression', 'postfix_unary_expression', 'unary_operator', 'update_expression'], (n) => this.unary(n)),
    ...each(['not_operator'], (n) => this.visit(field(n, 'argument'))),
    ...each(['binary_expression', 'binary_operator', 'boolean_operator'], (n) => this.binary(n)),
    ...each(['comparison_operator'], (n) => this.unknownCall(parts(n), this.visitAll(parts(n)))),
    // C# `n is < 0 or > 100`: a test of `n` that is not read further.
    ...each(['is_pattern_expression'], (n) => this.unknownCall(parts(n).slice(0, 1), this.visitAll(parts(n).slice(0, 1)))),
    ...each(['member_expression', 'member_access_expression', 'attribute', 'field_access'], (n) => this.member(n)),
    ...each(['subscript_expression', 'element_access_expression', 'subscript'], (n) => this.element(n)),
    ...each(['call_expression', 'invocation_expression', 'call', 'method_invocation'], (n) => this.call(n)),
    ...each(['new_expression', 'object_creation_expression'], (n) => this.construct(n)),
    ...each(['array_creation_expression'], (n) => this.newArray(n)),
    ...each(['ternary_expression', 'conditional_expression'], (n) => this.ternary(n)),
    ...each(['variable_declarator'], (n) => this.declarator(n)),
    ...each(['assignment_expression', 'assignment', 'augmented_assignment_expression', 'augmented_assignment'], (n) => this.assignment(n)),
    ...each(['block', 'statement_block'], (n) => this.block(n)),
    ...each(['if_statement', 'elif_clause'], (n) => this.ifStatement(n)),
    ...each(['while_statement', 'do_statement', 'for_statement', 'for_in_statement', 'enhanced_for_statement', 'foreach_statement'], (n) => this.repeat(n)),
    ...each(['switch_statement', 'switch_expression'], (n) => this.switchStatement(n)),
    ...each(['match_statement'], (n) => this.anyOf(parts(field(n, 'body') ?? n))),
    ...each(['try_statement', 'try_with_resources_statement'], (n) => this.tryStatement(n)),
    ...each(['assert_statement'], (n) => this.assertion(n)),
    ...each(['return_statement', 'throw_statement', 'throw_expression', 'raise_statement', 'continue_statement'], (n) => this.leave(n)),
    ...each(['break_statement'], () => { this.leaveLoop(); return undefined; }),
    ...each(['arrow_function', 'function_expression', 'function_declaration', 'generator_function', 'generator_function_declaration', 'method_definition',
      'function_definition', 'lambda', 'method_declaration', 'constructor_declaration', 'lambda_expression', 'local_function_statement', 'anonymous_method_expression'],
      (n) => { this.isolated(() => this.function(n)); return undefined; }),
  };

  readFile(root: Node): void {
    this.visit(root);
  }

  protected function(node: Node): void {
    const list = field(node, 'parameters', 'parameter');
    const names = list ? (list.type === 'identifier' ? [list] : parts(list)) : [];
    for (const p of names) this.parameter(p);
    this.visit(field(node, 'body') ?? parts(node).find((c) => c.type === 'arrow_expression_clause') ?? null);
  }

  /** A parameter hides the outer name; one bound to the request by annotation is followed. */
  private parameter(node: Node): void {
    const name = node.type === 'identifier' ? node : field(node, 'name', 'pattern') ?? parts(node).find((c) => c.type === 'identifier');
    if (name?.type === 'identifier') this.declare(name.text, this.boundParameter(node));
    else if (name) this.bind(name, undefined);
  }

  private boundParameter(node: Node): Value | undefined {
    const bound = this.language.annotations;
    if (!bound) return undefined;
    const marks = annotationNames(node);
    if (!marks.some((m) => bound.has(m)) || marks.some((m) => BOUND_ANNOTATIONS.has(m))) return undefined;
    const type = TYPES[field(node, 'type')?.text ?? ''];
    return type ? fullRange(type) : TEXT;
  }

  protected keyOf(node: Node): string | undefined {
    if (node.type === 'parenthesized_expression' || node.type === 'non_null_expression' || node.type === 'argument') {
      const inner = parts(node)[0];
      return inner && this.keyOf(inner);
    }
    if (node.type === 'cast_expression') return this.keyOf(field(node, 'value')!);
    const arg = CALLS.has(node.type) && this.language.parsers[pathOf(field(node, 'function')) ?? ''] ? parts(field(node, 'arguments')!)[0] : undefined;
    return arg ? this.keyOf(arg) : pathOf(node);
  }

  protected override allocation(node: Node, size: Value | undefined, api: string): void {
    const raw = size?.kind === 'text' && this.language.raw?.test(api);
    if (raw || isLarge(size)) this.report(node, 'tainted-allocation', api);
  }

  private cast(node: Node): Value | undefined {
    const value = this.visit(field(node, 'value'));
    const type = TYPES[field(node, 'type')?.text ?? ''];
    return value?.kind === 'int' && type ? convert(value, type).value : value;
  }

  private unary(node: Node): Value | undefined {
    const op = node.children.find((c) => c && !c.isNamed)?.type ?? '';
    const target = parts(node)[0]!;
    const value = this.visit(target);
    if (op === '++' || op === '--') {
      this.store(target, binary(op[0]!, value, constant(1)));
      return value;
    }
    if (op === '-' && value?.kind === 'const') return constant(-value.value);
    if (op === '!') return value?.kind === 'check' ? value : undefined;
    // `+req.query.n` makes the text a number.
    return op === '+' && value?.kind === 'text' ? fullRange(ANY_NUMBER) : op === 'typeof' ? undefined : value;
  }

  private binary(node: Node): Value | undefined {
    const op = operatorText(node);
    const left = field(node, 'left')!;
    const right = field(node, 'right')!;
    if (op === '&&') return this.connectedTests(node);
    const values = [this.visit(left), this.visit(right)];
    if (COMPARISONS.has(op) || (op === '||' && values[0]?.kind === 'check')) return this.unknownCall([left, right], values) ?? mergedCheck(values);
    // `req.query.n || 10`
    if (op === '||' || op === '??') return joinValues(values[0], values[1]);
    if (op === '*' && this.language === PYTHON) this.repetition(node, [left, right], values);
    return binary(op, number(values[0]), number(values[1]));
  }

  /** `[0] * n`, `b'x' * n`: as many elements as the request asks for. */
  private repetition(node: Node, sides: Node[], values: Array<Value | undefined>): void {
    const at = sides.findIndex((s) => SEQUENCES.has(s.type));
    if (at >= 0) this.allocation(node, values[1 - at], 'sequence repetition (*)');
  }

  private member(node: Node): Value | undefined {
    const path = pathOf(node);
    const known = path && this.lookup(path);
    if (known) return known;
    if (path && this.language.inputs.test(path)) return TEXTS;
    const owner = this.visit(field(node, 'object', 'expression'));
    const name = field(node, 'property', 'attribute', 'field', 'name')?.text ?? '';
    // `req.query.size` is a field of the form, `req.query.file.size` a length.
    const measures = MEASURES.has(name) && !(name === 'size' && owner?.kind === 'texts');
    return owner && !measures ? fromRequest(owner, name) : undefined;
  }

  private element(node: Node): Value | undefined {
    const owner = this.visit(field(node, 'object', 'expression', 'value'));
    this.visit(field(node, 'index', 'subscript'));
    return owner?.kind === 'texts' || owner?.kind === 'text' ? TEXT : undefined;
  }

  private call(node: Node): Value | undefined {
    const fn = field(node, 'function');
    const member = node.type === 'method_invocation' ? node : fn && MEMBERS.has(fn.type) ? fn : undefined;
    const receiverNode = member ? field(member, 'object', 'expression') : null;
    const method = member ? field(member, 'name', 'property', 'attribute')?.text ?? '' : '';
    const receiver = this.visit(receiverNode);
    if (fn && !member && fn.type !== 'identifier') this.visit(fn);
    const args = parts(field(node, 'arguments') ?? node);
    const values = this.visitAll(args);
    if (!this.env) return undefined;
    const owner = pathOf(receiverNode);
    const name = member ? (receiverNode ? `${owner ?? '?'}.${method}` : method) : pathOf(fn) ?? '';
    if (this.language.allocators.repeat && method === 'repeat') this.allocation(node, values[0], 'String.prototype.repeat');
    if (receiver) return this.methodOf(receiver, method, args);
    return this.namedCall(node, name, args, values);
  }

  private methodOf(receiver: Value, method: string, args: Node[]): Value | undefined {
    if (receiver.kind === 'texts') {
      if (!READ_METHODS.has(method)) return undefined;
      return args.some((a) => a.type === 'keyword_argument' && /^type\s*=\s*(?:int|float)$/.test(a.text)) ? fullRange(ANY_NUMBER) : TEXT;
    }
    return SAME.has(method) ? receiver : undefined;
  }

  private namedCall(node: Node, name: string, args: Node[], values: Array<Value | undefined>): Value | undefined {
    if (this.language.inputCalls?.test(name)) return TEXT;
    if (ENDS.has(name)) { this.stop(); return undefined; }
    const parser = this.language.parsers[name];
    if (parser) return this.parsed(name, parser, args, values[0]);
    const label = Object.hasOwn(this.language.allocators, name) ? this.language.allocators[name] : undefined;
    if (label && name !== 'repeat') {
      if (args.length === 1 || name.includes('.')) this.allocation(node, values[0], label);
      return undefined;
    }
    if (MIN_RE.test(name)) return this.smaller(values.map(number));
    if (MAX_RE.test(name)) return this.larger(values.map(number));
    if (CLAMP_RE.test(name)) return this.smaller([number(values[0]), values[2]]);
    if (NO_CAP_RE.test(name)) return undefined;
    const check = this.unknownCall(args, values) ?? mergedCheck(values);
    if (CHECK_RE.test(name)) this.trustChecked(check);
    return check;
  }

  private parsed(name: string, type: IntType, args: Node[], value: Value | undefined): Value | undefined {
    const result = value?.kind === 'text' ? fullRange(type) : value?.kind === 'int' ? convert(value, type).value : value?.kind === 'const' ? value : undefined;
    if (!name.endsWith('TryParse')) return result;
    const out = parts(args[args.length - 1]!)[0];
    const target = out?.type === 'declaration_expression' ? field(out, 'name') : out;
    if (target?.type === 'identifier') this.assign(target.text, result);
    return undefined;
  }

  private construct(node: Node): Value | undefined {
    const args = parts(field(node, 'arguments') ?? node);
    const values = this.visitAll(args);
    const name = field(node, 'constructor')?.text ?? '';
    const label = this.language.constructors && Object.hasOwn(this.language.constructors, name) ? this.language.constructors[name] : undefined;
    if (label && args.length === 1) this.allocation(node, values[0], label);
    return undefined;
  }

  /** `new byte[n]` of Java and C#. */
  private newArray(node: Node): undefined {
    const type = field(node, 'type');
    const sizes = parts(node).filter((c) => c.type === 'dimensions_expr');
    const rank = type?.type === 'array_type' ? field(type, 'rank') : null;
    for (const s of rank ? [...sizes, rank] : sizes) for (const v of this.visitAll(parts(s))) this.allocation(node, v, 'new T[size]');
    this.visit(field(node, 'value', 'initializer'));
    return undefined;
  }

  private ternary(node: Node): Value | undefined {
    const [first, second, third] = parts(node);
    const test = field(node, 'condition') ?? second!;
    const { yes, no } = this.condition(test);
    return this.branches([
      { from: yes, run: () => this.visit(field(node, 'consequence') ?? first!) },
      { from: no, run: () => this.visit(field(node, 'alternative') ?? third ?? null) },
    ]);
  }

  private declarator(node: Node): undefined {
    const name = field(node, 'name');
    const value = this.visit(field(node, 'value') ?? parts(node).find((c) => c.id !== name?.id) ?? null);
    if (name) this.bind(name, value);
    return undefined;
  }

  /** Names of a declaration or of a destructuring of the request. */
  private bind(pattern: Node, value: Value | undefined): void {
    const item = value?.kind === 'texts' || value?.kind === 'text' ? TEXT : undefined;
    switch (pattern.type) {
      case 'identifier':
      case 'shorthand_property_identifier_pattern':
        this.declare(pattern.text, value);
        return;
      case 'object_pattern':
      case 'array_pattern':
      case 'pattern_list':
      case 'tuple_pattern':
        parts(pattern).forEach((p) => this.bind(p, item));
        return;
      case 'pair_pattern':
        this.bind(field(pattern, 'value')!, value);
        return;
      case 'object_assignment_pattern':
      case 'assignment_pattern':
        this.bind(field(pattern, 'left')!, value);
    }
  }

  private assignment(node: Node): Value | undefined {
    const left = field(node, 'left')!;
    const right = this.visit(field(node, 'right'));
    const op = operatorText(node);
    const old = op.length > 1 ? this.visit(left) : undefined;
    const keeps = op === '??=' || op === '||=' || op === '&&=';
    const value = op.length > 1 ? (keeps ? joinValues(old, right) : binary(OPERATORS[op.slice(0, -1)] ?? op.slice(0, -1), number(old), number(right))) : right;
    this.store(left, value);
    return value;
  }

  private store(target: Node, value: Value | undefined): void {
    if (target.type === 'pattern_list' || target.type === 'tuple_pattern' || target.type.endsWith('_pattern')) {
      this.bind(target, value);
      return;
    }
    const key = this.keyOf(target);
    // A name set to something unknown is not read from the request again.
    if (key) this.assign(key, value ?? (key.includes('.') ? TRUSTED : undefined));
  }

  private block(node: Node): undefined {
    const run = (): undefined => {
      for (const child of parts(node)) {
        if (!this.env) break;
        this.visit(child);
      }
      return undefined;
    };
    return this.language.functionScope ? run() : this.scoped(run);
  }

  private leave(node: Node): undefined {
    this.visitAll(parts(node));
    this.stop();
    return undefined;
  }

  private assertion(node: Node): undefined {
    const test = parts(node)[0];
    if (test) this.env = this.condition(test).yes;
    return undefined;
  }

  protected override readCondition(node: Node): Branches {
    if (UNARY.has(node.type) && NOT.has(node.children.find((c) => c && !c.isNamed)?.type ?? '')) {
      const { yes, no } = this.condition(parts(node)[0]!);
      return { yes: no, no: yes };
    }
    if (node.type === 'comparison_operator') return this.chain(node);
    if (node.type !== 'binary_expression' && node.type !== 'boolean_operator') return super.readCondition(node);
    const op = operatorText(node);
    if (op === '&&' || op === '||') return this.connective(op, node);
    return COMPARISONS.has(op) ? this.comparison(op, node) : this.tested(this.visit(node));
  }

  /** Python `a < n <= b`, `n in (1, 2)`. */
  private chain(node: Node): Branches {
    const sides = parts(node).map((n) => ({ key: this.keyOf(n), value: this.visit(n) }));
    const ops = node.children.filter((c) => c && !c.isNamed).map((c) => c!.type).filter((t) => t !== '(' && t !== ')');
    if (ops[0] === 'in') return this.compare('==', sides[0]!, {});
    if (ops[0] === 'not in') return this.compare('!=', sides[0]!, {});
    if (ops.length === 1 && COMPARISONS.has(ops[0]!)) return this.compare(ops[0]!, sides[0]!, sides[1]!);
    const no = this.env && new Map(this.env);
    ops.forEach((op, i) => {
      if (this.env && COMPARISONS.has(op)) this.env = this.compare(op, sides[i]!, sides[i + 1]!).yes;
    });
    return { yes: this.env, no };
  }

  private ifStatement(node: Node): undefined {
    const { yes, no } = this.condition(field(node, 'condition')!);
    // Python writes each `elif` and `else` as one more alternative of the same node.
    const rest = node.childrenForFieldName('alternative').filter((c): c is Node => c !== null);
    this.branches([
      { from: yes, run: () => this.visit(field(node, 'consequence')) },
      { from: no, run: () => this.alternatives(rest) },
    ]);
    return undefined;
  }

  private alternatives(nodes: Node[]): undefined {
    const [first, ...rest] = nodes;
    if (!first) return undefined;
    if (first.type !== 'elif_clause') {
      this.visit(first.type === 'else_clause' ? field(first, 'body') ?? parts(first)[0] ?? null : first);
      return undefined;
    }
    const { yes, no } = this.condition(field(first, 'condition')!);
    this.branches([
      { from: yes, run: () => this.visit(field(first, 'consequence')) },
      { from: no, run: () => this.alternatives(rest) },
    ]);
    return undefined;
  }

  private repeat(node: Node): undefined {
    const turn = (): undefined => {
      this.visit(field(node, 'initializer', 'init'));
      const over = field(node, 'right', 'value');
      const item = this.visit(over);
      const name = field(node, 'left', 'name');
      if (over && name) this.bind(name, item?.kind === 'texts' ? TEXT : undefined);
      const test = field(node, 'condition');
      const head = (): Branches => (test?.isNamed ? this.condition(test) : this.both());
      this.loop(node.type === 'do_statement' ? () => this.both() : head, () => {
        this.visit(field(node, 'body'));
        this.visit(field(node, 'increment', 'update'));
      });
      return undefined;
    };
    return this.language.functionScope ? turn() : this.scoped(turn);
  }

  private switchStatement(node: Node): undefined {
    const subject = field(node, 'value', 'condition');
    const body = field(node, 'body');
    if (!subject || !body) return this.anyOf(parts(node));
    const side = { key: this.keyOf(subject), value: this.visit(subject) };
    this.breakable(() => {
      let rest = this.env;
      let falls: Env | null = null;
      let hasDefault = false;
      for (const c of parts(body)) {
        const label = caseLabel(c);
        hasDefault ||= label === 'default';
        this.env = rest;
        const { yes, no } = label === 'default' ? { yes: rest && new Map(rest), no: rest } : this.compare('==', side, { value: label && this.visit(label) });
        rest = no;
        this.env = joinEnvs(yes, falls);
        this.caseBody(c);
        falls = this.env;
      }
      this.env = joinEnvs(falls, hasDefault ? null : rest);
    });
    return undefined;
  }

  private caseBody(node: Node): void {
    for (const child of parts(node).filter((c) => !LABELS.has(c.type) && c.id !== field(node, 'value')?.id)) {
      if (!this.env) break;
      this.visit(child);
    }
    // `case 1 -> …` does not fall through.
    if (node.type === 'switch_rule') this.leaveLoop();
  }

  /** Any one of these runs. */
  private anyOf(nodes: Node[]): undefined {
    const from = this.env;
    this.branches([...nodes.map((n) => ({ from: from && new Map(from), run: () => this.visit(n) })), { from, run: () => undefined }]);
    return undefined;
  }

  private tryStatement(node: Node): undefined {
    const before = this.env && new Map(this.env);
    const body = field(node, 'body');
    this.visit(field(node, 'resources'));
    this.visit(body);
    const done = this.env;
    const rest = parts(node).filter((c) => c.id !== body?.id);
    const handlers = rest.filter((c) => /^(?:catch|except|except_group)_clause$/.test(c.type));
    const failed = joinEnvs(before, done && new Map(done));
    this.branches([
      { from: done, run: () => undefined },
      ...handlers.map((h) => ({ from: failed && new Map(failed), run: () => { this.visitAll(parts(h)); return undefined; } })),
    ]);
    rest.filter((c) => /^(?:finally|else)_clause$/.test(c.type)).forEach((c) => this.visit(c));
    return undefined;
  }
}

/** The walk of Go, asked for sizes without an upper bound and for bodies read whole. */
export class GoSizeWalker extends GoRangeWalker {
  protected override allocation(node: Node, size: Value | undefined, api: string): void {
    if (isLarge(size)) this.report(node, 'tainted-allocation', api);
  }

  /** Without a label the base class converts and reports nothing: lost bits are the matter of `integer-overflow`. */
  protected override conversion(node: Node, from: Node, value: Value | undefined, type: IntType): Value | undefined {
    return super.conversion(node, from, value, type, undefined);
  }

  protected override namedCall(node: Node, name: string, args: Node[], values: Array<Value | undefined>): Value | undefined {
    if (name === 'http.MaxBytesReader') this.env?.set(LIMITED, TRUSTED);
    const body = values[0]?.kind === 'handle' && values[0].name === 'body';
    if (body && (name === 'io.ReadAll' || name === 'ioutil.ReadAll')) {
      if (!this.env?.has(LIMITED)) this.report(node, 'unbounded-limit', `${name}(${args[0]!.text}) without MaxBytesReader/LimitReader`);
      return undefined;
    }
    return super.namedCall(node, name, args, values);
  }
}

/** Set once the function wrapped the body; no Go name looks like it. */
const LIMITED = '#body';

const CALLS: ReadonlySet<string> = new Set(['call_expression', 'invocation_expression', 'call']);
const UNARY: ReadonlySet<string> = new Set(['unary_expression', 'prefix_unary_expression', 'not_operator']);
const COMPARISONS: ReadonlySet<string> = new Set(['<', '<=', '>', '>=', '==', '!=']);
const SEQUENCES: ReadonlySet<string> = new Set(['list', 'string', 'tuple', 'concatenated_string']);
const LABELS: ReadonlySet<string> = new Set(['switch_label', 'constant_pattern', 'case_switch_label', 'default_switch_label']);

function each<T>(types: string[], handler: T): Record<string, T> {
  return Object.fromEntries(types.map((t) => [t, handler]));
}

function literal(node: Node): Value | undefined {
  const value = Number(node.text.replace(/_/g, '').replace(/[uUlLn]{1,2}$/, ''));
  return Number.isFinite(value) ? constant(value) : undefined;
}

/** Request text used as a number. */
function number(value: Value | undefined): Value | undefined {
  return value?.kind === 'text' ? fullRange(ANY_NUMBER) : value;
}

function fromRequest(owner: Value, name: string): Value | undefined {
  if (owner.kind === 'texts') return TEXT;
  if (SAME.has(name)) return owner;
  return owner.kind === 'text' ? TEXT : undefined;
}

function mergedCheck(values: ReadonlyArray<Value | undefined>): Value | undefined {
  const keys = values.flatMap((v) => (v?.kind === 'check' ? v.keys : []));
  return keys.length > 0 ? { kind: 'check', keys } : undefined;
}

function annotationNames(node: Node): string[] {
  const out: string[] = [];
  const open = parts(node).filter((c) => c.type === 'modifiers' || c.type === 'attribute_list');
  for (const list of open) for (const a of parts(list)) {
    const name = field(a, 'name')?.text;
    if (name) out.push(name);
  }
  return out;
}

/** The value of a case, `'default'`, or undefined for a pattern that is not read. */
function caseLabel(node: Node): Node | 'default' | undefined {
  if (node.type === 'switch_default') return 'default';
  const label = field(node, 'value') ?? parts(node).find((c) => LABELS.has(c.type));
  if (!label) return node.type === 'switch_section' ? 'default' : undefined;
  if (node.type === 'switch_case') return label;
  return parts(label)[0] ?? (label.text.startsWith('default') ? 'default' : undefined);
}

/** The walker of a language, or undefined when it has none. */
export function sizeWalker(language: string): RangeWalker | undefined {
  if (language === 'go') return new GoSizeWalker();
  const settings = LANGUAGES[language];
  return settings && new SizeWalker(settings);
}

