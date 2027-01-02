/**
 * Go (#2154): can a parameter of a function, or a value made from it, be what
 * a sink in the function receives?
 *
 *   func run(label string, cmd string) {
 *       log.Println(label)
 *       exec.Command("sh", "-c", cmd).Run()
 *   }
 *
 * `run(n, "date")` hands the request value to `label`, and the command does
 * not read it. The answer is `true` in doubt: a name counts as made from the
 * parameter when any statement of the function, in whatever order, may have
 * put it there.
 */
import type { Node as SyntaxNode } from 'web-tree-sitter';

interface GoCallee {
  name: string;
  parameters: readonly { name: string; position: number }[];
  startLine: number;
  endLine: number;
}

export type GoParameterReach = (callee: GoCallee, positions: readonly number[], sink: { line: number; method?: string; argPositions?: number[] }) => boolean;

/** Statements that read their names at once; an `if` or a `for` is looked at part by part. */
const SIMPLE = ['expression_statement', 'short_var_declaration', 'assignment_statement', 'var_spec', 'const_spec', 'return_statement', 'go_statement', 'defer_statement', 'send_statement'];
const BINDS = ['short_var_declaration', 'assignment_statement', 'var_spec', 'range_clause', 'type_switch_statement', 'send_statement', 'receive_statement'];
/** A parameter of these types is a copy: a call that gets it cannot change it. */
const IS_COPY = /^(?:string|bool|byte|rune|error|u?int\d*|float\d+)$/;

/** Functions of these packages leave their arguments as they are, but for `&x` and the writer of `fmt.Fprintf`. */
const ONLY_READS = /^(?:log|slog|strings|strconv|errors|path|filepath|url|regexp|fmt)$/;
const IS_ERROR = /^err$|Err$/;

/** The names that stand in the node, without those of fields, packages in types and keys. */
function namesIn(node: SyntaxNode | null | undefined): string[] {
  return (node?.type === 'identifier' ? [node] : node?.descendantsOfType('identifier') ?? []).map(n => n!.text);
}

const argumentsOf = (call: SyntaxNode): SyntaxNode[] =>
  (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a): a is SyntaxNode => a !== null && a.type !== 'comment');

/** `req` of `req.URL.Host`, `m["a"]`, `*p`, `&x`. */
function baseName(node: SyntaxNode | null | undefined): string | undefined {
  let at = node ?? null;
  while (at && at.type !== 'identifier') {
    at = at.childForFieldName('operand') ?? (at.type === 'parenthesized_expression' ? at.namedChild(0) : null);
  }
  return at?.text;
}

/** The nodes of some types by each row they stand on. */
function byRow(root: SyntaxNode, types: string | string[]): ReadonlyMap<number, readonly SyntaxNode[]> {
  const rows = new Map<number, SyntaxNode[]>();
  for (const node of root.descendantsOfType(types)) {
    for (let row = node!.startPosition.row; row <= node!.endPosition.row; row++) {
      const here = rows.get(row);
      if (here) here.push(node!);
      else rows.set(row, [node!]);
    }
  }
  return rows;
}

class GoFunctionValues {
  /** For a name: the names that may hold its value after some statement. */
  private readonly moves = new Map<string, (readonly string[])[]>();
  private readonly reached = new Map<string, ReadonlySet<string>>();
  private statements: ReadonlyMap<number, readonly SyntaxNode[]> | undefined;
  private calls: ReadonlyMap<number, readonly SyntaxNode[]> | undefined;

  constructor(private readonly node: SyntaxNode) {
    const copies = new Set<string>();
    const own = new Set<string>();
    for (const p of node.childForFieldName('parameters')?.namedChildren ?? []) {
      for (const name of p?.childrenForFieldName('name') ?? []) {
        own.add(name!.text);
        if (IS_COPY.test(p!.childForFieldName('type')?.text ?? '')) copies.add(name!.text);
      }
    }
    for (const receiver of namesIn(node.childForFieldName('receiver'))) own.add(receiver);
    for (const bind of node.descendantsOfType(BINDS)) if (bind) this.readBinding(bind, own);
    for (const call of node.descendantsOfType('call_expression')) if (call) this.readCall(call, own, copies);
  }

  private readBinding(bind: SyntaxNode, own: Set<string>): void {
    const isOld = bind.type === 'assignment_statement' || bind.type === 'send_statement';
    const left = bind.type === 'var_spec' ? bind.childrenForFieldName('name')
      : bind.type === 'send_statement' ? [bind.childForFieldName('channel')]
      : bind.type === 'type_switch_statement' ? [bind.childForFieldName('alias')]
      : [bind.childForFieldName('left')];
    const targets = left.flatMap(l => (l?.type === 'expression_list' ? l.namedChildren : [l]))
      .map(baseName).filter((n): n is string => n !== undefined && n !== '_');
    if (!isOld) for (const name of targets) own.add(name);
    const value = bind.childForFieldName(bind.type === 'var_spec' || bind.type === 'send_statement' || bind.type === 'type_switch_statement' ? 'value' : 'right');
    this.move(namesIn(value), targets);
  }

  /** A call may put its arguments into what it is called on, and into the arguments it can change. */
  private readCall(call: SyntaxNode, own: ReadonlySet<string>, copies: ReadonlySet<string>): void {
    const args = argumentsOf(call);
    const callee = call.childForFieldName('function');
    const receiver = callee?.type === 'selector_expression' ? baseName(callee.childForFieldName('operand')) : undefined;
    const onlyReads = receiver !== undefined && !own.has(receiver) && ONLY_READS.test(receiver);
    const isWriter = onlyReads && callee!.childForFieldName('field')?.text.startsWith('Fprint');
    const changed = args.filter((a, i) => a.type === 'unary_expression' || (isWriter && i === 0)
      || (!onlyReads && (a.type === 'identifier' || a.type === 'selector_expression'))).map(baseName);
    const targets = [receiver, ...changed]
      .filter((n): n is string => n !== undefined && own.has(n) && !copies.has(n) && !IS_ERROR.test(n));
    if (targets.length > 0) this.move(args.flatMap(namesIn), targets);
  }

  private move(from: readonly string[], to: readonly string[]): void {
    if (to.length === 0) return;
    for (const name of new Set(from)) {
      const all = this.moves.get(name);
      if (all) all.push(to);
      else this.moves.set(name, [to]);
    }
  }

  /** All names that may hold the value of one of `names`. */
  private madeFrom(names: readonly string[]): ReadonlySet<string> {
    const key = names.join();
    let held = this.reached.get(key) as Set<string> | undefined;
    if (held) return held;
    this.reached.set(key, held = new Set(names));
    // A set is read on to what is added to it on the way.
    for (const name of held) for (const to of this.moves.get(name) ?? []) for (const t of to) held.add(t);
    return held;
  }

  /** What the sink on `line` reads: the arguments of its calls that matter, or else the statements on the line. */
  private readAt(line: number, method: string | undefined, positions: readonly number[] | undefined): string[] | undefined {
    const row = line - 1;
    if (positions && positions.length > 0) {
      this.calls ??= byRow(this.node, 'call_expression');
      const calls = (this.calls.get(row) ?? []).filter(c => c.childForFieldName('function')?.childForFieldName('field')?.text === method);
      if (calls.length > 0) return calls.flatMap(c => [...namesIn(c.childForFieldName('function')), ...argumentsOf(c).flatMap((a, i) => (positions.includes(i) ? namesIn(a) : []))]);
    }
    this.statements ??= byRow(this.node, SIMPLE);
    const here = this.statements.get(row) ?? [];
    // `go func() { … }()` stands around the statement of the sink.
    const own = here.filter(s => s.startPosition.row === row);
    const read = own.length > 0 ? own : here;
    return read.length > 0 ? read.flatMap(namesIn) : undefined;
  }

  reaches(names: readonly string[], sink: Parameters<GoParameterReach>[2]): boolean {
    const read = this.readAt(sink.line, sink.method, sink.argPositions);
    if (!read) return true;
    const held = this.madeFrom(names);
    return read.some(n => held.has(n));
  }
}

/** Answers for the functions of a Go file; `undefined` for other languages. */
export function goParameterReach(root: SyntaxNode, language: string): GoParameterReach | undefined {
  if (language !== 'go') return undefined;
  let functions: Map<number, SyntaxNode> | undefined;
  const values = new Map<number, GoFunctionValues>();
  return (callee, positions, sink) => {
    const names = callee.parameters.filter(p => positions.includes(p.position)).map(p => p.name);
    functions ??= new Map(root.descendantsOfType(['function_declaration', 'method_declaration']).map(f => [f!.startPosition.row + 1, f!]));
    const node = functions.get(callee.startLine);
    // `func(string, string)` and `...string` name less than the call gives.
    if (!node || names.length === 0 || names.length < positions.length) return true;
    let own = values.get(callee.startLine);
    if (!own) values.set(callee.startLine, own = new GoFunctionValues(node));
    return own.reaches(names, sink);
  };
}
