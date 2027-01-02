/**
 * The part of the integer range walk that Go and Rust share: names and their
 * values, branches, loops and conditions. One walk over each function, in
 * source order, so its time grows with the size of the function.
 */

import type { Node } from 'web-tree-sitter';
import { TRUSTED, binary, bounded, constant, convert, joinValues, type IntType, type IntValue, type Value } from './values.js';

export interface RangeHit {
  line: number;
  kind: 'alloc-arithmetic' | 'narrowing-conversion' | 'tainted-allocation' | 'unbounded-limit';
  api: string;
}

/** What each name holds. `null` in place of one: the code there is not reached. */
export type Env = Map<string, Value>;

/** Deeper than this the walk gives up on the branch of the tree: no answer, and no deep call stack. */
const MAX_DEPTH = 150;

const FLIP: Record<string, string> = { '<': '>', '<=': '>=', '>': '<', '>=': '<=', '==': '==', '!=': '!=' };
const NEGATE: Record<string, string> = { '<': '>=', '<=': '>', '>': '<=', '>=': '<', '==': '!=', '!=': '==' };

const FUNCTION_TYPES: ReadonlySet<string> = new Set(['function_declaration', 'method_declaration', 'function_item']);

/** The functions of a file, and its nodes of these types that are in none of them. */
export function declarations(root: Node, types: ReadonlySet<string>): { functions: Node[]; others: Node[] } {
  const out = { functions: [] as Node[], others: [] as Node[] };
  const open: Array<{ node: Node; inside: boolean }> = [{ node: root, inside: false }];
  while (open.length > 0) {
    const { node, inside } = open.pop()!;
    const isFunction = FUNCTION_TYPES.has(node.type);
    if (isFunction) out.functions.push(node);
    else if (!inside && types.has(node.type)) out.others.push(node);
    for (const child of node.namedChildren) if (child) open.push({ node: child, inside: inside || isFunction });
  }
  return out;
}

export function joinEnvs(a: Env | null, b: Env | null): Env | null {
  if (!a || !b || a === b) return a ?? b;
  const out: Env = new Map();
  for (const name of new Set([...a.keys(), ...b.keys()])) {
    const v = joinValues(a.get(name), b.get(name));
    if (v) out.set(name, v);
  }
  return out;
}

/** Children that are code. */
export function parts(node: Node): Node[] {
  return node.namedChildren.filter((c): c is Node => c !== null && !c.type.endsWith('comment'));
}

/** The operator of a binary or assignment node. */
export function operatorOf(node: Node): string {
  return node.childForFieldName('operator')?.type ?? '';
}

export interface Branches {
  yes: Env | null;
  no: Env | null;
}

export abstract class RangeWalker {
  readonly hits = new Map<number, RangeHit>();
  protected env: Env | null = new Map();
  private depth = 0;
  /** Names declared in each open block, with what they held outside it. */
  private readonly scopes: Array<Map<string, Value | undefined>> = [];
  /** Where `break` leaves each open loop or switch. */
  private readonly exits: Array<Env | null> = [];

  /** The value of an expression, or the effect of a statement. */
  protected abstract readonly handlers: Readonly<Record<string, (node: Node) => Value | undefined>>;
  /** The name or `a.b` path an expression reads, when it is one. */
  protected abstract keyOf(node: Node): string | undefined;

  /** Binds the parameters of a function and reads its body. */
  protected abstract function(node: Node): void;

  /** Reads a whole file. */
  abstract readFile(root: Node): void;

  /** Reads one function; the names of the file stay as they were. */
  protected readFunction(node: Node): void {
    const outer = this.env;
    this.env = new Map(outer ?? []);
    this.scoped(() => this.function(node));
    this.env = outer;
  }

  visit(node: Node | null): Value | undefined {
    if (!node || !this.env || this.depth >= MAX_DEPTH) return undefined;
    this.depth++;
    try {
      const handler = this.handlers[node.type];
      if (handler) return handler(node);
      for (const child of parts(node)) this.visit(child);
      return undefined;
    } finally {
      this.depth--;
    }
  }

  protected visitAll(nodes: readonly Node[]): Array<Value | undefined> {
    return nodes.map((n) => this.visit(n));
  }

  protected lookup(key: string): Value | undefined {
    return this.env?.get(key);
  }

  /** `name = value`. */
  protected assign(key: string, value: Value | undefined): void {
    if (!this.env || key === '_') return;
    const old = this.env.get(key);
    if (old?.kind === 'record') {
      for (const k of [...this.env.keys()]) if (k.startsWith(`${key}.`)) this.env.delete(k);
    }
    if (value) this.env.set(key, value);
    else this.env.delete(key);
  }

  /** A new name of the open block. */
  protected declare(name: string, value: Value | undefined): void {
    const scope = this.scopes[this.scopes.length - 1];
    if (scope && !scope.has(name)) scope.set(name, this.lookup(name));
    this.assign(name, value);
  }

  /** Runs `body` as a block: names declared in it get their outer value back. */
  protected scoped<T>(body: () => T): T {
    this.scopes.push(new Map());
    const result = body();
    for (const [name, outer] of this.scopes.pop()!) this.assign(name, outer);
    return result;
  }

  /** A function inside the function: it sees the names, and its `return` ends only itself. */
  protected isolated<T>(body: () => T): T {
    const outer = this.env;
    this.env = new Map(outer ?? []);
    const result = this.scoped(body);
    this.env = outer;
    return result;
  }

  /** The code after this point of the block is not reached. */
  protected stop(): void {
    this.env = null;
  }

  protected leaveLoop(): void {
    if (this.exits.length > 0) {
      this.exits[this.exits.length - 1] = joinEnvs(this.exits[this.exits.length - 1]!, this.env);
    }
    this.stop();
  }

  /** Runs each branch from its own state and goes on from all that reach their end. */
  protected branches(runs: ReadonlyArray<{ from: Env | null; run: () => Value | undefined }>): Value | undefined {
    let after: Env | null = null;
    let value: Value | undefined;
    let first = true;
    for (const { from, run } of runs) {
      this.env = from;
      const v = from ? run() : undefined;
      if (!this.env) continue;
      value = first ? v : joinValues(v, value);
      first = false;
      after = joinEnvs(after, this.env);
    }
    this.env = after;
    return value;
  }

  /** A loop body, read once. Numbers of the source do not hold inside, since the loop may change them. */
  protected loop(head: () => Branches, body: () => void): void {
    this.forgetConstants();
    const { yes, no } = head();
    this.exits.push(null);
    this.env = yes;
    if (yes) this.scoped(body);
    // The loop also ends after a turn of the body, where its condition no longer holds.
    const ended = no && this.env ? head().no : null;
    this.env = joinEnvs(joinEnvs(no, ended), this.exits.pop()!);
  }

  /** A `switch`: `break` leaves it. */
  protected breakable(body: () => void): void {
    this.exits.push(null);
    body();
    this.env = joinEnvs(this.env, this.exits.pop()!);
  }

  private forgetConstants(): void {
    if (!this.env) return;
    for (const scope of this.scopes) {
      for (const name of scope.keys()) if (this.env.get(name)?.kind === 'const') this.env.delete(name);
    }
  }

  protected both(): Branches {
    return { yes: this.env, no: this.env && new Map(this.env) };
  }

  /** Reads a condition and returns the state where it holds and where it does not. */
  protected condition(node: Node): Branches {
    if (this.depth >= MAX_DEPTH) return this.both();
    this.depth++;
    try {
      return this.readCondition(node);
    } finally {
      this.depth--;
    }
  }

  protected readCondition(node: Node): Branches {
    if (node.type === 'parenthesized_expression') return this.condition(parts(node)[0]!);
    if (node.type === 'unary_expression' && node.child(0)?.type === '!') {
      const { yes, no } = this.condition(parts(node)[0]!);
      return { yes: no, no: yes };
    }
    const op = node.type === 'binary_expression' ? operatorOf(node) : '';
    if (op === '&&' || op === '||') return this.connective(op, node);
    if (FLIP[op]) return this.comparison(op, node);
    return this.tested(this.visit(node));
  }

  protected connective(op: string, node: Node): Branches {
    const left = this.condition(node.childForFieldName('left')!);
    this.env = op === '&&' ? left.yes : left.no;
    const right = this.env ? this.condition(node.childForFieldName('right')!) : { yes: null, no: null };
    return op === '&&'
      ? { yes: right.yes, no: joinEnvs(left.no, right.no) }
      : { yes: joinEnvs(left.yes, right.yes), no: right.no };
  }

  protected comparison(op: string, node: Node): Branches {
    const left = node.childForFieldName('left')!;
    const right = node.childForFieldName('right')!;
    return this.compare(op, { key: this.keyOf(left), value: this.visit(left) }, { key: this.keyOf(right), value: this.visit(right) });
  }

  protected compare(op: string, a: { key?: string; value?: Value }, b: { key?: string; value?: Value }): Branches {
    for (const side of [a, b]) if (side.value?.kind === 'check') return this.tested(side.value);
    const out = this.both();
    if (!out.yes || !out.no) return out;
    narrow(out.yes, op, a, b);
    narrow(out.no, NEGATE[op]!, a, b);
    return out;
  }

  /** A test of what a call returned checks the tracked names it was given. */
  protected tested(value: Value | undefined): Branches {
    this.trustChecked(value);
    return this.both();
  }

  protected trustChecked(value: Value | undefined): void {
    if (value?.kind !== 'check') return;
    for (const key of value.keys) this.env?.set(key, TRUSTED);
  }

  /** The result of a call the walk does not know. */
  protected unknownCall(args: readonly Node[], values: ReadonlyArray<Value | undefined>): Value | undefined {
    const keys: string[] = [];
    args.forEach((arg, i) => {
      const key = values[i]?.kind === 'int' ? this.keyOf(arg) : undefined;
      if (key) keys.push(key);
    });
    return keys.length > 0 ? { kind: 'check', keys } : undefined;
  }

  /** `min(a, b)`: as small as the smaller one. */
  protected smaller(values: ReadonlyArray<Value | undefined>): Value | undefined {
    const tracked = values.find((v): v is IntValue => v?.kind === 'int');
    if (!tracked) return undefined;
    return values.filter((v) => v !== tracked).reduce<Value>(
      (acc, v) => (acc.kind === 'int' ? bounded(acc, 'upper', v, false) : acc), tracked);
  }

  /** `max(a, b)`: still as large as the request makes it. */
  protected larger(values: ReadonlyArray<Value | undefined>): Value | undefined {
    const tracked = values.find((v): v is IntValue => v?.kind === 'int');
    if (!tracked) return undefined;
    const others = values.filter((v) => v !== tracked);
    return others.reduce<Value>((acc, v) => {
      if (acc.kind !== 'int') return acc;
      const low = bounded(acc, 'lower', v, false);
      return low.kind === 'int' && v?.kind === 'int' ? { ...low, bits: Math.max(low.bits, v.bits), wraps: low.wraps || v.wraps } : low;
    }, tracked);
  }

  /** A binary operator used as a value: a number, or the answer of a comparison (`ok := n < max`). */
  protected operation(node: Node): Value | undefined {
    const op = operatorOf(node);
    const left = node.childForFieldName('left')!;
    const right = node.childForFieldName('right')!;
    if (op === '&&' || op === '||') return this.connectedTests(node);
    const values = [this.visit(left), this.visit(right)];
    return FLIP[op] ? this.unknownCall([left, right], values) : binary(op, values[0], values[1]);
  }

  /** `ok := n >= 0 && n < max`: both sides are read, and a test of `ok` is a test of their names. */
  protected connectedTests(node: Node): Value | undefined {
    const left = this.visit(node.childForFieldName('left'));
    const before = this.env;
    const { yes } = operatorOf(node) === '&&' ? this.condition(node.childForFieldName('left')!) : this.both();
    this.env = yes && new Map(yes);
    const right = this.visit(node.childForFieldName('right'));
    this.env = before;
    const keys = [left, right].flatMap((v) => (v?.kind === 'check' ? v.keys : []));
    return keys.length > 0 ? { kind: 'check', keys } : undefined;
  }

  /** A conversion written in the source; `from` is the node converted. Without `api` it is not reported. */
  protected conversion(node: Node, from: Node, value: Value | undefined, type: IntType, api?: string): Value | undefined {
    if (value?.kind !== 'int') return value?.kind === 'const' ? value : undefined;
    const { value: converted, loses } = convert(value, type);
    // `uint8(n >> 8)` takes one byte of a number on purpose.
    if (api && loses && !isRightShift(from)) this.report(node, 'narrowing-conversion', api);
    return converted;
  }

  protected allocation(node: Node, size: Value | undefined, api: string): void {
    if (size?.kind === 'int' && size.wraps) this.report(node, 'alloc-arithmetic', api);
  }

  protected report(node: Node, kind: RangeHit['kind'], api: string): void {
    const line = node.startPosition.row + 1;
    if (this.hits.get(line)?.kind === 'alloc-arithmetic') return;
    this.hits.set(line, { line, kind, api });
  }
}

function isRightShift(node: Node): boolean {
  let n: Node | null = node;
  while (n?.type === 'parenthesized_expression') n = parts(n)[0] ?? null;
  return n?.type === 'binary_expression' && operatorOf(n) === '>>';
}

/** Applies `a op b`, known to hold, to the names on both sides. */
function narrow(env: Env, op: string, a: { key?: string; value?: Value }, b: { key?: string; value?: Value }): void {
  narrowOne(env, op, a, b.value);
  narrowOne(env, FLIP[op]!, b, a.value);
}

function narrowOne(env: Env, op: string, side: { key?: string; value?: Value }, bound: Value | undefined): void {
  if (!side.key || op === '!=') return;
  // Request text compared as a number (`if (req.query.n > 100) return`).
  if (side.value?.kind === 'text' && op[0] !== '>') env.set(side.key, TRUSTED);
  if (side.value?.kind !== 'int') return;
  if (op === '==') {
    env.set(side.key, bound?.kind === 'const' ? constant(bound.value) : bound?.kind === 'int' ? bounded(side.value, 'upper', bound, false) : TRUSTED);
    return;
  }
  env.set(side.key, bounded(side.value, op[0] === '<' ? 'upper' : 'lower', bound, op.length === 1));
}
