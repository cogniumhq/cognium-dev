/**
 * Pass #28: infinite-loop (CWE-835, category: reliability)
 *
 * Reports a loop that nothing ends (cognium-dev#2099):
 *   1. Its condition cannot: there is none (`for (;;)`, Go `for {`, Rust
 *      `loop`), or it is always true (`while (true)`, `while 1:`). Any other
 *      condition, and a loop over a collection, can end the loop.
 *   2. Nothing in the body leaves it: `return`, `throw` / `raise`, `goto`, a
 *      `yield` (the caller may not come back), a call that ends the program, or
 *      a `break` or labelled jump that means this loop. A `break` in a `switch`
 *      or an inner loop leaves only that one, and what a function written in
 *      the body returns does not leave the loop.
 *
 * Languages: Java, JavaScript, TypeScript, Python, Go, Rust, C#.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';

/** Loops with a condition, or with none. Loops over a collection end with it. */
const LOOPS = ['while_statement', 'do_statement', 'for_statement', 'while_expression', 'loop_expression'];
const ALL_LOOPS = new Set([...LOOPS, 'for_in_statement', 'for_expression', 'enhanced_for_statement', 'foreach_statement', 'for_each_statement']);

/** What a `break` without a label leaves besides a loop. Python and Rust have no such `match`. */
const SWITCHES = new Set(['switch_statement', 'switch_expression', 'expression_switch_statement', 'type_switch_statement', 'select_statement']);

/** Code that runs on its own: its `return` and `throw` are not those of the loop around it. */
const FUNCTIONS = new Set([
  'arrow_function', 'function_expression', 'function', 'function_declaration', 'generator_function', 'generator_function_declaration', 'method_definition',
  'lambda_expression', 'method_declaration', 'constructor_declaration', 'function_definition', 'lambda', 'func_literal',
  'closure_expression', 'function_item', 'async_block', 'anonymous_method_expression', 'local_function_statement',
]);

/** Statements and expressions that leave every loop of the function. */
const LEAVES = new Set([
  'return_statement', 'return_expression', 'throw_statement', 'throw_expression', 'raise_statement', 'goto_statement',
  'try_expression', 'yield', 'yield_expression', 'yield_statement',
]);

const CALLS = new Set(['call_expression', 'method_invocation', 'call', 'invocation_expression']);
/** Calls that do not come back. */
const ENDS_PROGRAM = new RegExp(`^(?:${[
  'System\\.exit', 'process\\.(?:exit|abort)', 'Deno\\.exit',
  'exit', 'quit', 'sys\\.exit', 'os\\.(?:_exit|abort|exec\\w+|Exit)',
  'panic', 'log\\.(?:Fatal|Panic)(?:f|ln)?', 'runtime\\.Goexit', 'syscall\\.Exit',
  '(?:std::)?process::(?:exit|abort)', 'Environment\\.(?:Exit|FailFast)',
].join('|')})\\s*\\(`);
/** The tokens of a Rust macro are not parsed: `tokio::select! { _ = stop => break, … }`. */
const MACRO_LEAVES = /^(?:panic|unreachable|todo|unimplemented)\b|\b(?:return|break)\b|\?/;

const ALWAYS_TRUE = /^(?:true|True|[1-9]\d*|!false|!0)$/;
const LABEL = new Set(['label', 'label_name', 'statement_identifier', 'lifetime', 'identifier']);

export interface InfiniteLoopResult {
  potentialInfiniteLoops: Array<{ headerLine: number; bodyEndLine: number }>;
}

/** What is open around a node while the tree is walked. */
interface Open {
  node: SyntaxNode;
  kind: 'loop' | 'switch' | 'function' | 'labelled';
  label?: string;
  /** A loop that something leaves. */
  left: boolean;
  /** It was left for the whole function, and so was all around it in the function. */
  leftForGood: boolean;
}

/** Can the condition not end the loop? */
function isEndless(loop: SyntaxNode): boolean {
  if (loop.type === 'loop_expression') return true;
  let condition = loop.childForFieldName('condition');
  if (loop.type === 'for_statement' && !condition) {
    // Go: `for { … }`, `for cond { … }`, `for init; cond; post { … }`, `for … range … { … }`.
    const head = loop.namedChildren.find(c => c && c.type !== 'block' && c.type !== 'comment' && c.type !== 'labeled_statement');
    const body = loop.childForFieldName('body');
    if (head?.type === 'range_clause' || loop.childForFieldName('right')) return false;
    if (head?.type === 'for_clause') condition = head.childForFieldName('condition');
    else if (head && body?.type === 'block' && head.id !== body.id && isGoFor(loop)) condition = head;
  }
  // JavaScript has an empty statement where the condition is left out.
  const text = (condition?.text ?? '').replace(/\/\*[^*]*\*\/|[\s();]/g, '');
  return text === '' ? loop.type === 'for_statement' : ALWAYS_TRUE.test(text);
}

/** Go writes the condition of a `for` without brackets around it. */
function isGoFor(loop: SyntaxNode): boolean {
  return loop.child(1)?.type !== '(';
}

export class InfiniteLoopPass implements AnalysisPass<InfiniteLoopResult> {
  readonly name = 'infinite-loop';
  readonly category = 'reliability' as const;

  constructor(private readonly root: SyntaxNode) {}

  run(ctx: PassContext): InfiniteLoopResult {
    const { graph, code, language } = ctx;
    const potentialInfiniteLoops: InfiniteLoopResult['potentialInfiniteLoops'] = [];
    if (language === 'bash' || !/\b(?:while|for|loop)\b/.test(code)) return { potentialInfiniteLoops };

    const file = graph.ir.meta.file;
    const nodes = this.root.descendantsOfType([...LOOPS, 'labeled_statement']).filter((n): n is SyntaxNode => !!n);
    const found = this.neverLeft(nodes, code, language);
    const reported = new Set<number>();
    for (const loop of found.sort((a, b) => a.startIndex - b.startIndex)) {
      const line = loop.startPosition.row + 1;
      const endLine = loop.endPosition.row + 1;
      if (reported.has(line)) continue;
      reported.add(line);
      potentialInfiniteLoops.push({ headerLine: line, bodyEndLine: endLine });
      const where = line === endLine ? `line ${line}` : `lines ${line}–${endLine}`;
      ctx.addFinding({
        id: `infinite-loop-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-835',
        severity: 'medium',
        level: 'warning',
        message: `Potential infinite loop: no reachable break, return, or throw found in loop body (${where})`,
        file,
        line,
        end_line: endLine > line ? endLine : undefined,
        fix: 'Ensure the loop has a reachable exit condition (break, return, or throw) on all paths',
      });
    }
    return { potentialInfiniteLoops };
  }

  /** The endless loops among `nodes` (loops and labels, outer ones first) that nothing in their body leaves. Each part of the file is walked once. */
  private neverLeft(nodes: readonly SyntaxNode[], code: string, language: string): SyntaxNode[] {
    const ids = new Set(nodes.filter(n => n.type !== 'labeled_statement' && isEndless(n)).map(n => n.id));
    const out: SyntaxNode[] = [];
    let walkedTo = -1;
    for (const outer of nodes) {
      // A label is read with the loop behind it.
      const loop = outer.type === 'labeled_statement' ? outer.namedChild(outer.namedChildCount - 1) : outer;
      if (!loop || !ids.has(loop.id) || outer.startIndex < walkedTo) continue;
      walkedTo = outer.endIndex;
      const open: Open[] = [];
      const todo: Array<SyntaxNode | 'close'> = [outer];
      while (todo.length > 0) {
        const node = todo.pop()!;
        if (node === 'close') {
          const closed = open.pop()!;
          if (closed.kind === 'loop' && !closed.left && ids.has(closed.node.id)) out.push(closed.node);
          continue;
        }
        const type = node.type;
        const kind = ALL_LOOPS.has(type) ? 'loop' : SWITCHES.has(type) ? 'switch' : FUNCTIONS.has(type) ? 'function' : type === 'labeled_statement' ? 'labelled' : undefined;
        if (kind) {
          open.push({ node, kind, label: labelOf(node, kind, open[open.length - 1]), left: false, leftForGood: false });
          todo.push('close');
        } else leave(node, type, open, code, language);
        for (const child of node.namedChildren) if (child) todo.push(child);
      }
    }
    return out;
  }
}

/** The label before a loop or statement. */
function labelOf(node: SyntaxNode, kind: Open['kind'], around: Open | undefined): string | undefined {
  if (kind === 'labelled') return node.namedChild(0)?.text;
  if (kind !== 'loop') return undefined;
  // Rust has the label in the loop: `'rows: loop { … }`.
  const own = node.namedChild(0);
  if (own && (own.type === 'label' || own.type === 'lifetime')) return own.text;
  const labelled = around?.kind === 'labelled' ? around.node : undefined;
  return labelled?.namedChild(labelled.namedChildCount - 1)?.id === node.id ? around!.label : undefined;
}

/** Marks the open loops that `node` leaves. */
function leave(node: SyntaxNode, type: string, open: Open[], code: string, language: string): void {
  const leavesAll = LEAVES.has(type) ? !(type === 'yield_statement' && language === 'java')
    : CALLS.has(type) ? ENDS_PROGRAM.test(code.slice(node.startIndex, node.startIndex + 60))
      : type === 'macro_invocation' && MACRO_LEAVES.test(node.text);
  if (leavesAll) {
    for (let i = open.length - 1; i >= 0 && open[i]!.kind !== 'function' && !open[i]!.leftForGood; i--) open[i]!.left = open[i]!.leftForGood = true;
    return;
  }
  const jump = /^(break|continue)_(?:statement|expression)$/.exec(type)?.[1];
  if (!jump) return;
  const first = node.namedChildren.find(c => c && LABEL.has(c.type));
  // `break x` in Rust gives the loop a value.
  const label = first && !(type.endsWith('_expression') && first.type === 'identifier') ? first.text : undefined;
  if (label === undefined) {
    if (jump === 'continue') return;
    for (let i = open.length - 1; i >= 0; i--) {
      if (open[i]!.kind === 'labelled') continue;
      open[i]!.left = true;
      return;
    }
    return;
  }
  for (let i = open.length - 1; i >= 0 && open[i]!.kind !== 'function'; i--) {
    const target = open[i]!.label === label;
    if (!target || jump === 'break') open[i]!.left = true;
    if (target) return;
  }
}
