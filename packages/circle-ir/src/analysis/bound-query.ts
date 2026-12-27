/**
 * Query calls with an array of bound values, `db.query(sql, [id])` (#1893).
 */

import type { CodeGraph } from '../graph/code-graph.js';
import type { CallInfo, DFGDef, MethodInfo, TaintSink } from '../types/index.js';
import { jsAssignedValueText, maskJsLiterals } from './js-operand-text.js';

/**
 * Is the second argument a non-empty array literal, as in `db.query(sql, [id])`?
 * Its values are bound; the query text beside them is not. An **empty** `[]`
 * binds nothing: `conn.execute(&sql, [])` is judged like a call without it (#251).
 */
export function bindsArray(call: Pick<CallInfo, 'arguments'>): boolean {
  const values = call.arguments.find(a => a.position === 1)?.expression?.trim() ?? '';
  return values.startsWith('[') && !/^\[\s*\]$/.test(values);
}

/**
 * The calls among `calls`, those of the sink's line, that make up a JS/TS SQL
 * sink with an array of bound values; empty for any other sink. Only their
 * arguments at the sink's `argPositions` decide it: in
 * `db.query(sql, [trim(id)])` the argument of `trim` is part of a bound value.
 */
export function boundQueryCalls(sink: TaintSink, calls: readonly CallInfo[]): CallInfo[] {
  if (sink.type !== 'sql_injection') return [];
  const own = calls.filter(c => c.location.line === sink.line && c.method_name === sink.method &&
    (sink.callColumn === undefined || c.location.column === undefined || c.location.column === sink.callColumn));
  return own.every(bindsArray) ? own : [];
}

/** The calls of a sink's line whose arguments decide the sink: the query call alone when it binds an array. */
export function callsDecidingSink(sink: TaintSink, calls: CallInfo[], language: string | undefined): CallInfo[] {
  if (language !== 'javascript' && language !== 'typescript') return calls;
  const own = boundQueryCalls(sink, calls);
  return own.length > 0 ? own : calls;
}

export const mentionsName = (code: string, name: string): boolean =>
  new RegExp(`(?<![\\w$.])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w$])`).test(code);

/**
 * The query text of a JS/TS sink with an array of bound values, with its string
 * literals blanked; undefined for any other sink.
 */
export function boundQueryText(graph: CodeGraph, sink: TaintSink): string | undefined {
  const { language } = graph.ir.meta;
  if (language !== 'javascript' && language !== 'typescript') return undefined;
  const calls = boundQueryCalls(sink, graph.callsByLine.get(sink.line) ?? []);
  if (calls.length === 0) return undefined;
  return calls.flatMap(c => c.arguments)
    .filter(a => !sink.argPositions?.length || sink.argPositions.includes(a.position))
    .map(a => maskJsLiterals(a.expression ?? '') ?? a.expression ?? a.variable ?? '').join(' ; ');
}

/**
 * JS/TS: can the value written at `def` hold one of `names`? A def-use chain
 * joins a use and a def by line, so in a function of one line, `const sql = 'a'
 * + order; return db.query(sql, [key]);`, `sql` seems to be made of `key` too.
 * True when the value cannot be read.
 */
export function jsDefMayHold(def: DFGDef, names: ReadonlySet<string>, lineText: (line: number) => string | undefined): boolean {
  if (names.has(def.variable)) return true;
  const value = jsAssignedValueText(def, lineText, { added: true });
  if (value === undefined) return true;
  const code = maskJsLiterals(value) ?? value;
  return [...names].some(n => mentionsName(code, n));
}

/**
 * JS/TS: does a function only bind its parameters, as in
 * `db.query(`SELECT ${COLUMNS} FROM t WHERE id = ?`, [id])`: is the sink a query
 * with an array of bound values whose text holds no parameter of the function and
 * nothing made of one? A parameter that the call gives a fixed text does not count.
 */
export function onlyBindsParameters(
  graph: CodeGraph,
  code: string,
  method: Pick<MethodInfo, 'start_line' | 'end_line'> & { parameters: Array<{ name: string }> },
  sink: TaintSink,
  givenFixed: (index: number) => boolean,
): boolean {
  const query = boundQueryText(graph, sink);
  if (query === undefined) return false;
  const { defs } = graph.ir.dfg;
  const lines = code.split('\n');
  const names = new Set(method.parameters.flatMap((p, i) => givenFixed(i) ? [] : p.name.match(/[A-Za-z_$][\w$]*/g) ?? []));
  const inside = (d: DFGDef): boolean => d.line >= method.start_line && d.line <= method.end_line;
  const reached = new Set(defs.filter(d => d.kind === 'param' && names.has(d.variable) && inside(d)).map(d => d.id));
  // Each round goes over the chains of the function once; it ends when a round finds no new def.
  const chains = graph.ir.dfg.chains ?? [];
  for (let found = reached.size; found > 0;) {
    found = 0;
    for (const { from_def, to_def } of chains) {
      const def = reached.has(from_def) && !reached.has(to_def) ? graph.defById.get(to_def) : undefined;
      if (!def || !jsDefMayHold(def, names, line => lines[line - 1])) continue;
      reached.add(to_def);
      names.add(def.variable);
      found++;
    }
  }
  return ![...names].some(n => mentionsName(query, n));
}
