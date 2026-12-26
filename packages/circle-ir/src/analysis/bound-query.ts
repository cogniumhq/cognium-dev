/**
 * Query calls with an array of bound values, `db.query(sql, [id])` (#1893).
 */

import type { CallInfo, TaintSink } from '../types/index.js';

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
