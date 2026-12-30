/**
 * Python: SQL text put into a query built with SQLAlchemy.
 *
 * `text("title = '%s'" % name)` is raw SQL wherever a query takes it:
 * `Post.query.filter(text(...))`, `select(User).where(text(...))`,
 * `.order_by(text(sort))`. What runs the query later (`.all()`, `scalars(q)`)
 * says nothing about it, so the text itself is the sink. `execute(text(...))`
 * is one already, through `execute`, and is not reported a second time.
 */

import type { CallInfo, ImportInfo } from '../types/index.js';
import { pythonCodeOnly } from './python-imported-name.js';

/** Calls that take SQL text as a part of the query. */
const QUERY_PARTS: ReadonlySet<string> = new Set([
  'filter', 'where', 'having', 'order_by', 'group_by', 'from_statement', 'select_from', 'with_only_columns',
  'add_columns', 'join', 'outerjoin', 'select', 'query',
]);
/** The longest stretch between a query call and the text in it that is read. */
const MAX_DISTANCE = 4000;

/** Calls of SQLAlchemy's `text` whose result goes into a part of a query. */
export function findSqlTextInQueries(
  code: string,
  calls: readonly CallInfo[],
  imports: readonly ImportInfo[],
): CallInfo[] {
  const names = new Set<string>();
  const modules = new Set<string>();
  for (const i of imports) {
    if (!/^(?:sqlalchemy|sqlmodel|flask_sqlalchemy)(?:\.|$)/.test(i.from_package ?? i.imported_name)) continue;
    if (i.imported_name === 'text') names.add(i.alias ?? 'text');
    else modules.add(i.alias ?? i.imported_name);
  }
  const texts = calls.filter(c => (c.receiver ? c.method_name === 'text' && (modules.has(c.receiver) || c.receiver === 'db')
    : names.has(c.method_name)));
  if (texts.length === 0) return [];
  const blank = pythonCodeOnly(code);
  const starts = [0];
  for (let i = 0; i < blank.length; i++) if (blank[i] === '\n') starts.push(i + 1);
  return texts.filter(c => {
    const around = enclosingCalls(blank, starts[c.location.line - 1] + (c.location.column ?? 0));
    if (!around.names.some(n => QUERY_PARTS.has(n)) || around.names.includes('execute')) return false;
    // `stmt = select(User).where(text(...))` on one row, and `execute(stmt)`: reported there.
    if (!around.assigned) return true;
    const from = starts[c.location.line - 1];
    const next = /\n(?:async[ \t]+)?(?:def|class)\b/.exec(blank.slice(from));
    const indent = /^[ \t]*/.exec(blank.slice(blank.lastIndexOf('\n', from - 1) + 1))![0];
    const def = new RegExp(`\\n(?!${indent})[ \\t]*(?:async[ \\t]+)?def\\b`).exec(blank.slice(from));
    const end = Math.min(next ? from + next.index : blank.length, def ? from + def.index : blank.length);
    return !new RegExp(`\\bexecute\\s*\\(\\s*${around.assigned}\\b`).test(blank.slice(from, end));
  });
}

/** Names of the calls whose brackets stand around `at`, innermost first, and the name the row of `at` is assigned to. */
function enclosingCalls(blank: string, at: number): { names: string[]; assigned?: string } {
  const names: string[] = [];
  let depth = 0;
  let i = at - 1;
  for (const stop = Math.max(0, at - MAX_DISTANCE); i >= stop; i--) {
    const ch = blank[i];
    if (ch === ')' || ch === ']' || ch === '}') depth++;
    else if (ch === '(' || ch === '[' || ch === '{') {
      if (depth > 0) { depth--; continue; }
      let from = i;
      if (ch === '(') while (/\w/.test(blank[from - 1] ?? '')) from--;
      if (from < i) names.push(blank.slice(from, i));
    } else if (ch === '\n' && depth === 0 && /^[ \t]*(?:\w+[ \t]*=(?!=)|return\b|(?:for|if|with|yield|await|raise)\b)/.test(blank.slice(i + 1, i + 200))) {
      break;
    }
  }
  const row = blank.slice(blank.lastIndexOf('\n', at - 1) + 1, at);
  const assigned = /^\s*(\w+)[ \t]*=(?!=)/.exec(row)?.[1];
  return assigned ? { names, assigned } : { names };
}
