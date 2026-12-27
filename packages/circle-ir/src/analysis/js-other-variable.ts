/**
 * Two handlers of a JS/TS file that each declare `n` hold two variables. The
 * match of a source and a sink by name alone does not see that: a handler has no
 * name either, by which it could be told from the next one.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { JsBinding, JsBindings } from './js-bindings.js';
import { calledName, unwrapJs } from './js-bindings.js';

/** Is the name that a call on `sinkLine` reads another variable than the one on `sourceLine`? */
export type JsOtherVariable = (name: string, sourceLine: number, sinkLine: number) => boolean;

/** Calls that give their callback an element of the object, or what the callback returned before. */
const OVER_ELEMENTS = new Set(['forEach', 'map', 'flatMap', 'filter', 'some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex', 'reduce', 'reduceRight', 'sort', 'toSorted']);

export function jsOtherVariable(bindings: () => JsBindings): JsOtherVariable {
  /** By name, the variables on each row. */
  const byName = new Map<string, Map<number, Set<JsBinding>>>();
  const rowsOf = (name: string): Map<number, Set<JsBinding>> => {
    let rows = byName.get(name);
    if (rows) return rows;
    byName.set(name, (rows = new Map()));
    const add = (node: SyntaxNode, binding: JsBinding): void => {
      const row = node.startPosition.row;
      const on = rows!.get(row);
      if (on) on.add(binding); else rows!.set(row, new Set([binding]));
    };
    const declarations = bindings().declarationsOf(name);
    for (const { node, binding } of declarations) add(node, binding);
    for (const binding of new Set(declarations.map(d => d.binding))) for (const use of binding.uses) add(use, binding);
    return rows;
  };
  const covers = (scope: SyntaxNode, row: number): boolean => scope.startPosition.row <= row && row <= scope.endPosition.row;

  /** A parameter gets its value from a caller, which can be the source; an element of a list comes from the list. */
  const isFilledHere = (binding: JsBinding): boolean => {
    if (binding.kind !== 'param') return binding.kind === 'value';
    if (!binding.owner || binding.owner.type === 'catch_clause') return false;
    const list = bindings().parent(binding.owner);
    const call = list?.type === 'arguments' ? bindings().parent(list) : undefined;
    return call !== undefined && unwrapJs(call.childForFieldName('function'))?.type === 'member_expression' && OVER_ELEMENTS.has(calledName(call));
  };

  return (name, sourceLine, sinkLine) => {
    const rows = rowsOf(name);
    const given = rows.get(sourceLine - 1);
    if (!given) return false;
    const last = Math.max(sinkLine - 1, ...bindings().callsOnRow(sinkLine - 1).map(call => call.endPosition.row));
    let isRead = false;
    for (let row = sinkLine - 1; row <= last; row++) {
      for (const read of rows.get(row) ?? []) {
        isRead = true;
        if (!isFilledHere(read) || covers(read.scope, sourceLine - 1)) return false;
        for (const binding of given) if (covers(binding.scope, sinkLine - 1)) return false;
      }
    }
    return isRead;
  };
}
