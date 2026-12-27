/**
 * Two handlers of a JS/TS file that each declare `n` hold two variables. The
 * match of a source and a sink by name alone does not see that: a handler has no
 * name either, by which it could be told from the next one.
 *
 * A value can go from one handler to the next all the same, and it often keeps
 * its name there: `res.locals.n = n` and `const n = res.locals.n`, a field, a
 * list or a cache of the file. So the match is dropped only when the name at the
 * sink is given a value that comes from elsewhere.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { JsBinding, JsBindings } from './js-bindings.js';
import { calledName, callArguments, unwrapJs } from './js-bindings.js';

/** Is the name that a call on `sinkLine` reads another variable than the one on `sourceLine`, with a value of its own? */
export type JsOtherVariable = (name: string, sourceLine: number, sinkLine: number) => boolean;

/** Calls that give their callback an element of the object. */
const OVER_ELEMENTS = new Set(['forEach', 'map', 'flatMap', 'filter', 'some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex']);
const FUNCTION = /^(?:arrow_function|function_expression|function|function_declaration|method_definition|generator_function(?:_declaration)?)$/;
/** What a handler reads of its own request. */
const OF_REQUEST = new Set(['query', 'params', 'body', 'headers', 'cookies', 'files', 'file', 'get', 'header', 'param']);

export function jsOtherVariable(bindings: () => JsBindings): JsOtherVariable {
  /** By name, the variables on each row, and whether they are declared there. */
  const byName = new Map<string, Map<number, Map<JsBinding, boolean>>>();
  const rowsOf = (name: string): Map<number, Map<JsBinding, boolean>> => {
    let rows = byName.get(name);
    if (rows) return rows;
    byName.set(name, (rows = new Map()));
    const add = (node: SyntaxNode, binding: JsBinding, declares: boolean): void => {
      const row = node.startPosition.row;
      const on = rows!.get(row) ?? new Map<JsBinding, boolean>();
      on.set(binding, declares || on.get(binding) === true);
      rows!.set(row, on);
    };
    const declarations = bindings().declarationsOf(name);
    for (const { node, binding } of declarations) add(node, binding, true);
    for (const binding of new Set(declarations.map(d => d.binding))) for (const use of binding.uses) add(use, binding, false);
    return rows;
  };
  const covers = (scope: SyntaxNode, row: number): boolean => scope.startPosition.row <= row && row <= scope.endPosition.row;
  const inside = (node: SyntaxNode, outer: SyntaxNode): boolean => outer.startIndex <= node.startIndex && node.endIndex <= outer.endIndex;

  const mentions = (code: SyntaxNode, name: string, then = ''): boolean =>
    new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$&')}(?![\\w$])${then}`).test(code.text);

  /** The outermost function around a scope. */
  const handlerOf = (scope: SyntaxNode): SyntaxNode => {
    let handler = scope;
    for (let at: SyntaxNode | undefined = scope; at; at = bindings().parent(at)) if (FUNCTION.test(at.type)) handler = at;
    return handler;
  };

  /** What a variable is filled from where it is declared; undefined for a parameter that a caller fills. */
  const filledFrom = (binding: JsBinding): SyntaxNode | undefined => {
    if (binding.kind === 'value') return binding.owner?.type === 'for_in_statement' ? binding.owner.childForFieldName('right') ?? undefined : binding.init;
    if (binding.kind !== 'param' || !binding.owner || binding.owner.type === 'catch_clause') return undefined;
    const list = bindings().parent(binding.owner);
    const callee = list?.type === 'arguments' ? unwrapJs(bindings().parent(list)?.childForFieldName('function')) : undefined;
    return callee?.type === 'member_expression' && OVER_ELEMENTS.has(callee.childForFieldName('property')?.text ?? '')
      ? callee.childForFieldName('object') ?? undefined : undefined;
  };

  /** `req.query`, `req.get`: a read of the handler's own request. */
  const readsRequest = (node: SyntaxNode): boolean => {
    const object = node.type === 'member_expression' ? unwrapJs(node.childForFieldName('object')) : null;
    return object?.type === 'identifier' && bindings().of(object)?.kind === 'param' && OF_REQUEST.has(node.childForFieldName('property')?.text ?? '');
  };

  /** Can `expr` give back what the handler `from` put away under `name`, or in something that both use? */
  const comesBack = (name: string, expr: SyntaxNode, from: SyntaxNode, seen: Set<number>): boolean => {
    const todo: SyntaxNode[] = [expr];
    while (todo.length > 0) {
      const node = todo.pop()!;
      if (node.type === 'call_expression') {
        // `req.get('n')`, `req.query.n`: the request of this handler.
        const callee = unwrapJs(node.childForFieldName('function'));
        if (callee && readsRequest(callee)) continue;
        // `getCmd(req)` can read anything of it.
        if (callArguments(node).some(a => a.type === 'identifier' && bindings().of(a)?.kind === 'param')) return true;
        if (callee?.type === 'identifier' && calledName(node) === name) return true;
      }
      if (node.type === 'member_expression') {
        let at: SyntaxNode | null = node;
        while (at?.type === 'member_expression' && !readsRequest(at)) at = unwrapJs(at.childForFieldName('object'));
        if (at?.type === 'member_expression') continue;
      }
      if (/^(?:property_identifier|private_property_identifier|string_fragment|shorthand_property_identifier_pattern)$/.test(node.type)) {
        if (node.text === name || node.text === `#${name}`) return true;
        // `req.item = n` there, `const n = req.item` here.
        if (node.type !== 'string_fragment' && mentions(from, node.text, '\\s*=(?!=)')) return true;
      } else if (node.type === 'identifier' || node.type === 'shorthand_property_identifier') {
        if (node.text === name) return true;
        const binding = bindings().of(node);
        if (!binding) {
          if (mentions(from, node.text)) return true;
        } else if (binding.changes || binding.uses.some(use => inside(use, from))) {
          return true;
        } else {
          const next = binding.kind === 'function'
            ? bindings().declarationsOf(node.text).find(d => d.binding === binding)?.node.parent ?? undefined
            : filledFrom(binding);
          if (next && !seen.has(next.id)) { seen.add(next.id); todo.push(next); }
        }
      }
      for (const child of node.namedChildren) if (child) todo.push(child);
    }
    return false;
  };

  const answers = new Map<JsBinding, Map<JsBinding, boolean>>();
  const hasOwnValue = (name: string, read: JsBinding, given: JsBinding): boolean => {
    const known = answers.get(read) ?? new Map<JsBinding, boolean>();
    answers.set(read, known);
    let own = known.get(given);
    if (own === undefined) {
      const from = read.changes ? undefined : filledFrom(read);
      // `const { n } = settings` picks the entry of that name.
      const isPicked = read.part && read.kind === 'value' && read.owner === undefined;
      own = from !== undefined && !(isPicked && !readsRequest(unwrapJs(from) ?? from)) && !comesBack(name, from, handlerOf(given.scope), new Set());
      known.set(given, own);
    }
    return own;
  };

  return (name, sourceLine, sinkLine) => {
    const rows = rowsOf(name);
    const given = rows.get(sourceLine - 1);
    if (!given) return false;
    const last = Math.max(sinkLine - 1, ...bindings().callsOnRow(sinkLine - 1).map(call => call.endPosition.row));
    let isRead = false;
    for (let row = sinkLine - 1; row <= last; row++) {
      for (const [read, declares] of rows.get(row) ?? []) {
        isRead = true;
        if (covers(read.scope, sourceLine - 1)) return false;
        // On the row of its declaration a request value has no source above it that could stand for this one.
        const init = declares ? filledFrom(read) : undefined;
        if (init && [init, ...init.descendantsOfType('member_expression')].some(n => n && readsRequest(n))) return false;
        for (const binding of given.keys()) if (covers(binding.scope, sinkLine - 1) || !hasOwnValue(name, read, binding)) return false;
      }
    }
    return isRead;
  };
}
