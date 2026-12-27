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

  /** What decides whether a value of another handler can be in a variable. The same for every other handler. */
  interface Reads {
    /** It can, whatever the other handler does. */
    always: boolean;
    /** Variables of the file: it can when the other handler uses one of them. */
    shared: Set<JsBinding>;
    /** Names without a declaration: it can when the other handler has the name. */
    words: Set<string>;
    /** Properties: it can when the other handler sets one of that name. */
    properties: Set<string>;
  }

  const readsOf = (name: string, expr: SyntaxNode): Reads => {
    const reads: Reads = { always: false, shared: new Set(), words: new Set(), properties: new Set() };
    const always = (): Reads => ({ ...reads, always: true });
    const seen = new Set<number>();
    const todo: SyntaxNode[] = [expr];
    while (todo.length > 0) {
      const node = todo.pop()!;
      if (node.type === 'call_expression') {
        // `req.get('n')`, `req.query.n`: the request of this handler.
        const callee = unwrapJs(node.childForFieldName('function'));
        if (callee && readsRequest(callee)) continue;
        // `getCmd(req)` can read anything of it.
        if (callArguments(node).some(a => a.type === 'identifier' && bindings().of(a)?.kind === 'param')) return always();
        if (callee?.type === 'identifier' && calledName(node) === name) return always();
      }
      if (node.type === 'member_expression') {
        let at: SyntaxNode | null = node;
        while (at?.type === 'member_expression' && !readsRequest(at)) at = unwrapJs(at.childForFieldName('object'));
        if (at?.type === 'member_expression') continue;
      }
      if (/^(?:property_identifier|private_property_identifier|string_fragment|shorthand_property_identifier_pattern)$/.test(node.type)) {
        if (node.text === name || node.text === `#${name}`) return always();
        // `req.item = n` there, `const n = req.item` here.
        if (node.type !== 'string_fragment') reads.properties.add(node.text.replace(/^#/, ''));
      } else if (node.type === 'identifier' || node.type === 'shorthand_property_identifier') {
        if (node.text === name) return always();
        const binding = bindings().of(node);
        if (!binding) {
          reads.words.add(node.text);
        } else if (binding.changes) {
          return always();
        } else {
          reads.shared.add(binding);
          const next = binding.kind === 'function'
            ? bindings().declarationsOf(node.text).find(d => d.binding === binding)?.node.parent ?? undefined
            : filledFrom(binding);
          if (next && !seen.has(next.id)) { seen.add(next.id); todo.push(next); }
        }
      }
      for (const child of node.namedChildren) if (child) todo.push(child);
    }
    return reads;
  };

  /** `box.x = v`, `list.push(v)`, `Object.assign(box, v)`: something is put into the variable. */
  const putsInto = (use: SyntaxNode): boolean => {
    let at = use;
    let parent = bindings().parent(at);
    while (parent && /^(?:member|subscript)_expression$/.test(parent.type) && parent.childForFieldName('object')?.id === at.id) {
      at = parent;
      parent = bindings().parent(at);
    }
    if (!parent) return false;
    if (parent.type === 'arguments') return true;
    if (at.id === use.id) return false;
    if (/^(?:augmented_)?assignment_expression$/.test(parent.type)) return parent.childForFieldName('left')?.id === at.id;
    return parent.type === 'call_expression' && !OVER_ELEMENTS.has(at.childForFieldName('property')?.text ?? '');
  };

  /** The variable that holds a function: `function save() {}`, `const save = () => {}`. */
  const nameOf = (fn: SyntaxNode): JsBinding | undefined => {
    const holder = fn.type.endsWith('_declaration') ? fn : bindings().parent(fn);
    const id = holder && /^(?:variable_declarator|(?:generator_)?function_declaration)$/.test(holder.type) ? holder.childForFieldName('name') : null;
    return id?.type === 'identifier' ? bindings().declarationsOf(id.text).find(d => d.node.id === id.id)?.binding : undefined;
  };

  const usedAt = new Map<JsBinding, number[]>();
  /** Where a variable is used, and where a function is used that puts something into it, in order. */
  const usesOf = (binding: JsBinding): number[] => {
    let at = usedAt.get(binding);
    if (at) return at;
    const positions = new Set(binding.uses.map(use => use.startIndex));
    const functions = new Set<JsBinding>();
    for (const use of binding.uses) {
      const writer = putsInto(use) ? nameOf(handlerOf(use)) : undefined;
      if (writer && writer !== binding) functions.add(writer);
    }
    // The set grows while it is walked: a function that calls `save` puts something into it too.
    for (const fn of functions) {
      for (const use of fn.uses) {
        positions.add(use.startIndex);
        const caller = nameOf(handlerOf(use));
        if (caller && caller !== binding) functions.add(caller);
      }
    }
    usedAt.set(binding, (at = [...positions].sort((a, b) => a - b)));
    return at;
  };
  const isUsedIn = (binding: JsBinding, start: number, end: number): boolean => {
    const at = usesOf(binding);
    let low = 0;
    let high = at.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (at[middle]! < start) low = middle + 1; else high = middle;
    }
    return low < at.length && at[low]! < end;
  };

  /** The names in a handler and those it sets. */
  interface Handler { start: number; end: number; words: Set<string>; sets: Set<string> }
  const handlers = new Map<number, Handler>();
  const handlerFacts = (scope: SyntaxNode): Handler => {
    const node = handlerOf(scope);
    let facts = handlers.get(node.id);
    if (!facts) {
      const text = node.text;
      const words = new Set<string>();
      const sets = new Set<string>();
      for (const word of text.matchAll(/[\w$\u0080-\uffff]+/g)) {
        words.add(word[0]);
        let after = word.index + word[0].length;
        while (/\s/.test(text.charAt(after))) after++;
        if (text[after] === '=' && text[after + 1] !== '=') sets.add(word[0]);
      }
      // `Object.assign(res.locals, { item: n })` sets what the object names.
      const isMerged = /\b(?:assign|extend|merge|defineProperty)\s?\(/.test(text);
      handlers.set(node.id, (facts = { start: node.startIndex, end: node.endIndex, words, sets: isMerged ? words : sets }));
    }
    return facts;
  };

  /** What the answers need of a variable, read once. */
  interface Variable { first: number; last: number; readsRequest: boolean; reads?: Reads | null; handler?: Handler }
  const variables = new Map<JsBinding, Variable>();
  const variable = (binding: JsBinding): Variable => {
    let facts = variables.get(binding);
    if (!facts) {
      const init = filledFrom(binding);
      facts = {
        first: binding.scope.startPosition.row,
        last: binding.scope.endPosition.row,
        readsRequest: init !== undefined && [init, ...init.descendantsOfType('member_expression')].some(n => n && readsRequest(n)),
      };
      variables.set(binding, facts);
    }
    return facts;
  };
  const covers = (binding: JsBinding, row: number): boolean => variable(binding).first <= row && row <= variable(binding).last;

  const hasOwnValue = (name: string, read: JsBinding, given: JsBinding): boolean => {
    const facts = variable(read);
    if (facts.reads === undefined) {
      const from = read.changes ? undefined : filledFrom(read);
      // `const { n } = settings` picks the entry of that name.
      const isPicked = read.part && read.kind === 'value' && read.owner === undefined;
      facts.reads = from === undefined || (isPicked && !readsRequest(unwrapJs(from) ?? from)) ? null : readsOf(name, from);
    }
    const reads = facts.reads;
    if (!reads || reads.always) return false;
    const other = (variable(given).handler ??= handlerFacts(given.scope));
    for (const word of reads.words) if (other.words.has(word)) return false;
    for (const property of reads.properties) if (other.sets.has(property)) return false;
    for (const binding of reads.shared) if (isUsedIn(binding, other.start, other.end)) return false;
    return true;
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
        if (covers(read, sourceLine - 1)) return false;
        // On the row of its declaration a request value has no source above it that could stand for this one.
        if (declares && variable(read).readsRequest) return false;
        for (const binding of given.keys()) if (covers(binding, sinkLine - 1) || !hasOwnValue(name, read, binding)) return false;
      }
    }
    return isRead;
  };
}
