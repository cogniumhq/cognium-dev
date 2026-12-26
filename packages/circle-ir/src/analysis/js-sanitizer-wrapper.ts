/**
 * JS/TS: the short functions of a file that only hand on what a sanitizer
 * returns (cognium-dev#1842).
 *
 *   function clean(s) { return escapeHtml(s); }
 *   const clean = (s) => (s ? escapeHtml(s) : '');
 *
 * Every value such a function can return is the result of a call, or a fixed
 * one. Which of these calls clean what is for the caller to say.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, unwrapJs as unwrap, type JsBindings } from './js-bindings.js';

/** Where a call is written: line from 1, column from 0. */
export interface JsCallPlace { method: string; line: number; column: number }

export interface JsWrapper {
  /** The calls that the returned values come from; at least one. */
  returned: JsCallPlace[];
  params: number;
}

/**
 * The definitions that a call of a function of the file can mean. `null` for
 * one that is no wrapper. Empty when the call is of something else.
 */
export type JsWrapperLookup = (call: JsCallPlace) => readonly (JsWrapper | null)[];

const FUNCTIONS = /^(?:arrow_function|function_expression|function|function_declaration|method_definition|generator_function|generator_function_declaration)$/;
const LITERALS = /^(?:string|number|true|false|null|undefined)$/;
/** Steps that keep a cleaned text clean. */
const SAME_TEXT = /^(?:trim|trimStart|trimEnd|toString)$/;
/** A wrapper has at most this many lines after its first. */
const MAX_MORE_LINES = 2;

interface Definitions { free: Map<string, SyntaxNode[]>; members: Map<string, SyntaxNode[]> }

function definitions(root: SyntaxNode, names: JsBindings): Definitions {
  const found: Definitions = { free: new Map(), members: new Map() };
  const add = (into: Map<string, SyntaxNode[]>, name: string | undefined, fn: SyntaxNode): void => {
    if (!name) return;
    const same = into.get(name);
    if (same) same.push(fn); else into.set(name, [fn]);
  };
  const stack: SyntaxNode[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    for (const child of node.namedChildren) if (child) stack.push(child);
    if (!FUNCTIONS.test(node.type)) continue;
    if (node.type.endsWith('_declaration')) add(found.free, node.childForFieldName('name')?.text, node);
    else if (node.type === 'method_definition') add(found.members, node.childForFieldName('name')?.text, node);
    else {
      let up = names.parent(node);
      while (up?.type === 'parenthesized_expression') up = names.parent(up);
      if (up?.type === 'variable_declarator') add(found.free, up.childForFieldName('name')?.text, node);
      else if (up?.type === 'pair') add(found.members, up.childForFieldName('key')?.text, node);
      else if (up?.type === 'field_definition' || up?.type === 'public_field_definition') {
        add(found.members, (up.childForFieldName('name') ?? up.childForFieldName('property'))?.text, node);
      } else if (up?.type === 'assignment_expression') {
        const left = up.childForFieldName('left');
        if (left?.type === 'member_expression') add(found.members, left.childForFieldName('property')?.text, node);
        else add(found.free, left?.text, node);
      }
    }
  }
  return found;
}

/** The expressions a function returns, without those of the functions in it. */
function returnedValues(fn: SyntaxNode): SyntaxNode[] {
  const body = fn.childForFieldName('body');
  if (!body) return [];
  if (body.type !== 'statement_block') return [body];
  const out: SyntaxNode[] = [];
  const stack: SyntaxNode[] = [body];
  while (stack.length > 0) {
    const node = stack.pop()!;
    if (node.type === 'return_statement') {
      const value = node.namedChildren.find((c) => c && c.type !== 'comment');
      if (value) out.push(value);
      continue;
    }
    for (const child of node.namedChildren) if (child && !FUNCTIONS.test(child.type)) stack.push(child);
  }
  return out;
}

/** Adds the calls that make up the value; false when a part of it is neither a call nor fixed. */
function collectCalls(names: JsBindings, fn: SyntaxNode, value: SyntaxNode | null, calls: JsCallPlace[]): boolean {
  const node = unwrap(value);
  if (!node) return false;
  if (LITERALS.test(node.type)) return true;
  if (node.type === 'template_string') return !node.namedChildren.some((c) => c?.type === 'template_substitution');
  if (node.type === 'ternary_expression') {
    return collectCalls(names, fn, node.childForFieldName('consequence'), calls) && collectCalls(names, fn, node.childForFieldName('alternative'), calls);
  }
  if (node.type === 'binary_expression' && /^(?:\|\||\?\?)$/.test(node.childForFieldName('operator')?.text ?? '')) {
    return collectCalls(names, fn, node.childForFieldName('left'), calls) && collectCalls(names, fn, node.childForFieldName('right'), calls);
  }
  if (node.type !== 'call_expression') return false;
  const callee = unwrap(node.childForFieldName('function'));
  const method = calledName(node);
  const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
  if (owner?.type === 'call_expression' && SAME_TEXT.test(method)) return collectCalls(names, fn, owner, calls);
  // A sanitizer's name can be another function here: `const escapeHtml = (x) => x;`
  const binding = callee?.type === 'identifier' ? names.of(callee) : undefined;
  for (let at: SyntaxNode | undefined = binding?.scope; at; at = names.parent(at)) if (at.id === fn.id) return false;
  calls.push({ method, line: node.startPosition.row + 1, column: node.startPosition.column });
  return true;
}

function wrapperOf(names: JsBindings, fn: SyntaxNode): JsWrapper | null {
  if (fn.type.startsWith('generator') || fn.endPosition.row - fn.startPosition.row > MAX_MORE_LINES) return null;
  const params = fn.childForFieldName('parameter') ? 1 : fn.childForFieldName('parameters')?.namedChildren.filter((p) => p && p.type !== 'comment').length ?? 0;
  const returned: JsCallPlace[] = [];
  if (params === 0 || !returnedValues(fn).every((value) => collectCalls(names, fn, value, returned)) || returned.length === 0) return null;
  return { returned, params };
}

export function jsSanitizerWrappers(root: SyntaxNode, bindings: () => JsBindings): JsWrapperLookup {
  let defined: Definitions | undefined;
  const known = new Map<number, JsWrapper | null>();
  /** By row, the calls on it by column and name: a minified file has thousands on one row. */
  const rows = new Map<number, Map<string, SyntaxNode>>();
  const callAt = (names: JsBindings, { method, line, column }: JsCallPlace): SyntaxNode | undefined => {
    let row = rows.get(line);
    if (!row) {
      rows.set(line, (row = new Map()));
      for (const call of names.callsOnRow(line - 1)) {
        const key = `${call.startPosition.column}:${calledName(call)}`;
        if (!row.has(key)) row.set(key, call);
      }
    }
    return row.get(`${column}:${method}`);
  };
  return (place) => {
    const { method } = place;
    const names = bindings();
    defined ??= definitions(root, names);
    const free = defined.free.get(method) ?? [];
    const members = defined.members.get(method) ?? [];
    if (free.length + members.length === 0) return [];
    const call = callAt(names, place);
    const callee = unwrap(call?.childForFieldName('function'));
    const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    const first = owner ?? callee;
    const binding = first?.type === 'identifier' ? names.of(first) : undefined;
    // `lib.clean(x)`, or a `clean` that is a parameter or comes from elsewhere.
    if (!callee || binding?.kind === 'import' || /^require\(/.test(binding?.init?.text ?? '') || (!owner && binding?.kind === 'param')) return [];
    const meant = owner ? (members.length > 0 ? members : free) : free;
    return meant.map((fn) => {
      if (!known.has(fn.id)) known.set(fn.id, wrapperOf(names, fn));
      return known.get(fn.id)!;
    });
  };
}
