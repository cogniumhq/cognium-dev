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
import { callArguments, calledName, unwrapJs as unwrap, type JsBindings } from './js-bindings.js';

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
const NAME = /^(?:identifier|shorthand_property_identifier)$/;
const LITERALS = /^(?:string|number|true|false|null|undefined)$/;
/** Steps that keep a cleaned text clean. */
const SAME_TEXT = /^(?:trim|trimStart|trimEnd|toString)$/;
/** A wrapper has at most this many lines after its first. */
const MAX_MORE_LINES = 2;

/** What a call of a member must be made on: an object or class of the file, or the text that the function is set on (`app.locals`). */
type Holder = SyntaxNode | string;
interface Member { value: SyntaxNode; holder: Holder }
interface Definitions {
  free: Map<string, SyntaxNode[]>;
  /** By name, every value that an object, a class or an assignment gives a property. */
  members: Map<string, Member[]>;
  /** The class that a class of the file extends. */
  extended: Map<string, string>;
}

const REQUEST_NAMES = /^(?:req|request|res|response|reply|ctx|context|event)$/;
/** How many names and properties are followed to find what a receiver is. */
const MAX_RECEIVER_STEPS = 8;

function definitions(root: SyntaxNode, names: JsBindings): Definitions {
  const found: Definitions = { free: new Map(), members: new Map(), extended: new Map() };
  const add = <T>(into: Map<string, T[]>, name: string | undefined, value: T): void => {
    if (!name) return;
    const same = into.get(name);
    if (same) same.push(value); else into.set(name, [value]);
  };
  const stack: SyntaxNode[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    for (const child of node.namedChildren) if (child) stack.push(child);
    const up = names.parent(node);
    if (node.type === 'pair') {
      const value = unwrap(node.childForFieldName('value'));
      if (value && up) add(found.members, node.childForFieldName('key')?.text, { value, holder: up });
    } else if (node.type === 'shorthand_property_identifier') {
      if (up) add(found.members, node.text, { value: node, holder: up });
    } else if (node.type === 'method_definition') {
      const holder = up?.type === 'class_body' ? names.parent(up) : up;
      if (holder) add(found.members, node.childForFieldName('name')?.text, { value: node, holder });
    } else if (node.type === 'field_definition' || node.type === 'public_field_definition') {
      const value = unwrap(node.childForFieldName('value'));
      const holder = up && names.parent(up);
      if (value && holder) add(found.members, (node.childForFieldName('name') ?? node.childForFieldName('property'))?.text, { value, holder });
    } else if (node.type === 'assignment_expression') {
      const left = node.childForFieldName('left');
      const value = unwrap(node.childForFieldName('right'));
      const on = left?.type === 'member_expression' ? left.childForFieldName('object') : null;
      if (value && on) add(found.members, left!.childForFieldName('property')?.text, { value, holder: on.type === 'this' ? thisHolder(names, node) : on.text });
      else if (value && FUNCTIONS.test(value.type)) add(found.free, left?.text, value);
    } else if (node.type.endsWith('function_declaration')) {
      add(found.free, node.childForFieldName('name')?.text, node);
    } else if (node.type === 'variable_declarator') {
      const value = unwrap(node.childForFieldName('value'));
      if (value && FUNCTIONS.test(value.type)) add(found.free, node.childForFieldName('name')?.text, value);
    } else if (/^(?:abstract_)?class(?:_declaration)?$/.test(node.type)) {
      const base = /\bextends\s+([\w$]+)/.exec(node.namedChildren.find((c) => c?.type === 'class_heritage')?.text ?? '')?.[1];
      const name = className(names, node);
      if (base && name) found.extended.set(name, base);
    }
  }
  return found;
}

/** The class or function that `this` belongs to where `at` stands. */
function thisHolder(names: JsBindings, at: SyntaxNode): Holder {
  for (let up = names.parent(at); up; up = names.parent(up)) {
    if (up.type === 'class_body') return names.parent(up) ?? 'this';
    if (FUNCTIONS.test(up.type) && up.type !== 'arrow_function' && up.type !== 'method_definition') return up;
  }
  return 'this';
}

/** The name of a class or function: its own, or that of the variable it is given to. */
function className(names: JsBindings, node: SyntaxNode): string | undefined {
  const own = node.childForFieldName('name')?.text;
  if (own) return own;
  const up = names.parent(node);
  return up?.type === 'variable_declarator' ? up.childForFieldName('name')?.text : undefined;
}

/** Can the receiver of a call be the object or class that has the member? */
function canBe(names: JsBindings, defined: Definitions, receiver: SyntaxNode | null | undefined, holder: Holder, steps = MAX_RECEIVER_STEPS): boolean {
  const node = unwrap(receiver ?? null);
  if (!node || steps === 0) return false;
  const again = (next: SyntaxNode | null | undefined): boolean => canBe(names, defined, next, holder, steps - 1);
  const isClass = (name: string | undefined): boolean => {
    const wanted = typeof holder === 'string' ? /^([\w$]+)\.prototype$/.exec(holder)?.[1] : className(names, holder);
    for (let at = name, n = 0; at && n < MAX_RECEIVER_STEPS; at = defined.extended.get(at), n++) if (at === wanted) return true;
    return false;
  };
  /** What a property of the name is given anywhere in the file. */
  const property = (name: string | undefined): boolean =>
    (defined.members.get(name ?? '') ?? []).some(({ value }) => again(value));
  if (typeof holder === 'string' && (node.text === holder || node.text.endsWith(`.${holder}`))) return true;
  if (typeof holder !== 'string' && node.id === holder.id) return true;
  switch (node.type) {
    case 'this': return true;
    case 'identifier':
    case 'shorthand_property_identifier': {
      const binding = names.of(node);
      if (!binding || binding.kind === 'import' || binding.kind === 'function') return false;
      if (binding.kind === 'class') return isClass(node.text);
      if (binding.kind === 'param') return !REQUEST_NAMES.test(node.text);
      if (binding.part) return property(node.text);
      // `let u; u = new U();`
      return !binding.init || /^(?:null|undefined)$/.test(binding.init.text) || again(binding.init);
    }
    case 'new_expression': return isClass(calledName(node));
    case 'member_expression': {
      const on = unwrap(node.childForFieldName('object'));
      return on?.type === 'this' || property(node.childForFieldName('property')?.text);
    }
    case 'call_expression': {
      const callee = unwrap(node.childForFieldName('function'));
      if (/^Object\.(?:freeze|seal|assign|create)$/.test(callee?.text ?? '')) return callArguments(node).some(again);
      // `makeHelpers()` of this file.
      return callee?.type === 'identifier' && defined.free.has(callee.text);
    }
    case 'ternary_expression': return again(node.childForFieldName('consequence')) || again(node.childForFieldName('alternative'));
    case 'binary_expression': return again(node.childForFieldName('left')) || again(node.childForFieldName('right'));
    default: return false;
  }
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
  if (!FUNCTIONS.test(fn.type) || fn.type.startsWith('generator') || fn.endPosition.row - fn.startPosition.row > MAX_MORE_LINES) return null;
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
    const { free, members } = defined;
    if (!free.has(method) && !members.has(method)) return [];
    const call = callAt(names, place);
    const callee = unwrap(call?.childForFieldName('function'));
    const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    const first = owner ?? callee;
    const binding = first?.type === 'identifier' ? names.of(first) : undefined;
    // `lib.clean(x)`, or a `clean` that is a parameter or comes from elsewhere.
    if (!callee || binding?.kind === 'import' || /^require\(/.test(binding?.init?.text ?? '')) return [];
    if (!owner && (binding?.kind === 'param' || binding?.part)) return [];
    const meant: SyntaxNode[] = owner ? [] : free.get(method) ?? [];
    for (const { value, holder } of owner ? members.get(method) ?? [] : []) {
      if (!canBe(names, defined, owner, holder)) continue;
      // `{ clean }`, `exports.clean = clean`
      if (NAME.test(value.type) && free.has(value.text)) meant.push(...free.get(value.text)!);
      else meant.push(value);
    }
    return meant.map((fn) => {
      if (!known.has(fn.id)) known.set(fn.id, wrapperOf(names, fn));
      return known.get(fn.id)!;
    });
  };
}
