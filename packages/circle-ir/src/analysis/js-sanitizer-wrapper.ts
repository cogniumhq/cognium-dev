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

/** How many names and properties are read to find what the receiver of one call is; past that it is unknown. */
const MAX_RECEIVER_READS = 400;
/** A member name with more definitions than this is not followed. */
const MAX_MEMBERS = 50;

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

/** What the receiver of a call can be. */
interface Receiver {
  /** Anything: `this`, or a value that comes from outside the file's view. */
  unknown: boolean;
  /** Object literals and other values, by node. */
  nodes: Set<number>;
  /** Instances of these classes, or the classes themselves. */
  classes: Set<string>;
  /** Members as they are written: `req.app.locals`. */
  members: string[];
}

function receiverOf(names: JsBindings, defined: Definitions, receiver: SyntaxNode): Receiver {
  const is: Receiver = { unknown: false, nodes: new Set(), classes: new Set(), members: [] };
  const open: SyntaxNode[] = [receiver];
  const read = (next: SyntaxNode | null | undefined): void => {
    if (next && open.length < MAX_RECEIVER_READS) open.push(next);
  };
  const isA = (name: string): void => {
    for (let at: string | undefined = name; at && !is.classes.has(at); at = defined.extended.get(at)) is.classes.add(at);
  };
  /** What a property of the name is given anywhere in the file. */
  const property = (name: string | undefined): void => {
    const given = defined.members.get(name ?? '') ?? [];
    if (given.length <= MAX_MEMBERS) for (const { value } of given) read(value);
  };
  /** What the calls in the file give a parameter, and its type. A callback's parameter is known from neither. */
  const parameter = (name: string, fn: SyntaxNode | undefined): void => {
    const list = fn?.childForFieldName('parameters')?.namedChildren.filter((p) => p && p.type !== 'comment') ?? [];
    const at = list.findIndex((p) => (p!.childForFieldName('pattern') ?? p!.childForFieldName('left') ?? p!).text === name);
    if (!fn || at < 0) return;
    const type = /^:\s*([\w$]+)$/.exec(list[at]!.childForFieldName('type')?.text ?? '')?.[1];
    if (type) isA(type);
    const called = className(names, fn);
    const calls = called ? names.callsNamed(called) : [];
    if (calls.length <= MAX_MEMBERS) for (const call of calls) read(callArguments(call)[at]);
  };
  while (open.length > 0 && !is.unknown && is.nodes.size < MAX_RECEIVER_READS) {
    const node = unwrap(open.pop()!);
    if (!node || is.nodes.has(node.id)) continue;
    is.nodes.add(node.id);
    if (node.type === 'this') is.unknown = true;
    else if (NAME.test(node.type)) {
      const binding = names.of(node);
      is.members.push(node.text);
      if (!binding || binding.kind === 'import' || binding.kind === 'function') continue;
      if (binding.kind === 'class') isA(node.text);
      else if (binding.kind === 'param') parameter(node.text, binding.owner);
      else if (binding.part) property(node.text);
      // `let u; u = new U();`
      else if (!binding.init || /^(?:null|undefined)$/.test(binding.init.text)) is.unknown = true;
      else read(binding.init);
    } else if (node.type === 'new_expression') isA(calledName(node));
    else if (node.type === 'member_expression') {
      is.members.push(node.text);
      if (unwrap(node.childForFieldName('object'))?.type === 'this') is.unknown = true;
      else property(node.childForFieldName('property')?.text);
    } else if (node.type === 'call_expression') {
      const callee = unwrap(node.childForFieldName('function'));
      if (/^Object\.(?:freeze|seal|assign|create)$/.test(callee?.text ?? '')) callArguments(node).forEach(read);
      // `makeHelpers()` of this file.
      else if (callee?.type === 'identifier' && defined.free.has(callee.text)) is.unknown = true;
    } else if (node.type === 'ternary_expression') {
      read(node.childForFieldName('consequence'));
      read(node.childForFieldName('alternative'));
    } else if (node.type === 'binary_expression') {
      read(node.childForFieldName('left'));
      read(node.childForFieldName('right'));
    }
  }
  return is;
}

/** Can the receiver of a call be the object or class that has the member? */
function canBe(names: JsBindings, is: Receiver, holder: Holder): boolean {
  if (is.unknown) return true;
  if (typeof holder === 'string') {
    const prototype = /^([\w$]+)\.prototype$/.exec(holder)?.[1];
    return prototype ? is.classes.has(prototype) : is.members.some((text) => text === holder || text.endsWith(`.${holder}`));
  }
  return is.nodes.has(holder.id) || is.classes.has(className(names, holder) ?? '');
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

/** How an address starts that leads to a place and runs nothing. `javascript:` is decoded before it runs. */
const ADDRESS_START = /^(?:https?:\/\/[\w.:-]+[/?#]|(?:mailto|tel|sms):|\/(?!\/)|[?#]|\.{1,2}\/)/i;
/** Parts that are read to see what an address is made of. */
const MAX_PARTS = 50;

/**
 * The `encodeURIComponent` calls of an address that is otherwise written out:
 * `'mailto:a@example.com?subject=' + encodeURIComponent(s)`, also as a template
 * (cognium-dev#2103). Undefined for anything else.
 */
function encodedAddress(names: JsBindings, value: SyntaxNode): JsCallPlace[] | undefined {
  const parts: SyntaxNode[] = [];
  let start = '';
  if (value.type === 'template_string') {
    start = value.text.slice(1);
    for (const child of value.namedChildren) if (child?.type === 'template_substitution') parts.push(child.namedChild(0) ?? child);
    if (parts.length > MAX_PARTS) return undefined;
  } else if (value.type === 'binary_expression') {
    let at: SyntaxNode | null = value;
    while (at?.type === 'binary_expression') {
      if (at.childForFieldName('operator')?.text !== '+' || parts.length > MAX_PARTS) return undefined;
      const right = unwrap(at.childForFieldName('right'));
      if (!right) return undefined;
      if (right.type !== 'string') parts.push(right);
      at = unwrap(at.childForFieldName('left'));
    }
    if (at?.type !== 'string') return undefined;
    start = at.text.slice(1);
  }
  if (parts.length === 0 || !ADDRESS_START.test(start)) return undefined;
  const calls: JsCallPlace[] = [];
  for (const part of parts) {
    const call = unwrap(part);
    const callee = call?.type === 'call_expression' ? call.childForFieldName('function') : null;
    if (!call || callee?.type !== 'identifier' || callee.text !== 'encodeURIComponent' || names.of(callee)) return undefined;
    calls.push({ method: 'encodeURIComponent', line: call.startPosition.row + 1, column: call.startPosition.column });
  }
  return calls;
}

/** Adds the calls that make up the value; false when a part of it is neither a call nor fixed. */
function collectCalls(names: JsBindings, fn: SyntaxNode, value: SyntaxNode | null, calls: JsCallPlace[]): boolean {
  const node = unwrap(value);
  if (!node) return false;
  if (LITERALS.test(node.type)) return true;
  const address = encodedAddress(names, node);
  if (address) { calls.push(...address); return true; }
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
    const wrapper = (fn: SyntaxNode): JsWrapper | null => {
      if (!known.has(fn.id)) known.set(fn.id, wrapperOf(names, fn));
      return known.get(fn.id)!;
    };
    if (!owner) return (free.get(method) ?? []).map(wrapper);
    // `{ clean }`, `exports.clean = clean`
    const sameName = members.get(method) ?? [];
    if (sameName.length > MAX_MEMBERS) return [null];
    const candidates = sameName.map(({ value, holder }) =>
      ({ holder, found: ((NAME.test(value.type) && free.get(value.text)) || [value]).map(wrapper) }));
    if (!candidates.some(({ found }) => found.some((w) => w))) return [null];
    const is = receiverOf(names, defined, owner);
    return candidates.filter(({ holder }) => canBe(names, is, holder)).flatMap(({ found }) => found);
  };
}
