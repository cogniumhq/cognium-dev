/**
 * JS/TS `x.set(key, value)`: is `x` a `Map` or `WeakMap` of this process
 * (cognium-dev#2095)?
 *
 *   const seen = new Map();                 seen.set(k, v)
 *   class A { private byId = new Map(); }   this.byId.set(k, v)
 *   function f(env: Map<string, T>)         env.set(k, v)
 *   interface Facts { names: Map<…> }       facts.names.set(k, v)
 *
 * The answer is yes only when every value the file gives the name is a Map, or
 * its type says so. A name that is also set to something else
 * (`cache = new Redis()`), one that is not declared here, and a member called
 * `cache` of another object (`ctx.cache`) may be a shared cache.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';

/** Does every `Map` write on this row (from 0) go to a Map in memory? */
export type JsInMemoryMapWrite = (row: number) => boolean;

const MAP_RE = /^(?:Weak)?Map$/;
const WRITES: ReadonlySet<string> = new Set(['set', 'getOrInsert', 'getOrInsertComputed']);
const ASSIGNMENT_RE = /^(?:augmented_)?assignment_expression$/;
const FIELDS: ReadonlySet<string> = new Set(['public_field_definition', 'field_definition', 'property_signature']);
const OWNERS: ReadonlySet<string> = new Set(['class_declaration', 'abstract_class_declaration', 'class', 'interface_declaration', 'type_alias_declaration']);
/** How many names, members and types are followed for one write. */
const MAX_DEPTH = 8;

/** What an expression holds: a Map, nothing that tells (`null`, `byKey.get(k)`), or something else. */
type Held = 'map' | 'nothing' | 'other';

const combine = (held: readonly Held[]): Held =>
  held.includes('other') ? 'other' : held.includes('map') ? 'map' : 'nothing';

/** What a declaration or an assignment says of a name. */
interface Evidence { type?: SyntaxNode | null; value?: SyntaxNode | null }

class InMemoryMaps {
  /** By `name` for the whole file, and by `Owner.name` for a class, an interface or a type. */
  private readonly members = new Map<string, Evidence[]>();
  /** `type Env = Map<string, Value>`, by name. */
  private readonly aliases = new Map<string, SyntaxNode>();
  /** Where a name is declared with a type: the name's node to the type. */
  private readonly types = new Map<number, SyntaxNode>();

  constructor(private readonly names: JsBindings, root: SyntaxNode) {
    const nodes: SyntaxNode[] = [root];
    const assignments: SyntaxNode[] = [];
    for (let node = nodes.pop(); node; node = nodes.pop()) {
      for (const child of node.namedChildren) if (child) nodes.push(child);
      if (ASSIGNMENT_RE.test(node.type)) assignments.push(node);
      else this.declare(node);
    }
    // After the types, which tell whose member is set.
    for (const node of assignments) {
      const left = unwrap(node.childForFieldName('left'));
      if (left?.type === 'member_expression') this.note(left.childForFieldName('property'), { value: node }, this.ownerOf(left));
    }
  }

  isWrite(call: SyntaxNode): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    return callee?.type === 'member_expression' && this.held(callee.childForFieldName('object'), 0) === 'map';
  }

  private declare(node: SyntaxNode): void {
    const type = node.childForFieldName('type');
    const value = node.childForFieldName('value');
    if (node.type === 'type_alias_declaration') {
      if (value) this.aliases.set(node.childForFieldName('name')?.text ?? '', value);
    } else if (node.type === 'variable_declarator') {
      this.typed(node.childForFieldName('name'), type);
    } else if (node.type === 'required_parameter' || node.type === 'optional_parameter') {
      const name = node.childForFieldName('pattern');
      this.typed(name, type);
      // `constructor(private readonly byId: Map<…>)` declares a field.
      if (node.children.some((c) => c?.type === 'accessibility_modifier' || c?.type === 'readonly')) this.note(name, { type }, this.around(node));
    } else if (node.type === 'pair') {
      // `{ names: other.names }` says nothing of the type.
      if (isNewMap(unwrap(value))) this.note(node.childForFieldName('key'), { value });
    } else if (FIELDS.has(node.type) && (type || value)) {
      // A field without type and value is told by its assignments.
      this.note(node.childForFieldName('name') ?? node.childForFieldName('property'), { type, value }, this.around(node));
    }
  }

  private typed(name: SyntaxNode | null, type: SyntaxNode | null): void {
    if (name && type) this.types.set(name.id, type);
  }

  private note(name: SyntaxNode | null, evidence: Evidence, owner?: string): void {
    if (!name) return;
    for (const key of owner ? [name.text, `${owner}.${name.text}`] : [name.text]) {
      const known = this.members.get(key);
      if (known) known.push(evidence); else this.members.set(key, [evidence]);
    }
  }

  /** The name of the class, interface or type around a node. */
  private around(node: SyntaxNode): string | undefined {
    let at = this.names.parent(node);
    while (at && !OWNERS.has(at.type)) at = this.names.parent(at);
    return at?.childForFieldName('name')?.text;
  }

  /** The type of `a` in `a.b`, by name: of `this`, of a name with a type, of `new T()`. */
  private ownerOf(member: SyntaxNode): string | undefined {
    const object = unwrap(member.childForFieldName('object'));
    if (object?.type === 'this') return this.around(object);
    const declared = object?.type === 'identifier' ? this.declarationOf(object) : undefined;
    if (!declared) return undefined;
    const type = this.types.get(declared.node.id)?.namedChild(0);
    if (type) return type.type === 'generic_type' ? type.childForFieldName('name')?.text : type.type === 'type_identifier' ? type.text : undefined;
    const init = declared.binding.changes || declared.binding.part ? null : unwrap(declared.binding.init);
    return init?.type === 'new_expression' ? calledName(init) : undefined;
  }

  private declarationOf(use: SyntaxNode): { node: SyntaxNode; binding: JsBinding } | undefined {
    const binding = this.names.of(use);
    return binding && this.names.declarationsOf(use.text).find((d) => d.binding === binding);
  }

  private held(expression: SyntaxNode | null | undefined, depth: number): Held {
    const node = unwrap(expression);
    if (!node || depth > MAX_DEPTH) return 'other';
    const all = (...parts: Array<SyntaxNode | null>): Held => combine(parts.map((p) => this.held(p, depth + 1)));
    switch (node.type) {
      case 'undefined':
      case 'null':
        return 'nothing';
      case 'new_expression':
        return isNewMap(node) ? 'map' : 'other';
      case 'identifier':
        return node.text === 'undefined' ? 'nothing' : this.ofName(node, depth);
      case 'member_expression':
        return this.ofMember(node, depth);
      case 'assignment_expression':
        return this.held(node.childForFieldName('right'), depth + 1);
      case 'augmented_assignment_expression':
        return all(node.childForFieldName('left'), node.childForFieldName('right'));
      case 'ternary_expression':
        return all(node.childForFieldName('consequence'), node.childForFieldName('alternative'));
      case 'binary_expression':
        return /^(?:\?\?|\|\|)$/.test(node.childForFieldName('operator')?.type ?? '') ? all(node.childForFieldName('left'), node.childForFieldName('right')) : 'other';
      case 'call_expression':
        return this.ofCall(node, depth);
      default:
        return 'other';
    }
  }

  /** `byKey.get(k)` of a Map can be a Map, which the other values of the name tell. */
  private ofCall(call: SyntaxNode, depth: number): Held {
    const callee = calledName(call) === 'get' ? unwrap(call.childForFieldName('function')) : null;
    const from = callee?.type === 'member_expression' ? this.held(callee.childForFieldName('object'), depth + 1) : 'other';
    return from === 'map' ? 'nothing' : 'other';
  }

  private ofName(use: SyntaxNode, depth: number): Held {
    const declared = this.declarationOf(use);
    if (!declared) return 'other';
    const { node, binding } = declared;
    const type = this.types.get(node.id);
    if (type && this.isMapType(type)) return 'map';
    if (binding.kind !== 'value' || binding.part || binding.owner) return 'other';
    const given = binding.init ? [binding.init] : [];
    let assignments = 0;
    for (const other of binding.uses) {
      const around = this.names.parent(other);
      if (!around || !ASSIGNMENT_RE.test(around.type) || around.childForFieldName('left')?.id !== other.id) continue;
      assignments++;
      given.push(around.childForFieldName('right')!);
    }
    // Set in a way that is not read here, as in `[named] = list`.
    if (binding.changes && assignments === 0) return 'other';
    return combine(given.map((value) => this.held(value, depth + 1)));
  }

  private ofMember(member: SyntaxNode, depth: number): Held {
    const name = member.childForFieldName('property')?.text ?? '';
    if (unwrap(member.childForFieldName('object'))?.type !== 'this' && /cache/i.test(name)) return 'other';
    const owner = this.ownerOf(member);
    const evidence = (owner ? this.members.get(`${owner}.${name}`) : undefined) ?? this.members.get(name) ?? [];
    return combine(evidence.map((e) => {
      if (e.type && this.isMapType(e.type)) return 'map';
      if (!e.value) return 'other';
      // `this.x ??= new Map()` says what it adds; the rest is among the evidence.
      return this.held(ASSIGNMENT_RE.test(e.value.type) ? e.value.childForFieldName('right') : e.value, depth + 1);
    }));
  }

  /** `Map<K, V>`, `WeakMap<K, V> | undefined`, or a name the file gives to one of them. */
  private isMapType(type: SyntaxNode, depth = 0): boolean {
    if (depth > MAX_DEPTH) return false;
    if (type.type === 'type_annotation' || type.type === 'parenthesized_type') {
      const inner = type.namedChild(0);
      return !!inner && this.isMapType(inner, depth + 1);
    }
    if (type.type === 'union_type') {
      const parts = type.namedChildren.filter((p): p is SyntaxNode => !!p && !/^(?:undefined|null)$/.test(p.text));
      return parts.length > 0 && parts.every((p) => this.isMapType(p, depth + 1));
    }
    const name = type.type === 'generic_type' ? type.childForFieldName('name')?.text ?? '' : type.type === 'type_identifier' ? type.text : '';
    if (MAP_RE.test(name)) return true;
    const alias = this.aliases.get(name);
    return !!alias && this.isMapType(alias, depth + 1);
  }
}

const isNewMap = (node: SyntaxNode | null): boolean =>
  node?.type === 'new_expression' && MAP_RE.test(node.childForFieldName('constructor')?.text ?? '');

/** The check for a file; the tree is read when it is first asked. */
export function jsInMemoryMapWrites(root: SyntaxNode, names: () => JsBindings): JsInMemoryMapWrite {
  let maps: InMemoryMaps | undefined;
  return (row) => {
    const writes = names().callsOnRow(row).filter((call) => call.type === 'call_expression' && WRITES.has(calledName(call)));
    return writes.length > 0 && writes.every((call) => (maps ??= new InMemoryMaps(names(), root)).isWrite(call));
  };
}
