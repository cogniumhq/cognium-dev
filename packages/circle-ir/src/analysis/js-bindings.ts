/**
 * Which declaration a name means in a JS/TS syntax tree, and what else the file
 * does with it.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';

export interface JsBinding {
  /** `value` covers `const`, `let` and `var`. */
  kind: 'value' | 'param' | 'import' | 'function' | 'class';
  /** What the name is set to where it is declared; not given for a loop or a pattern with defaults. */
  init?: SyntaxNode;
  /** The name holds a part of `init`: `const { a } = init`. */
  part: boolean;
  /** Set again somewhere, or declared twice in one place: its value is not that of `init`. */
  changes: boolean;
  /** An import: the module, and the name it has there (not given for a default or namespace import). */
  module?: string;
  exported?: string;
  /** A parameter: the function (or `catch`) it belongs to. A loop variable: the `for … of` / `for … in`. */
  owner?: SyntaxNode;
  /** A function, class or enum: where it is declared. */
  declaration?: SyntaxNode;
  /** Where the name can be used: a function, a block, a loop or the whole file. */
  scope: SyntaxNode;
  /** Where the name stands besides its declaration. */
  uses: SyntaxNode[];
}

const FUNCTIONS = new Set(['arrow_function', 'function_expression', 'function', 'function_declaration', 'method_definition', 'generator_function', 'generator_function_declaration']);
const SCOPES = new Set([...FUNCTIONS, 'program', 'statement_block', 'for_statement', 'for_in_statement', 'catch_clause', 'switch_body']);
const NAMES = new Set(['identifier', 'shorthand_property_identifier', 'shorthand_property_identifier_pattern']);
/** Kinds of nodes that other readers of the file ask for, kept from the one walk over the tree. */
const KEPT = new Set([
  ...FUNCTIONS, 'pair', 'shorthand_property_identifier', 'field_definition', 'public_field_definition', 'assignment_expression',
  'variable_declarator', 'class', 'class_declaration', 'abstract_class', 'abstract_class_declaration', 'if_statement',
]);

/** The names a pattern binds or sets; the defaults in it are read, not bound. */
export function patternNames(pattern: SyntaxNode | null, out: SyntaxNode[] = []): SyntaxNode[] {
  if (!pattern) return out;
  if (pattern.type === 'identifier' || pattern.type === 'shorthand_property_identifier_pattern') out.push(pattern);
  else if (pattern.type === 'assignment_pattern' || pattern.type === 'object_assignment_pattern') patternNames(pattern.childForFieldName('left'), out);
  else if (pattern.type === 'pair_pattern') patternNames(pattern.childForFieldName('value'), out);
  else if (pattern.type === 'required_parameter' || pattern.type === 'optional_parameter') patternNames(pattern.childForFieldName('pattern'), out);
  else if (/^(?:object_pattern|array_pattern|rest_pattern|formal_parameters|parenthesized_expression|non_null_expression)$/.test(pattern.type)) {
    for (const child of pattern.namedChildren) patternNames(child, out);
  }
  return out;
}

/** `{ a = other }`, `{ [key]: a }`: the names do not hold a part of the right side alone. */
function hasDefault(pattern: SyntaxNode): boolean {
  return /^(?:object_assignment_pattern|assignment_pattern|computed_property_name)$/.test(pattern.type)
    || pattern.namedChildren.some((child) => !!child && hasDefault(child));
}

/** Without the brackets, `await`, `!` and type annotations around an expression. */
export function unwrapJs(node: SyntaxNode | null | undefined): SyntaxNode | null {
  let at = node ?? null;
  while (at && /^(?:parenthesized|non_null|as|satisfies|await)_expression$/.test(at.type)) at = at.namedChild(0);
  return at;
}

export function callArguments(call: SyntaxNode): SyntaxNode[] {
  return (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a): a is SyntaxNode => !!a && a.type !== 'comment');
}

/** `join` for `path.join(…)`, `Set` for `new Set(…)`. */
export function calledName(call: SyntaxNode): string {
  const callee = unwrapJs(call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function'));
  return (callee?.type === 'member_expression' ? callee.childForFieldName('property')?.text : callee?.text) ?? '';
}

/** The declarations of a file, read when first asked for. */
export function lazyJsBindings(root: SyntaxNode): () => JsBindings {
  let bindings: JsBindings | undefined;
  return () => (bindings ??= new JsBindings(root));
}

export class JsBindings {
  private readonly parents = new Map<number, SyntaxNode>();
  private readonly scopes = new Map<number, Map<string, JsBinding>>();
  /** Calls and `new` by the row they start on. */
  private readonly calls = new Map<number, SyntaxNode[]>();
  private callsByName: Map<string, SyntaxNode[]> | undefined;
  private readonly byUse = new Map<number, JsBinding>();
  private readonly declarations = new Map<string, { node: SyntaxNode; binding: JsBinding }[]>();
  private readonly kept: { type: string; node: SyntaxNode }[] = [];

  constructor(root: SyntaxNode) {
    const names: SyntaxNode[] = [];
    const declared = new Set<number>();
    const written: SyntaxNode[] = [];
    const stack: SyntaxNode[] = [root];
    while (stack.length > 0) {
      const node = stack.pop()!;
      for (const child of node.namedChildren) {
        if (!child) continue;
        this.parents.set(child.id, node);
        stack.push(child);
      }
      // Each read of `type` goes to the parser.
      const type = node.type;
      if (KEPT.has(type)) this.kept.push({ type, node });
      if (NAMES.has(type)) names.push(node);
      else if (type === 'call_expression' || type === 'new_expression') {
        const row = this.calls.get(node.startPosition.row);
        if (row) row.push(node); else this.calls.set(node.startPosition.row, [node]);
      } else if (type === 'assignment_expression' || type === 'augmented_assignment_expression') {
        written.push(...patternNames(node.childForFieldName('left')));
      } else if (type === 'update_expression') written.push(...patternNames(node.childForFieldName('argument')));
      else this.declare(node, type, declared, written);
    }
    for (const name of names) {
      if (declared.has(name.id)) continue;
      const binding = this.find(name);
      if (!binding) continue;
      binding.uses.push(name);
      this.byUse.set(name.id, binding);
    }
    for (const name of written) {
      const binding = this.byUse.get(name.id);
      if (binding) binding.changes = true;
    }
  }

  parent(node: SyntaxNode): SyntaxNode | undefined { return this.parents.get(node.id); }

  /** The declaration a use of a name means; undefined for a global. */
  of(use: SyntaxNode): JsBinding | undefined { return this.byUse.get(use.id); }

  /** The nodes of the kinds in `KEPT`, in the order of the walk: a node before those in it, the last child first. */
  nodes(): readonly { type: string; node: SyntaxNode }[] { return this.kept; }

  /** The calls of anything named `name`: `open(…)`, `this.open(…)`. */
  callsNamed(name: string): readonly SyntaxNode[] {
    if (!this.callsByName) {
      this.callsByName = new Map();
      for (const call of [...this.calls.values()].flat()) {
        const called = calledName(call);
        const same = this.callsByName.get(called);
        if (same) same.push(call); else this.callsByName.set(called, [call]);
      }
    }
    return this.callsByName.get(name) ?? [];
  }

  /** What a declared name is bound to, given the name where it is declared. */
  declaredAt(name: SyntaxNode): JsBinding | undefined { return this.find(name); }

  /** Every declaration of a name, with what it declares. */
  declarationsOf(name: string): readonly { node: SyntaxNode; binding: JsBinding }[] { return this.declarations.get(name) ?? []; }

  callsOnRow(row: number): readonly SyntaxNode[] { return this.calls.get(row) ?? []; }

  private find(name: SyntaxNode): JsBinding | undefined {
    for (let at: SyntaxNode | undefined = name; at; at = this.parents.get(at.id)) {
      const binding = this.scopes.get(at.id)?.get(name.text);
      if (binding) return binding;
    }
    return undefined;
  }

  private scopeOf(node: SyntaxNode, functionOnly = false): SyntaxNode {
    let at = node;
    for (let up = this.parents.get(at.id); up; up = this.parents.get(at.id)) {
      at = up;
      if (functionOnly ? FUNCTIONS.has(at.type) : SCOPES.has(at.type)) break;
    }
    return at;
  }

  private fromModule(node: SyntaxNode, binding: JsBinding, exported?: string): void {
    let at: SyntaxNode | undefined = node;
    while (at && at.type !== 'import_statement') at = this.parents.get(at.id);
    binding.module = at?.childForFieldName('source')?.text.slice(1, -1);
    binding.exported = exported;
  }

  private declare(node: SyntaxNode, type: string, declared: Set<number>, written: SyntaxNode[]): void {
    const bind = (scope: SyntaxNode, name: SyntaxNode, kind: JsBinding['kind'], init?: SyntaxNode | null, part = false): JsBinding => {
      declared.add(name.id);
      let names = this.scopes.get(scope.id);
      if (!names) this.scopes.set(scope.id, (names = new Map()));
      const text = name.text;
      const before = names.get(text);
      if (before) before.changes = true;
      const binding: JsBinding = before ?? { kind, init: init ?? undefined, part, changes: false, scope, uses: [] };
      names.set(text, binding);
      const same = this.declarations.get(text);
      if (same) same.push({ node: name, binding }); else this.declarations.set(text, [{ node: name, binding }]);
      return binding;
    };
    if (type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      const list = this.parents.get(node.id);
      const scope = this.scopeOf(node, list?.type === 'variable_declaration');
      const init = name && hasDefault(name) ? null : node.childForFieldName('value');
      for (const n of patternNames(name)) bind(scope, n, 'value', init, n.id !== name?.id);
    } else if (type === 'for_in_statement') {
      const left = patternNames(node.childForFieldName('left'));
      const kind = node.childForFieldName('kind');
      if (!kind) written.push(...left);
      else for (const n of left) bind(kind.text === 'var' ? this.scopeOf(node, true) : node, n, 'value', null, true).owner = node;
    } else if (type === 'catch_clause') {
      for (const n of patternNames(node.childForFieldName('parameter'))) bind(node, n, 'param').owner = node;
    } else if (type === 'import_specifier') {
      const name = node.childForFieldName('alias') ?? node.childForFieldName('name');
      if (name) this.fromModule(node, bind(this.scopeOf(node, true), name, 'import'), node.childForFieldName('name')?.text);
    } else if (type === 'import_clause' || type === 'namespace_import') {
      for (const n of node.namedChildren) if (n?.type === 'identifier') this.fromModule(node, bind(this.scopeOf(node, true), n, 'import'));
    } else if (FUNCTIONS.has(type)) {
      for (const field of ['parameters', 'parameter']) for (const n of patternNames(node.childForFieldName(field))) bind(node, n, 'param').owner = node;
      const name = node.childForFieldName('name');
      if (name?.type === 'identifier') bind(type.endsWith('_declaration') ? this.scopeOf(node) : node, name, 'function').declaration ??= node;
    } else if (/^(?:abstract_)?class_declaration$|^enum_declaration$/.test(type)) {
      const name = node.childForFieldName('name');
      if (name) bind(this.scopeOf(node), name, 'class').declaration ??= node;
    }
  }
}
