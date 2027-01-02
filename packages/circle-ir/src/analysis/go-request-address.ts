/**
 * #2142: a value in the body or a header of a request to a fixed address does
 * not choose where the request goes. `client.Do(req)` gets the whole request,
 * so what counts is the address `req` was made with:
 * `http.NewRequest("POST", "https://api.example.com/login", body)`.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';

const MAKER = /^http\.NewRequest(?:WithContext)?$/;
/** Calls whose text is fixed when all their arguments are. */
const KEEPS_FIXED = /^(?:fmt\.Sprintf|strings\.Trim\w*)$/;
/** What may be written in `req.URL` without another host: `req.URL.RawQuery = q.Encode()`. */
const HARMLESS_PART = /^(?:RawQuery|Fragment)$/;
const WRITES_ADDRESS = /\.(?:URL|Host)\b[\w.]*\s*=(?!=)/;

/** Go: the rows on which every `Do` sends a request with a fixed address. */
export function goFixedRequestRows(root: SyntaxNode, code: string, language: string): ReadonlySet<number> {
  const fixed = new Set<number>();
  if (language !== 'go' || !/\.Do\s*\(/.test(code) || !/\bhttp\.NewRequest/.test(code)) return fixed;
  const open = new Set<number>();
  const file = new GoFile(root);
  const scopes = new Map<number, GoScope>();
  for (const call of root.descendantsOfType('call_expression')) {
    const callee = call?.childForFieldName('function');
    if (!call || callee?.type !== 'selector_expression' || callee.childForFieldName('field')?.text !== 'Do') continue;
    const row = call.startPosition.row + 1;
    const around = functionAround(call);
    let scope = scopes.get(around.id);
    if (!scope) scopes.set(around.id, scope = new GoScope(around, file));
    const request = requestName(argumentsOf(call)[0]);
    (request !== undefined && scope.hasFixedAddress(request) ? fixed : open).add(row);
  }
  return new Set([...fixed].filter(row => !open.has(row)));
}

function functionAround(node: SyntaxNode): SyntaxNode {
  let at = node;
  while (at.parent && !/^(?:function|method)_declaration$/.test(at.type)) at = at.parent;
  return at;
}

const argumentsOf = (call: SyntaxNode): SyntaxNode[] =>
  (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a): a is SyntaxNode => a !== null && a.type !== 'comment');

/** `req`, also in `req.WithContext(ctx)` and `req.Clone(ctx)`. */
function requestName(node: SyntaxNode | undefined): string | undefined {
  if (node?.type === 'identifier') return node.text;
  const callee = node?.type === 'call_expression' ? node.childForFieldName('function') : undefined;
  if (callee?.type !== 'selector_expression' || !/^(?:WithContext|Clone)$/.test(callee.childForFieldName('field')?.text ?? '')) return undefined;
  const operand = callee.childForFieldName('operand');
  return operand?.type === 'identifier' ? operand.text : undefined;
}

const calledName = (call: SyntaxNode): string => {
  const callee = call.childForFieldName('function');
  return (callee?.type === 'selector_expression' ? callee.childForFieldName('field') : callee)?.text ?? '';
};

/** What a file declares outside its functions, and what it writes. */
class GoFile {
  /** The names of the imported packages. */
  readonly imported = new Set<string>();
  /** The functions that write the address of something. */
  readonly writers = new Set<string>();
  /** What is assigned to, or taken by its address, anywhere. */
  readonly written = new Set<string>();
  readonly declared = new Map<string, { value: SyntaxNode | undefined; constant: boolean }>();

  constructor(root: SyntaxNode) {
    for (const node of root.namedChildren) {
      if (node?.type === 'function_declaration' || node?.type === 'method_declaration') {
        if (WRITES_ADDRESS.test(node.text)) this.writers.add(node.childForFieldName('name')?.text ?? '');
      } else if (node?.type === 'const_declaration' || node?.type === 'var_declaration') {
        for (const spec of node.descendantsOfType(['const_spec', 'var_spec'])) {
          const names = spec?.childrenForFieldName('name').filter(n => n?.type === 'identifier') ?? [];
          const values = spec?.childForFieldName('value')?.namedChildren ?? [];
          names.forEach((name, i) => this.declared.set(name!.text, { value: values[i] ?? undefined, constant: node.type === 'const_declaration' }));
        }
      }
    }
    for (const spec of root.descendantsOfType('import_spec')) {
      const path = spec?.childForFieldName('path')?.text.slice(1, -1) ?? '';
      this.imported.add(spec?.childForFieldName('name')?.text ?? path.replace(/\/v\d+$/, '').split('/').pop()!);
    }
    for (const node of root.descendantsOfType(['assignment_statement', 'unary_expression'])) {
      if (node?.type === 'assignment_statement') for (const left of node.childForFieldName('left')?.namedChildren ?? []) this.written.add(left?.text ?? '');
      else if (node?.childForFieldName('operator')?.text === '&') this.written.add(node.childForFieldName('operand')?.text ?? '');
    }
  }
}

/** One function, with what its locals are given. */
class GoScope {
  /** What each local is given; undefined where that is not one expression of its own. */
  private readonly given = new Map<string, { value: SyntaxNode | undefined; place: number }[]>();
  private readonly uses = new Map<string, SyntaxNode[]>();
  private readonly known = new Map<string, boolean>();

  constructor(around: SyntaxNode, private readonly file: GoFile) {
    for (const use of around.descendantsOfType('identifier')) {
      const all = use && this.uses.get(use.text);
      if (all) all.push(use); else if (use) this.uses.set(use.text, [use]);
    }
    const give = (name: SyntaxNode | null | undefined, value: SyntaxNode | undefined, place = 0): void => {
      if (name?.type !== 'identifier') return;
      const all = this.given.get(name.text);
      if (all) all.push({ value, place }); else this.given.set(name.text, [{ value, place }]);
    };
    for (const node of around.descendantsOfType(['parameter_declaration', 'variadic_parameter_declaration', 'range_clause', 'unary_expression', 'short_var_declaration', 'assignment_statement', 'var_spec'])) {
      if (!node) continue;
      if (node.type === 'unary_expression') {
        if (node.childForFieldName('operator')?.text === '&') give(node.childForFieldName('operand'), undefined);
      } else if (node.type.endsWith('parameter_declaration')) {
        for (const parameter of node.childrenForFieldName('name')) give(parameter, undefined);
      } else {
        const names = node.type === 'var_spec' ? node.childrenForFieldName('name') : node.childForFieldName('left')?.namedChildren ?? [];
        const values = node.childForFieldName(node.type === 'var_spec' ? 'value' : 'right')?.namedChildren ?? [];
        // `var u string` gives nothing yet.
        if (node.type === 'var_spec' && values.length === 0) continue;
        names.forEach((target, i) => give(target, node.type === 'range_clause' ? undefined : (values.length === 1 ? values[0] : values[i]) ?? undefined, values.length === 1 ? i : 0));
      }
    }
  }

  /** Was the request `name` made here for a fixed address, and is that address left alone? */
  hasFixedAddress(name: string): boolean {
    const before = this.known.get(name);
    if (before !== undefined) return before;
    const makers = this.given.get(name) ?? [];
    const made = makers.filter(({ value }) => MAKER.test(value?.childForFieldName('function')?.text ?? ''));
    const result = made.length > 0
      && makers.every(maker => made.includes(maker) || requestName(maker.value) === name && maker.value?.type === 'call_expression')
      && made.every(({ value, place }) => place === 0 && this.isFixed(addressOf(value!), new Set()))
      && !this.changesAddress(name);
    this.known.set(name, result);
    return result;
  }

  private changesAddress(name: string): boolean {
    return (this.uses.get(name) ?? []).some(use => {
      const parent = use.parent;
      if (!parent) return false;
      if (parent.type === 'argument_list') return parent.parent !== null && this.file.writers.has(calledName(parent.parent));
      if (parent.type === 'selector_expression') return writesPart(parent);
      // `other := req`, `return req`, `*req = …`, `T{req}`: a test of it (`req == nil`) changes nothing.
      return parent.type !== 'binary_expression' && !isTarget(use);
    });
  }

  /** Is `node` a text in which every part is written in the source or the settings of the program? */
  private isFixed(node: SyntaxNode | undefined, seen: Set<string>): boolean {
    switch (node?.type) {
      case 'interpreted_string_literal':
      case 'raw_string_literal':
      case 'int_literal':
        return true;
      case 'parenthesized_expression':
      case 'binary_expression':
        return node.namedChildren.every(part => part !== null && this.isFixed(part, seen));
      case 'call_expression':
        return KEEPS_FIXED.test(node.childForFieldName('function')?.text ?? '') && argumentsOf(node).every(part => this.isFixed(part, seen));
      case 'identifier': {
        if (seen.has(node.text)) return true;
        seen.add(node.text);
        const values = this.given.get(node.text);
        return values ? values.every(({ value, place }) => place === 0 && this.isFixed(value, seen)) : this.isFixedInFile(node.text, seen);
      }
      case 'selector_expression':
        return this.isPackageVariable(node);
      default:
        return false;
    }
  }

  /** A constant of the file, or a variable of it that nothing in the file changes. */
  private isFixedInFile(name: string, seen: Set<string>): boolean {
    const declared = this.file.declared.get(name);
    return declared !== undefined && (declared.constant || !this.file.written.has(name)) && this.isFixed(declared.value, seen);
  }

  /** `config.TokenEndpoint`: a variable of an imported package that this file does not write. */
  private isPackageVariable(node: SyntaxNode): boolean {
    const operand = node.childForFieldName('operand');
    return operand?.type === 'identifier' && !this.given.has(operand.text)
      && this.file.imported.has(operand.text) && !this.file.written.has(node.text);
  }
}

function addressOf(maker: SyntaxNode): SyntaxNode | undefined {
  return argumentsOf(maker)[maker.childForFieldName('function')!.text.endsWith('WithContext') ? 2 : 1];
}

/** Is `node` on the left side of an assignment, or declared there? */
function isTarget(node: SyntaxNode): boolean {
  const list = node.parent?.type === 'expression_list' ? node.parent : node;
  const statement = list.parent;
  if (statement?.type === 'var_spec') return true;
  return /^(?:short_var_declaration|assignment_statement)$/.test(statement?.type ?? '') && statement!.childForFieldName('left')?.id === list.id;
}

/** Does `req.URL…` or `req.Host` write the address, or hand it to something that could? */
function writesPart(part: SyntaxNode): boolean {
  const field = part.childForFieldName('field')?.text;
  if (field === 'Host') return isTarget(part);
  if (field !== 'URL') return false;
  const inner = part.parent;
  if (inner?.type !== 'selector_expression') return true;
  return isTarget(inner) && !HARMLESS_PART.test(inner.childForFieldName('field')?.text ?? '');
}
