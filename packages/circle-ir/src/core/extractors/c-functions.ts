/**
 * C function definitions, shared by the C type and call extractors (#1728).
 *
 * tree-sitter-c parses ISO C. Two pre-ISO definition shapes still found in
 * old C code come back as error recovery rather than as a
 * `function_definition`, so they are rebuilt here from the top-level nodes:
 *
 *  - implicit `int` (`main() { ... }`) and K&R parameter lists
 *    (`main(argc, argv) int argc; char **argv; { ... }`): a call-expression
 *    statement missing its `;`, then optional declarations, then a body;
 *  - a storage class with implicit `int` (`static foo() { ... }`): an ERROR
 *    node holding the storage class, the name and `()`, then a body.
 */

import type { Node, NodeCache } from '../parser.js';
import { getNodesFromCache, getNodeText, parentOf } from '../parser.js';

export interface CParameter {
  name: string;
  line: number;
}

export interface CFunction {
  name: string;
  parameters: CParameter[];
  isStatic: boolean;
  start_line: number;
  end_line: number;
  /** The function body (`compound_statement`). */
  body: Node;
  /** For a rebuilt definition, the parse error the rebuild accounts for. */
  recoveredError?: Node;
}

/**
 * The name a declarator declares: walks through pointer, function, array,
 * init and parenthesized declarators to the identifier.
 */
export function cDeclaratorName(declarator: Node): string | null {
  let current: Node | null = declarator;
  while (current) {
    if (current.type === 'identifier') return getNodeText(current);
    current = innerDeclarator(current);
  }
  return null;
}

function innerDeclarator(node: Node): Node | null {
  if (node.type === 'parenthesized_declarator') {
    for (let i = 0; i < node.namedChildCount; i++) {
      const child = node.namedChild(i);
      if (child && child.type !== 'comment' && !child.type.startsWith('attribute')) return child;
    }
    return null;
  }
  return node.childForFieldName('declarator');
}

/**
 * The function declarator nearest the declared name. For
 * `char *dup(const char *s)` that is `dup(const char *s)` under the pointer;
 * for `void (*signal_like(int, void (*)(int)))(int)` it is the inner
 * `signal_like(...)`, not the outer `(int)` of the returned pointer type.
 */
function nameFunctionDeclarator(declarator: Node): Node | null {
  let found: Node | null = null;
  let current: Node | null = declarator;
  while (current) {
    if (current.type === 'function_declarator') found = current;
    if (current.type === 'identifier') return found;
    current = innerDeclarator(current);
  }
  return null;
}

function parametersOf(functionDeclarator: Node): CParameter[] {
  const list = functionDeclarator.childForFieldName('parameters');
  if (!list) return [];
  const parameters: CParameter[] = [];
  for (let i = 0; i < list.namedChildCount; i++) {
    const param = list.namedChild(i);
    if (!param) continue;
    let name: string | null = null;
    if (param.type === 'identifier') {
      // K&R parameter list: `int f(a, b) int a; int b; { ... }`.
      name = getNodeText(param);
    } else if (param.type === 'parameter_declaration') {
      const decl = param.childForFieldName('declarator');
      name = decl ? cDeclaratorName(decl) : null;
    }
    if (name) parameters.push({ name, line: param.startPosition.row + 1 });
  }
  return parameters;
}

function hasStaticSpecifier(node: Node): boolean {
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i);
    if (child?.type === 'storage_class_specifier' && getNodeText(child) === 'static') return true;
  }
  return false;
}

function fromDefinition(node: Node): CFunction | null {
  const body = node.childForFieldName('body');
  const declarator = node.childForFieldName('declarator');
  if (!body || !declarator) return null;
  const fnDeclarator = nameFunctionDeclarator(declarator);
  let name: string | null;
  let parameters: CParameter[];
  if (fnDeclarator) {
    const nameNode = fnDeclarator.childForFieldName('declarator');
    name = nameNode ? cDeclaratorName(nameNode) : null;
    parameters = parametersOf(fnDeclarator);
  } else {
    // `static inline foo(void) { ... }` parses as type `foo` with the
    // parenthesized declarator `(void)`: implicit `int` once more.
    const type = node.childForFieldName('type');
    if (type?.type !== 'type_identifier' || declarator.type !== 'parenthesized_declarator') return null;
    name = getNodeText(type);
    const inner = cDeclaratorName(declarator);
    parameters = inner && inner !== 'void' ? [{ name: inner, line: declarator.startPosition.row + 1 }] : [];
  }
  if (!name) return null;
  return {
    name,
    parameters,
    isStatic: hasStaticSpecifier(node),
    start_line: node.startPosition.row + 1,
    end_line: node.endPosition.row + 1,
    body,
  };
}

/** The next named top-level sibling at or after `index`, skipping comments. */
function nextNamed(root: Node, index: number): { node: Node; index: number } | null {
  for (let i = index; i < root.namedChildCount; i++) {
    const node = root.namedChild(i);
    if (node && node.type !== 'comment') return { node, index: i };
  }
  return null;
}

/** `main(argc, argv)` with a missing `;`, then declarations, then a body. */
function fromCallHeader(root: Node, index: number, header: Node): CFunction | null {
  const missing = header.child(header.childCount - 1);
  const call = header.namedChild(0);
  if (!missing?.isMissing || missing.type !== ';' || call?.type !== 'call_expression') return null;
  const fn = call.childForFieldName('function');
  const args = call.childForFieldName('arguments');
  if (fn?.type !== 'identifier' || !args) return null;
  const parameters: CParameter[] = [];
  for (let i = 0; i < args.namedChildCount; i++) {
    const arg = args.namedChild(i);
    if (!arg || arg.type === 'comment') continue;
    if (arg.type !== 'identifier') return null;
    parameters.push({ name: getNodeText(arg), line: arg.startPosition.row + 1 });
  }
  let next = nextNamed(root, index + 1);
  while (next && next.node.type === 'declaration') next = nextNamed(root, next.index + 1);
  if (next?.node.type !== 'compound_statement') return null;
  return {
    name: getNodeText(fn),
    parameters,
    isStatic: false,
    start_line: header.startPosition.row + 1,
    end_line: next.node.endPosition.row + 1,
    body: next.node,
    recoveredError: missing,
  };
}

/** `static foo()` folded into an ERROR node, then a body. */
function fromStorageClassError(root: Node, index: number, error: Node): CFunction | null {
  let name: Node | null = null;
  let tokens = '';
  for (let i = 0; i < error.childCount; i++) {
    const child = error.child(i);
    if (!child) return null;
    if (child.type === 'storage_class_specifier' && !name) continue;
    if (child.type === 'identifier' && !name) { name = child; continue; }
    if (!child.isNamed && name) { tokens += child.type; continue; }
    return null;
  }
  if (!name || tokens !== '()') return null;
  const next = nextNamed(root, index + 1);
  if (next?.node.type !== 'compound_statement') return null;
  return {
    name: getNodeText(name),
    parameters: [],
    isStatic: hasStaticSpecifier(error),
    start_line: error.startPosition.row + 1,
    end_line: next.node.endPosition.row + 1,
    body: next.node,
    recoveredError: error,
  };
}

/**
 * Every C function definition with a body, in source order. Prototypes
 * without a body are not definitions and are left out.
 */
export function collectCFunctions(root: Node, cache?: NodeCache): CFunction[] {
  const functions: CFunction[] = [];
  for (const node of getNodesFromCache(root, 'function_definition', cache)) {
    const fn = fromDefinition(node);
    if (fn) functions.push(fn);
  }
  if (root.hasError) {
    for (let i = 0; i < root.namedChildCount; i++) {
      const node = root.namedChild(i);
      let fn: CFunction | null = null;
      if (node?.type === 'expression_statement') fn = fromCallHeader(root, i, node);
      else if (node?.type === 'ERROR') fn = fromStorageClassError(root, i, node);
      if (fn) functions.push(fn);
    }
  }
  functions.sort((a, b) => a.start_line - b.start_line || a.body.startIndex - b.body.startIndex);
  return functions;
}

/**
 * The function whose body holds `node`, given each body's node id. Walks up
 * to the body rather than to a `function_definition`, so it also finds a
 * rebuilt definition, whose body is a top-level sibling of its header.
 */
export function cEnclosingFunction(node: Node, nameByBodyId: ReadonlyMap<number, string>): string | null {
  for (let current: Node | null = parentOf(node); current; current = parentOf(current)) {
    if (current.type === 'compound_statement') {
      const name = nameByBodyId.get(current.id);
      if (name !== undefined) return name;
    }
  }
  return null;
}

/**
 * Whether `node` sits in a statement at file scope. C allows no statements
 * there, so a call in one is a misparsed definition header, not a call.
 */
export function cInFileScopeStatement(node: Node): boolean {
  for (let current: Node | null = parentOf(node); current; current = parentOf(current)) {
    if (current.type === 'compound_statement' || current.type === 'function_definition') return false;
    if (current.type === 'expression_statement' && current.parent?.type === 'translation_unit') return true;
  }
  return false;
}
