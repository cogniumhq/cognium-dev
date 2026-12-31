/**
 * DFG (Data Flow Graph) builder
 *
 * Tracks variable definitions and uses for data flow analysis.
 */

import type { Node, Tree } from 'web-tree-sitter';
import type { DFG, DFGDef, DFGUse, DFGChain, SupportedLanguage } from '../../types/index.js';
import { findNodes, walkTree, getNodeText, findAncestor, getNodesFromCache, type NodeCache, parentOf } from '../parser.js';
import {
  JS_FUNCTION_NODES, jsCapturedInSyncCallback, jsCapturedName, jsDeclares, jsElementParamPositions,
  jsElementSource, jsEnclosingFunction, jsPatternNames, jsSyncCallbackCall, sameNode,
} from './js-sync-callbacks.js';
import { alwaysLeaves, assignsVouchedValue, conditionVouchesFor } from './js-skipped-arm.js';

/** While `buildJavaDFG` runs, Java defs/uses gain a column like JS/TS (cognium-dev#1196). */
let javaDefUseColumns = false;

/**
 * The 0-based column of `node` as a def/use property on the
 * JavaScript/TypeScript path (and on Java while `buildJavaDFG` runs). C# defs
 * created outside these helpers keep their shape. With the column, a def or use
 * on a line it shares with a nested function can be placed in the right body.
 */
function jsColumn(node: Node, isJavaScript: boolean): { column?: number } {
  return isJavaScript || javaDefUseColumns ? { column: node.startPosition.column } : {};
}

/** `3`, `<anything>.length`, `Math.max(…)`, `Number(…)`: a number, whatever it was read from. */
export function isNumberValue(node: Node | null): boolean {
  if (node?.type === 'call_expression') {
    return /^(?:Math\.\w+|(?:Number\.)?parse(?:Int|Float)|Number)$/.test(node.childForFieldName('function')?.text ?? '');
  }
  return node?.type === 'number'
    || (node?.type === 'member_expression' && node.childForFieldName('property')?.text === 'length');
}

/**
 * Detect language from tree structure.
 */
function detectLanguage(tree: Tree): 'javascript' | 'java' {
  const root = tree.rootNode;

  // Check for JavaScript-specific nodes
  const jsNodeTypes = new Set([
    'arrow_function', 'lexical_declaration', 'function_declaration',
    'export_statement', 'import_statement', 'const', 'let'
  ]);

  // Check for Java-specific nodes
  const javaNodeTypes = new Set([
    'package_declaration', 'import_declaration', 'class_declaration',
    'method_declaration', 'annotation', 'throws'
  ]);

  let jsScore = 0;
  let javaScore = 0;

  // Walk first level children to detect language
  for (let i = 0; i < Math.min(root.childCount, 20); i++) {
    const child = root.child(i);
    if (!child) continue;

    if (jsNodeTypes.has(child.type)) jsScore++;
    if (javaNodeTypes.has(child.type)) javaScore++;

    // Check deeper for function bodies
    if (child.type === 'expression_statement') {
      const expr = child.child(0);
      if (expr?.type === 'call_expression') jsScore++;
    }
  }

  return jsScore > javaScore ? 'javascript' : 'java';
}

/**
 * Build DFG for all methods in the tree.
 */
export function buildDFG(tree: Tree, cache?: NodeCache, language?: SupportedLanguage): DFG {
  // Auto-detect language if not provided
  const effectiveLanguage = language ?? detectLanguage(tree);
  const isJavaScript = effectiveLanguage === 'javascript' || effectiveLanguage === 'typescript' || effectiveLanguage === 'tsx';

  if (isJavaScript) {
    return buildJavaScriptDFG(tree, cache);
  }
  if (effectiveLanguage === 'rust') {
    return buildRustDFG(tree, cache);
  }
  if (effectiveLanguage === 'bash') {
    return buildBashDFG(tree);
  }
  if (effectiveLanguage === 'go') {
    return buildGoDFG(tree);
  }
  if (effectiveLanguage === 'csharp') {
    return buildCSharpDFG(tree, cache);
  }
  return buildJavaDFG(tree, cache);
}

/**
 * Build DFG for C# (cognium-dev C#/.NET Phase-1, Slice 4).
 *
 * The spike found `buildJavaDFG` yields 0 defs on C# because the def-site node
 * names diverge (`parameter` vs `formal_parameter`, `local_declaration_statement`
 * vs `local_variable_declaration`). This is a self-contained C# builder — it
 * reuses the shared `extractUses`/`computeChains`/`currentScope`/
 * `extractParameterDefs` (the latter now recognises `parameter`) but does its own
 * C#-node def collection, so the delicate Java/JS path is untouched.
 *
 * Defs: method parameters, local declarations (`variable_declarator`), and
 * assignment targets (`assignment_expression.left` identifiers). Uses: every
 * identifier reference in a method body, with reaching defs resolved from scope.
 */
function buildCSharpDFG(tree: Tree, cache?: NodeCache): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defIdCounter = 1;
  let useIdCounter = 1;
  const scopeStack: Map<string, number>[] = [new Map()];

  const methods = [
    ...getNodesFromCache(tree.rootNode, 'method_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'constructor_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'local_function_statement', cache),
  ];

  for (const method of methods) {
    scopeStack.push(new Map());
    // Where this method's defs begin, so the reaching-def correction below stays
    // inside the method — `defs` accumulates across every method in the file.
    const methodDefStart = defs.length;

    // Parameters (kind: param).
    const params = method.childForFieldName('parameters');
    if (params) {
      for (const def of extractParameterDefs(params, defIdCounter)) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
    }

    const body = method.childForFieldName('body');
    if (body) {
      // Local declaration defs: `var q = …;` → variable_declarator.name.
      for (const decl of findNodes(body, 'variable_declarator')) {
        const nameNode = decl.childForFieldName('name');
        if (nameNode?.type === 'identifier') {
          const name = getNodeText(nameNode);
          const def: DFGDef = { id: defIdCounter++, variable: name, line: decl.startPosition.row + 1, kind: 'local' };
          defs.push(def);
          currentScope(scopeStack).set(name, def.id);
        }
      }
      // Assignment target defs: `x = …;` → assignment_expression.left.
      // `plainTargets` collects the targets of plain `=` assignments: the name
      // on the left is written, not read (`x += …` does read it).
      // Object-initializer members (`new T { FileName = … }`) are property
      // writes, not local declarations (cognium-dev#1663).
      const plainTargets: Array<{ name: string; line: number }> = [];
      for (const asn of findNodes(body, 'assignment_expression')) {
        const left = asn.childForFieldName('left');
        if (left?.type === 'identifier') {
          if (asn.parent?.type === 'initializer_expression') continue;
          const name = getNodeText(left);
          const def: DFGDef = { id: defIdCounter++, variable: name, line: asn.startPosition.row + 1, kind: 'local' };
          defs.push(def);
          currentScope(scopeStack).set(name, def.id);
          if (asn.children.some(c => c?.type === '=')) {
            plainTargets.push({ name, line: left.startPosition.row + 1 });
          }
        }
      }
      // Uses: all identifier references, reaching defs resolved from scope.
      const bodyUses = extractUses(body, useIdCounter, scopeStack, false);
      // `extractUses` reports the left-hand name of `s = q;` as a read of `s`,
      // which chains the previous `s` into the new one although nothing flows
      // between them. A sanitizer on the old value was then credited to the
      // new one (cognium-dev#579: encode, reassign to raw input, write). Uses
      // arrive in source order, so the target is the first use of that name on
      // its line.
      for (const target of plainTargets) {
        const idx = bodyUses.uses.findIndex(u => u.variable === target.name && u.line === target.line);
        if (idx !== -1) bodyUses.uses.splice(idx, 1);
      }
      resolveReassignedUses(defs.slice(methodDefStart), bodyUses.uses);
      uses.push(...bodyUses.uses);
      useIdCounter = bodyUses.nextId;
    }

    scopeStack.pop();
  }

  // Field defs.
  const classes = getNodesFromCache(tree.rootNode, 'class_declaration', cache);
  for (const cls of classes) {
    const body = cls.childForFieldName('body');
    if (body) {
      for (const def of extractFieldDefs(body, defIdCounter)) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
    }
  }

  const chains = computeChains(defs, uses);
  return { defs, uses, chains };
}

/**
 * Build DFG for Java code.
 */
function buildJavaDFG(tree: Tree, cache?: NodeCache): DFG {
  multiLineValueLinks = [];
  javaDefUseColumns = true;
  try {
    return buildJavaDFGBody(tree, cache);
  } finally {
    javaDefUseColumns = false;
  }
}

function buildJavaDFGBody(tree: Tree, cache?: NodeCache): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defIdCounter = 1;
  let useIdCounter = 1;

  // Track definitions by variable name and scope for reaching definitions
  const scopeStack: Map<string, number>[] = [new Map()];

  // Find all method/constructor bodies
  const methods = [
    ...getNodesFromCache(tree.rootNode, 'method_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'constructor_declaration', cache),
  ];

  for (const method of methods) {
    // Start new scope for method
    scopeStack.push(new Map());

    // Extract parameters as definitions
    const params = method.childForFieldName('parameters');
    if (params) {
      const paramDefs = extractParameterDefs(params, defIdCounter);
      for (const def of paramDefs) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
    }

    // Process method body
    const body = method.childForFieldName('body');
    if (body) {
      const result = processBlock(body, defIdCounter, useIdCounter, scopeStack, false);
      defs.push(...result.defs);
      uses.push(...result.uses);
      defIdCounter = result.nextDefId;
      useIdCounter = result.nextUseId;
    }

    // Pop method scope
    scopeStack.pop();
  }

  // Static and instance initializer blocks run like method bodies
  for (const block of javaInitializerBlocks(tree, cache)) {
    scopeStack.push(new Map());
    const result = processBlock(block, defIdCounter, useIdCounter, scopeStack, false);
    defs.push(...result.defs);
    uses.push(...result.uses);
    defIdCounter = result.nextDefId;
    useIdCounter = result.nextUseId;
    scopeStack.pop();
  }

  // Also extract field definitions
  const classes = getNodesFromCache(tree.rootNode, 'class_declaration', cache);
  for (const cls of classes) {
    const body = cls.childForFieldName('body');
    if (body) {
      const fieldDefs = extractFieldDefs(body, defIdCounter);
      for (const def of fieldDefs) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
    }
  }

  // Compute def-use chains
  const chains = computeChains(defs, uses);
  linkMultiLineValues(chains, uses);

  return { defs, uses, chains };
}

/**
 * The bodies of `static { … }` blocks and of instance initializers (a block
 * directly in a class or enum body), in source order. A block of an anonymous
 * or local class inside a method, constructor, lambda or another initializer
 * is left out: it is already processed as part of that enclosing body.
 */
function javaInitializerBlocks(tree: Tree, cache?: NodeCache): Node[] {
  const blocks: Node[] = [];
  for (const init of getNodesFromCache(tree.rootNode, 'static_initializer', cache)) {
    const block = init.namedChildren.find(c => c?.type === 'block');
    if (block && !insideJavaBody(init)) blocks.push(block);
  }
  for (const type of ['class_body', 'enum_body_declarations']) {
    for (const body of getNodesFromCache(tree.rootNode, type, cache)) {
      if (insideJavaBody(body)) continue;
      for (const child of body.namedChildren) {
        if (child?.type === 'block') blocks.push(child);
      }
    }
  }
  return blocks.sort((a, b) => a.startIndex - b.startIndex);
}

/** Whether `node` sits inside a method, constructor, lambda or initializer block. */
function insideJavaBody(node: Node): boolean {
  for (let cur = parentOf(node); cur; cur = parentOf(cur)) {
    switch (cur.type) {
      case 'method_declaration':
      case 'constructor_declaration':
      case 'lambda_expression':
      case 'static_initializer':
        return true;
      case 'block':
        if (cur.parent?.type === 'class_body' || cur.parent?.type === 'enum_body_declarations') return true;
    }
  }
  return false;
}

/**
 * Build DFG for JavaScript/TypeScript code.
 */
function buildJavaScriptDFG(tree: Tree, cache?: NodeCache): DFG {
  jsUpdateOwnUses = new Map();
  jsCallbackWrites = new Set();
  try {
    return buildJavaScriptDFGBody(tree, cache);
  } finally {
    jsUpdateOwnUses = new Map();
    jsCallbackWrites = new Set();
  }
}

/** Statements that hold other statements: read as those of a function body, also at the top of a file. */
const JS_BLOCK_STATEMENTS: ReadonlySet<string> = new Set([
  'if_statement', 'for_statement', 'for_in_statement', 'while_statement', 'do_statement',
  'try_statement', 'switch_statement', 'statement_block', 'labeled_statement', 'with_statement',
]);

function buildJavaScriptDFGBody(tree: Tree, cache?: NodeCache): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defIdCounter = 1;
  let useIdCounter = 1;

  // Track definitions by variable name and scope for reaching definitions
  const scopeStack: Map<string, number>[] = [new Map()];

  // #1768: the parameters of synchronous callbacks that receive array entries.
  const elementParams: Array<{ call: Node; defIds: number[] }> = [];

  // Find all function bodies (function declarations, arrow functions, method definitions)
  const functions = [
    ...getNodesFromCache(tree.rootNode, 'function_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'arrow_function', cache),
    ...getNodesFromCache(tree.rootNode, 'method_definition', cache),
    ...getNodesFromCache(tree.rootNode, 'function', cache),
    ...getNodesFromCache(tree.rootNode, 'function_expression', cache),
  ];

  for (const func of functions) {
    // Start new scope for function
    scopeStack.push(new Map());

    // Extract parameters as definitions
    const params = func.childForFieldName('parameters') ?? func.childForFieldName('parameter');
    if (params) {
      const paramDefs = extractJSParameterDefs(params, defIdCounter);
      for (const def of paramDefs) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
      const elements = jsElementParams(func, params, paramDefs);
      if (elements) elementParams.push(elements);
    }

    // Process function body
    const body = func.childForFieldName('body');
    if (body) {
      if (body.type === 'statement_block') {
        const result = processBlock(body, defIdCounter, useIdCounter, scopeStack, true);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defIdCounter = result.nextDefId;
        useIdCounter = result.nextUseId;
      } else if (jsSyncCallbackCall(func) !== null) {
        // #1768: `items.forEach((p) => parts.push(p))` writes `parts` as a
        // statement body would.
        const result = processExpression(body, defIdCounter, useIdCounter, scopeStack, true);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defIdCounter = result.nextDefId;
        useIdCounter = result.nextUseId;
      } else {
        // Arrow function with expression body
        const exprUses = extractUses(body, useIdCounter, scopeStack, true);
        uses.push(...exprUses.uses);
        useIdCounter = exprUses.nextId;
      }
    }

    // Pop function scope
    scopeStack.pop();
  }

  useIdCounter = linkSyncCallbackWrites(functions, defs, uses, useIdCounter);

  // Process top-level variable declarations
  const topLevelDecls = [
    ...getNodesFromCache(tree.rootNode, 'lexical_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'variable_declaration', cache),
  ].filter(node => node.parent?.type === 'program' || node.parent?.type === 'export_statement');

  for (const decl of topLevelDecls) {
    const declarators = findNodes(decl, 'variable_declarator');
    for (const declarator of declarators) {
      const nameNode = declarator.childForFieldName('name');
      if (nameNode && nameNode.type === 'identifier') {
        const name = getNodeText(nameNode);
        const def: DFGDef = {
          id: defIdCounter++,
          variable: name,
          line: declarator.startPosition.row + 1,
          column: declarator.startPosition.column,
          kind: 'local',
        };
        defs.push(def);
        currentScope(scopeStack).set(name, def.id);

        // Process initializer for uses
        const init = declarator.childForFieldName('value');
        if (init) {
          const initUses = extractUses(init, useIdCounter, scopeStack, true);
          uses.push(...initUses.uses);
          useIdCounter = initUses.nextId;
        }
      }
    }
  }

  // Process the other top-level statements in the order they are written:
  // expression statements (eval(payload), func calls) and blocks (#1923). They
  // are not inside any function body, so they need explicit handling.
  for (const stmt of tree.rootNode.children) {
    if (!stmt) continue;
    if (JS_BLOCK_STATEMENTS.has(stmt.type)) {
      const result = processStatement(stmt, defIdCounter, useIdCounter, scopeStack, true, { defs, uses });
      addResult(defs, uses, result);
      defIdCounter = result.nextDefId;
      useIdCounter = result.nextUseId;
      continue;
    }
    const expr = stmt.type === 'expression_statement' ? stmt.child(0) : null;
    if (expr) {
      const result = processExpression(expr, defIdCounter, useIdCounter, scopeStack, true);
      defs.push(...result.defs);
      uses.push(...result.uses);
      defIdCounter = result.nextDefId;
      useIdCounter = result.nextUseId;
    }
  }

  // Also extract class field definitions
  const classes = getNodesFromCache(tree.rootNode, 'class_declaration', cache);
  for (const cls of classes) {
    const body = cls.childForFieldName('body');
    if (body) {
      const fieldDefs = extractJSFieldDefs(body, defIdCounter);
      for (const def of fieldDefs) {
        defs.push(def);
        currentScope(scopeStack).set(def.variable, def.id);
        defIdCounter++;
      }
    }
  }

  // Compute def-use chains
  const chains = computeChains(defs, uses);
  linkMultiLineValues(chains, uses);
  linkElementParams(elementParams, defs, uses, chains);

  return { defs, uses, chains };
}

interface BlockResult {
  defs: DFGDef[];
  uses: DFGUse[];
  nextDefId: number;
  nextUseId: number;
}

/**
 * Where a statement adds its defs and uses. A nested statement given its
 * parent's lists adds to them in place, in the order the parent would have
 * copied them: copying them up level by level made a long `else if` chain,
 * whose arms each read every earlier def of a name, cubic (cognium-dev#1888).
 */
interface BlockOut { defs: DFGDef[]; uses: DFGUse[] }

/** Adds a nested result to the parent's lists, unless it was written into them already. */
function addResult(defs: DFGDef[], uses: DFGUse[], result: BlockResult): void {
  if (result.defs !== defs) for (const d of result.defs) defs.push(d);
  if (result.uses !== uses) for (const u of result.uses) uses.push(u);
}

/**
 * Process a block of statements.
 */
function processBlock(
  block: Node,
  startDefId: number,
  startUseId: number,
  scopeStack: Map<string, number>[],
  isJavaScript: boolean,
  out?: BlockOut,
): BlockResult {
  const defs: DFGDef[] = out?.defs ?? [];
  const uses: DFGUse[] = out?.uses ?? [];
  let defId = startDefId;
  let useId = startUseId;

  // Process each statement
  for (let i = 0; i < block.childCount; i++) {
    const stmt = block.child(i);
    if (!stmt) continue;

    const result = processStatement(stmt, defId, useId, scopeStack, isJavaScript, { defs, uses });
    addResult(defs, uses, result);
    defId = result.nextDefId;
    useId = result.nextUseId;
  }

  return { defs, uses, nextDefId: defId, nextUseId: useId };
}

/**
 * A local whose initializer wraps over several lines holds uses on lines after
 * the definition's own line, and `computeChains` links a use to a definition
 * only on the same line. Java (`label = new String(\n  Base64.decode(\n
 * picked.getBytes()));`, cognium-dev#597) and JavaScript / TypeScript (a
 * multi-line object literal `const doc = {\n  issuer: 'https://' + host,\n};`,
 * cognium-dev#900) record each such definition here with the uses of its value;
 * `buildJavaDFG` and `buildJavaScriptDFG` link them once every use has its final
 * reaching definition.
 */
let multiLineValueLinks: Array<{ defId: number; useIds: number[] }> = [];

/**
 * JS/TS in-place updates (`x += …`, `x.push(…)`, `x.unshift(…)`): def id → the
 * uses the update itself reads. `computeChains` links a use to every
 * definition on its line; for these it keeps only the update's own uses, so
 * in `if (!req.query.name) errors.push('name required');` the test's `req`
 * does not feed `errors` (#1754).
 */
let jsUpdateOwnUses = new Map<number, Set<number>>();

/**
 * #1768: writes inside a synchronous callback that reach reads after the call.
 * They link only the uses of their own value: a parameter of the callback on
 * the same line does not open the whole line to them.
 */
let jsCallbackWrites = new Set<number>();

/**
 * The uses an in-place update links to, or undefined to link every use on its
 * line. Every use stays linked when the update reads a callback parameter
 * bound on the same line (`items.forEach(({ name }) => { h += name; })`),
 * whose value comes from the call on the line. A name with no definition (a
 * global, an undeclared constant, a called function) keeps the update to its
 * own uses (#1766). A name a loop pattern binds (`for (const [k, v] of …)`)
 * has a definition linked to the iterated value (#1771).
 *
 * #1768: in a callback, a name of the enclosing function (`h += q`) has no
 * definition in the callback's own scope; the read of it at the same place
 * that the enclosing function's pass resolved counts as the update's own.
 */
function restrictedOwnUses(
  defId: number,
  usesOnLine: readonly DFGUse[],
  defById: ReadonlyMap<number, DFGDef>,
): Set<number> | undefined {
  const own = jsUpdateOwnUses.get(defId);
  if (!own) return undefined;
  const lineBound = (u: DFGUse): boolean => {
    if (u.def_id === null) return false;
    const d = defById.get(u.def_id);
    return d?.kind === 'param' && d.line === u.line;
  };
  if (!jsCallbackWrites.has(defId) && usesOnLine.some(u => own.has(u.id) && lineBound(u))) return undefined;
  const unresolved = new Set<string>();
  for (const u of usesOnLine) {
    if (own.has(u.id) && u.def_id === null && u.column !== undefined) unresolved.add(`${u.variable}:${u.column}`);
  }
  if (unresolved.size === 0) return own;
  const out = new Set(own);
  for (const u of usesOnLine) {
    if (u.def_id !== null && u.column !== undefined && unresolved.has(`${u.variable}:${u.column}`)) out.add(u.id);
  }
  return out;
}

/** Nodes inside a value that have their own statements: their uses do not feed the value itself. */
const JAVA_OWN_BODY_NODES = ['lambda_expression', 'class_body', 'switch_expression'];
const JS_OWN_BODY_NODES = ['arrow_function', 'function_expression', 'function', 'generator_function', 'class', 'class_body', 'method_definition'];

function recordMultiLineValue(
  value: Node, defId: number, valueUses: DFGUse[], isJavaScript: boolean, defLine = value.startPosition.row + 1,
): void {
  if (value.endPosition.row + 1 <= defLine) return;
  // A lambda, function, class or switch expression inside the value has its own
  // statements; their uses do not feed the value itself. Leave those alone.
  if ((isJavaScript ? JS_OWN_BODY_NODES : JAVA_OWN_BODY_NODES).some(t => findNodes(value, t).length > 0)) return;
  const useIds = valueUses.filter(u => u.line > defLine).map(u => u.id);
  if (useIds.length > 0) multiLineValueLinks.push({ defId, useIds });
}

/** Chain each use inside a wrapped value to the definition it feeds (#597). */
function linkMultiLineValues(chains: DFGChain[], uses: DFGUse[]): void {
  if (multiLineValueLinks.length === 0) return;
  const useById = new Map<number, DFGUse>();
  for (const u of uses) useById.set(u.id, u);
  const seen = new Set(chains.map(c => `${c.from_def}|${c.to_def}|${c.via}`));
  for (const { defId, useIds } of multiLineValueLinks) {
    for (const id of useIds) {
      const u = useById.get(id);
      if (!u || u.def_id === null || u.def_id === defId) continue;
      const key = `${u.def_id}|${defId}|${u.variable}`;
      if (seen.has(key)) continue;
      seen.add(key);
      chains.push({ from_def: u.def_id, to_def: defId, via: u.variable });
    }
  }
  chains.sort((a, b) => a.from_def - b.from_def || a.to_def - b.to_def);
  multiLineValueLinks = [];
}

/**
 * Process a single statement.
 */
function processStatement(
  stmt: Node,
  startDefId: number,
  startUseId: number,
  scopeStack: Map<string, number>[],
  isJavaScript: boolean,
  out?: BlockOut,
  /** The type of the node `stmt` stands in, when the caller knows it. */
  parentType?: string,
): BlockResult {
  const defs: DFGDef[] = out?.defs ?? [];
  const uses: DFGUse[] = out?.uses ?? [];
  let defId = startDefId;
  let useId = startUseId;

  switch (stmt.type) {
    case 'local_variable_declaration':
    case 'lexical_declaration':
    case 'variable_declaration': {
      // Extract variable definitions (Java: local_variable_declaration, JS: lexical_declaration/variable_declaration)
      const declarators = findNodes(stmt, 'variable_declarator');
      for (const decl of declarators) {
        const nameNode = decl.childForFieldName('name');
        let declaredDefId: number | null = null;
        if (nameNode) {
          // Handle simple identifiers
          if (nameNode.type === 'identifier') {
            const name = getNodeText(nameNode);
            const def: DFGDef = {
              id: defId++,
              variable: name,
              line: decl.startPosition.row + 1,
              ...jsColumn(decl, isJavaScript),
              kind: 'local',
            };
            defs.push(def);
            currentScope(scopeStack).set(name, def.id);
            markDeclared(currentScope(scopeStack), name);
            declaredDefId = def.id;
          } else if (isJavaScript) {
            // Handle destructuring patterns in JavaScript
            const destructDefs = extractDestructuringDefs(nameNode, defId);
            for (const def of destructDefs) {
              defs.push(def);
              currentScope(scopeStack).set(def.variable, def.id);
              defId++;
            }
          }

          // Process initializer for uses
          const init = decl.childForFieldName('value');
          if (init) {
            if (javaDefUseColumns) {
              for (const lam of findNodes(init, 'lambda_expression')) {
                const lamResult = processJavaLambdaExpression(lam, defId, useId, scopeStack);
                defs.push(...lamResult.defs);
                uses.push(...lamResult.uses);
                defId = lamResult.nextDefId;
                useId = lamResult.nextUseId;
              }
            }
            const initUses = extractUses(init, useId, scopeStack, isJavaScript);
            uses.push(...initUses.uses);
            useId = initUses.nextId;
            if (declaredDefId !== null) recordMultiLineValue(init, declaredDefId, initUses.uses, isJavaScript, decl.startPosition.row + 1);
          }
        }
      }
      break;
    }

    case 'expression_statement': {
      // Process the expression for defs and uses
      const expr = stmt.child(0);
      if (expr) {
        const result = processExpression(expr, defId, useId, scopeStack, isJavaScript);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defId = result.nextDefId;
        useId = result.nextUseId;
      }
      break;
    }

    case 'return_statement': {
      // Extract uses from return expression
      const returnExpr = stmt.child(1); // Skip 'return' keyword
      if (returnExpr && returnExpr.type !== ';') {
        const exprUses = extractUses(returnExpr, useId, scopeStack, isJavaScript);
        uses.push(...exprUses.uses);
        useId = exprUses.nextId;
      }
      break;
    }

    case 'if_statement': {
      // Process condition
      const condition = stmt.childForFieldName('condition');
      if (condition) {
        const condUses = extractUses(condition, useId, scopeStack, isJavaScript);
        uses.push(...condUses.uses);
        useId = condUses.nextId;
      }

      // Process branches
      const consequence = stmt.childForFieldName('consequence');
      const alternative = stmt.childForFieldName('alternative');
      const topAlts = alternateDefs.get(currentScope(scopeStack));
      const before = new Map<string, number[]>();
      if (topAlts) for (const [name, ids] of topAlts) before.set(name, [...ids]);
      let armA: Map<string, number> | null = null;
      let armB: Map<string, number> | null = null;
      if (consequence) {
        const result = processArm(consequence, stmt, defId, useId, scopeStack, isJavaScript, { defs, uses });
        armA = result.popped;
        addResult(defs, uses, result);
        defId = result.nextDefId;
        useId = result.nextUseId;
      }

      if (alternative) {
        const result = processArm(alternative, stmt, defId, useId, scopeStack, isJavaScript, { defs, uses });
        armB = result.popped;
        addResult(defs, uses, result);
        defId = result.nextDefId;
        useId = result.nextUseId;
      }
      // An `else if` arm is merged too: its own merge has already put the chain's
      // final def on the arm's scope only when every arm of the chain assigns, so
      // a chain with no final `else` (or one arm that skips the name) keeps the
      // reaching def.
      if (armA && armB) {
        mergeIfElseDefs(armA, armB, before, scopeStack);
      }
      if (isJavaScript && consequence) {
        settleJsArms(
          { node: consequence, defs: armA },
          alternative && { node: alternative, defs: armB },
          condition, before, scopeStack,
        );
      }
      break;
    }

    case 'for_statement':
    case 'enhanced_for_statement':
    case 'for_in_statement':
    case 'for_of_statement':
    case 'while_statement':
    case 'do_statement': {
      // Process loop variable definitions (Java: enhanced for, JS: for-in/for-of)
      let loopScopePushed = false;
      if (stmt.type === 'enhanced_for_statement') {
        const varName = stmt.childForFieldName('name');
        if (varName) {
          const def: DFGDef = {
            id: defId++,
            variable: getNodeText(varName),
            line: varName.startPosition.row + 1,
            kind: 'local',
          };
          defs.push(def);
          currentScope(scopeStack).set(def.variable, def.id);
        }

        const value = stmt.childForFieldName('value');
        if (value) {
          const valueUses = extractUses(value, useId, scopeStack, isJavaScript);
          uses.push(...valueUses.uses);
          useId = valueUses.nextId;
        }
      } else if (isJavaScript && (stmt.type === 'for_in_statement' || stmt.type === 'for_of_statement')) {
        // Handle for-in/for-of in JavaScript
        const left = stmt.childForFieldName('left');
        // The iterated value is read before the loop binds its names, so a
        // name it reads is the one from outside the loop (#1771).
        const right = stmt.childForFieldName('right');
        if (right) {
          const rightUses = extractUses(right, useId, scopeStack, isJavaScript);
          uses.push(...rightUses.uses);
          useId = rightUses.nextId;
        }
        // The loop binds its names in a scope of its own. `for (const …)` /
        // `for (let …)` declares them there: after the loop, a name it shadowed
        // is the outer binding again. `var` and a bare target (`for (v of …)`,
        // `for ({ name } of …)`) assign the enclosing binding, and the loop may
        // not run, so after it the loop's value sits beside the earlier one.
        const kind = stmt.childForFieldName('kind');
        const kindText = kind ? getNodeText(kind) : '';
        const blockScoped = kindText === 'const' || kindText === 'let' || left?.type === 'lexical_declaration';
        if (left) {
          scopeStack.push(new Map());
          loopScopePushed = true;
        }
        const bind = (def: DFGDef): void => {
          defs.push(def);
          currentScope(scopeStack).set(def.variable, def.id);
          if (blockScoped) markDeclared(currentScope(scopeStack), def.variable);
        };
        if (left) {
          if (left.type === 'identifier') {
            const def: DFGDef = {
              id: defId++,
              variable: getNodeText(left),
              line: left.startPosition.row + 1,
              column: left.startPosition.column,
              kind: 'local',
            };
            bind(def);
          } else if (left.type === 'object_pattern' || left.type === 'array_pattern') {
            // `for (const [k, v] of …)`, `for (const { name } of …)`: each name
            // the pattern binds is defined on the loop line, so it is linked
            // to the iterated value like a plain loop variable (#1771).
            const patternDefs = extractDestructuringDefs(left, defId);
            defId += patternDefs.length;
            for (const def of patternDefs) bind(def);
          } else if (left.type === 'lexical_declaration' || left.type === 'variable_declaration') {
            // const x of array
            const declarators = findNodes(left, 'variable_declarator');
            for (const decl of declarators) {
              const nameNode = decl.childForFieldName('name');
              if (nameNode && nameNode.type === 'identifier') {
                const def: DFGDef = {
                  id: defId++,
                  variable: getNodeText(nameNode),
                  line: nameNode.startPosition.row + 1,
                  column: nameNode.startPosition.column,
                  kind: 'local',
                };
                bind(def);
              }
            }
          }
        }

      }

      // Process condition
      const condition = stmt.childForFieldName('condition');
      if (condition) {
        const condUses = extractUses(condition, useId, scopeStack, isJavaScript);
        uses.push(...condUses.uses);
        useId = condUses.nextId;
      }

      // Process body
      const body = stmt.childForFieldName('body');
      if (body) {
        const topAlts = alternateDefs.get(currentScope(scopeStack));
        const before = new Map([...topAlts ?? []].map(([name, ids]) => [name, [...ids]]));
        const result = processArm(body, stmt, defId, useId, scopeStack, isJavaScript);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defId = result.nextDefId;
        useId = result.nextUseId;
        // `while (v.includes('..')) v = …;` ends only when the test fails.
        if (isJavaScript && (stmt.type === 'while_statement' || stmt.type === 'for_statement')) {
          settleJsArms({ node: body, defs: result.popped }, null, condition, before, scopeStack);
        }
      }
      if (loopScopePushed) {
        const popped = scopeStack.pop()!;
        // A `var` / bare loop name with no earlier binding is first bound by
        // the loop; it stays bound after it.
        const top = currentScope(scopeStack);
        for (const [name, id] of popped) {
          if (!declaredNames.get(popped)?.has(name) && !scopeStack.some((scope) => scope.has(name))) top.set(name, id);
        }
        carryBranchDefsOut(popped, scopeStack, false);
      }
      break;
    }

    case 'switch_expression':
    case 'switch_statement': {
      // Java parses a switch statement as `switch_expression` (condition +
      // switch_block of statement groups / `->` rules); JS as
      // `switch_statement` (value + switch_body of switch_case). Without this
      // case a switch fell to `default` and only had its uses extracted, so
      // `case 'A': bar = param;` recorded no def of `bar` and its taint never
      // reached a later sink.
      const value = stmt.childForFieldName('condition') ?? stmt.childForFieldName('value');
      if (value) {
        const valueUses = extractUses(value, useId, scopeStack, isJavaScript);
        uses.push(...valueUses.uses);
        useId = valueUses.nextId;
      }
      const body = stmt.childForFieldName('body');
      if (body) {
        // One scope for the whole body: Java and JS cases share it.
        scopeStack.push(new Map());
        for (let i = 0; i < body.childCount; i++) {
          const group = body.child(i);
          if (!group) continue;
          // JS (#582): each `case` / `default` gets a scope of its own and its
          // defs are parked beside the others, so a constant in `default` does
          // not replace a tainted assignment in an earlier `case`.
          if (isJavaScript) scopeStack.push(new Map());
          const result = processBlock(group, defId, useId, scopeStack, isJavaScript);
          defs.push(...result.defs);
          uses.push(...result.uses);
          defId = result.nextDefId;
          useId = result.nextUseId;
          if (isJavaScript) carryBranchDefsOut(scopeStack.pop()!, scopeStack, false);
        }
        // Alternates parked on the switch scope go on to the enclosing scope.
        const poppedSwitch = scopeStack.pop()!;
        carryBranchDefsOut(poppedSwitch, scopeStack, false, true);
      }
      break;
    }

    case 'block':
    case 'statement_block': {
      // New scope for block
      scopeStack.push(new Map());
      const result = processBlock(stmt, defId, useId, scopeStack, isJavaScript, { defs, uses });
      addResult(defs, uses, result);
      defId = result.nextDefId;
      useId = result.nextUseId;
      const popped = scopeStack.pop()!;
      // A bare `{ … }` (or `synchronized (x) { … }`) always runs, so its defs
      // replace the enclosing scope's; an if/loop/try/switch/lambda body may
      // not, so its defs are kept beside them.
      // JS: a bare `{ … }` inside a statement_block likewise always runs; the
      // block of an `if` / `else` / loop / `try` may not, so (#582) its defs are
      // carried out as alternates, as for Java (#692).
      const within = parentType ?? stmt.parent?.type;
      const alwaysRuns = within === 'block' || within === 'synchronized_statement' ||
        (isJavaScript && (within === 'statement_block' || within === 'program'));
      lastPoppedBlock = popped;
      carryBranchDefsOut(popped, scopeStack, alwaysRuns);
      break;
    }

    case 'try_statement':
    case 'try_with_resources_statement': {
      // Before this case a `try` recorded uses only, so no local declared in a
      // try body, catch or finally — nor a try-with-resources resource — had a
      // def, and nothing used inside or after it had a reaching def.
      if (isJavaScript) {
        // JavaScript / TypeScript: `try { } catch (e | { pattern }) { } finally { }`
        const tryBody = stmt.childForFieldName('body');
        if (tryBody) {
          const r = processStatement(tryBody, defId, useId, scopeStack, isJavaScript);
          defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
        }
        const handler = stmt.childForFieldName('handler');
        if (handler) {
          scopeStack.push(new Map());
          const param = handler.childForFieldName('parameter');
          if (param) {
            const paramDefs: DFGDef[] = param.type === 'identifier'
              ? [{ id: defId, variable: getNodeText(param), line: param.startPosition.row + 1, column: param.startPosition.column, kind: 'local' }]
              : extractDestructuringDefs(param, defId);
            for (const def of paramDefs) {
              defs.push(def);
              currentScope(scopeStack).set(def.variable, def.id);
              markDeclared(currentScope(scopeStack), def.variable);
              defId++;
            }
          }
          const handlerBody = handler.childForFieldName('body');
          if (handlerBody) {
            const r = processStatement(handlerBody, defId, useId, scopeStack, isJavaScript);
            defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
          }
          carryBranchDefsOut(scopeStack.pop()!, scopeStack, false);
        }
        const finalizer = stmt.childForFieldName('finalizer');
        const finallyBody = finalizer?.childForFieldName('body');
        if (finallyBody) {
          const r = processStatement(finallyBody, defId, useId, scopeStack, isJavaScript);
          defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
        }
        break;
      }
      // Resources are scoped to the statement: visible in the body, gone after it.
      scopeStack.push(new Map());
      const resources = stmt.childForFieldName('resources');
      for (const res of resources?.namedChildren ?? []) {
        if (!res || res.type !== 'resource') continue;
        const nameNode = res.childForFieldName('name');
        const value = res.childForFieldName('value');
        if (value) {
          const valueUses = extractUses(value, useId, scopeStack, isJavaScript);
          uses.push(...valueUses.uses);
          useId = valueUses.nextId;
        }
        if (nameNode && nameNode.type === 'identifier') {
          const def: DFGDef = { id: defId++, variable: getNodeText(nameNode), line: nameNode.startPosition.row + 1, column: nameNode.startPosition.column, kind: 'local' };
          defs.push(def);
          currentScope(scopeStack).set(def.variable, def.id);
          markDeclared(currentScope(scopeStack), def.variable);
        } else if (!value) {
          // `try (existing)`: an effectively final variable or field, a use
          const resUses = extractUses(res, useId, scopeStack, isJavaScript);
          uses.push(...resUses.uses);
          useId = resUses.nextId;
        }
      }
      for (const part of stmt.namedChildren) {
        if (!part) continue;
        if (part.type === 'block') {
          // the try body: a block whose parent is the try, so its defs are carried
          // out as alternates (it may stop part way)
          const r = processStatement(part, defId, useId, scopeStack, isJavaScript);
          defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
        } else if (part.type === 'catch_clause') {
          scopeStack.push(new Map());
          for (const param of part.namedChildren) {
            if (!param || param.type !== 'catch_formal_parameter') continue;
            const pname = param.childForFieldName('name');
            if (pname) {
              const def: DFGDef = { id: defId++, variable: getNodeText(pname), line: pname.startPosition.row + 1, column: pname.startPosition.column, kind: 'local' };
              defs.push(def);
              currentScope(scopeStack).set(def.variable, def.id);
              markDeclared(currentScope(scopeStack), def.variable);
            }
          }
          const body = part.childForFieldName('body');
          if (body) {
            const r = processStatement(body, defId, useId, scopeStack, isJavaScript);
            defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
          }
          carryBranchDefsOut(scopeStack.pop()!, scopeStack, false);
        } else if (part.type === 'finally_clause') {
          for (const b of part.namedChildren) {
            if (!b || b.type !== 'block') continue;
            const r = processStatement(b, defId, useId, scopeStack, isJavaScript);
            defs.push(...r.defs); uses.push(...r.uses); defId = r.nextDefId; useId = r.nextUseId;
          }
        }
      }
      carryBranchDefsOut(scopeStack.pop()!, scopeStack, false);
      break;
    }

    case 'else_clause': {
      // JavaScript: `else { … }` / `else if (…) { … }` hold their arm one level
      // down; without this the arm fell to `default` and recorded no defs, so an
      // assignment in an `else` never reached a use after the `if` (#582).
      for (let i = 0; i < stmt.childCount; i++) {
        const arm = stmt.child(i);
        if (!arm || arm.type === 'else') continue;
        const result = processStatement(arm, defId, useId, scopeStack, isJavaScript);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defId = result.nextDefId;
        useId = result.nextUseId;
      }
      break;
    }

    default: {
      // For other statements, just extract uses
      const stmtUses = extractUses(stmt, useId, scopeStack, isJavaScript);
      uses.push(...stmtUses.uses);
      useId = stmtUses.nextId;
    }
  }

  return { defs, uses, nextDefId: defId, nextUseId: useId };
}

/**
 * Process an expression for definitions and uses.
 */
function processExpression(
  expr: Node,
  startDefId: number,
  startUseId: number,
  scopeStack: Map<string, number>[],
  isJavaScript: boolean
): BlockResult {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defId = startDefId;
  let useId = startUseId;

  if (expr.type === 'assignment_expression') {
    // For chained assignments like o1 = o2 = o3 = value, we need to:
    // 1. Process the right side first (to handle nested assignments)
    // 2. Then create a def for the left side
    const left = expr.childForFieldName('left');
    const right = expr.childForFieldName('right');
    let assignedValueUses: DFGUse[] = [];

    // `x += y` also reads the old `x`.
    if (left?.type === 'identifier' && expr.childForFieldName('operator')?.text === '+=') {
      const oldValue = extractUses(left, useId, scopeStack, isJavaScript);
      uses.push(...oldValue.uses);
      useId = oldValue.nextId;
    }

    // Process right side first - may contain nested assignments
    if (right) {
      if (right.type === 'assignment_expression') {
        // Recursively process nested assignment expression
        const result = processExpression(right, defId, useId, scopeStack, isJavaScript);
        defs.push(...result.defs);
        uses.push(...result.uses);
        defId = result.nextDefId;
        useId = result.nextUseId;
      } else {
        // Normal right side - extract uses
        const rightUses = extractUses(right, useId, scopeStack, isJavaScript);
        uses.push(...rightUses.uses);
        useId = rightUses.nextId;
        assignedValueUses = rightUses.uses;
      }
    }

    // Now process left side as a definition
    if (left && left.type === 'identifier') {
      const name = getNodeText(left);
      const def: DFGDef = {
        id: defId++,
        variable: name,
        line: left.startPosition.row + 1,
        ...jsColumn(left, isJavaScript),
        kind: 'local',
      };
      defs.push(def);
      currentScope(scopeStack).set(name, def.id);
      if (right && assignedValueUses.length > 0) recordMultiLineValue(right, def.id, assignedValueUses, isJavaScript, def.line);
      // A straight-line reassignment replaces any branch defs carried out (#596).
      alternateDefs.get(currentScope(scopeStack))?.delete(name);
    } else if (left && isJavaScript && jsGlobalPropertyName(left) !== null) {
      // `global.x = v` / `globalThis.x = v`: a def of the global property, so a
      // later `global.x` read in the same function reaches it (cognium-dev#1372).
      const name = jsGlobalPropertyName(left)!;
      const def: DFGDef = {
        id: defId++,
        variable: name,
        line: left.startPosition.row + 1,
        ...jsColumn(left, isJavaScript),
        kind: 'local',
      };
      defs.push(def);
      currentScope(scopeStack).set(name, def.id);
      if (right && assignedValueUses.length > 0) recordMultiLineValue(right, def.id, assignedValueUses, isJavaScript, def.line);
      alternateDefs.get(currentScope(scopeStack))?.delete(name);
    } else if (left) {
      // Field access or array access - extract uses
      const leftUses = extractUses(left, useId, scopeStack, isJavaScript);
      uses.push(...leftUses.uses);
      useId = leftUses.nextId;
    }
  } else if (isJavaScript && expr.type === 'augmented_assignment_expression'
    && /^(?:\+|\?\?|\|\||&&)=$/.test(expr.childForFieldName('operator')?.text ?? '')
    && !isNumberValue(expr.childForFieldName('right'))
    && expr.childForFieldName('left')?.type === 'identifier') {
    // `sql += " AND id = " + id` reads the old value and the right side, then
    // writes the variable: the new value holds both. `*=` and the other
    // arithmetic ones give a number, which carries no text, and neither
    // does a number that is added.
    const left = expr.childForFieldName('left')!;
    const right = expr.childForFieldName('right');
    const name = getNodeText(left);
    const valueUses: DFGUse[] = [{
      id: useId++,
      variable: name,
      line: left.startPosition.row + 1,
      ...jsColumn(left, isJavaScript),
      def_id: findReachingDef(name, scopeStack),
    }];
    if (right) {
      const rightUses = extractUses(right, useId, scopeStack, isJavaScript);
      valueUses.push(...rightUses.uses);
      useId = rightUses.nextId;
    }
    uses.push(...valueUses);
    const def: DFGDef = {
      id: defId++,
      variable: name,
      line: left.startPosition.row + 1,
      ...jsColumn(left, isJavaScript),
      kind: 'local',
    };
    defs.push(def);
    currentScope(scopeStack).set(name, def.id);
    jsUpdateOwnUses.set(def.id, new Set(valueUses.map(u => u.id)));
    if (right) recordMultiLineValue(right, def.id, valueUses, isJavaScript, def.line);
  } else if (isJavaScript && jsArrayAppendReceiver(expr) !== null &&
             (findReachingDef(jsArrayAppendReceiver(expr)!, scopeStack) !== null ||
              jsCapturedInSyncCallback(expr, jsArrayAppendReceiver(expr)!))) {
    // JS/TS `arr.push(v)` / `arr.unshift(v)` on a local or parameter: the array
    // now holds `v`, so a later `arr.join('')` reads it. Recorded as a def of
    // `arr` at the receiver, which reads the array and every argument.
    const name = jsArrayAppendReceiver(expr)!;
    const callUses = extractUses(expr, useId, scopeStack, isJavaScript);
    uses.push(...callUses.uses);
    useId = callUses.nextId;
    const line = expr.startPosition.row + 1;
    defs.push({
      id: defId,
      variable: name,
      line,
      ...jsColumn(expr, isJavaScript),
      kind: 'local',
    });
    jsUpdateOwnUses.set(defId, new Set(callUses.uses.map(u => u.id)));
    // Arguments written on the lines after `arr.push(` feed the array too.
    recordMultiLineValue(expr, defId, callUses.uses, isJavaScript, line);
    currentScope(scopeStack).set(name, defId++);
  } else if (expr.type === 'update_expression') {
    // ++i or i++ is both a use and a def
    const operand = expr.childForFieldName('operand') ?? expr.child(0) ?? expr.child(1);
    if (operand && operand.type === 'identifier') {
      const name = getNodeText(operand);

      // Use first
      const reachingDef = findReachingDef(name, scopeStack);
      const use: DFGUse = {
        id: useId++,
        variable: name,
        line: operand.startPosition.row + 1,
        ...jsColumn(operand, isJavaScript),
        def_id: reachingDef,
      };
      uses.push(use);

      // Then def
      const def: DFGDef = {
        id: defId++,
        variable: name,
        line: operand.startPosition.row + 1,
        ...jsColumn(operand, isJavaScript),
        kind: 'local',
      };
      defs.push(def);
      currentScope(scopeStack).set(name, def.id);
      // #1768: `n++` makes a number; nothing else on its line feeds it.
      if (isJavaScript) jsUpdateOwnUses.set(def.id, new Set());
    }
  } else {
    // Other expressions - just extract uses
    const exprUses = extractUses(expr, useId, scopeStack, isJavaScript);
    uses.push(...exprUses.uses);
    useId = exprUses.nextId;
  }

  return { defs, uses, nextDefId: defId, nextUseId: useId };
}

/**
 * #1768: the parameters of a synchronous callback that receive the entries of
 * the array (`v` in `items.forEach((v, i) => …)`), with the call.
 */
function jsElementParams(fn: Node, params: Node, paramDefs: readonly DFGDef[]): { call: Node; defIds: number[] } | null {
  const call = jsSyncCallbackCall(fn);
  const method = call?.childForFieldName('function')?.childForFieldName('property');
  if (!call || !method) return null;
  const list = params.type === 'formal_parameters' ? params.namedChildren.filter((c): c is Node => !!c && c.type !== 'comment') : [params];
  const names = new Set<string>();
  for (const i of jsElementParamPositions(getNodeText(method))) {
    const p = list[i];
    if (p) jsPatternNames(p, names);
  }
  const defIds = paramDefs.filter((d) => names.has(d.variable)).map((d) => d.id);
  return defIds.length > 0 ? { call, defIds } : null;
}

/**
 * #1768: link each element parameter to the definitions read where its
 * entries come from (`jsElementSource`): the root of the receiver chain, or
 * what a `map` step returns. When that is one returned value, it becomes the
 * parameter's `expression`, so a sanitizer around it (`escapeHtml(v)`) counts.
 */
function linkElementParams(
  elementParams: ReadonlyArray<{ call: Node; defIds: number[] }>,
  defs: readonly DFGDef[],
  uses: readonly DFGUse[],
  chains: DFGChain[],
): void {
  if (elementParams.length === 0) return;
  const defById = new Map<number, DFGDef>();
  for (const d of defs) defById.set(d.id, d);
  const usesByLine = new Map<number, DFGUse[]>();
  for (const u of uses) {
    if (u.def_id === null || u.column === undefined) continue;
    const list = usesByLine.get(u.line) ?? [];
    list.push(u);
    usesByLine.set(u.line, list);
  }
  const seen = new Set(chains.map((c) => `${c.from_def}\0${c.to_def}\0${c.via}`));
  const inside = (node: Node, line: number, col: number): boolean =>
    !before(line, col, node.startPosition.row + 1, node.startPosition.column) &&
    before(line, col, node.endPosition.row + 1, node.endPosition.column);
  let added = false;
  for (const { call, defIds } of elementParams) {
    const source = jsElementSource(call);
    if (!source) continue;
    for (const node of source.nodes) {
      const nested = [...JS_FUNCTION_NODES].flatMap((t) => findNodes(node, t));
      const startLine = node.startPosition.row + 1;
      for (let line = startLine; line <= node.endPosition.row + 1; line++) {
        for (const u of usesByLine.get(line) ?? []) {
          if (!inside(node, u.line, u.column!) || nested.some((fn) => inside(fn, u.line, u.column!))) continue;
          const from = defById.get(u.def_id!);
          // A name defined inside the value is not one the entries come from.
          if (!from || from.column === undefined || !before(from.line, from.column, startLine, node.startPosition.column)) continue;
          for (const to of defIds) {
            const key = `${from.id}\0${to}\0${u.variable}`;
            if (seen.has(key)) continue;
            seen.add(key);
            chains.push({ from_def: from.id, to_def: to, via: u.variable });
            added = true;
          }
        }
      }
    }
    if (source.returns && source.nodes.length === 1) {
      for (const id of defIds) {
        const d = defById.get(id);
        if (d) d.expression = getNodeText(source.nodes[0]!);
      }
    }
  }
  if (added) chains.sort((a, b) => a.from_def - b.from_def || a.to_def - b.to_def);
}

/** (line, column) ordering of DFG positions (1-based line, 0-based column). */
function before(lineA: number, colA: number, lineB: number, colB: number): boolean {
  return lineA < lineB || (lineA === lineB && colA < colB);
}

/**
 * #1768: a synchronous callback (`items.forEach((v) => { html += v; })`) has
 * run when its call returns, so what it wrote to a variable of the enclosing
 * function may be what a read after the call sees. Each such write is added as
 * a possible definition of every read after the call that the definition from
 * before the call reaches, beside that definition: the callback may not run.
 * A write in a nested function counts only through synchronous callbacks.
 */
function linkSyncCallbackWrites(functions: Node[], defs: DFGDef[], uses: DFGUse[], nextUseId: number): number {
  const callbacks = functions.filter((fn) => jsSyncCallbackCall(fn) !== null);
  if (callbacks.length === 0) return nextUseId;
  const defById = new Map<number, DFGDef>();
  for (const d of defs) defById.set(d.id, d);
  const locals = defs
    .filter((d) => d.kind === 'local' && d.column !== undefined)
    .sort((a, b) => a.line - b.line || a.column! - b.column!);
  let usesByName: Map<string, DFGUse[]> | undefined;
  const added: DFGUse[] = [];
  const inside = (node: Node, line: number, col: number): boolean =>
    !before(line, col, node.startPosition.row + 1, node.startPosition.column) &&
    before(line, col, node.endPosition.row + 1, node.endPosition.column);
  const written = new Set<number>();
  for (const cb of callbacks) {
    const call = jsSyncCallbackCall(cb)!;
    const outer = jsEnclosingFunction(call);
    if (!outer) continue;
    // Writes made by the callback itself, or by synchronous callbacks nested in it.
    const writes = new Map<string, number[]>();
    const startLine = cb.startPosition.row + 1;
    const startCol = cb.startPosition.column;
    let lo = 0;
    let hi = locals.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (before(locals[mid]!.line, locals[mid]!.column!, startLine, startCol)) lo = mid + 1; else hi = mid;
    }
    for (let k = lo; k < locals.length; k++) {
      const d = locals[k]!;
      if (!inside(cb, d.line, d.column!)) break;
      const at = cb.descendantForPosition({ row: d.line - 1, column: d.column! });
      let owner = at && JS_FUNCTION_NODES.has(at.type) ? at : (at ? jsEnclosingFunction(at) : null);
      let ok = true;
      while (owner && !sameNode(owner, cb)) {
        if (jsSyncCallbackCall(owner) === null || jsDeclares(owner, d.variable)) { ok = false; break; }
        owner = jsEnclosingFunction(owner);
      }
      if (!ok || !owner || jsDeclares(cb, d.variable) || !jsCapturedName(cb, d.variable)) continue;
      const list = writes.get(d.variable) ?? [];
      list.push(d.id);
      writes.set(d.variable, list);
    }
    if (writes.size === 0) continue;
    if (!usesByName) {
      usesByName = new Map();
      for (const u of uses) {
        const list = usesByName.get(u.variable) ?? [];
        list.push(u);
        usesByName.set(u.variable, list);
      }
    }
    const callStartLine = call.startPosition.row + 1;
    const callStartCol = call.startPosition.column;
    const callEndLine = call.endPosition.row + 1;
    const callEndCol = call.endPosition.column;
    for (const [name, ids] of writes) {
      const seen = new Set<string>();
      for (const u of usesByName.get(name) ?? []) {
        if (u.def_id === null || u.column === undefined) continue;
        if (before(u.line, u.column, callEndLine, callEndCol) || !inside(outer, u.line, u.column)) continue;
        const reaching = defById.get(u.def_id);
        if (!reaching || reaching.column === undefined) continue;
        // Only a read that the definition from before the call still reaches.
        if (!before(reaching.line, reaching.column, callStartLine, callStartCol)) continue;
        for (const id of ids) {
          const key = `${u.line}:${u.column}:${id}`;
          if (seen.has(key)) continue;
          seen.add(key);
          added.push({ id: nextUseId++, variable: name, line: u.line, column: u.column, def_id: id });
          written.add(id);
        }
      }
    }
  }
  uses.push(...added);
  for (const id of written) {
    jsCallbackWrites.add(id);
    if (jsUpdateOwnUses.has(id)) continue;
    // A plain `last = v`: its own uses are those of the assigned value.
    const d = defById.get(id)!;
    const value = jsAssignedValueAt(callbacks, d);
    const own = new Set<number>();
    if (value) {
      for (const u of uses) {
        if (u.column !== undefined && inside(value, u.line, u.column)) own.add(u.id);
      }
    }
    jsUpdateOwnUses.set(id, own);
  }
  return nextUseId;
}

/** The right side of the plain assignment that defines `d` inside one of `callbacks`, or null. */
function jsAssignedValueAt(callbacks: readonly Node[], d: DFGDef): Node | null {
  if (d.column === undefined) return null;
  const pos = { row: d.line - 1, column: d.column };
  for (const cb of callbacks) {
    const at = cb.descendantForPosition(pos);
    const assign = at?.parent;
    if (at?.type !== 'identifier' || assign?.type !== 'assignment_expression') continue;
    if (!sameNode(assign.childForFieldName('left'), at)) continue;
    return assign.childForFieldName('right');
  }
  return null;
}

/**
 * `global.x` / `globalThis.x` as the name the JS DFG tracks it under, or null
 * when `node` is not a plain property read on the Node.js / ES global object.
 * The object is a shared module-wide namespace, so a property written there
 * and read back carries the written value (cognium-dev#1372 prp12).
 */
function jsGlobalPropertyName(node: Node): string | null {
  if (node.type !== 'member_expression') return null;
  const obj = node.childForFieldName('object');
  const prop = node.childForFieldName('property');
  if (!obj || !prop || obj.type !== 'identifier' || prop.type !== 'property_identifier') return null;
  const objName = getNodeText(obj);
  if (objName !== 'global' && objName !== 'globalThis') return null;
  return `${objName}.${getNodeText(prop)}`;
}

/**
 * The receiver of a JS/TS `name.push(…)` / `name.unshift(…)` call with at least
 * one argument that is not a number, when the receiver is a plain identifier;
 * otherwise null.
 */
function jsArrayAppendReceiver(node: Node): string | null {
  if (node.type !== 'call_expression') return null;
  const fn = node.childForFieldName('function');
  if (fn?.type !== 'member_expression') return null;
  const obj = fn.childForFieldName('object');
  const prop = fn.childForFieldName('property');
  if (obj?.type !== 'identifier' || prop?.type !== 'property_identifier') return null;
  const method = getNodeText(prop);
  if (method !== 'push' && method !== 'unshift') return null;
  const args = node.childForFieldName('arguments');
  if (!args || args.namedChildCount === 0) return null;
  // Numbers carry no text, as for `+=` (`lens.push(p.length)`).
  if (args.namedChildren.every(a => isNumberValue(a))) return null;
  return getNodeText(obj);
}

/**
 * Extract uses from an expression.
 */
function processJavaLambdaExpression(
  lam: Node,
  startDefId: number,
  startUseId: number,
  scopeStack: Map<string, number>[],
): BlockResult {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defId = startDefId;
  let useId = startUseId;
  scopeStack.push(new Map());
  const params = lam.childForFieldName('parameters');
  if (params) {
    const paramDefs = extractParameterDefs(params, defId);
    for (const p of paramDefs) {
      defs.push(p);
      currentScope(scopeStack).set(p.variable, p.id);
    }
    defId += paramDefs.length;
  }
  const body = lam.childForFieldName('body');
  if (body) {
    if (body.type === 'block') {
      const r = processBlock(body, defId, useId, scopeStack, false);
      defs.push(...r.defs);
      uses.push(...r.uses);
      defId = r.nextDefId;
      useId = r.nextUseId;
    } else {
      const r = extractUses(body, useId, scopeStack, false);
      uses.push(...r.uses);
      useId = r.nextId;
    }
  }
  scopeStack.pop();
  return { defs, uses, nextDefId: defId, nextUseId: useId };
}

/**
 * `visitor` gets the parent of an identifier from the walk: `node.parent` is a
 * walk down from the root (#1921).
 */
function walkTreeForUses(
  node: Node,
  visitor: (node: Node, parent: Node | null) => void,
): void {
  const stack: Node[] = [node];
  const parents: (Node | null)[] = [node.type === 'identifier' ? node.parent : null];
  while (stack.length > 0) {
    const current = stack.pop()!;
    visitor(current, parents.pop()!);
    if (current.type === 'lambda_expression' && javaDefUseColumns) continue;
    for (let i = current.childCount - 1; i >= 0; i--) {
      const child = current.child(i);
      if (child) { stack.push(child); parents.push(current); }
    }
  }
}

function extractUses(
  node: Node,
  startId: number,
  scopeStack: Map<string, number>[],
  isJavaScript: boolean
): { uses: DFGUse[]; nextId: number } {
  const uses: DFGUse[] = [];
  let id = startId;

  walkTreeForUses(node, (n, parent) => {
    // A `global.x` / `globalThis.x` read uses the property's own def (#1372).
    const globalProp = isJavaScript ? jsGlobalPropertyName(n) : null;
    if (globalProp !== null) {
      const reachingDef = findReachingDef(globalProp, scopeStack);
      if (reachingDef !== null) {
        uses.push({
          id: id++,
          variable: globalProp,
          line: n.startPosition.row + 1,
          ...jsColumn(n, isJavaScript),
          def_id: reachingDef,
        });
      }
      return;
    }
    if (n.type === 'identifier') {
      // Check if it's not a method name or type name
      if (parent) {
        // Skip if it's a method name (Java: method_invocation, JS: call_expression)
        if (parent.type === 'method_invocation') {
          const nameNode = parent.childForFieldName('name');
          if (nameNode === n) return;
        }
        if (isJavaScript && parent.type === 'call_expression') {
          const funcNode = parent.childForFieldName('function');
          if (funcNode === n) return;
        }
        // Skip if it's a property name in member expression (JS)
        if (isJavaScript && parent.type === 'member_expression') {
          const propNode = parent.childForFieldName('property');
          if (propNode === n) return;
        }
        // Skip if it's a type name
        if (parent.type === 'type_identifier' ||
            parent.type === 'class_declaration' ||
            parent.type === 'interface_declaration') {
          return;
        }
        // Skip if it's a field name in declaration. #1768: tree-sitter hands
        // out a new object per lookup, so JS/TS compares positions: the name
        // of `const q = 'x'` in a callback is not a read of an outer `q`.
        if (parent.type === 'variable_declarator') {
          const nameNode = parent.childForFieldName('name');
          if (nameNode === n || (isJavaScript && nameNode !== null && sameNode(nameNode, n))) return;
        }
        // Skip if it's a property name in object (JS)
        if (isJavaScript && parent.type === 'pair') {
          const keyNode = parent.childForFieldName('key');
          if (keyNode === n) return;
        }
        // Skip if it's a shorthand property in object (JS)
        if (isJavaScript && parent.type === 'shorthand_property_identifier_pattern') {
          return;
        }
        // Skip if it's a function/method name (JS)
        if (isJavaScript && (parent.type === 'function_declaration' || parent.type === 'method_definition')) {
          const nameNode = parent.childForFieldName('name');
          if (nameNode === n) return;
        }
        // Skip if it's a formal parameter name
        if (parent.type === 'formal_parameter' || parent.type === 'required_parameter' || parent.type === 'optional_parameter') {
          const nameNode = parent.childForFieldName('name') ?? parent.childForFieldName('pattern');
          if (nameNode === n) return;
        }
        if (parent.type === 'inferred_parameters') return;
      }

      const name = getNodeText(n);
      const reachingDef = findReachingDef(name, scopeStack);

      uses.push({
        id: id++,
        variable: name,
        line: n.startPosition.row + 1,
        ...jsColumn(n, isJavaScript),
        def_id: reachingDef,
      });
      // A def made inside a nested block may also reach this use (#596).
      for (const alt of findAlternateDefs(name, scopeStack)) {
        if (alt === reachingDef) continue;
        uses.push({ id: id++, variable: name, line: n.startPosition.row + 1, ...jsColumn(n, isJavaScript), def_id: alt });
      }
    }
  });

  return { uses, nextId: id };
}

/**
 * Extract parameter definitions.
 */
function extractParameterDefs(params: Node, startId: number): DFGDef[] {
  const defs: DFGDef[] = [];
  let id = startId;

  if (params.type === 'inferred_parameters') {
    for (let j = 0; j < params.childCount; j++) {
      const idNode = params.child(j);
      if (idNode?.type === 'identifier') {
        defs.push({
          id: id++,
          variable: getNodeText(idNode),
          line: idNode.startPosition.row + 1,
          ...jsColumn(idNode, false),
          kind: 'param',
        });
      }
    }
    return defs;
  }

  for (let i = 0; i < params.childCount; i++) {
    const param = params.child(i);
    if (!param) continue;

    // `formal_parameter`/`spread_parameter` = Java; `parameter` = C# (both
    // expose a `name` field). C#-only node name, so this is safe for Java/JS.
    if (param.type === 'formal_parameter' || param.type === 'spread_parameter' || param.type === 'parameter') {
      const nameNode = param.childForFieldName('name');
      if (nameNode) {
        defs.push({
          id: id++,
          variable: getNodeText(nameNode),
          line: param.startPosition.row + 1,
          ...jsColumn(nameNode, false),
          kind: 'param',
        });
      }
    }
  }

  return defs;
}

/**
 * Extract field definitions from a class body.
 */
function extractFieldDefs(body: Node, startId: number): DFGDef[] {
  const defs: DFGDef[] = [];
  let id = startId;

  for (let i = 0; i < body.childCount; i++) {
    const child = body.child(i);
    if (!child) continue;

    if (child.type === 'field_declaration') {
      const declarators = findNodes(child, 'variable_declarator');
      for (const decl of declarators) {
        const nameNode = decl.childForFieldName('name');
        if (nameNode) {
          defs.push({
            id: id++,
            variable: getNodeText(nameNode),
            line: decl.startPosition.row + 1,
            kind: 'field',
          });
        }
      }
    }
  }

  return defs;
}

/**
 * Extract JavaScript parameter definitions.
 * Handles: simple params, default params, rest params, destructuring patterns
 */
function extractJSParameterDefs(params: Node, startId: number): DFGDef[] {
  const defs: DFGDef[] = [];
  let id = startId;

  // A lone arrow parameter written without parentheses (`x => …`, the
  // arrow's `parameter` field) is the identifier itself, not a list: the
  // same param def as `(x) => …`.
  if (params.type === 'identifier') {
    defs.push({
      id: id++,
      variable: getNodeText(params),
      line: params.startPosition.row + 1,
      column: params.startPosition.column,
      kind: 'param',
    });
    return defs;
  }

  // TypeScript wraps every parameter in required_parameter / optional_parameter.
  // The pattern may be an identifier or a destructuring pattern (`{ id }`,
  // `{ a: { b } }`, `{ id } = default`). Bound names are param defs, matching
  // the JavaScript object_pattern / array_pattern branches. (cognium-dev#664)
  // `at` is the parameter node: every def it binds takes the parameter's position.
  const addPatternDefs = (patternNode: Node, at: Node): void => {
    if (patternNode.type === 'identifier' || patternNode.type === 'shorthand_property_identifier_pattern') {
      defs.push({
        id: id++,
        variable: getNodeText(patternNode),
        line: at.startPosition.row + 1,
        column: at.startPosition.column,
        kind: 'param',
      });
      return;
    }
    if (patternNode.type === 'rest_pattern' || patternNode.type === 'rest_element') {
      const nameNode = patternNode.namedChildCount > 0 ? patternNode.namedChild(0) : null;
      if (!nameNode) return;
      addPatternDefs(nameNode, at);
      return;
    }
    if (isDestructuringDefaultPattern(patternNode.type)) {
      const leftNode = patternNode.childForFieldName('left');
      if (leftNode) addPatternDefs(leftNode, at);
      return;
    }
    if (patternNode.type === 'object_pattern' || patternNode.type === 'array_pattern') {
      const destructDefs = extractDestructuringDefs(patternNode, id);
      for (const def of destructDefs) {
        def.kind = 'param';
        defs.push(def);
        id++;
      }
    }
  };

  for (let i = 0; i < params.childCount; i++) {
    const param = params.child(i);
    if (!param) continue;

    // Skip punctuation
    if (param.type === ',' || param.type === '(' || param.type === ')') continue;

    // Simple identifier parameter
    if (param.type === 'identifier') {
      defs.push({
        id: id++,
        variable: getNodeText(param),
        line: param.startPosition.row + 1,
        column: param.startPosition.column,
        kind: 'param',
      });
    }
    // Rest parameter (...args)
    else if (param.type === 'rest_pattern' || param.type === 'rest_element') {
      const nameNode = param.namedChildCount > 0 ? param.namedChild(0) : null;
      if (nameNode && nameNode.type === 'identifier') {
        defs.push({
          id: id++,
          variable: getNodeText(nameNode),
          line: param.startPosition.row + 1,
          column: param.startPosition.column,
          kind: 'param',
        });
      }
    }
    // Assignment pattern (default value): name = defaultValue
    else if (isDestructuringDefaultPattern(param.type)) {
      const leftNode = param.childForFieldName('left');
      if (leftNode && leftNode.type === 'identifier') {
        defs.push({
          id: id++,
          variable: getNodeText(leftNode),
          line: param.startPosition.row + 1,
          column: param.startPosition.column,
          kind: 'param',
        });
      } else if (leftNode) {
        // Could be destructuring with default
        const destructDefs = extractDestructuringDefs(leftNode, id);
        for (const def of destructDefs) {
          def.kind = 'param';
          defs.push(def);
          id++;
        }
      }
    }
    // Destructuring pattern
    else if (param.type === 'object_pattern' || param.type === 'array_pattern') {
      const destructDefs = extractDestructuringDefs(param, id);
      for (const def of destructDefs) {
        def.kind = 'param';
        defs.push(def);
        id++;
      }
    }
    // TypeScript formal parameters
    else if (param.type === 'required_parameter' || param.type === 'optional_parameter') {
      const patternNode = param.childForFieldName('pattern');
      if (patternNode) addPatternDefs(patternNode, param);
    }
  }

  return defs;
}

/**
 * Extract JavaScript field definitions from a class body.
 */
function extractJSFieldDefs(body: Node, startId: number): DFGDef[] {
  const defs: DFGDef[] = [];
  let id = startId;

  for (let i = 0; i < body.childCount; i++) {
    const child = body.child(i);
    if (!child) continue;

    // Class field definition (public_field_definition in tree-sitter-javascript)
    if (child.type === 'public_field_definition' || child.type === 'field_definition') {
      const nameNode = child.childForFieldName('name');
      if (nameNode && nameNode.type === 'property_identifier') {
        defs.push({
          id: id++,
          variable: getNodeText(nameNode),
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          kind: 'field',
        });
      }
    }
  }

  return defs;
}

/** Tree-sitter-javascript object destructuring default (`{ sort = "name" }`). */
function isDestructuringDefaultPattern(type: string): boolean {
  return type === 'assignment_pattern' || type === 'object_assignment_pattern';
}

/**
 * The definitions one element of a destructuring pattern makes: a name, a
 * name or nested pattern with a default (`b = ''`, `{ c } = {}`), or a nested
 * pattern (#1771).
 */
function patternElementDefs(node: Node, startId: number): DFGDef[] {
  if (node.type === 'identifier') {
    return [{
      id: startId,
      variable: getNodeText(node),
      line: node.startPosition.row + 1,
      column: node.startPosition.column,
      kind: 'local',
    }];
  }
  if (node.type === 'assignment_pattern') {
    const left = node.childForFieldName('left');
    return left ? patternElementDefs(left, startId) : [];
  }
  return extractDestructuringDefs(node, startId);
}

/**
 * Extract definitions from destructuring patterns.
 */
function extractDestructuringDefs(node: Node, startId: number): DFGDef[] {
  const defs: DFGDef[] = [];
  let id = startId;

  if (node.type === 'object_pattern') {
    for (let i = 0; i < node.namedChildCount; i++) {
      const child = node.namedChild(i);
      if (!child) continue;

      if (child.type === 'shorthand_property_identifier_pattern') {
        // { foo } shorthand
        defs.push({
          id: id++,
          variable: getNodeText(child),
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          kind: 'local',
        });
      } else if (child.type === 'pair_pattern') {
        // { key: value }
        // `{ key: b }`, `{ key: b = '' }`, `{ key: { c } = {} }` (#1771)
        const valueNode = child.childForFieldName('value');
        if (valueNode) {
          const elementDefs = patternElementDefs(valueNode, id);
          defs.push(...elementDefs);
          id += elementDefs.length;
        }
      } else if (child.type === 'rest_pattern') {
        // { ...rest }
        const nameNode = child.namedChildCount > 0 ? child.namedChild(0) : null;
        if (nameNode && nameNode.type === 'identifier') {
          defs.push({
            id: id++,
            variable: getNodeText(nameNode),
            line: child.startPosition.row + 1,
            column: child.startPosition.column,
            kind: 'local',
          });
        }
      } else if (isDestructuringDefaultPattern(child.type)) {
        // { foo = defaultValue }
        const leftNode = child.childForFieldName('left');
        if (leftNode && leftNode.type === 'shorthand_property_identifier_pattern') {
          defs.push({
            id: id++,
            variable: getNodeText(leftNode),
            line: leftNode.startPosition.row + 1,
            column: leftNode.startPosition.column,
            kind: 'local',
          });
        } else if (leftNode && leftNode.type === 'identifier') {
          defs.push({
            id: id++,
            variable: getNodeText(leftNode),
            line: leftNode.startPosition.row + 1,
            column: leftNode.startPosition.column,
            kind: 'local',
          });
        }
      }
    }
  } else if (node.type === 'array_pattern') {
    for (let i = 0; i < node.namedChildCount; i++) {
      const child = node.namedChild(i);
      if (!child) continue;

      if (child.type === 'identifier') {
        defs.push({
          id: id++,
          variable: getNodeText(child),
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          kind: 'local',
        });
      } else if (child.type === 'rest_pattern') {
        const nameNode = child.namedChildCount > 0 ? child.namedChild(0) : null;
        if (nameNode && nameNode.type === 'identifier') {
          defs.push({
            id: id++,
            variable: getNodeText(nameNode),
            line: child.startPosition.row + 1,
            column: child.startPosition.column,
            kind: 'local',
          });
        }
      } else if (isDestructuringDefaultPattern(child.type)) {
        // [x = defaultValue], [{ c } = {}] (#1771)
        const elementDefs = patternElementDefs(child, id);
        defs.push(...elementDefs);
        id += elementDefs.length;
      } else if (child.type === 'object_pattern' || child.type === 'array_pattern') {
        // Nested destructuring
        const nestedDefs = extractDestructuringDefs(child, id);
        defs.push(...nestedDefs);
        id += nestedDefs.length;
      }
    }
  }

  return defs;
}

/**
 * Get the current scope.
 */
function currentScope(scopeStack: Map<string, number>[]): Map<string, number> {
  return scopeStack[scopeStack.length - 1];
}

/**
 * Java: an assignment inside a braced block to a variable declared outside it
 * was bound in the block's own scope, so it was dropped when the block ended
 * and later uses saw only the outer def (cognium-dev#596 / #597:
 * `String t = ""; if (a) { if (b) t = tainted; } exec(c + t)` had no flow).
 * The block def may or may not run, so it is kept as an *alternate* reaching
 * def of the enclosing scope, next to the outer one, not in place of it.
 */
/** The scope the most recent `block` / `statement_block` case popped (read right after processing a block arm). */
let lastPoppedBlock: Map<string, number> | null = null;

/**
 * True when the `if` / loop that owns `arm` sits directly in a bare `{ … }` or
 * `synchronized` block. Only there is a braceless body given a scope of its own:
 * at method level a braceless `if (!ALLOWED.contains(c)) c = "name";` overwrites
 * the def on purpose (the allowlist idiom).
 */
function inAlwaysRunBlock(arm: Node): boolean {
  let n: Node | null = parentOf(arm);
  while (n && (n.type === 'if_statement' || n.type === 'for_statement' || n.type === 'enhanced_for_statement' ||
    n.type === 'while_statement' || n.type === 'do_statement')) n = parentOf(n);
  return !!n && n.type === 'block' && !!n.parent &&
    (n.parent.type === 'block' || n.parent.type === 'synchronized_statement');
}

/**
 * True when the `if` / loop that owns the braceless `arm` sits in a braced
 * block that is not a method body (a braced `if` / `else` / loop / `try` arm, or
 * a bare / `synchronized` block). That block shares one scope slot per name, so
 * a braceless body there must not assign into it: the write may not run, and it
 * would hide an earlier write in the same block.
 */
/** Braceless `if` / `else` arm at statement level (parent has an alternative). */
function isBracelessIfElseArm(arm: Node): boolean {
  const parent = parentOf(arm);
  if (!parent || parent.type !== 'if_statement') return false;
  return parent.childForFieldName('alternative') != null;
}

function inNestedBlock(arm: Node): boolean {
  let n: Node | null = parentOf(arm);
  while (n && (n.type === 'if_statement' || n.type === 'for_statement' || n.type === 'enhanced_for_statement' ||
    n.type === 'while_statement' || n.type === 'do_statement')) n = parentOf(n);
  if (!n || n.type !== 'block' || !n.parent) return false;
  switch (n.parent.type) {
    case 'block':
    case 'synchronized_statement':
    case 'if_statement':
    case 'for_statement':
    case 'enhanced_for_statement':
    case 'while_statement':
    case 'do_statement':
    case 'try_statement':
    case 'try_with_resources_statement':
    case 'catch_clause':
    case 'finally_clause':
    case 'labeled_statement':
      return true;
    default:
      return false;
  }
}

/**
 * Process the body of an `if` / `else` / loop. A braced body is a `block` and
 * pops its own scope. A braceless body (`if (c) t = x;`) is a single statement
 * that would otherwise assign in the enclosing scope as if it always ran, so in
 * JS/TS (cognium-dev#1840), and for Java inside an always-run block, it gets a
 * scope of its own and its defs are carried out as alternates. Returns the scope
 * the body assigned in (null elsewhere), for `if` / `else` merging.
 */
function processArm(
  node: Node,
  owner: Node,
  defId: number,
  useId: number,
  scopeStack: Map<string, number>[],
  isJavaScript: boolean,
  out?: BlockOut,
): BlockResult & { popped: Map<string, number> | null } {
  const arm = isJavaScript ? jsArmStatement(node) : node;
  const isBlock = arm.type === 'block' || arm.type === 'statement_block';
  const inEnclosingScope = isJavaScript
    // The body of `do … while` always runs.
    ? !isBlock && owner.type === 'do_statement'
    : isBlock ? !inAlwaysRunBlock(arm) : !inNestedBlock(arm) && !isBracelessIfElseArm(arm);
  if (inEnclosingScope) {
    lastPoppedBlock = null;
    const result = processStatement(arm, defId, useId, scopeStack, isJavaScript, out, arm === node ? owner.type : node.type);
    return { ...result, popped: null };
  }
  if (isBlock) {
    lastPoppedBlock = null;
    const result = processStatement(arm, defId, useId, scopeStack, isJavaScript, out, arm === node ? owner.type : node.type);
    return { ...result, popped: lastPoppedBlock };
  }
  scopeStack.push(new Map());
  const result = processStatement(arm, defId, useId, scopeStack, isJavaScript, out, arm === node ? owner.type : node.type);
  const popped = scopeStack.pop()!;
  // `if (c) var w = x;`: a `var` belongs to the function, not to the arm.
  const own = isJavaScript ? declaredNames.get(popped) : undefined;
  if (own) declaredNames.delete(popped);
  carryBranchDefsOut(popped, scopeStack, false);
  for (const name of own ?? []) {
    const id = popped.get(name);
    if (id !== undefined && !scopeStack.some((scope) => scope.has(name))) currentScope(scopeStack).set(name, id);
  }
  return { ...result, popped };
}

/** The statement an `else` holds, or the arm itself. */
function jsArmStatement(arm: Node): Node {
  if (arm.type !== 'else_clause') return arm;
  return arm.namedChildren.find((c) => c !== null && c.type !== 'comment') ?? arm;
}

/**
 * JS/TS: after an `if` or a loop, drops the earlier value of a name that one
 * arm assigns where it cannot arrive here: the other arm never gets here,
 * or the condition that skips a braceless arm vouches for the value
 * (`if (!ALLOWED.includes(v)) v = 'id';`). In a braceless `if` / `else`,
 * `if (ALLOWED.includes(q)) v = q; else v = 'id';` assigns no raw value either.
 */
function settleJsArms(
  yes: JsArm,
  no: JsArm | null,
  condition: Node | null,
  before: ReadonlyMap<string, number[]>,
  scopeStack: Map<string, number>[],
): void {
  const top = currentScope(scopeStack);
  const arms: [JsArm, JsArm | null, boolean][] = no ? [[yes, no, true], [no, yes, false]] : [[yes, null, true]];
  for (const [arm, other, holds] of arms) {
    if (!arm.defs?.size || alwaysLeaves(arm.node)) continue;
    const braceless = jsArmStatement(arm.node).type !== 'statement_block';
    const otherLeaves = other !== null && alwaysLeaves(other.node);
    const declared = declaredNames.get(arm.defs);
    for (const [name, id] of arm.defs) {
      if (declared?.has(name) || !scopeStack.some((scope) => scope.has(name))) continue;
      const alts = alternateDefs.get(top);
      const otherId = other?.defs?.get(name);
      if (otherId !== undefined && !otherLeaves) {
        if (braceless && condition && assignsVouchedValue(jsArmStatement(arm.node), condition, holds)) {
          // Both arms assign it, this one a value that was checked.
          if (top.get(name) === id) top.set(name, otherId);
          alts?.set(name, (alts.get(name) ?? []).filter((alt) => alt !== id && alt !== otherId));
        }
        continue;
      }
      if (!otherLeaves && !(braceless && condition && conditionVouchesFor(condition, name, !holds))) continue;
      const prior = new Set(before.get(name) ?? []);
      top.set(name, id);
      alts?.set(name, (alts.get(name) ?? []).filter((alt) => alt !== id && alt !== otherId && !prior.has(alt)));
    }
  }
}

/** One arm: its node, and the names assigned directly in it. */
interface JsArm { node: Node; defs: Map<string, number> | null }

/**
 * After an `if` / `else` whose two arms both assign `name` directly, every path
 * writes it: the arm defs replace the reaching def (and the alternates that
 * existed before the `if`) instead of sitting beside them.
 */
function mergeIfElseDefs(
  armA: Map<string, number>,
  armB: Map<string, number>,
  before: Map<string, number[]>,
  scopeStack: Map<string, number>[],
): void {
  const top = scopeStack[scopeStack.length - 1];
  if (!top) return;
  const alts = alternateDefs.get(top);
  for (const [name, idA] of armA) {
    const idB = armB.get(name);
    if (idB === undefined) continue;
    if (declaredNames.get(armA)?.has(name) || declaredNames.get(armB)?.has(name)) continue;
    if (!scopeStack.some((scope) => scope.has(name))) continue;
    const prior = new Set(before.get(name) ?? []);
    const arms = (alts?.get(name) ?? []).filter((id) => !prior.has(id) && id !== idB);
    if (!arms.includes(idA)) arms.push(idA);
    top.set(name, idB);
    let map = alts;
    if (!map) { map = new Map(); alternateDefs.set(top, map); }
    map.set(name, arms);
  }
}

const declaredNames = new WeakMap<Map<string, number>, Set<string>>();
const alternateDefs = new WeakMap<Map<string, number>, Map<string, number[]>>();

function markDeclared(scope: Map<string, number>, name: string): void {
  let set = declaredNames.get(scope);
  if (!set) { set = new Set(); declaredNames.set(scope, set); }
  set.add(name);
  alternateDefs.get(scope)?.delete(name);
}

function carryBranchDefsOut(
  popped: Map<string, number>,
  scopeStack: Map<string, number>[],
  alwaysRuns = false,
  altsOnly = false,
): void {
  const declared = declaredNames.get(popped);
  const poppedAlts = alternateDefs.get(popped);
  const top = scopeStack[scopeStack.length - 1];
  if (!top) return;
  if (alwaysRuns) {
    // Straight-line block: its defs run whenever it does, so they are as if
    // made directly in the enclosing scope. They become that scope's reaching
    // def and drop the alternates for the name; defs the block itself held as
    // alternates stay alternates. (A def under a braceless `if` / loop body
    // never lands in `popped`: that body has its own scope, see `processArm`.)
    for (const [name, id] of popped) {
      if (declared?.has(name)) continue;
      if (!scopeStack.some((scope) => scope.has(name))) continue;
      top.set(name, id);
      let alts = alternateDefs.get(top);
      if (!alts) { alts = new Map(); alternateDefs.set(top, alts); }
      alts.delete(name);
      const kept = poppedAlts?.get(name);
      if (kept && kept.length > 0) alts.set(name, [...kept]);
    }
    // Alternates for a name the block did not assign itself stay alternates.
    if (poppedAlts) for (const [name, ids] of poppedAlts) if (!popped.has(name)) carry(name, ids);
    return;
  }
  // The alternate is parked on the immediate parent whenever some outer scope
  // declares the name, so a later assignment in that parent (or an enclosing
  // straight-line block) can still kill it; the parent hands it on when it ends.
  function carry(name: string, ids: number[]): void {
    if (declared?.has(name)) return;
    if (!scopeStack.some((scope) => scope.has(name))) return;
    let alts = alternateDefs.get(top);
    if (!alts) { alts = new Map(); alternateDefs.set(top, alts); }
    const list = alts.get(name) ?? [];
    for (const id of ids) if (!list.includes(id)) list.push(id);
    alts.set(name, list);
  }
  if (!altsOnly) for (const [name, id] of popped) carry(name, [id]);
  if (poppedAlts) for (const [name, ids] of poppedAlts) carry(name, ids);
}

/** Alternate reaching defs of `name`: those parked on every scope down to the one that binds it. */
function findAlternateDefs(name: string, scopeStack: Map<string, number>[]): number[] {
  const out: number[] = [];
  for (let i = scopeStack.length - 1; i >= 0; i--) {
    const alts = alternateDefs.get(scopeStack[i])?.get(name);
    if (alts) for (const id of alts) if (!out.includes(id)) out.push(id);
    if (scopeStack[i].has(name)) break;
  }
  return out;
}

/**
 * Find the reaching definition for a variable.
 */
function findReachingDef(name: string, scopeStack: Map<string, number>[]): number | null {
  // Search from innermost scope to outermost
  for (let i = scopeStack.length - 1; i >= 0; i--) {
    const defId = scopeStack[i].get(name);
    if (defId !== undefined) {
      return defId;
    }
  }
  return null;
}

/**
 * Point uses of a *reassigned* variable at the nearest preceding definition.
 *
 * `DFGUse.def_id` is specified as the reaching definition, but the C# builder
 * collects every def in a method body before it resolves any use, so the scope
 * map holds only the LAST def of each variable by the time uses are resolved.
 * With one def per variable last == reaching and nothing is wrong; a reassigned
 * variable binds every use to its final def, which breaks taint two ways
 * (cognium-dev#287):
 *
 *   var v = input;   // def A
 *   v = v + "";      // def B — the right-hand `v` resolved to B, i.e. itself
 *   sink(v);         // resolved to B
 *
 * `computeChains` skips a use whose def_id is the def it is building, so the
 * self-reference produced no A -> B chain and taint stopped at A, while the
 * sink read B. It also emitted a *backwards* B -> A chain, because the use of
 * `v` on def A's own line resolved to B. Net effect: `v = v.Trim()`,
 * `v = v.Replace(...)`, `v = v + x` silently cleared taint — a false negative,
 * which leaves no trace to notice.
 *
 * Deliberately narrow. A use is repointed only when its variable has more than
 * one definition AND a strictly-preceding one exists, so single-def variables
 * and one-line `var sb = new StringBuilder(); sb.Append(x)` shapes keep exactly
 * the binding they have today. Same-line ties resolve to the earlier def
 * because in `v = f(v)` the right-hand side is evaluated before the assignment.
 *
 * Scoped to `local` and `param` defs. Fields are excluded on purpose: they are
 * registered after the method loop and resolving them here would newly enable
 * cross-method field-carried taint, which is a separate feature (the
 * `San08FieldStore` half of #287), not this correction.
 *
 * Call this per method, with only that method's defs, or a local in one method
 * will bind to a same-named local in another.
 */
function resolveReassignedUses(methodDefs: DFGDef[], methodUses: DFGUse[]): void {
  const defsByVar = new Map<string, DFGDef[]>();
  for (const def of methodDefs) {
    if (def.kind !== 'local' && def.kind !== 'param') continue;
    const existing = defsByVar.get(def.variable);
    if (existing) existing.push(def);
    else defsByVar.set(def.variable, [def]);
  }

  for (const list of defsByVar.values()) {
    if (list.length > 1) list.sort((a, b) => a.line - b.line || a.id - b.id);
  }

  for (const use of methodUses) {
    const list = defsByVar.get(use.variable);
    if (!list || list.length < 2) continue;  // not reassigned — leave untouched

    // Prefer the last def strictly before this use: in `v = f(v)` the
    // right-hand side is evaluated before the assignment, so the read sees the
    // previous value. Falling back to a def on the use's own line keeps the
    // declaration site (`var v = input`) bound to itself instead of to a later
    // reassignment — that mis-binding is what emitted a *backwards* chain from
    // the second def to the first.
    let strictlyBefore: DFGDef | undefined;
    let sameLine: DFGDef | undefined;
    for (const def of list) {
      if (def.line < use.line) strictlyBefore = def;
      else if (def.line === use.line) sameLine = def;
    }
    const reaching = strictlyBefore ?? sameLine;
    if (reaching) use.def_id = reaching.id;
  }
}

/**
 * Compute def-use chains.
 *
 * A chain connects a definition to another definition when the first
 * definition's value flows to create the second definition.
 *
 * Example:
 *   int x = getInput();  // def1: x
 *   int y = x + 1;       // use1: x (def_id=1), def2: y
 *
 * Chain: { from_def: 1, to_def: 2, via: "x" }
 */
function computeChains(defs: DFGDef[], uses: DFGUse[]): DFGChain[] {
  const chains: DFGChain[] = [];

  // Create a map of def_id -> def for quick lookup
  const defById = new Map<number, DFGDef>();
  for (const def of defs) {
    defById.set(def.id, def);
  }

  // Group uses by line to find uses in definitions
  const usesByLine = new Map<number, DFGUse[]>();
  for (const use of uses) {
    const existing = usesByLine.get(use.line) ?? [];
    existing.push(use);
    usesByLine.set(use.line, existing);
  }

  // For each definition, find uses on the same line that might be in its initializer
  // This is a heuristic - more precise would require tracking def-use relationships in AST
  // Dedup via a Set keyed on (from_def, to_def, via) — an `Array.some` scan per
  // insertion was O(chains²) on large files (cognium-ai#305).
  const seenChains = new Set<string>();
  for (const def of defs) {
    if (def.kind === 'local') {
      const usesOnLine = usesByLine.get(def.line) ?? [];

      const own = restrictedOwnUses(def.id, usesOnLine, defById);
      for (const use of usesOnLine) {
        if (own && !own.has(use.id)) continue;
        // If this use has a reaching def, create a chain
        if (use.def_id !== null && use.def_id !== def.id) {
          const key = `${use.def_id}\0${def.id}\0${use.variable}`;
          if (!seenChains.has(key)) {
            seenChains.add(key);
            chains.push({
              from_def: use.def_id,
              to_def: def.id,
              via: use.variable,
            });
          }
        }
      }
    }
  }

  // Sort chains for consistent output
  chains.sort((a, b) => a.from_def - b.from_def || a.to_def - b.to_def);

  return chains;
}

/**
 * Build DFG for Bash/Shell code.
 *
 * Bash has dynamic scoping — all variables are global unless declared with
 * `local`.  We track:
 *   - DFGDef from `variable_assignment` (VAR=value)
 *   - DFGDef from `read` commands (read VAR)
 *   - DFGDef from `for_statement` loop variable
 *   - DFGUse from `simple_expansion` ($VAR) and `expansion` (${VAR})
 */
function buildBashDFG(tree: Tree): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defIdCounter = 1;
  let useIdCounter = 1;

  // Single global scope (Bash dynamic scoping)
  const scopeStack: Map<string, number>[] = [new Map()];

  // Positional parameters ($1–$9, $@, $*) are always external input.
  // Create synthetic defs at line 0 so they get reaching-def chains.
  const positionalParams = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '@', '*'];
  for (const p of positionalParams) {
    const def: DFGDef = {
      id: defIdCounter++,
      variable: p,
      line: 0,
      kind: 'param',
    };
    defs.push(def);
    currentScope(scopeStack).set(p, def.id);
  }

  // Positional parameters inside a function body are that function's own
  // arguments, not the script's (cognium-dev dogfood: a script-level `$2`
  // source reached every `"$2"` inside every helper function). Each
  // function gets its own synthetic positional defs at its header line;
  // a call `fname a b` chains the caller's defs used in argument k into the
  // function's def for `$k` (`"$@"` / `"$*"` into all of them).
  const bashFnDefs = new Map<string, Map<string, number>>();
  const bashFnByNodeId = new Map<number, string>();
  for (const fn of findNodes(tree.rootNode, 'function_definition')) {
    const nameNode = fn.childForFieldName('name');
    if (!nameNode) continue;
    const fnName = getNodeText(nameNode);
    if (!fnName || bashFnDefs.has(fnName)) continue;
    const m = new Map<string, number>();
    for (const p of positionalParams) {
      const def: DFGDef = {
        id: defIdCounter++,
        variable: p,
        line: fn.startPosition.row + 1,
        kind: 'param',
        expression: `bash-fn:${fnName}`,
      };
      defs.push(def);
      m.set(p, def.id);
    }
    bashFnDefs.set(fnName, m);
    bashFnByNodeId.set(fn.id, fnName);
  }
  const enclosingBashFn = (node: Node): string | null => {
    let cur: Node | null = parentOf(node);
    while (cur) {
      if (cur.type === 'function_definition') return bashFnByNodeId.get(cur.id) ?? null;
      cur = parentOf(cur);
    }
    return null;
  };
  const positionalDef = (varName: string, node: Node, fallback: number | null): number | null => {
    if (!positionalParams.includes(varName)) return fallback;
    const fnName = enclosingBashFn(node);
    if (!fnName) return fallback;
    return bashFnDefs.get(fnName)?.get(varName) ?? fallback;
  };

  walkTree(tree.rootNode, (node) => {
    if (node.type === 'variable_assignment') {
      // VAR=value  — Tree-sitter Bash: variable_assignment has `name` and `value` fields
      const nameNode = node.childForFieldName('name');
      if (nameNode) {
        const varName = getNodeText(nameNode);
        const def: DFGDef = {
          id: defIdCounter++,
          variable: varName,
          line: node.startPosition.row + 1,
          kind: 'local',
        };
        defs.push(def);
        currentScope(scopeStack).set(varName, def.id);
        // Value-side uses ($VAR, ${VAR}) are picked up by the main walkTree
        // descending into children — no need for a separate extraction pass.
      }
    } else if (node.type === 'command') {
      // Check for `read` builtin: read VAR1 VAR2 ...
      const nameNode = node.childForFieldName('name');
      if (nameNode && getNodeText(nameNode) === 'read') {
        // Arguments after `read` are variable names being defined
        for (let i = 0; i < node.namedChildCount; i++) {
          const arg = node.namedChild(i);
          if (!arg || arg === nameNode) continue;
          // Skip flags like -r, -p, etc.
          if (arg.type === 'word') {
            const text = getNodeText(arg);
            if (text.startsWith('-')) continue;
            const def: DFGDef = {
              id: defIdCounter++,
              variable: text,
              line: node.startPosition.row + 1,
              kind: 'local',
            };
            defs.push(def);
            currentScope(scopeStack).set(text, def.id);
          }
        }
      }
    } else if (node.type === 'for_statement') {
      // for VAR in ...; do ...; done
      const varNode = node.childForFieldName('variable');
      if (varNode) {
        const varName = getNodeText(varNode);
        const def: DFGDef = {
          id: defIdCounter++,
          variable: varName,
          line: node.startPosition.row + 1,
          kind: 'local',
        };
        defs.push(def);
        currentScope(scopeStack).set(varName, def.id);
      }
    } else if (node.type === 'simple_expansion') {
      // $VAR — child is a `variable_name` node
      const varNameNode = node.namedChildCount > 0 ? node.namedChild(0) : null;
      if (varNameNode) {
        const varName = getNodeText(varNameNode);
        if (varName && !varName.startsWith('?') && !varName.startsWith('#')) {
          let reachingDef = positionalDef(varName, node, findReachingDef(varName, scopeStack));
          // If the variable has no reaching def (i.e. it's an env var or an
          // unbound identifier), synthesize a `param`-kind def at line 0 so that
          // env-sourced taint can be seeded and propagated through the DFG.
          // Skip single-character special parameters (already created above).
          if (reachingDef === null && !positionalParams.includes(varName)) {
            const def: DFGDef = {
              id: defIdCounter++,
              variable: varName,
              line: 0,
              kind: 'param',
            };
            defs.push(def);
            scopeStack[0].set(varName, def.id);
            reachingDef = def.id;
          }
          uses.push({
            id: useIdCounter++,
            variable: varName,
            line: node.startPosition.row + 1,
            def_id: reachingDef,
          });
        }
      }
    } else if (node.type === 'expansion') {
      // ${VAR}, ${VAR:-default}, etc. — first named child is usually `variable_name`
      // or the operator expression
      const varNameNode = node.namedChildCount > 0 ? node.namedChild(0) : null;
      if (varNameNode && varNameNode.type === 'variable_name') {
        const varName = getNodeText(varNameNode);
        let reachingDef = positionalDef(varName, node, findReachingDef(varName, scopeStack));
        if (reachingDef === null && !positionalParams.includes(varName)) {
          const def: DFGDef = {
            id: defIdCounter++,
            variable: varName,
            line: 0,
            kind: 'param',
          };
          defs.push(def);
          scopeStack[0].set(varName, def.id);
          reachingDef = def.id;
        }
        uses.push({
          id: useIdCounter++,
          variable: varName,
          line: node.startPosition.row + 1,
          def_id: reachingDef,
        });
      }
    }
  });

  const chains = computeChains(defs, uses);
  chains.push(...bashCallArgChains(tree, bashFnDefs, uses, positionalParams));
  return { defs, uses, chains };
}

/**
 * Bash: chain the caller's defs used in each argument of a call to a function
 * defined in the same file into that function's positional defs. A body that
 * uses `shift` or `set --` renumbers its parameters, so there every argument
 * reaches every positional def of the function.
 */
function bashCallArgChains(
  tree: Tree,
  bashFnDefs: Map<string, Map<string, number>>,
  uses: DFGUse[],
  positionalParams: string[],
): DFGChain[] {
  const chains: DFGChain[] = [];
  if (bashFnDefs.size === 0) return chains;
  const renumbers = new Set<string>();
  for (const fn of findNodes(tree.rootNode, 'function_definition')) {
    const nameNode = fn.childForFieldName('name');
    if (!nameNode) continue;
    if (/\bshift\b|\bset\s+--/.test(getNodeText(fn))) renumbers.add(getNodeText(nameNode));
  }
  const usesByLine = new Map<number, DFGUse[]>();
  for (const u of uses) {
    const l = usesByLine.get(u.line) ?? [];
    l.push(u);
    usesByLine.set(u.line, l);
  }
  for (const cmd of findNodes(tree.rootNode, 'command')) {
    const nameNode = cmd.childForFieldName('name');
    if (!nameNode) continue;
    const fnDefs = bashFnDefs.get(getNodeText(nameNode));
    if (!fnDefs) continue;
    const fnName = getNodeText(nameNode);
    let position = 0;
    for (let i = 0; i < cmd.childCount; i++) {
      const arg = cmd.child(i);
      if (!arg || arg.id === nameNode.id) continue;
      if (arg.type.includes('redirect') || arg.type === 'heredoc_body' || arg.type === 'file_descriptor') continue;
      const text = getNodeText(arg);
      if (!text.trim()) continue;
      position++;
      const names = new Set<string>();
      const re = /\$\{?([A-Za-z_][A-Za-z0-9_]*|[0-9@*])/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) names.add(m[1]);
      if (names.size === 0) continue;
      const spreads = /\$\{?[@*]/.test(text);
      const targets = spreads || renumbers.has(fnName)
        ? positionalParams.map(p => fnDefs.get(p)).filter((d): d is number => d !== undefined)
        : [fnDefs.get(String(position))].filter((d): d is number => d !== undefined);
      const lineUses = usesByLine.get(arg.startPosition.row + 1) ?? [];
      for (const name of names) {
        for (const u of lineUses) {
          if (u.variable !== name || u.def_id === null) continue;
          for (const t of targets) chains.push({ from_def: u.def_id, to_def: t, via: name });
        }
      }
    }
  }
  return chains;
}

/**
 * Build DFG for Rust code.
 */
function buildRustDFG(tree: Tree, cache?: NodeCache): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  let defIdCounter = 1;
  const useIdCounter = 1;

  // Track definitions by variable name and scope for reaching definitions
  const scopeStack: Map<string, number>[] = [new Map()];

  // Find all function bodies
  const functions = findNodes(tree.rootNode, 'function_item');

  for (const func of functions) {
    // Start new scope for function
    scopeStack.push(new Map());

    // Extract parameters as definitions
    const params = func.childForFieldName('parameters');
    if (params) {
      for (let i = 0; i < params.childCount; i++) {
        const param = params.child(i);
        if (param?.type === 'parameter') {
          const patternNode = param.childForFieldName('pattern');
          if (patternNode) {
            const varName = getNodeText(patternNode);
            const def: DFGDef = {
              id: defIdCounter++,
              variable: varName,
              kind: 'param',
              line: param.startPosition.row + 1,
              column: param.startPosition.column,
              expression: getNodeText(param),
            };
            defs.push(def);
            currentScope(scopeStack).set(varName, def.id);
          }
        }
      }
    }

    // Process function body
    const body = func.childForFieldName('body');
    if (body) {
      processRustBlock(body, defs, uses, defIdCounter, useIdCounter, scopeStack);
    }

    // Pop function scope
    scopeStack.pop();
  }

  // Build chains from defs and uses
  const chains = computeChains(defs, uses);

  return { defs, uses, chains };
}

/**
 * Process a Rust block and extract definitions and uses.
 */
function processRustBlock(
  node: Node,
  defs: DFGDef[],
  uses: DFGUse[],
  defIdCounter: number,
  useIdCounter: number,
  scopeStack: Map<string, number>[]
): { defId: number; useId: number } {
  walkTree(node, (child) => {
    if (child.type === 'let_declaration') {
      // Extract variable definition from let binding
      const patternNode = child.childForFieldName('pattern');
      const valueNode = child.childForFieldName('value');

      if (patternNode) {
        const varName = getNodeText(patternNode);
        const def: DFGDef = {
          id: defIdCounter++,
          variable: varName,
          kind: 'local',
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          expression: valueNode ? getNodeText(valueNode) : undefined,
        };
        defs.push(def);
        currentScope(scopeStack).set(varName, def.id);
      }

      // Extract uses from the value expression
      if (valueNode) {
        extractRustUses(valueNode, uses, useIdCounter, scopeStack);
      }
    } else if (child.type === 'assignment_expression') {
      // Handle reassignment
      const leftNode = child.childForFieldName('left');
      const rightNode = child.childForFieldName('right');

      if (leftNode && leftNode.type === 'identifier') {
        const varName = getNodeText(leftNode);
        const def: DFGDef = {
          id: defIdCounter++,
          variable: varName,
          kind: 'local',
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          expression: rightNode ? getNodeText(rightNode) : undefined,
        };
        defs.push(def);
        currentScope(scopeStack).set(varName, def.id);
      }

      // Extract uses from right side
      if (rightNode) {
        extractRustUses(rightNode, uses, useIdCounter, scopeStack);
      }
    } else if (child.type === 'call_expression') {
      // Extract uses from call arguments
      const argsNode = child.childForFieldName('arguments');
      if (argsNode) {
        extractRustUses(argsNode, uses, useIdCounter, scopeStack);
      }
    }
  });

  return { defId: defIdCounter, useId: useIdCounter };
}

/**
 * Extract variable uses from a Rust expression.
 */
function extractRustUses(
  node: Node,
  uses: DFGUse[],
  useIdCounter: number,
  scopeStack: Map<string, number>[]
): number {
  walkTree(node, (child) => {
    if (child.type === 'identifier') {
      const varName = getNodeText(child);
      // Skip keywords and type names (simple heuristic: starts with uppercase = type)
      if (varName.length > 0 && !isRustKeyword(varName) && varName[0] === varName[0].toLowerCase()) {
        const defId = findReachingDef(varName, scopeStack);
        uses.push({
          id: useIdCounter++,
          variable: varName,
          line: child.startPosition.row + 1,
          column: child.startPosition.column,
          def_id: defId,
        });
      }
    }
  });
  return useIdCounter;
}

/**
 * Check if a name is a Rust keyword.
 */
function isRustKeyword(name: string): boolean {
  const keywords = new Set([
    'as', 'break', 'const', 'continue', 'crate', 'else', 'enum', 'extern',
    'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop', 'match', 'mod',
    'move', 'mut', 'pub', 'ref', 'return', 'self', 'Self', 'static', 'struct',
    'super', 'trait', 'true', 'type', 'unsafe', 'use', 'where', 'while',
    'async', 'await', 'dyn', 'abstract', 'become', 'box', 'do', 'final',
    'macro', 'override', 'priv', 'typeof', 'unsized', 'virtual', 'yield',
  ]);
  return keywords.has(name);
}

// =============================================================================
// Go DFG Builder
// =============================================================================

const GO_KEYWORDS = new Set([
  'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else',
  'fallthrough', 'for', 'func', 'go', 'goto', 'if', 'import', 'interface',
  'map', 'package', 'range', 'return', 'select', 'struct', 'switch', 'type',
  'var', 'true', 'false', 'nil', 'iota', 'append', 'cap', 'close', 'complex',
  'copy', 'delete', 'imag', 'len', 'make', 'new', 'panic', 'print', 'println',
  'real', 'recover', 'string', 'int', 'int8', 'int16', 'int32', 'int64',
  'uint', 'uint8', 'uint16', 'uint32', 'uint64', 'float32', 'float64',
  'complex64', 'complex128', 'byte', 'rune', 'bool', 'error', 'any',
]);

/**
 * Build DFG for Go code.
 *
 * Go has block scoping with := introducing new variables. Track:
 *   - DFGDef from function/method parameters
 *   - DFGDef from short_var_declaration (:=)
 *   - DFGDef from var_declaration
 *   - DFGDef from assignment_statement (=) — reassignment
 *   - DFGDef from range_clause loop variables
 *   - DFGUse from identifier references in expressions
 */
function buildGoDFG(tree: Tree): DFG {
  const defs: DFGDef[] = [];
  const uses: DFGUse[] = [];
  // Explicit chains for multi-line composite-literal assignments (#267) —
  // `computeChains` only links same-line use→def, so a struct/slice literal
  // that spans lines (`req := T{ … tainted … }`) would not propagate taint
  // from the tainted field to the assigned var.
  const extraChains: DFGChain[] = [];
  let defIdCounter = 1;
  let useIdCounter = 1;

  const scopeStack: Map<string, number>[] = [new Map()];

  // Process each function/method declaration
  const functions = [
    ...findNodes(tree.rootNode, 'function_declaration'),
    ...findNodes(tree.rootNode, 'method_declaration'),
  ];

  for (const func of functions) {
    scopeStack.push(new Map());

    // Extract parameters
    const params = func.childForFieldName('parameters');
    if (params) {
      extractGoParamDefs(params, defs, defIdCounter, scopeStack);
      defIdCounter = defs.length + 1;
    }

    // For method declarations, extract receiver as a def
    const receiver = func.childForFieldName('receiver');
    if (receiver) {
      extractGoParamDefs(receiver, defs, defIdCounter, scopeStack);
      defIdCounter = defs.length + 1;
    }

    // Process function body
    const body = func.childForFieldName('body');
    if (body) {
      processGoBlock(body, defs, uses, scopeStack, { defId: defIdCounter, useId: useIdCounter }, extraChains);
      defIdCounter = defs.length + 1;
      useIdCounter = uses.length + 1;
    }

    scopeStack.pop();
  }

  // Also process top-level var declarations (package-level)
  for (let i = 0; i < tree.rootNode.childCount; i++) {
    const child = tree.rootNode.child(i);
    if (!child) continue;
    if (child.type === 'var_declaration') {
      processGoVarDecl(child, defs, scopeStack, { defId: defIdCounter });
      defIdCounter = defs.length + 1;
    }
  }

  // Merge same-line chains with the explicit multi-line composite-literal
  // chains (cognium-dev #267), deduplicating on (from_def, to_def, via).
  const chains = computeChains(defs, uses);
  const seen = new Set(chains.map(c => `${c.from_def}|${c.to_def}|${c.via}`));
  for (const ch of extraChains) {
    const key = `${ch.from_def}|${ch.to_def}|${ch.via}`;
    if (!seen.has(key)) { seen.add(key); chains.push(ch); }
  }
  chains.sort((a, b) => a.from_def - b.from_def || a.to_def - b.to_def);
  return { defs, uses, chains };
}

/**
 * Extract parameter definitions from a Go parameter_list.
 */
function extractGoParamDefs(
  params: Node,
  defs: DFGDef[],
  _startId: number,
  scopeStack: Map<string, number>[]
): void {
  for (let i = 0; i < params.childCount; i++) {
    const param = params.child(i);
    if (!param || param.type !== 'parameter_declaration') continue;

    // parameter_declaration can have multiple names: (a, b int)
    const typeNode = param.childForFieldName('type');
    for (let j = 0; j < param.childCount; j++) {
      const nameNode = param.child(j);
      if (!nameNode || nameNode.type !== 'identifier') continue;
      if (nameNode === typeNode) continue;

      const varName = getNodeText(nameNode);
      if (varName === '_') continue;

      const def: DFGDef = {
        id: defs.length + 1,
        variable: varName,
        kind: 'param',
        line: param.startPosition.row + 1,
      };
      defs.push(def);
      currentScope(scopeStack).set(varName, def.id);
    }
  }
}

/**
 * Process a Go block (function body, if body, etc.) for definitions and uses.
 */
function processGoBlock(
  node: Node,
  defs: DFGDef[],
  uses: DFGUse[],
  scopeStack: Map<string, number>[],
  counters: { defId: number; useId: number },
  extraChains: DFGChain[] = []
): void {
  // cognium-dev #267 — link resolved RHS uses to LHS local defs when the
  // RHS spans multiple lines (a struct/slice composite literal in gofmt
  // style). `computeChains` only links same-line use→def, so without this a
  // tainted value used deep inside a multi-line literal never reaches the
  // assigned variable. Single-line RHS is already covered by computeChains.
  const linkMultiLineRhs = (
    right: Node,
    useStart: number,
    useEnd: number,
    defStart: number,
    defEnd: number,
  ): void => {
    if (right.endPosition.row <= right.startPosition.row) return; // single line
    for (let ui = useStart; ui < useEnd; ui++) {
      const u = uses[ui];
      if (!u || u.def_id === null) continue;
      for (let di = defStart; di < defEnd; di++) {
        const d = defs[di];
        if (d && d.kind === 'local' && d.id !== u.def_id) {
          extraChains.push({ from_def: u.def_id, to_def: d.id, via: u.variable });
        }
      }
    }
  };

  walkGoJoiningIfArms(node, scopeStack, (child) => {
    if (child.type === 'short_var_declaration') {
      // x, y := expr
      const left = child.childForFieldName('left');
      const right = child.childForFieldName('right');

      // Extract uses from right side first
      const usesBefore = uses.length;
      if (right) {
        extractGoUses(right, uses, scopeStack);
      }

      // Then create defs for left side
      const defsBefore = defs.length;
      if (left) {
        extractGoLhsDefs(left, defs, scopeStack, child.startPosition.row + 1);
      }
      if (right) linkMultiLineRhs(right, usesBefore, uses.length, defsBefore, defs.length);
    } else if (child.type === 'var_declaration') {
      processGoVarDecl(child, defs, scopeStack, counters);
    } else if (child.type === 'assignment_statement') {
      const left = child.childForFieldName('left');
      const right = child.childForFieldName('right');

      // Uses from right side
      const usesBefore = uses.length;
      const operator = child.childForFieldName('operator')?.text ?? '=';
      if (left && operator !== '=') {
        // `q += x` also reads the old `q`.
        extractGoUses(left, uses, scopeStack);
      }
      if (right) {
        extractGoUses(right, uses, scopeStack);
      }

      // Defs for left side (reassignment)
      const defsBefore = defs.length;
      if (left) {
        extractGoLhsDefs(left, defs, scopeStack, child.startPosition.row + 1);
      }
      if (right) linkMultiLineRhs(right, usesBefore, uses.length, defsBefore, defs.length);
    } else if (child.type === 'for_statement') {
      // range clause: for k, v := range expr
      const rangeClause = findChildByTypeGo(child, 'range_clause');
      if (rangeClause) {
        const right = rangeClause.childForFieldName('right');
        // Record uses of the range source on the same line as the loop-var
        // defs, so `computeChains` links the source def → loop-var def, which
        // is what carries taint into the loop body. Emit before defs so RHS
        // uses see the outer binding, not the new loop var. (Issue #243.)
        if (right) {
          extractGoUses(right, uses, scopeStack);
        }
        const left = rangeClause.childForFieldName('left');
        if (left) {
          extractGoLhsDefs(left, defs, scopeStack, child.startPosition.row + 1);
        }
      }
    } else if (child.type === 'call_expression') {
      // Extract uses from call arguments
      extractGoUses(child, uses, scopeStack);
      // Opaque-codec destination re-def (cognium-dev #243).
      //
      // Calls like `json.Unmarshal(bytes, &dest)`, `xml.Unmarshal(...)`,
      // `gob.NewDecoder(r).Decode(&dest)`, `yaml.Unmarshal(...)` populate
      // `dest` via reflection. Model that as a re-definition of `dest` on
      // this line so `computeChains` links the source-arg use to a fresh
      // `dest` def and taint propagates through the codec.
      recordGoOpaqueCodecDestDef(child, defs, scopeStack);
    } else if (child.type === 'return_statement') {
      // Extract uses from return expressions
      for (let i = 0; i < child.childCount; i++) {
        const expr = child.child(i);
        if (expr && expr.type !== 'return') {
          extractGoUses(expr, uses, scopeStack);
        }
      }
    }
  });
}

/** The function scope of the Go walk: its reaching defs and the alternates parked on it. */
interface GoScopeState {
  defs: Map<string, number>;
  alts: Map<string, number[]>;
}

function snapshotGoScope(scopeStack: Map<string, number>[]): GoScopeState {
  const top = currentScope(scopeStack);
  const alts = new Map<string, number[]>();
  for (const [name, ids] of alternateDefs.get(top) ?? []) alts.set(name, [...ids]);
  return { defs: new Map(top), alts };
}

function restoreGoScope(scopeStack: Map<string, number>[], state: GoScopeState): void {
  const top = currentScope(scopeStack);
  top.clear();
  for (const [name, id] of state.defs) top.set(name, id);
  const alts = new Map<string, number[]>();
  for (const [name, ids] of state.alts) alts.set(name, [...ids]);
  alternateDefs.set(top, alts);
}

/**
 * Join the two arms of a Go `if`. `thenArm` is the scope after the
 * consequence; the live scope is the one after the alternative, or the scope
 * from before the `if` when there is none. A name the two leave bound to
 * different defs is reached by both after the `if`: the live one stays the
 * reaching def and the other becomes an alternate. A name both arms assign
 * keeps only the arm defs, since every path writes it.
 */
function joinGoIfArms(scopeStack: Map<string, number>[], thenArm: GoScopeState): void {
  const top = currentScope(scopeStack);
  const alts = alternateDefs.get(top) ?? new Map<string, number[]>();
  const names = new Set<string>([...thenArm.defs.keys(), ...top.keys(), ...thenArm.alts.keys()]);
  for (const name of names) {
    const a = thenArm.defs.get(name);
    const b = top.get(name);
    const ids = new Set<number>([...(thenArm.alts.get(name) ?? []), ...(alts.get(name) ?? [])]);
    let primary = b;
    if (a !== undefined && a !== b) {
      if (b === undefined) primary = a;
      else ids.add(a);
    }
    if (primary !== undefined) {
      top.set(name, primary);
      ids.delete(primary);
    }
    if (ids.size > 0) alts.set(name, [...ids]);
    else alts.delete(name);
  }
  alternateDefs.set(top, alts);
}

/**
 * Pre-order walk of a Go function body, as `walkTree`, except that the arms of
 * an `if` may or may not run. A def made in one arm no longer replaces the def
 * that reached the `if`: after it both reach, so
 *
 *     dest := r.URL.Query().Get("to")
 *     if dest == "" { dest = "/home" }
 *     http.Redirect(w, r, dest, http.StatusFound)
 *
 * gives the `dest` use on the last line both defs. The alternative arm starts
 * from the scope before the `if`, not from what the consequence assigned.
 */
function walkGoJoiningIfArms(
  root: Node,
  scopeStack: Map<string, number>[],
  visitor: (node: Node) => void,
): void {
  type Item = Node | (() => void);
  const stack: Item[] = [root];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (typeof current === 'function') {
      current();
      continue;
    }
    visitor(current);
    const items: Item[] = [];
    const consequence = current.type === 'if_statement' ? current.childForFieldName('consequence') : null;
    if (consequence) {
      const frame: { before?: GoScopeState; thenArm?: GoScopeState } = {};
      for (let i = 0; i < current.childCount; i++) {
        const child = current.child(i);
        if (!child) continue;
        if (child.id === consequence.id) {
          items.push(
            () => { frame.before = snapshotGoScope(scopeStack); },
            child,
            () => {
              frame.thenArm = snapshotGoScope(scopeStack);
              if (frame.before) restoreGoScope(scopeStack, frame.before);
            },
          );
        } else {
          items.push(child);
        }
      }
      items.push(() => { if (frame.thenArm) joinGoIfArms(scopeStack, frame.thenArm); });
    } else {
      for (let i = 0; i < current.childCount; i++) {
        const child = current.child(i);
        if (child) items.push(child);
      }
    }
    for (let i = items.length - 1; i >= 0; i--) stack.push(items[i]);
  }
}

/**
 * Process a Go var declaration (var x = value or var x type = value).
 */
function processGoVarDecl(
  node: Node,
  defs: DFGDef[],
  scopeStack: Map<string, number>[],
  _counters: { defId: number }
): void {
  // var_declaration contains var_spec children
  for (let i = 0; i < node.childCount; i++) {
    const spec = node.child(i);
    if (!spec || spec.type !== 'var_spec') continue;

    // var_spec has name(s) and optionally a type and value
    for (let j = 0; j < spec.childCount; j++) {
      const nameNode = spec.child(j);
      if (!nameNode || nameNode.type !== 'identifier') continue;
      const varName = getNodeText(nameNode);
      if (varName === '_') continue;

      const def: DFGDef = {
        id: defs.length + 1,
        variable: varName,
        kind: 'local',
        line: spec.startPosition.row + 1,
      };
      defs.push(def);
      currentScope(scopeStack).set(varName, def.id);
      alternateDefs.get(currentScope(scopeStack))?.delete(varName);
    }
  }
}

/**
 * Extract definitions from the left side of := or = in Go.
 */
function extractGoLhsDefs(
  left: Node,
  defs: DFGDef[],
  scopeStack: Map<string, number>[],
  line: number
): void {
  if (left.type === 'identifier') {
    const varName = getNodeText(left);
    if (varName === '_') return;
    const def: DFGDef = {
      id: defs.length + 1,
      variable: varName,
      kind: 'local',
      line,
    };
    defs.push(def);
    currentScope(scopeStack).set(varName, def.id);
    alternateDefs.get(currentScope(scopeStack))?.delete(varName);
  } else if (left.type === 'expression_list') {
    // Multiple return: x, err := ...
    for (let i = 0; i < left.childCount; i++) {
      const item = left.child(i);
      if (item && item.type === 'identifier') {
        const varName = getNodeText(item);
        if (varName === '_') continue;
        const def: DFGDef = {
          id: defs.length + 1,
          variable: varName,
          kind: 'local',
          line,
        };
        defs.push(def);
        currentScope(scopeStack).set(varName, def.id);
        alternateDefs.get(currentScope(scopeStack))?.delete(varName);
      }
    }
  }
}

/**
 * Extract variable uses from a Go expression.
 */
function extractGoUses(
  node: Node,
  uses: DFGUse[],
  scopeStack: Map<string, number>[]
): void {
  walkTree(node, (child) => {
    if (child.type === 'identifier') {
      const varName = getNodeText(child);
      if (varName === '_' || GO_KEYWORDS.has(varName)) return;
      // Skip if this is a function name in a call (selector field)
      const parent = parentOf(child);
      if (parent?.type === 'selector_expression' && parent.childForFieldName('field') === child) {
        return; // This is the method name, not a variable use
      }
      // Skip type names in declarations
      if (parent?.type === 'parameter_declaration' && parent.childForFieldName('type') === child) {
        return;
      }
      // Skip type identifier nodes (tree-sitter uses type_identifier for type references)
      if (parent?.type === 'type_identifier') {
        return;
      }

      const defId = findReachingDef(varName, scopeStack);
      uses.push({
        id: uses.length + 1,
        variable: varName,
        line: child.startPosition.row + 1,
        def_id: defId,
      });
      // A def made in one arm of an earlier `if` also reaches this use.
      for (const alt of findAlternateDefs(varName, scopeStack)) {
        if (alt === defId) continue;
        uses.push({ id: uses.length + 1, variable: varName, line: child.startPosition.row + 1, def_id: alt });
      }
    }
  });
}

/**
 * Find a child node by type in Go AST.
 */
function findChildByTypeGo(node: Node, type: string): Node | null {
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (child?.type === type) return child;
  }
  return null;
}

/**
 * cognium-dev #243 — opaque codec destination re-defs for Go.
 *
 * Package/method pairs whose second (or only) arg is a destination that the
 * call populates via reflection. Modelling them as re-defs of the dest lets
 * `computeChains` link source-arg → dest and taint propagates through the
 * codec.
 */
const GO_OPAQUE_CODEC_METHODS = new Set<string>([
  'Unmarshal',       // json/xml/yaml/toml/gob
  'Decode',          // json.NewDecoder(r).Decode(&dest), gob.Decoder.Decode
  'NewDecoder',      // wrapper; handled via chained Decode above
  'UnmarshalYAML',
  'UnmarshalJSON',
  'UnmarshalText',
  'UnmarshalBinary',
  // Go web framework body binders (cognium-dev #213 ninth slice).
  // `c.BindJSON(&q)` / `c.BodyParser(&q)` / `c.Bind(&q)` /
  // `c.ShouldBindJSON(&q)` / `c.BindQuery(&q)` etc. populate `q` via
  // reflection from the HTTP request body — same shape as
  // json.Unmarshal so we model them as a dest re-def on the call line.
  // Same source-side entries in DEFAULT_SOURCES flag the return, but
  // the destination-through-pointer shape needs this DFG hook.
  'BindJSON',
  'ShouldBindJSON',
  'Bind',
  'ShouldBind',
  'BindQuery',
  'ShouldBindQuery',
  'BindUri',
  'ShouldBindUri',
  'BindXML',
  'ShouldBindXML',
  'BindYAML',
  'ShouldBindYAML',
  'BindHeader',
  'ShouldBindHeader',
  'BodyParser',       // Fiber
  'QueryParser',      // Fiber
  'ParamsParser',     // Fiber
]);

function recordGoOpaqueCodecDestDef(
  call: Node,
  defs: DFGDef[],
  scopeStack: Map<string, number>[]
): void {
  // Only handle direct selector calls: `pkg.Method(...)` or `receiver.Decode(...)`.
  const fn = call.childForFieldName('function');
  if (!fn || fn.type !== 'selector_expression') return;
  const fieldNode = fn.childForFieldName('field');
  if (!fieldNode) return;
  const method = getNodeText(fieldNode);
  if (!GO_OPAQUE_CODEC_METHODS.has(method)) return;

  const argsNode = call.childForFieldName('arguments');
  if (!argsNode) return;

  // Positional args (skip commas / parens).
  const args: Node[] = [];
  for (let i = 0; i < argsNode.childCount; i++) {
    const c = argsNode.child(i);
    if (!c) continue;
    if (c.type === ',' || c.type === '(' || c.type === ')') continue;
    args.push(c);
  }
  if (args.length === 0) return;

  // Destination convention:
  //   - Unmarshal(bytes, &dest) → args[1]
  //   - Decode(&dest)           → args[0]
  const destArg = args.length >= 2 ? args[1] : args[0];
  const destName = extractGoAddressableVarName(destArg);
  if (!destName || destName === '_') return;

  const line = call.startPosition.row + 1;
  const def: DFGDef = {
    id: defs.length + 1,
    variable: destName,
    kind: 'local',
    line,
  };
  defs.push(def);
  currentScope(scopeStack).set(destName, def.id);
}

/**
 * Return the addressed variable name for an opaque-codec destination arg.
 * Handles `&x`, bare `x`, and `&pkg.Y`-style receivers (returns `Y` — the
 * codec still populates that concrete addressable location).
 */
function extractGoAddressableVarName(node: Node): string | null {
  if (node.type === 'unary_expression') {
    // &x — operand carries the identifier
    const operand = node.childForFieldName('operand') ?? node.child(1) ?? null;
    if (operand) return extractGoAddressableVarName(operand);
    return null;
  }
  if (node.type === 'identifier') {
    return getNodeText(node);
  }
  if (node.type === 'selector_expression') {
    const field = node.childForFieldName('field');
    if (field) return getNodeText(field);
  }
  return null;
}
