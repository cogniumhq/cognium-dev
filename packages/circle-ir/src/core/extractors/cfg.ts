/**
 * CFG (Control Flow Graph) builder
 */

import type { Node, Tree } from 'web-tree-sitter';
import type { CFG, CFGBlock, CFGEdge, SupportedLanguage } from '../../types/index.js';
import { getNodesFromCache, type NodeCache } from '../parser.js';

/**
 * Statement dialect for the shared block/statement processors. The grammars
 * diverge on a handful of node names (declarations, foreach, switch cases), so
 * every processor threads a dialect instead of a lone `isJavaScript` boolean:
 *   - `'js'`  — JavaScript / TypeScript / TSX
 *   - `'java'` — Java
 *   - `'csharp'` — C# / .NET
 *   - `'go'` — Go (`statement_list`, expression/type switch, select)
 *   - `'python'` — Python (`elif_clause`, `except_clause`, `match_statement`)
 *   - `'rust'` — Rust (expression-oriented `if` / `match` / loops)
 *   - `'bash'` — Bash (`compound_statement`, `do_group`, `case_statement`)
 */
type Dialect = 'js' | 'java' | 'csharp' | 'go' | 'python' | 'rust' | 'bash';

/** 0-based column of the last character of `node`: where a block placed on a statement's end starts. */
function lastColumn(node: Node): number {
  return Math.max(0, node.endPosition.column - 1);
}

/**
 * Detect language from tree structure.
 */
function detectLanguage(tree: Tree): 'javascript' | 'java' {
  const root = tree.rootNode;

  // Check for JavaScript-specific nodes
  const jsNodeTypes = new Set([
    'arrow_function', 'lexical_declaration', 'function_declaration',
    'export_statement', 'import_statement'
  ]);

  // Check for Java-specific nodes
  const javaNodeTypes = new Set([
    'package_declaration', 'import_declaration', 'class_declaration',
    'method_declaration', 'annotation'
  ]);

  let jsScore = 0;
  let javaScore = 0;

  for (let i = 0; i < Math.min(root.childCount, 20); i++) {
    const child = root.child(i);
    if (!child) continue;

    if (jsNodeTypes.has(child.type)) jsScore++;
    if (javaNodeTypes.has(child.type)) javaScore++;
  }

  return jsScore > javaScore ? 'javascript' : 'java';
}

/**
 * Build CFG for all methods in the tree.
 *
 * `cache` (added in 3.172.0, cognium-dev#254 T2-A): when provided, top-level
 * `findNodes` walks for function/method containers are replaced with O(1)
 * cache lookups populated by `collectAllNodes` at analyzer entry. Java's
 * `method_declaration`/`import_declaration` and JS's `function_declaration`/
 * `arrow_function`/`method_definition` are already in the language-cache set;
 * `constructor_declaration`, `function`, `function_expression` are added by
 * this ship. Falls back to `findNodes` when cache is absent (test / library
 * callers that build a Tree directly).
 */
export function buildCFG(tree: Tree, language?: SupportedLanguage, cache?: NodeCache): CFG {
  const effectiveLanguage = language ?? detectLanguage(tree);
  const isJavaScript = effectiveLanguage === 'javascript' || effectiveLanguage === 'typescript' || effectiveLanguage === 'tsx';

  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];
  let blockIdCounter = 0;

  if (effectiveLanguage === 'bash') {
    return buildBashCFG(tree, blockIdCounter, cache);
  }

  if (effectiveLanguage === 'go') {
    return buildGoCFG(tree, blockIdCounter, cache);
  }

  if (effectiveLanguage === 'csharp') {
    return buildCSharpCFG(tree, blockIdCounter, cache);
  }

  if (effectiveLanguage === 'python') {
    return buildPythonCFG(tree, blockIdCounter, cache);
  }

  if (effectiveLanguage === 'rust') {
    return buildRustCFG(tree, blockIdCounter, cache);
  }

  if (isJavaScript) {
    // Find all JavaScript function bodies
    const functions = [
      ...getNodesFromCache(tree.rootNode, 'function_declaration', cache),
      ...getNodesFromCache(tree.rootNode, 'arrow_function', cache),
      ...getNodesFromCache(tree.rootNode, 'method_definition', cache),
      ...getNodesFromCache(tree.rootNode, 'function', cache),
      ...getNodesFromCache(tree.rootNode, 'function_expression', cache),
    ];

    for (const func of functions) {
      const body = func.childForFieldName('body');
      if (!body) continue;

      // Arrow functions can have expression bodies
      if (body.type === 'statement_block') {
        const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'js');
        allBlocks.push(...blocks);
        allEdges.push(...edges);
        blockIdCounter = nextId;
      } else {
        // Expression body (arrow function with implicit return)
        const block: CFGBlock = {
          id: blockIdCounter++,
          type: 'normal',
          start_line: body.startPosition.row + 1,
          end_line: body.endPosition.row + 1,
          start_column: body.startPosition.column,
        };
        allBlocks.push(block);
      }
    }
  } else {
    // Find all Java method bodies
    const methods = [
      ...getNodesFromCache(tree.rootNode, 'method_declaration', cache),
      ...getNodesFromCache(tree.rootNode, 'constructor_declaration', cache),
    ];

    for (const method of methods) {
      const body = method.childForFieldName('body');
      if (!body) continue;

      const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'java');
      allBlocks.push(...blocks);
      allEdges.push(...edges);
      blockIdCounter = nextId;
    }
  }

  return { blocks: allBlocks, edges: allEdges };
}

/**
 * Build CFG for C# code.
 *
 * C# shares most control-flow node names with Java (`if_statement`,
 * `for_statement`, `while_statement`, `do_statement`, `try_statement`,
 * `switch_statement`, `return_statement`, `block`) but diverges on
 * declarations (`local_declaration_statement`), iteration (`foreach_statement`),
 * scoped blocks (`using_statement` / `lock_statement`) and switch bodies
 * (`switch_section`). The shared statement processors handle those via the
 * `'csharp'` dialect. Method-like containers include property accessors,
 * local functions and operators in addition to methods/constructors.
 */
function buildCSharpCFG(tree: Tree, blockIdCounter: number, cache?: NodeCache): CFG {
  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];

  const containers = [
    ...getNodesFromCache(tree.rootNode, 'method_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'constructor_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'destructor_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'operator_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'local_function_statement', cache),
    ...getNodesFromCache(tree.rootNode, 'accessor_declaration', cache),
  ];

  for (const container of containers) {
    // Only block-bodied members produce a CFG; expression-bodied members
    // (`=> expr`) carry no branch structure (complexity 1) and are skipped.
    const body = container.childForFieldName('body');
    if (!body || body.type !== 'block') continue;

    const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'csharp');
    allBlocks.push(...blocks);
    allEdges.push(...edges);
    blockIdCounter = nextId;
  }

  return { blocks: allBlocks, edges: allEdges };
}

interface CFGBuildResult {
  blocks: CFGBlock[];
  edges: CFGEdge[];
  entryId: number;
  exitIds: number[];
  nextId: number;
}

/**
 * Build CFG for a method body.
 */
function buildMethodCFG(
  body: Node,
  startId: number,
  dialect: Dialect
): { blocks: CFGBlock[]; edges: CFGEdge[]; nextId: number } {
  const blocks: CFGBlock[] = [];
  const edges: CFGEdge[] = [];
  let currentId = startId;

  // Create entry block
  const entryBlock: CFGBlock = {
    id: currentId++,
    type: 'entry',
    start_line: body.startPosition.row + 1,
    end_line: body.startPosition.row + 1,
    start_column: body.startPosition.column,
  };
  blocks.push(entryBlock);

  // Process statements in the body
  const result = processStatements(body, currentId, blocks, edges, dialect);
  currentId = result.nextId;

  // Connect entry to first statement
  if (result.entryId !== -1) {
    edges.push({
      from: entryBlock.id,
      to: result.entryId,
      type: 'sequential',
    });
  }

  // Create exit block
  const exitBlock: CFGBlock = {
    id: currentId++,
    type: 'exit',
    start_line: body.endPosition.row + 1,
    end_line: body.endPosition.row + 1,
    start_column: lastColumn(body),
  };
  blocks.push(exitBlock);

  // Connect last statements to exit
  for (const exitId of result.exitIds) {
    edges.push({
      from: exitId,
      to: exitBlock.id,
      type: 'sequential',
    });
  }

  // If body is empty, connect entry directly to exit
  if (result.entryId === -1) {
    edges.push({
      from: entryBlock.id,
      to: exitBlock.id,
      type: 'sequential',
    });
  }

  return { blocks, edges, nextId: currentId };
}

interface StatementsResult {
  entryId: number;
  exitIds: number[];
  nextId: number;
}

/**
 * Process statements in a block.
 */
function processStatements(
  container: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;
  let firstBlockId = -1;
  let lastExitIds: number[] = [];

  for (let i = 0; i < container.childCount; i++) {
    const stmt = container.child(i);
    if (!stmt) continue;

    // Go wraps a block's statements in `statement_list`; Bash uses
    // `compound_statement` / `do_group`. Recurse so nested statements are seen.
    if (isStatementContainer(stmt)) {
      const result = processStatements(stmt, currentId, blocks, edges, dialect);
      currentId = result.nextId;
      if (result.entryId === -1) continue;
      if (firstBlockId === -1) {
        firstBlockId = result.entryId;
      } else {
        for (const exitId of lastExitIds) {
          edges.push({
            from: exitId,
            to: result.entryId,
            type: 'sequential',
          });
        }
      }
      lastExitIds = result.exitIds;
      continue;
    }

    // Skip non-statement nodes
    if (!isStatement(stmt, dialect)) continue;

    const result = processStatement(stmt, currentId, blocks, edges, dialect);
    currentId = result.nextId;

    if (firstBlockId === -1) {
      firstBlockId = result.entryId;
    } else {
      // Connect previous exits to this entry
      for (const exitId of lastExitIds) {
        edges.push({
          from: exitId,
          to: result.entryId,
          type: 'sequential',
        });
      }
    }

    lastExitIds = result.exitIds;
  }

  return {
    entryId: firstBlockId,
    exitIds: lastExitIds,
    nextId: currentId,
  };
}

/**
 * Process a single statement.
 */
function processStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  switch (stmt.type) {
    case 'if_statement':
    case 'if_expression': // Rust
    case 'elif_clause': // Python / Bash
      if (dialect === 'bash' && (stmt.type === 'if_statement' || stmt.type === 'elif_clause')) {
        return processBashIfStatement(stmt, startId, blocks, edges);
      }
      return processIfStatement(stmt, startId, blocks, edges, dialect);

    case 'for_statement':
    case 'enhanced_for_statement':
    case 'for_in_statement':
    case 'for_of_statement':
    case 'foreach_statement': // C#
    case 'for_expression': // Rust
    case 'c_style_for_statement': // Bash
      return processForStatement(stmt, startId, blocks, edges, dialect);

    case 'while_statement':
    case 'while_expression': // Rust
      return processWhileStatement(stmt, startId, blocks, edges, dialect);

    case 'loop_expression': // Rust
      return processForStatement(stmt, startId, blocks, edges, dialect);

    case 'do_statement':
      return processDoWhileStatement(stmt, startId, blocks, edges, dialect);

    case 'try_statement':
      return processTryStatement(stmt, startId, blocks, edges, dialect);

    case 'switch_expression':
    case 'switch_statement':
    case 'expression_switch_statement':
    case 'type_switch_statement':
    case 'select_statement':
    case 'match_expression':
    case 'match_statement':
    case 'case_statement':
      return processSwitchStatement(stmt, startId, blocks, edges, dialect);

    case 'expression_statement': {
      // Rust wraps `if` / `match` / loops in `expression_statement`.
      const inner = firstControlFlowChild(stmt);
      if (inner) return processStatement(inner, startId, blocks, edges, dialect);
      return processSimpleStatement(stmt, startId, blocks);
    }

    case 'else_clause': {
      const inner = unwrapElseClause(stmt);
      if (inner) return processStatement(inner, startId, blocks, edges, dialect);
      return processSimpleStatement(stmt, startId, blocks);
    }

    // C# scoped blocks add no branching — flow through the inner block so its
    // nested statements are still captured.
    case 'using_statement':
    case 'lock_statement':
    case 'checked_statement':
    case 'unsafe_statement':
    case 'with_statement': { // Python `with` (scoped, no branching)
      const inner = stmt.childForFieldName('body') ?? lastBlockChild(stmt);
      if (inner) return processStatement(inner, startId, blocks, edges, dialect);
      return processSimpleStatement(stmt, startId, blocks);
    }

    case 'block':
    case 'statement_block':
    case 'statement_list':
    case 'compound_statement':
    case 'do_group':
    case 'match_block':
      return processStatements(stmt, startId, blocks, edges, dialect);

    default:
      return processSimpleStatement(stmt, startId, blocks);
  }
}

/** Last direct `block` child of a node (C# `lock`/`unsafe` bodies are unnamed). */
function lastBlockChild(node: Node): Node | null {
  for (let i = node.childCount - 1; i >= 0; i--) {
    const c = node.child(i);
    if (c && c.type === 'block') return c;
  }
  return null;
}

function isStatementContainer(node: Node): boolean {
  return node.type === 'statement_list'
    || node.type === 'compound_statement'
    || node.type === 'do_group'
    || node.type === 'match_block';
}

function fieldChildren(node: Node, field: string): Node[] {
  const out: Node[] = [];
  for (let i = 0; i < node.childCount; i++) {
    if (node.fieldNameForChild(i) === field) {
      const child = node.child(i);
      if (child) out.push(child);
    }
  }
  return out;
}

function unwrapElseClause(node: Node): Node | null {
  const body = node.childForFieldName('body');
  if (body) return body;
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i);
    if (child) return child;
  }
  return null;
}

const CONTROL_FLOW_TYPES = new Set([
  'if_statement', 'if_expression', 'elif_clause',
  'for_statement', 'for_expression', 'while_statement', 'while_expression',
  'loop_expression', 'match_expression', 'match_statement',
  'expression_switch_statement', 'type_switch_statement', 'select_statement',
  'switch_statement', 'switch_expression', 'case_statement',
]);

function firstControlFlowChild(node: Node): Node | null {
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i);
    if (child && CONTROL_FLOW_TYPES.has(child.type)) return child;
  }
  return null;
}

function switchCaseTypes(dialect: Dialect): string[] {
  switch (dialect) {
    case 'js':
      return ['switch_case', 'switch_default'];
    case 'csharp':
      return ['switch_section'];
    case 'go':
      return ['expression_case', 'type_case', 'communication_case', 'default_case'];
    case 'python':
      return ['case_clause'];
    case 'rust':
      return ['match_arm'];
    case 'bash':
      return ['case_item'];
    default:
      return ['switch_block_statement_group', 'switch_rule'];
  }
}

function processSwitchCase(
  child: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect,
): StatementsResult {
  if (child.type === 'match_arm') {
    const value = child.childForFieldName('value');
    if (!value) {
      return { entryId: -1, exitIds: [], nextId: startId };
    }
    return processStatement(value, startId, blocks, edges, dialect);
  }
  if (child.type === 'case_clause') {
    const consequence = child.childForFieldName('consequence');
    if (!consequence) {
      return { entryId: -1, exitIds: [], nextId: startId };
    }
    return processStatement(consequence, startId, blocks, edges, dialect);
  }
  if (child.type === 'case_item') {
    return processStatements(child, startId, blocks, edges, dialect);
  }
  return processStatements(child, startId, blocks, edges, dialect);
}

/**
 * Bash `if_statement` has no `consequence` field: the then-body is the
 * statements between `then` and `elif` / `else` / `fi`.
 */
function processBashIfStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
): StatementsResult {
  let currentId = startId;
  const condBlock: CFGBlock = {
    id: currentId++,
    type: 'conditional',
    start_line: stmt.startPosition.row + 1,
    end_line: stmt.startPosition.row + 1,
    start_column: stmt.startPosition.column,
  };
  blocks.push(condBlock);

  const exitIds: number[] = [];
  const thenStmts: Node[] = [];
  const elifs: Node[] = [];
  let elseClause: Node | null = null;
  let seenThen = false;

  for (let i = 0; i < stmt.childCount; i++) {
    const child = stmt.child(i);
    if (!child) continue;
    if (child.type === 'then') {
      seenThen = true;
      continue;
    }
    if (child.type === 'elif_clause') {
      elifs.push(child);
      continue;
    }
    if (child.type === 'else_clause') {
      elseClause = child;
      continue;
    }
    if (seenThen && isBashStatement(child)) thenStmts.push(child);
  }

  const thenResult = processBashStmtList(thenStmts, currentId, blocks, edges);
  currentId = thenResult.nextId;
  if (thenResult.entryId !== -1) {
    edges.push({ from: condBlock.id, to: thenResult.entryId, type: 'true' });
    exitIds.push(...thenResult.exitIds);
  } else {
    exitIds.push(condBlock.id);
  }

  let falseFrom = condBlock.id;
  for (const elif of elifs) {
    const elifResult = processBashIfStatement(elif, currentId, blocks, edges);
    currentId = elifResult.nextId;
    edges.push({ from: falseFrom, to: elifResult.entryId, type: 'false' });
    exitIds.push(...elifResult.exitIds.filter(id => id !== elifResult.entryId));
    falseFrom = elifResult.entryId;
  }

  if (elseClause) {
    const elseStmts: Node[] = [];
    for (let i = 0; i < elseClause.childCount; i++) {
      const child = elseClause.child(i);
      if (child && isBashStatement(child)) elseStmts.push(child);
    }
    const elseResult = processBashStmtList(elseStmts, currentId, blocks, edges);
    currentId = elseResult.nextId;
    if (elseResult.entryId !== -1) {
      edges.push({ from: falseFrom, to: elseResult.entryId, type: 'false' });
      exitIds.push(...elseResult.exitIds);
    } else {
      exitIds.push(falseFrom);
    }
  } else if (!exitIds.includes(falseFrom)) {
    exitIds.push(falseFrom);
  }

  return {
    entryId: condBlock.id,
    exitIds,
    nextId: currentId,
  };
}

function processBashStmtList(
  stmts: Node[],
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
): StatementsResult {
  let currentId = startId;
  let firstBlockId = -1;
  let lastExitIds: number[] = [];
  for (const stmt of stmts) {
    const result = processStatement(stmt, currentId, blocks, edges, 'bash');
    currentId = result.nextId;
    if (firstBlockId === -1) {
      firstBlockId = result.entryId;
    } else {
      for (const exitId of lastExitIds) {
        edges.push({ from: exitId, to: result.entryId, type: 'sequential' });
      }
    }
    lastExitIds = result.exitIds;
  }
  return { entryId: firstBlockId, exitIds: lastExitIds, nextId: currentId };
}

/** Synthetic block so an empty `if` / loop body still contributes a CFG node. */
function emptyBodyBlock(
  node: Node,
  startId: number,
  blocks: CFGBlock[],
): StatementsResult {
  const block: CFGBlock = {
    id: startId,
    type: 'normal',
    start_line: node.startPosition.row + 1,
    end_line: node.endPosition.row + 1,
    start_column: node.startPosition.column,
  };
  blocks.push(block);
  return { entryId: startId, exitIds: [startId], nextId: startId + 1 };
}

/**
 * Process a simple (non-control-flow) statement.
 */
function processSimpleStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[]
): StatementsResult {
  const block: CFGBlock = {
    id: startId,
    type: 'normal',
    start_line: stmt.startPosition.row + 1,
    end_line: stmt.endPosition.row + 1,
    start_column: stmt.startPosition.column,
  };
  blocks.push(block);

  return {
    entryId: startId,
    exitIds: [startId],
    nextId: startId + 1,
  };
}

/**
 * Process an if statement.
 */
function processIfStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;

  // Create conditional block
  const condBlock: CFGBlock = {
    id: currentId++,
    type: 'conditional',
    start_line: stmt.startPosition.row + 1,
    end_line: stmt.startPosition.row + 1,
    start_column: stmt.startPosition.column,
  };
  blocks.push(condBlock);

  const exitIds: number[] = [];

  // Process consequence (then branch)
  const consequence = stmt.childForFieldName('consequence');
  if (consequence) {
    let thenResult = processStatement(consequence, currentId, blocks, edges, dialect);
    currentId = thenResult.nextId;
    if (thenResult.entryId === -1) {
      thenResult = emptyBodyBlock(consequence, currentId, blocks);
      currentId = thenResult.nextId;
    }

    edges.push({
      from: condBlock.id,
      to: thenResult.entryId,
      type: 'true',
    });

    exitIds.push(...thenResult.exitIds);
  }

  // Python `if` may have several `alternative` fields (`elif` / `else`).
  const alternatives = fieldChildren(stmt, 'alternative');
  if (alternatives.length === 0) {
    // No else branch - condition block can exit directly
    exitIds.push(condBlock.id);
  } else {
    let falseFrom = condBlock.id;
    let lastWasOpenElif = false;
    for (const alternative of alternatives) {
      const elseNode = alternative.type === 'else_clause'
        ? (unwrapElseClause(alternative) ?? alternative)
        : alternative;
      let elseResult = processStatement(elseNode, currentId, blocks, edges, dialect);
      currentId = elseResult.nextId;
      if (elseResult.entryId === -1) {
        elseResult = emptyBodyBlock(elseNode, currentId, blocks);
        currentId = elseResult.nextId;
      }

      edges.push({
        from: falseFrom,
        to: elseResult.entryId,
        type: 'false',
      });

      if (alternative.type === 'elif_clause') {
        // The elif processor already recorded its then-body exits; its
        // condition remains the false-branch source for the next arm.
        exitIds.push(...elseResult.exitIds.filter(id => id !== elseResult.entryId));
        falseFrom = elseResult.entryId;
        lastWasOpenElif = !fieldChildren(alternative, 'alternative').length
          && !alternative.childForFieldName('alternative');
      } else {
        exitIds.push(...elseResult.exitIds);
        lastWasOpenElif = false;
      }
    }
    if (lastWasOpenElif) {
      exitIds.push(falseFrom);
    }
  }

  return {
    entryId: condBlock.id,
    exitIds,
    nextId: currentId,
  };
}

/**
 * Process a for statement.
 */
function processForStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;

  // Create loop header block
  const loopBlock: CFGBlock = {
    id: currentId++,
    type: 'loop',
    start_line: stmt.startPosition.row + 1,
    end_line: stmt.startPosition.row + 1,
    start_column: stmt.startPosition.column,
  };
  blocks.push(loopBlock);

  // Process body
  const body = stmt.childForFieldName('body');
  if (body) {
    let bodyResult = processStatement(body, currentId, blocks, edges, dialect);
    currentId = bodyResult.nextId;
    if (bodyResult.entryId === -1) {
      bodyResult = emptyBodyBlock(body, currentId, blocks);
      currentId = bodyResult.nextId;
    }

    // Connect loop to body (true branch)
    edges.push({
      from: loopBlock.id,
      to: bodyResult.entryId,
      type: 'true',
    });

    // Connect body exits back to loop (back edge)
    for (const exitId of bodyResult.exitIds) {
      edges.push({
        from: exitId,
        to: loopBlock.id,
        type: 'back',
      });
    }
  }

  return {
    entryId: loopBlock.id,
    exitIds: [loopBlock.id], // Exit when condition is false
    nextId: currentId,
  };
}

/**
 * Process a while statement.
 */
function processWhileStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  // Similar to for statement
  return processForStatement(stmt, startId, blocks, edges, dialect);
}

/**
 * Process a do-while statement.
 */
function processDoWhileStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;

  // Process body first
  const body = stmt.childForFieldName('body');
  let bodyEntryId = currentId;
  let bodyExitIds: number[] = [];

  if (body) {
    const bodyResult = processStatement(body, currentId, blocks, edges, dialect);
    currentId = bodyResult.nextId;
    bodyEntryId = bodyResult.entryId;
    bodyExitIds = bodyResult.exitIds;
  }

  // Create condition block
  const condBlock: CFGBlock = {
    id: currentId++,
    type: 'loop',
    start_line: stmt.endPosition.row + 1,
    end_line: stmt.endPosition.row + 1,
    start_column: lastColumn(stmt),
  };
  blocks.push(condBlock);

  // Connect body to condition
  for (const exitId of bodyExitIds) {
    edges.push({
      from: exitId,
      to: condBlock.id,
      type: 'sequential',
    });
  }

  // Back edge from condition to body
  edges.push({
    from: condBlock.id,
    to: bodyEntryId,
    type: 'back',
  });

  return {
    entryId: bodyEntryId,
    exitIds: [condBlock.id],
    nextId: currentId,
  };
}

/**
 * Process a try statement.
 */
function processTryStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;
  const exitIds: number[] = [];

  // Process try body
  const body = stmt.childForFieldName('body');
  let tryEntryId = -1;

  if (body) {
    const bodyResult = processStatements(body, currentId, blocks, edges, dialect);
    currentId = bodyResult.nextId;
    tryEntryId = bodyResult.entryId;
    exitIds.push(...bodyResult.exitIds);
  }

  // Process catch clauses (Java/JS `catch_clause`, Python `except_clause`)
  for (let i = 0; i < stmt.childCount; i++) {
    const child = stmt.child(i);
    if (child?.type === 'catch_clause' || child?.type === 'except_clause') {
      const catchBody = child.childForFieldName('body') ?? lastBlockChild(child);
      if (catchBody) {
        const catchResult = processStatements(catchBody, currentId, blocks, edges, dialect);
        currentId = catchResult.nextId;

        // Add exception edges from try blocks to catch
        if (tryEntryId !== -1) {
          edges.push({
            from: tryEntryId,
            to: catchResult.entryId,
            type: 'exception',
          });
        }

        exitIds.push(...catchResult.exitIds);
      }
    }
  }

  // Process finally clause (Java: finally, JS: finalizer). C# / Python have no
  // field — the `finally_clause` is a child node whose body is a `block`.
  let finallyClause = stmt.childForFieldName('finally') ?? stmt.childForFieldName('finalizer');
  if (!finallyClause && (dialect === 'csharp' || dialect === 'python')) {
    for (let i = 0; i < stmt.childCount; i++) {
      const child = stmt.child(i);
      if (child?.type === 'finally_clause') {
        finallyClause = child.childForFieldName('body') ?? lastBlockChild(child);
        break;
      }
    }
  }
  if (finallyClause) {
    const finallyResult = processStatements(finallyClause, currentId, blocks, edges, dialect);
    currentId = finallyResult.nextId;

    // Connect all exits to finally
    for (const exitId of exitIds) {
      edges.push({
        from: exitId,
        to: finallyResult.entryId,
        type: 'sequential',
      });
    }

    return {
      entryId: tryEntryId !== -1 ? tryEntryId : finallyResult.entryId,
      exitIds: finallyResult.exitIds,
      nextId: currentId,
    };
  }

  return {
    entryId: tryEntryId,
    exitIds,
    nextId: currentId,
  };
}

/**
 * Process a switch statement.
 */
function processSwitchStatement(
  stmt: Node,
  startId: number,
  blocks: CFGBlock[],
  edges: CFGEdge[],
  dialect: Dialect
): StatementsResult {
  let currentId = startId;

  // Create conditional block for switch expression
  const switchBlock: CFGBlock = {
    id: currentId++,
    type: 'conditional',
    start_line: stmt.startPosition.row + 1,
    end_line: stmt.startPosition.row + 1,
    start_column: stmt.startPosition.column,
  };
  blocks.push(switchBlock);

  const exitIds: number[] = [];

  // Find switch body. Go switch/select keep cases as direct children.
  const body = stmt.childForFieldName('body') ?? stmt;
  const caseTypes = switchCaseTypes(dialect);

  for (let i = 0; i < body.childCount; i++) {
    const child = body.child(i);
    if (child && caseTypes.includes(child.type)) {
      const caseResult = processSwitchCase(child, currentId, blocks, edges, dialect);
      currentId = caseResult.nextId;

      if (caseResult.entryId !== -1) {
        edges.push({
          from: switchBlock.id,
          to: caseResult.entryId,
          type: 'sequential',
        });
        exitIds.push(...caseResult.exitIds);
      } else {
        // Empty case still counts as a decision arm.
        const empty: CFGBlock = {
          id: currentId++,
          type: 'normal',
          start_line: child.startPosition.row + 1,
          end_line: child.endPosition.row + 1,
          start_column: child.startPosition.column,
        };
        blocks.push(empty);
        edges.push({ from: switchBlock.id, to: empty.id, type: 'sequential' });
        exitIds.push(empty.id);
      }
    }
  }

  // If no cases, switch exits directly
  if (exitIds.length === 0) {
    exitIds.push(switchBlock.id);
  }

  return {
    entryId: switchBlock.id,
    exitIds,
    nextId: currentId,
  };
}

/**
 * Build CFG for Bash/Shell code.
 *
 * Processes function_definition bodies and the top-level program body
 * as a synthetic "main" function.
 */
function buildBashCFG(tree: Tree, startId: number, cache?: NodeCache): CFG {
  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];
  let blockIdCounter = startId;

  // Process function_definition nodes. `getNodesFromCache` reuses the
  // per-file node cache populated by `collectAllNodes` at analyzer entry
  // (`function_definition` is in the Bash cache set); falls back to a
  // fresh `findNodes` walk when the cache is absent (library callers).
  // cognium-dev #254 T2#9.
  const functions = getNodesFromCache(tree.rootNode, 'function_definition', cache);
  for (const func of functions) {
    const body = func.childForFieldName('body');
    if (!body) continue;
    const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'bash');
    allBlocks.push(...blocks);
    allEdges.push(...edges);
    blockIdCounter = nextId;
  }

  // Process top-level program body as a synthetic "main"
  // Filter out function_definition nodes to avoid duplicating them
  const topLevelStatements: Node[] = [];
  for (let i = 0; i < tree.rootNode.childCount; i++) {
    const child = tree.rootNode.child(i);
    if (child && child.type !== 'function_definition' && isBashStatement(child)) {
      topLevelStatements.push(child);
    }
  }

  if (topLevelStatements.length > 0) {
    // Create entry block
    const entryBlock: CFGBlock = {
      id: blockIdCounter++,
      type: 'entry',
      start_line: topLevelStatements[0].startPosition.row + 1,
      end_line: topLevelStatements[0].startPosition.row + 1,
    };
    allBlocks.push(entryBlock);

    let lastExitIds: number[] = [];
    let firstBlockId = -1;

    for (const stmt of topLevelStatements) {
      const result = processStatement(stmt, blockIdCounter, allBlocks, allEdges, 'bash');
      blockIdCounter = result.nextId;

      if (firstBlockId === -1) {
        firstBlockId = result.entryId;
      } else {
        for (const exitId of lastExitIds) {
          allEdges.push({ from: exitId, to: result.entryId, type: 'sequential' });
        }
      }
      lastExitIds = result.exitIds;
    }

    // Connect entry to first statement
    if (firstBlockId !== -1) {
      allEdges.push({ from: entryBlock.id, to: firstBlockId, type: 'sequential' });
    }

    // Create exit block
    const exitBlock: CFGBlock = {
      id: blockIdCounter,
      type: 'exit',
      start_line: topLevelStatements[topLevelStatements.length - 1].endPosition.row + 1,
      end_line: topLevelStatements[topLevelStatements.length - 1].endPosition.row + 1,
    };
    allBlocks.push(exitBlock);

    for (const exitId of lastExitIds) {
      allEdges.push({ from: exitId, to: exitBlock.id, type: 'sequential' });
    }
  }

  return { blocks: allBlocks, edges: allEdges };
}

/**
 * Check if a Bash node is a statement-like construct.
 */
function isBashStatement(node: Node): boolean {
  const bashStatementTypes = new Set([
    'command',
    'variable_assignment',
    'if_statement',
    'for_statement',
    'c_style_for_statement',
    'while_statement',
    'case_statement',
    'pipeline',
    'list',
    'redirected_statement',
    'compound_statement',
    'subshell',
    'declaration_command',
  ]);
  return bashStatementTypes.has(node.type);
}

/**
 * Check if a node is a statement.
 */
function isStatement(node: Node, dialect: Dialect): boolean {
  if (dialect === 'csharp') return csharpStatementTypes.has(node.type);
  if (dialect === 'go') return goStatementTypes.has(node.type);
  if (dialect === 'python') return pythonStatementTypes.has(node.type);
  if (dialect === 'bash') return isBashStatement(node) || node.type === 'elif_clause' || node.type === 'else_clause';
  if (dialect === 'rust') {
    return node.isNamed && node.type !== 'line_comment' && node.type !== 'block_comment';
  }

  const javaStatementTypes = new Set([
    'local_variable_declaration',
    'expression_statement',
    'if_statement',
    'for_statement',
    'enhanced_for_statement',
    'while_statement',
    'do_statement',
    'try_statement',
    'switch_statement',
    'switch_expression',
    'return_statement',
    'throw_statement',
    'break_statement',
    'continue_statement',
    'assert_statement',
    'synchronized_statement',
    'block',
  ]);

  const jsStatementTypes = new Set([
    'lexical_declaration',
    'variable_declaration',
    'expression_statement',
    'if_statement',
    'for_statement',
    'for_in_statement',
    'for_of_statement',
    'while_statement',
    'do_statement',
    'try_statement',
    'switch_statement',
    'return_statement',
    'throw_statement',
    'break_statement',
    'continue_statement',
    'statement_block',
    'with_statement',
    'labeled_statement',
    'debugger_statement',
    'empty_statement',
    'export_statement',
    'import_statement',
  ]);

  return dialect === 'js' ? jsStatementTypes.has(node.type) : javaStatementTypes.has(node.type);
}

// C# statement node types (grammar diverges from Java on declarations,
// iteration and scoped blocks). Kept module-level so `isStatement` allocates
// it once rather than per call.
const goStatementTypes = new Set([
  'short_var_declaration',
  'var_declaration',
  'const_declaration',
  'assignment_statement',
  'expression_statement',
  'if_statement',
  'for_statement',
  'expression_switch_statement',
  'type_switch_statement',
  'select_statement',
  'return_statement',
  'go_statement',
  'defer_statement',
  'send_statement',
  'inc_statement',
  'dec_statement',
  'labeled_statement',
  'goto_statement',
  'fallthrough_statement',
  'break_statement',
  'continue_statement',
  'block',
  'statement_list',
]);

const pythonStatementTypes = new Set([
  'expression_statement',
  'if_statement',
  'elif_clause',
  'else_clause',
  'for_statement',
  'while_statement',
  'try_statement',
  'match_statement',
  'return_statement',
  'raise_statement',
  'break_statement',
  'continue_statement',
  'pass_statement',
  'assert_statement',
  'delete_statement',
  'global_statement',
  'nonlocal_statement',
  'import_statement',
  'import_from_statement',
  'future_import_statement',
  'with_statement',
  'function_definition',
  'class_definition',
  'decorated_definition',
  'block',
]);

const csharpStatementTypes = new Set([
  'local_declaration_statement',
  'expression_statement',
  'if_statement',
  'for_statement',
  'foreach_statement',
  'while_statement',
  'do_statement',
  'try_statement',
  'switch_statement',
  'return_statement',
  'throw_statement',
  'break_statement',
  'continue_statement',
  'using_statement',
  'lock_statement',
  'checked_statement',
  'unsafe_statement',
  'yield_statement',
  'goto_statement',
  'block',
]);

// =============================================================================
// Go CFG Builder
// =============================================================================

/**
 * Build CFG for Go code.
 *
 * Processes function_declaration and method_declaration bodies.
 * Top-level source_file statements are treated as a synthetic main.
 */
function buildGoCFG(tree: Tree, blockIdCounter: number, cache?: NodeCache): CFG {
  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];

  // Both `function_declaration` and `method_declaration` are in the Go
  // cache set (see getNodeTypesForLanguage 'go' in analyzer.ts). Cache
  // lookup is O(1); falls back to `findNodes` when absent.
  // cognium-dev #254 T2#9.
  const functions = [
    ...getNodesFromCache(tree.rootNode, 'function_declaration', cache),
    ...getNodesFromCache(tree.rootNode, 'method_declaration', cache),
  ];

  for (const func of functions) {
    const body = func.childForFieldName('body');
    if (!body || body.type !== 'block') continue;

    const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'go');
    allBlocks.push(...blocks);
    allEdges.push(...edges);
    blockIdCounter = nextId;
  }

  // Process top-level var/const declarations as a synthetic block
  const hasTopLevelDecls = tree.rootNode.children.some(c =>
    c !== null && isGoStatement(c)
  );

  if (hasTopLevelDecls) {
    // Create a single block for top-level declarations
    const block: CFGBlock = {
      id: blockIdCounter,
      type: 'normal',
      start_line: 1,
      end_line: tree.rootNode.endPosition.row + 1,
    };
    allBlocks.push(block);
  }

  return { blocks: allBlocks, edges: allEdges };
}

/**
 * Check if a Go node is a statement-like construct.
 */
function isGoStatement(node: Node): boolean {
  return goStatementTypes.has(node.type) || node.type === 'type_declaration';
}

// =============================================================================
// Python / Rust CFG builders
// =============================================================================

function buildPythonCFG(tree: Tree, blockIdCounter: number, cache?: NodeCache): CFG {
  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];

  const functions = getNodesFromCache(tree.rootNode, 'function_definition', cache);
  for (const func of functions) {
    const body = func.childForFieldName('body');
    if (!body) continue;
    const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'python');
    allBlocks.push(...blocks);
    allEdges.push(...edges);
    blockIdCounter = nextId;
  }

  return { blocks: allBlocks, edges: allEdges };
}

function buildRustCFG(tree: Tree, blockIdCounter: number, cache?: NodeCache): CFG {
  const allBlocks: CFGBlock[] = [];
  const allEdges: CFGEdge[] = [];

  const functions = getNodesFromCache(tree.rootNode, 'function_item', cache);
  for (const func of functions) {
    const body = func.childForFieldName('body');
    if (!body || body.type !== 'block') continue;
    const { blocks, edges, nextId } = buildMethodCFG(body, blockIdCounter, 'rust');
    allBlocks.push(...blocks);
    allEdges.push(...edges);
    blockIdCounter = nextId;
  }

  return { blocks: allBlocks, edges: allEdges };
}
