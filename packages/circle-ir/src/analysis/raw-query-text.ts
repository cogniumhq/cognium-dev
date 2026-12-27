/**
 * Python, Go, Rust: is a value of the request written into the text of a query
 * that also binds values, as in `db.execute(f"… WHERE id = ? ORDER BY {sort}",
 * [id])` (#1893)?
 *
 * The answer is yes only when the function shows it: the value is read from the
 * request once, it gets into the text by `+`, a format or an interpolation, and
 * the function does nothing with it that could be a check or a change. Lists of
 * placeholders, names from a table and checked values are never proven raw.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { CallInfo } from '../types/index.js';

/** Is the argument at `position` of `call` a text that holds a raw value of the request? */
export type RawQueryText = (call: Pick<CallInfo, 'method_name' | 'location'>, position: number) => boolean;

interface Dialect {
  functions: ReadonlySet<string>;
  call: string;
  /** An expression that reads one value of the request. */
  read: RegExp;
  /** Methods that keep the text of the value they are called on. */
  keeps: ReadonlySet<string>;
  /** Functions that keep the text of what they are given. */
  passes: ReadonlySet<string>;
  /** Methods that only tell whether there is a value. */
  tells?: ReadonlySet<string>;
  /** Calls that only show or count what they are given. */
  shows: RegExp;
}

const DIALECTS: Readonly<Record<string, Dialect>> = {
  python: {
    functions: new Set(['function_definition', 'lambda']),
    call: 'call',
    read: /^(?:await\s+)?(?:flask\.|self\.)?request\.(?:args|form|values|cookies|headers|json|GET|POST|query_params|path_params|query|match_info)(?:\.get\(\s*(?:"[^"]*"|'[^']*')\s*(?:,\s*(?:default\s*=\s*)?(?:"[^"]*"|'[^']*'|None)\s*)?\)|\[[^[\]()]*\])$/,
    keeps: new Set(['strip', 'lstrip', 'rstrip', 'lower', 'upper', 'title']),
    passes: new Set(['str']),
    shows: /^(?:print|len|str|jsonify|(?:\w+\.)*(?:debug|info|warning|error|exception|log))$/,
  },
  go: {
    functions: new Set(['function_declaration', 'method_declaration', 'func_literal']),
    call: 'call_expression',
    read: /^(?:r|req|request)\.(?:(?:URL\.Query\(\)|PostForm|Form|Header)\.Get|FormValue|PostFormValue|PathValue)\([^()]*\)$|^(?:c|ctx|context)\.(?:Query|DefaultQuery|QueryParam|Param|Params|PostForm|DefaultPostForm|FormValue|GetHeader)\([^()]*\)$|^mux\.Vars\(\w+\)\["[^"]*"\]$/,
    keeps: new Set(),
    passes: new Set(['strings.TrimSpace', 'strings.ToLower', 'strings.ToUpper', 'string']),
    shows: /^(?:len|(?:log|slog|logger|fmt)\.\w+)$/,
  },
  rust: {
    functions: new Set(['function_item', 'closure_expression']),
    call: 'call_expression',
    // Judged by the type of the parameter it starts from, see `readsRequest`.
    read: /^&?\w+(?:\.\w+|\.get\("[^"]*"\)(?:\.unwrap\(\)|\?|\.unwrap_or_default\(\)|\.cloned\(\)\.unwrap_or_default\(\)))(?:\.clone\(\)|\.to_string\(\)|\.as_str\(\))?$/,
    keeps: new Set(['clone', 'to_string', 'to_owned', 'as_str', 'trim', 'to_lowercase', 'to_uppercase', 'into']),
    passes: new Set(['String::from']),
    tells: new Set(['is_empty', 'len']),
    shows: /^drop$/,
  },
};

const STRINGS = /^(?:string|concatenated_string|interpreted_string_literal|raw_string_literal|string_literal)$/;
const WRAPPERS = /^(?:parenthesized_expression|reference_expression|await)$/;
/** Rust macros that show their arguments or bind them. */
const RUST_SHOWS = /^(?:e?println|e?print|debug|info|warn|error|trace|params|vec|json)$/;

/** Texts and names made of each other beyond this many steps are not followed. */
const MAX_STEPS = 400;

/** What one walk over a function finds. */
interface FunctionFacts {
  node: SyntaxNode;
  parents: Map<number, SyntaxNode>;
  names: Map<string, SyntaxNode[]>;
  code: string;
  /** The answer for each name that was asked; false while it is worked out. */
  holding: Map<string, boolean>;
}

interface Written { value: SyntaxNode | undefined; adds: boolean }

/** Whether `language` has the rule; undefined for the others. */
export function rawQueryText(root: SyntaxNode, language: string): RawQueryText | undefined {
  const dialect = DIALECTS[language];
  if (!dialect) return undefined;

  /** The calls of the file by row, each with the function it stands in. */
  let callsByRow: Map<number, { call: SyntaxNode; inside: SyntaxNode }[]> | undefined;
  const callsOn = (row: number): { call: SyntaxNode; inside: SyntaxNode }[] => {
    if (!callsByRow) {
      callsByRow = new Map();
      const todo: { node: SyntaxNode; inside: SyntaxNode }[] = [{ node: root, inside: root }];
      while (todo.length > 0) {
        const { node, inside } = todo.pop()!;
        if (node.type === dialect.call) {
          // The row of a call is that of its name in one extractor and its start in another.
          for (const at of new Set([node.startPosition.row, nameOf(node)?.startPosition.row ?? -1])) {
            const list = callsByRow.get(at);
            if (list) list.push({ call: node, inside });
            else callsByRow.set(at, [{ call: node, inside }]);
          }
        }
        const next = dialect.functions.has(node.type) ? node : inside;
        for (const child of node.namedChildren) if (child) todo.push({ node: child, inside: next });
      }
    }
    return callsByRow.get(row) ?? [];
  };

  const factsOf = new Map<number, FunctionFacts>();
  const read = (node: SyntaxNode): FunctionFacts => {
    let facts = factsOf.get(node.id);
    if (facts) return facts;
    facts = { node, parents: new Map(), names: new Map(), code: node.text, holding: new Map() };
    factsOf.set(node.id, facts);
    const todo: SyntaxNode[] = [node];
    while (todo.length > 0) {
      const at = todo.pop()!;
      if (at.type === 'identifier') {
        const list = facts.names.get(at.text);
        if (list) list.push(at);
        else facts.names.set(at.text, [at]);
      }
      for (const child of at.namedChildren) if (child) { facts.parents.set(child.id, at); todo.push(child); }
    }
    return facts;
  };

  /** What is written to a name in the function; undefined when a name is bound in another way. */
  const writesOf = (facts: FunctionFacts, name: string): Written[] | undefined => {
    const out: Written[] = [];
    for (const id of facts.names.get(name) ?? []) {
      const parent = facts.parents.get(id.id);
      if (!parent) continue;
      const write = writeAt(id, parent, facts);
      if (write === 'other') return undefined;
      if (write) out.push(write);
    }
    return out;
  };

  const isIn = (part: SyntaxNode | null | undefined, id: SyntaxNode): boolean =>
    !!part && part.startIndex <= id.startIndex && id.endIndex <= part.endIndex;

  function writeAt(id: SyntaxNode, parent: SyntaxNode, facts: FunctionFacts): Written | 'other' | undefined {
    let at = parent;
    // Go writes its targets as a list.
    if (at.type === 'expression_list') at = facts.parents.get(at.id) ?? at;
    const target = at.childForFieldName('left') ?? at.childForFieldName('pattern') ?? at.childForFieldName('name');
    switch (at.type) {
      case 'assignment': case 'short_var_declaration': case 'var_spec': case 'let_declaration':
      case 'assignment_statement': case 'assignment_expression': case 'augmented_assignment': case 'compound_assignment_expr': case 'named_expression': {
        if (!isIn(target, id)) return undefined;
        const isWhole = target!.id === id.id || (target!.type === 'expression_list' && target!.namedChildCount === 1);
        if (!isWhole) return 'other';
        let value = at.childForFieldName('right') ?? at.childForFieldName('value') ?? undefined;
        if (value?.type === 'expression_list') value = value.namedChildCount === 1 ? value.namedChildren[0] ?? undefined : undefined;
        const operator = at.childForFieldName('operator')?.text;
        const adds = operator === '+=';
        if (operator !== undefined && !adds && operator !== '=' && operator !== ':=') return 'other';
        return { value, adds };
      }
      case 'parameters': case 'parameter': case 'parameter_declaration': case 'typed_parameter': case 'default_parameter': case 'typed_default_parameter':
      case 'for_statement': case 'for_expression': case 'range_clause': case 'for_in_clause': case 'as_pattern_target': case 'global_statement': case 'nonlocal_statement':
      case 'tuple_pattern': case 'pattern_list': case 'mut_pattern':
        // A loop reads the list on its right.
        if (/^(?:for_|range_)/.test(at.type) && !isIn(target, id)) return undefined;
        return 'other';
      default: return undefined;
    }
  }

  /** The parameter of a Rust handler that takes values of the request. */
  const isExtractor = (facts: FunctionFacts, name: string): boolean => {
    const parameters = facts.node.childForFieldName('parameters');
    return !!parameters && new RegExp(`\\b${name}\\b\\)?\\s*:\\s*(?:\\w+::)*(?:Query|Path|Form|Json)\\s*<`).test(parameters.text);
  };

  let source: string | undefined;
  /** Is `text` a read of the request, and the only one of that value? The other could be a check. */
  const isRequestRead = (text: string, facts: FunctionFacts): boolean => {
    if (!dialect.read.test(text)) return false;
    let value = text;
    if (language === 'rust') {
      // `q.m.clone()` and `q.m` are one value.
      value = /^&?(\w+(?:\.get\("[^"]*"\)|\.\w+))/.exec(text)![1]!;
      if (!isExtractor(facts, /\w+/.exec(value)![0])) return false;
      // `q.page` can be a number.
      const field = /\.(\w+)$/.exec(value)?.[1];
      if (field && !new RegExp(`\\b${field}\\s*:\\s*(?:Option\\s*<\\s*)?String\\b`).test(source ??= root.text)) return false;
    }
    const { code } = facts;
    const first = code.indexOf(value);
    for (let at = first; at >= 0; at = code.indexOf(value, at + 1)) {
      if (at > first && !/[\w$]/.test(code[at + value.length] ?? '')) return false;
    }
    return true;
  };

  const readsRequest = (node: SyntaxNode, facts: FunctionFacts): boolean =>
    node.endIndex - node.startIndex <= 200 && isRequestRead(node.text, facts);

  /** Is the use of a value harmless: written into a text, bound, shown or tested for being there? */
  const isHarmless = (id: SyntaxNode, facts: FunctionFacts, seen: Set<string>): boolean => {
    let node = id;
    for (let parent = facts.parents.get(node.id); parent; node = parent, parent = facts.parents.get(parent.id)) {
      const type = parent.type;
      if (WRAPPERS.test(type) || type === 'interpolation' || type === 'token_tree' || STRINGS.test(type)
        || /^(?:argument_list|arguments|tuple|list|pair|dictionary|literal_value|literal_element|keyword_argument|array_expression|composite_literal|expression_list|format_specifier|unary_expression|not_operator)$/.test(type)) continue;
      if (type === 'macro_invocation') {
        const macro = parent.childForFieldName('macro')?.text ?? '';
        if (macro === 'format') continue;
        return RUST_SHOWS.test(macro);
      }
      if (type === dialect.call) {
        const callee = parent.childForFieldName('function');
        if (isIn(callee, id)) continue;
        const text = callee?.text ?? '';
        if (dialect.passes.has(text) || /(?:^|\.)(?:Sprintf|Sprint|format)$/.test(text)) continue;
        if (dialect.shows.test(text)) return true;
        // The query with the value in its text, which may bind it too. One that only
        // binds it can be the check: `SELECT 1 FROM columns WHERE name = ?`.
        const query = parent.childForFieldName('arguments')?.namedChildren[/Context$/.test(text) ? 1 : 0];
        return isQuery(text) && !!query && facts.names.get(id.text)!.some(use => isIn(query, use));
      }
      if (/^(?:attribute|selector_expression|field_expression)$/.test(type)) {
        const method = (parent.childForFieldName('attribute') ?? parent.childForFieldName('field'))?.text ?? '';
        if (dialect.keeps.has(method)) continue;
        return dialect.tells?.has(method) === true;
      }
      if (type === 'binary_operator' || type === 'binary_expression') {
        const operator = parent.childForFieldName('operator')?.text ?? '';
        if (['+', '%', '&&', '||'].includes(operator)) continue;
        return /^[!=]=$/.test(operator) && isEmptyValue(other(parent, node));
      }
      if (type === 'comparison_operator') return parent.namedChildCount === 2 && /(?:is(?:\s+not)?|[!=]=)\s*(?:None|""|'')\s*$/.test(parent.text);
      if (type === 'boolean_operator') continue;
      // `if m:`, `if not m:`
      if (/^(?:if_statement|elif_clause|while_statement|if_expression)$/.test(type)) return isIn(parent.childForFieldName('condition'), id);
      if (/^(?:assignment|short_var_declaration|var_spec|let_declaration|assignment_statement|assignment_expression|augmented_assignment|compound_assignment_expr)$/.test(type)) {
        const target = parent.childForFieldName('left') ?? parent.childForFieldName('pattern') ?? parent.childForFieldName('name');
        if (isIn(target, id)) return true;
        // `sql = "…" + m`: what is done with `sql` could be a check of `m`.
        const name = target?.type === 'expression_list' && target.namedChildCount === 1 ? target.namedChildren[0]! : target;
        return name?.type === 'identifier' && usesAreHarmless(name.text, facts, seen);
      }
      return type === 'return_statement' || type === 'return_expression';
    }
    return false;
  };
  const usesAreHarmless = (name: string, facts: FunctionFacts, seen: Set<string>): boolean => {
    if (seen.has(name)) return true;
    if (seen.size >= MAX_STEPS) return false;
    seen.add(name);
    return facts.names.get(name)!.every(id => isHarmless(id, facts, seen));
  };
  const other = (binary: SyntaxNode, node: SyntaxNode): string =>
    (isIn(binary.childForFieldName('left'), node) ? binary.childForFieldName('right') : binary.childForFieldName('left'))?.text ?? '';
  const isEmptyValue = (text: string): boolean => /^(?:""|''|``|nil|None)$/.test(text);
  const isQuery = (callee: string): boolean => /(?:^|\.)\w*(?:execute|query|raw|exec)\w*$/i.test(callee);

  /** A value that the function reads from the request once and does not check. */
  const isRawName = (name: string, facts: FunctionFacts): boolean => {
    const writes = writesOf(facts, name);
    if (writes?.length !== 1 || writes[0]!.adds || !writes[0]!.value || !isRawValue(writes[0]!.value, facts)) return false;
    return usesAreHarmless(name, facts, new Set());
  };

  /** `request.args.get("m")`, also with `.strip()`, `or ""` or in `str(…)`. */
  const isRawValue = (node: SyntaxNode, facts: FunctionFacts): boolean => {
    if (readsRequest(node, facts)) return true;
    if (WRAPPERS.test(node.type)) return node.namedChildCount === 1 && isRawValue(node.namedChildren[0]!, facts);
    if (node.type === 'boolean_operator') {
      return node.childForFieldName('operator')?.text === 'or' && STRINGS.test(node.childForFieldName('right')?.type ?? '') && isRawValue(node.childForFieldName('left')!, facts);
    }
    if (node.type !== dialect.call) return false;
    const callee = node.childForFieldName('function');
    const args = node.childForFieldName('arguments')?.namedChildren.filter(a => a !== null) ?? [];
    if (dialect.passes.has(callee?.text ?? '')) return args.length === 1 && isRawValue(args[0]!, facts);
    const method = (callee?.childForFieldName('attribute') ?? callee?.childForFieldName('field'))?.text;
    const object = callee?.childForFieldName('object') ?? callee?.childForFieldName('value');
    return !!object && !!method && dialect.keeps.has(method) && args.length === 0 && isRawValue(object, facts);
  };

  /** Is the text of `node` made with a raw value? */
  let steps = 0;
  const holds = (node: SyntaxNode, facts: FunctionFacts): boolean => {
    if (steps >= MAX_STEPS) return false;
    steps++;
    try {
      return isMadeOfRaw(node, facts);
    } finally {
      steps--;
    }
  };
  const isMadeOfRaw = (node: SyntaxNode, facts: FunctionFacts): boolean => {
    if (readsRequest(node, facts)) return true;
    if (WRAPPERS.test(node.type)) return node.namedChildren.some(c => c && holds(c, facts));
    switch (node.type) {
      case 'identifier': {
        const name = node.text;
        let answer = facts.holding.get(name);
        if (answer === undefined) {
          facts.holding.set(name, false);
          facts.holding.set(name, (answer = isRawName(name, facts) || isMadeWithRaw(name, facts)));
        }
        return answer;
      }
      case 'string': case 'concatenated_string':
        // Python: `f"{m}"`, and not `f"{m!r}"` or `f"{m:d}"`.
        return node.descendantsOfType('interpolation').some(i => i !== null && !i.children.some(c => /^(?:type_conversion|format_specifier)$/.test(c?.type ?? ''))
          && holds((i.childForFieldName('expression') ?? i.namedChildren[0])!, facts));
      case 'binary_operator': case 'binary_expression': {
        const operator = node.childForFieldName('operator')?.text;
        const right = node.childForFieldName('right')!;
        if (operator === '+') return holds(node.childForFieldName('left')!, facts) || holds(right, facts);
        const text = node.childForFieldName('left')!;
        if (operator !== '%' || !STRINGS.test(text.type) || /%[^s%]/.test(text.text.replace(/%\(\w+\)/g, '%'))) return false;
        return (right.type === 'tuple' ? right.namedChildren : [right]).some(v => v && holds(v, facts));
      }
      case 'call': case 'call_expression': {
        const callee = node.childForFieldName('function');
        const args = node.childForFieldName('arguments')?.namedChildren.filter(a => a !== null) ?? [];
        if (callee?.text === 'fmt.Sprintf') return !/%[^sv%]/.test(args[0]?.text ?? '') && args.slice(1).some(a => holds(a, facts));
        if (callee?.type === 'attribute' && callee.childForFieldName('attribute')?.text === 'format' && STRINGS.test(callee.childForFieldName('object')?.type ?? '')) {
          // `{!r}` quotes, `{:d}` is a number.
          return !/\{[^{}:!]*[:!]/.test(callee.text) && args.some(a => holds(a.type === 'keyword_argument' ? a.childForFieldName('value')! : a, facts));
        }
        return isRawValue(node, facts);
      }
      case 'macro_invocation': {
        if (node.childForFieldName('macro')?.text !== 'format') return false;
        const tokens = node.namedChildren.find(c => c?.type === 'token_tree');
        const text = tokens?.namedChildren[0];
        if (text?.type !== 'string_literal') return false;
        // Rust: `format!("… {m}")`, `format!("… {}", m)`; an argument of more than a name or a field is not read.
        const given = tokens!.text.slice(text.endIndex - tokens!.startIndex, -1).split(',').map(a => a.trim());
        return [...text.text.matchAll(/\{(\w+)\}/g)].some(m => isRawName(m[1]!, facts))
          || given.some(a => (/^\w+$/.test(a) ? facts.names.has(a) && isRawName(a, facts) : isRequestRead(a, facts)));
      }
      default: return false;
    }
  };
  /**
   * `sql = "…" + m`, or `sql += m`: one text that may be added to. One that is
   * set twice can be either, and for `m = request.args["m"]` its uses decide.
   */
  const isMadeWithRaw = (name: string, facts: FunctionFacts): boolean => {
    const writes = writesOf(facts, name);
    return writes?.filter(w => !w.adds).length === 1 && writes.some(({ value, adds }) => value !== undefined
      && (adds || (value.type !== 'identifier' && !isRawValue(value, facts))) && holds(value, facts));
  };

  return (call, position) => callsOn(call.location.line - 1).some(({ call: node, inside }) => {
    if (nameOf(node)?.text !== call.method_name) return false;
    const args = node.childForFieldName('arguments')?.namedChildren.filter(a => a !== null && a.type !== 'comment') ?? [];
    const query = args[position];
    return !!query && holds(query, read(inside));
  });
}

/** The name of the function or method that a call calls. */
function nameOf(call: SyntaxNode): SyntaxNode | null {
  const callee = call.childForFieldName('function');
  return callee?.childForFieldName('attribute') ?? callee?.childForFieldName('field') ?? callee ?? null;
}
