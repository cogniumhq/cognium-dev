/**
 * C# text that is fixed in the source: literals, `const` names, interpolations
 * of those, and the text of a SQL command that takes its values as parameters.
 */

import type { Node } from 'web-tree-sitter';
import { getNodeText, parentOf } from '../parser.js';

/**
 * C# compile-time literal node types — cognium-dev#502.
 *
 * Only `string_literal` was recognised, so `null`, `true`, `42` and `'c'` all
 * came back with `literal: null` and were indistinguishable from a variable.
 * A sink taint-gated on that argument therefore registered: the measured case
 * is Juliet's `new SqlCommand(null, connection)` DB-setup helper, reported as
 * CWE-89 with a SQL argument that is literally `null` — 1,523 signatures over
 * the 10 scored CWE families once #502 gave those files a source.
 *
 * A compile-time constant cannot carry taint, so registering a sink on one is
 * always wrong; widening this removes false positives only.
 *
 * `interpolated_string_expression` is deliberately ABSENT: `$"SELECT {input}"`
 * interpolates and is the genuine C# injection shape. `csharpLiteralText`
 * accepts one only when every hole is a compile-time constant (#1718).
 */
const CSHARP_LITERAL_NODE_TYPES: ReadonlySet<string> = new Set([
  'string_literal',
  'verbatim_string_literal',
  'raw_string_literal',
  'character_literal',
  'integer_literal',
  'real_literal',
  'boolean_literal',
  'null_literal',
]);

/**
 * The argument's text when it is a compile-time constant: a literal node, or an
 * interpolated string whose every hole is one (cognium-dev#1718). Otherwise null.
 */
export function csharpLiteralText(node: Node | null): string | null {
  if (!node) return null;
  if (CSHARP_LITERAL_NODE_TYPES.has(node.type)) return getNodeText(node);
  if (node.type === 'interpolated_string_expression' && csharpInterpolationHolesAllConst(node)) {
    return getNodeText(node);
  }
  return null;
}

/**
 * `$"… FROM {Table} WHERE path = @path"` with `Table` a `const string` is as
 * constant as the plain literal: C# folds it at compile time. A hole is
 * constant when it is a literal, a nested all-constant interpolation, or a name
 * that resolves to a `const` local of the enclosing member or a `const` field
 * of an enclosing type, and is not shadowed by a parameter or a non-const local.
 */
function csharpInterpolationHolesAllConst(str: Node): boolean {
  return csharpInterpolationHoles(str).every((expr) =>
    expr !== null && (
      CSHARP_LITERAL_NODE_TYPES.has(expr.type) ||
      (expr.type === 'interpolated_string_expression' && csharpInterpolationHolesAllConst(expr)) ||
      (expr.type === 'identifier' && isCSharpConstName(str, getNodeText(expr))) ||
      isCSharpPlaceholderListJoin(expr, str)
    ));
}

/** The expression of each hole of an interpolated string, null where none can be read. */
function csharpInterpolationHoles(str: Node): Array<Node | null> {
  return str.namedChildren
    .filter((hole) => hole !== null && hole.type === 'interpolation')
    .map((hole) => hole?.namedChildren.find(
      (c) =>
        c !== null &&
        c.type !== 'interpolation_brace' &&
        c.type !== 'interpolation_alignment_clause' &&
        c.type !== 'interpolation_format_clause',
    ) ?? null);
}

/**
 * `string.Join(", ", names)` where `names` is `xs.Select((_, i) => $"@p{i}")`
 * (inline, or a local assigned once): the joined text is `@p0, @p1, …`, a list
 * of generated parameter placeholders built from the index alone, so no element
 * of `xs` reaches the SQL (cognium-dev#1718).
 */
function isCSharpPlaceholderListJoin(expr: Node, at: Node): boolean {
  if (expr.type !== 'invocation_expression') return false;
  const fn = expr.childForFieldName('function');
  if (fn?.type !== 'member_access_expression') return false;
  const owner = fn.childForFieldName('expression');
  if (!owner || !/^(?:System\.)?[Ss]tring$/.test(getNodeText(owner))) return false;
  if (getNodeText(fn.childForFieldName('name') ?? fn) !== 'Join') return false;
  const args = csharpArgumentExpressions(expr);
  if (args.length !== 2 || !CSHARP_LITERAL_NODE_TYPES.has(args[0].type)) return false;
  let list: Node | null = args[1];
  if (list.type === 'identifier') list = csharpSingleAssignmentInitializer(at, getNodeText(list));
  // `.ToArray()` / `.ToList()` keep the elements as they are.
  while (list?.type === 'invocation_expression') {
    const f = list.childForFieldName('function');
    const name = f?.type === 'member_access_expression' ? getNodeText(f.childForFieldName('name') ?? f) : '';
    if ((name !== 'ToArray' && name !== 'ToList') || csharpArgumentExpressions(list).length !== 0) break;
    list = f?.childForFieldName('expression') ?? null;
  }
  return list !== null && isCSharpIndexOnlySelect(list);
}

/** `xs.Select((_, i) => $"@p{i}")`: a two-parameter lambda whose body uses only the index. */
function isCSharpIndexOnlySelect(node: Node): boolean {
  if (node.type !== 'invocation_expression') return false;
  const fn = node.childForFieldName('function');
  if (fn?.type !== 'member_access_expression' || getNodeText(fn.childForFieldName('name') ?? fn) !== 'Select') {
    return false;
  }
  const args = csharpArgumentExpressions(node);
  if (args.length !== 1 || args[0].type !== 'lambda_expression') return false;
  const lambda = args[0];
  const params = lambda.childForFieldName('parameters');
  const paramNodes = params?.type === 'parameter_list'
    ? params.namedChildren.filter((p): p is Node => p !== null && p.type === 'parameter')
    : [];
  if (paramNodes.length !== 2) return false;
  const index = getNodeText(paramNodes[1].childForFieldName('name') ?? paramNodes[1]);
  const body = lambda.childForFieldName('body');
  if (body?.type !== 'interpolated_string_expression') return false;
  for (const hole of body.namedChildren) {
    if (!hole || hole.type !== 'interpolation') continue;
    const e = hole.namedChildren.find(
      (c) => c !== null && c.type !== 'interpolation_brace' && c.type !== 'interpolation_format_clause',
    );
    if (!e) return false;
    if (CSHARP_LITERAL_NODE_TYPES.has(e.type)) continue;
    if (e.type === 'identifier' && getNodeText(e) === index) continue;
    if (e.type === 'binary_expression' && /^[\w\s+*-]+$/.test(getNodeText(e)) &&
      e.descendantsOfType('identifier').every((id) => id !== null && getNodeText(id) === index)) continue;
    return false;
  }
  return true;
}

/** The payload expression of each argument of a C# invocation. */
function csharpArgumentExpressions(inv: Node): Node[] {
  const list = inv.childForFieldName('arguments');
  const out: Node[] = [];
  for (const arg of list?.namedChildren ?? []) {
    if (!arg || arg.type !== 'argument') continue;
    const e = arg.namedChildren[arg.namedChildCount - 1];
    if (e) out.push(e);
  }
  return out;
}

/**
 * The initializer of the one local `name` of the member enclosing `at`, when it
 * is declared once, never written again (assignment, tuple deconstruction,
 * compound assignment, `++` / `--`, `ref` / `out` argument), and nothing else in
 * the member declares the name. Else null.
 */
function csharpSingleAssignmentInitializer(at: Node, name: string): Node | null {
  const member = csharpEnclosingMember(at);
  if (!member) return null;
  const decls = csharpNameDeclarations(member, name);
  if (decls.length !== 1 || decls[0].kind !== 'local') return null;
  if (csharpNameWritten(member, name)) return null;
  const decl = decls[0].declarator;
  if (!decl) return null;
  const nameNode = decl.childForFieldName('name');
  const init = decl.namedChildren[decl.namedChildCount - 1];
  return init && nameNode && init.id !== nameNode.id ? init : null;
}

const CSHARP_TYPE_SCOPE_TYPES: ReadonlySet<string> = new Set([
  'class_declaration',
  'struct_declaration',
  'record_declaration',
  'record_struct_declaration',
  'interface_declaration',
]);

/**
 * Parents under which an identifier is a declaration that is never a `const`:
 * parameters, `out var`, patterns, deconstruction, `catch`, `foreach` and query
 * range variables. Over-inclusive on purpose: a use misread as a declaration
 * only makes the caller treat the name as not constant.
 */
const CSHARP_NON_CONST_DECLARING_PARENTS: ReadonlySet<string> = new Set([
  'parameter',
  'implicit_parameter',
  'declaration_expression',
  'declaration_pattern',
  'var_pattern',
  'recursive_pattern',
  'tuple_pattern',
  'parenthesized_variable_designation',
  'catch_declaration',
  'foreach_statement',
  'from_clause',
  'let_clause',
  'join_clause',
  'join_into_clause',
  'query_continuation',
]);

/** The member (method, property, field, …) of a type that holds `at`, or null at top level. */
function csharpEnclosingMember(at: Node): Node | null {
  let n: Node | null = at;
  while (n?.parent) {
    const p: Node = n.parent;
    if (p.type === 'declaration_list' && p.parent && CSHARP_TYPE_SCOPE_TYPES.has(p.parent.type)) return n;
    n = p;
  }
  return null;
}

interface CSharpNameDeclaration {
  kind: 'const' | 'local' | 'other';
  declarator?: Node;
}

/** Every declaration of `name` anywhere inside `root` (nested lambdas and local functions included). */
function csharpNameDeclarations(root: Node, name: string): CSharpNameDeclaration[] {
  const out: CSharpNameDeclaration[] = [];
  for (const id of root.descendantsOfType(['identifier', 'implicit_parameter'])) {
    if (!id || getNodeText(id) !== name) continue;
    if (id.type === 'implicit_parameter') { out.push({ kind: 'other' }); continue; }
    const parent = id.parent;
    if (!parent) continue;
    if (parent.type === 'variable_declarator' && parent.childForFieldName('name')?.id === id.id) {
      const holder = parent.parent?.parent;
      const isConst = holder?.type === 'local_declaration_statement' &&
        holder.children.some((c) => c !== null && c.type === 'modifier' && getNodeText(c) === 'const');
      out.push({ kind: isConst ? 'const' : holder?.type === 'local_declaration_statement' ? 'local' : 'other', declarator: parent });
      continue;
    }
    if (CSHARP_NON_CONST_DECLARING_PARENTS.has(parent.type)) out.push({ kind: 'other' });
  }
  return out;
}

/** Is `name` written anywhere in `root` after its declaration, apart from the assignments in `except`? */
function csharpNameWritten(root: Node, name: string, except?: ReadonlySet<number>): boolean {
  const mentions = (n: Node | null): boolean =>
    n !== null && (
      (n.type === 'identifier' && getNodeText(n) === name) ||
      n.descendantsOfType('identifier').some((d) => d !== null && getNodeText(d) === name)
    );
  for (const asn of root.descendantsOfType('assignment_expression')) {
    if (asn && !except?.has(asn.id) && mentions(asn.childForFieldName('left'))) return true;
  }
  for (const un of root.descendantsOfType(['prefix_unary_expression', 'postfix_unary_expression'])) {
    if (un && /\+\+|--/.test(getNodeText(un)) && mentions(un)) return true;
  }
  const byRef = new RegExp(`^(?:ref|out)\\s+${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);
  for (const arg of root.descendantsOfType('argument')) {
    if (arg && byRef.test(getNodeText(arg).trim())) return true;
  }
  return false;
}

/**
 * Does `name`, read at `at`, resolve to a `const` local or field? Any other
 * declaration of the name in the enclosing member (a parameter of it or of a
 * nested lambda / local function, a `for` / `foreach` / `using` variable,
 * `out var`, a pattern, a deconstruction, a `catch` variable) makes it not
 * constant, as does a non-const field, property or primary-constructor
 * parameter of the same name.
 */
function isCSharpConstName(at: Node, name: string): boolean {
  const member = csharpEnclosingMember(at);
  if (!member) return false;
  const decls = csharpNameDeclarations(member, name);
  if (decls.some((d) => d.kind !== 'const')) return false;
  if (decls.length > 0) return true;
  for (let t: Node | null = member.parent?.parent ?? null; t; t = parentOf(t)) {
    if (!CSHARP_TYPE_SCOPE_TYPES.has(t.type)) continue;
    const primary = t.childForFieldName('parameters') ??
      t.namedChildren.find((c) => c !== null && c.type === 'parameter_list') ?? null;
    if (primary && csharpNameDeclarations(primary, name).length > 0) return false;
    const body = t.childForFieldName('body');
    let found = false;
    let allConst = true;
    for (const m of body?.namedChildren ?? []) {
      if (!m) continue;
      if (m.type === 'field_declaration') {
        const declares = m.descendantsOfType('variable_declarator')
          .some((d) => d !== null && getNodeText(d.childForFieldName('name') ?? d) === name);
        if (!declares) continue;
        found = true;
        if (!m.children.some((c) => c !== null && c.type === 'modifier' && getNodeText(c) === 'const')) allConst = false;
      } else if (getNodeText(m.childForFieldName('name') ?? m) === name && m.type !== 'method_declaration') {
        found = true;
        allConst = false;
      }
    }
    if (found) return allConst;
  }
  return false;
}

/**
 * Calls whose first argument is the text of a SQL command: Dapper and EF Core
 * methods, the ADO.NET command constructors, Dapper's `CommandDefinition`, and
 * the value written to `CommandText`.
 */
const CSHARP_SQL_TEXT_METHOD_RE =
  /^(?:Execute\w*|Query\w*|FromSqlRaw(?:Async)?|(?:Sql|Npgsql|MySql|Sqlite|SQLite|Oracle|OleDb|Odbc)Command|CommandDefinition|CommandText)$/;

/**
 * The first argument of a SQL call when its text is fixed in the source, so no
 * outside value can be part of the command (cognium-dev#2127). Else null.
 *
 * The values of `connection.Execute("… WHERE a = @a", new { a })` travel in the
 * second argument, and the database receives them apart from the text.
 */
export function csharpFixedSqlText(methodName: string, first: Node | null): string | null {
  if (!first || !CSHARP_SQL_TEXT_METHOD_RE.test(methodName)) return null;
  return isCSharpFixedCommand(first, new Set()) ? getNodeText(first) : null;
}

/** Fixed text, or a `CommandDefinition` built on fixed text (inline, or a local assigned once). */
function isCSharpFixedCommand(node: Node, open: Set<string>): boolean {
  if (isCSharpFixedText(node, open)) return true;
  const creation = node.type === 'identifier'
    ? csharpSingleAssignmentInitializer(node, getNodeText(node))
    : node;
  if (creation?.type !== 'object_creation_expression') return false;
  if (!/(?:^|\.)CommandDefinition$/.test(getNodeText(creation.childForFieldName('type') ?? creation))) return false;
  const text = csharpCommandTextArgument(creation);
  return text !== null && isCSharpFixedText(text, open);
}

/** The `commandText` argument of a `CommandDefinition`: the one of that name, else the first. */
function csharpCommandTextArgument(creation: Node): Node | null {
  const args = (creation.childForFieldName('arguments')?.namedChildren ?? [])
    .filter((a): a is Node => a !== null && a.type === 'argument');
  const named = args.find((a) => /^commandText\s*:/.test(getNodeText(a)));
  const arg = named ?? args[0];
  if (!arg || (!named && /^\w+\s*:(?!:)/.test(getNodeText(arg)))) return null;
  return arg.namedChildren[arg.namedChildCount - 1] ?? null;
}

/**
 * Is every part of this expression written in the source? `open` holds the
 * locals being resolved, so `sql = sql + " …"` ends: its other parts decide.
 */
function isCSharpFixedText(node: Node, open: Set<string>): boolean {
  switch (node.type) {
    case 'parenthesized_expression': {
      const inner = node.namedChildren[0];
      return !!inner && isCSharpFixedText(inner, open);
    }
    case 'binary_expression': {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      return node.childForFieldName('operator')?.type === '+' && !!left && !!right &&
        isCSharpFixedText(left, open) && isCSharpFixedText(right, open);
    }
    case 'conditional_expression': {
      const yes = node.childForFieldName('consequence');
      const no = node.childForFieldName('alternative');
      return !!yes && !!no && isCSharpFixedText(yes, open) && isCSharpFixedText(no, open);
    }
    case 'interpolated_string_expression':
      return csharpInterpolationHoles(node).every((h) =>
        h !== null && (isCSharpFixedText(h, open) || isCSharpTypeMember(h) || isCSharpPlaceholderListJoin(h, node)));
    case 'identifier': {
      const name = getNodeText(node);
      return open.has(name) || isCSharpConstName(node, name) || isCSharpFixedLocal(node, name, open);
    }
    default:
      return CSHARP_LITERAL_NODE_TYPES.has(node.type);
  }
}

/** A local whose initializer and every later assignment (`=`, `+=`) are fixed text. */
function isCSharpFixedLocal(at: Node, name: string, open: Set<string>): boolean {
  const member = csharpEnclosingMember(at);
  if (!member) return false;
  const decls = csharpNameDeclarations(member, name);
  const decl = decls.length === 1 && decls[0].kind === 'local' ? decls[0].declarator : undefined;
  if (!decl) return false;
  const values: Node[] = [];
  const nameNode = decl.childForFieldName('name');
  const init = decl.namedChildren[decl.namedChildCount - 1];
  if (init && init.id !== nameNode?.id) values.push(init);
  const assigned = new Set<number>();
  for (const asn of member.descendantsOfType('assignment_expression')) {
    const left = asn?.childForFieldName('left');
    const right = asn?.childForFieldName('right');
    if (!asn || !right || left?.type !== 'identifier' || getNodeText(left) !== name) continue;
    assigned.add(asn.id);
    values.push(right);
  }
  if (values.length === 0 || csharpNameWritten(member, name, assigned)) return false;
  const inner = new Set(open).add(name);
  return values.every((v) => isCSharpFixedText(v, inner));
}

/**
 * `Row.Columns`: a member read from a TYPE, which is how shared column lists and
 * table names are written. A PascalCase name can also be a property, and a
 * property can hold outside input (`Request`, `Model`), so the name must not be
 * declared as anything else here, and the class must have no other place to get
 * it from: no base class and no other part.
 */
function isCSharpTypeMember(node: Node): boolean {
  if (node.type !== 'member_access_expression') return false;
  const owner = node.childForFieldName('expression');
  if (owner?.type !== 'identifier') return false;
  const name = getNodeText(owner);
  if (!/^\p{Lu}/u.test(name)) return false;
  const member = csharpEnclosingMember(node);
  if (!member || csharpNameDeclarations(member, name).length > 0) return false;
  for (let t: Node | null = member.parent?.parent ?? null; t; t = parentOf(t)) {
    if (!CSHARP_TYPE_SCOPE_TYPES.has(t.type)) continue;
    if (t.children.some((c) => c !== null && c.type === 'modifier' && getNodeText(c) === 'partial')) return false;
    const bases = t.namedChildren.find((c) => c !== null && c.type === 'base_list');
    if (bases?.namedChildren.some((b) => b !== null && !/^(?:[\w.]+\.)?I\p{Lu}/u.test(getNodeText(b)))) return false;
    if (csharpTypeDeclaresValue(t, name)) return false;
  }
  return true;
}

/** Does the type declare `name` as a field, a property, an event or a primary-constructor parameter? */
function csharpTypeDeclaresValue(type: Node, name: string): boolean {
  const primary = type.childForFieldName('parameters') ??
    type.namedChildren.find((c) => c !== null && c.type === 'parameter_list') ?? null;
  if (primary && csharpNameDeclarations(primary, name).length > 0) return true;
  return (type.childForFieldName('body')?.namedChildren ?? []).some((m) => {
    if (!m || CSHARP_TYPE_SCOPE_TYPES.has(m.type) || m.type === 'enum_declaration') return false;
    if (m.type === 'field_declaration' || m.type === 'event_field_declaration') {
      return m.descendantsOfType('variable_declarator')
        .some((d) => d !== null && getNodeText(d.childForFieldName('name') ?? d) === name);
    }
    return m.type !== 'method_declaration' && getNodeText(m.childForFieldName('name') ?? m) === name;
  });
}
