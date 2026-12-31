/**
 * Python: does `session.execute(q)` run a statement built with SQLAlchemy?
 *
 * `select(User).where(User.name == name)` binds `name`; the statement object
 * has no text a value could break out of. Older versions take a plain string as
 * SQL wherever a column or a condition is expected (`order_by(name)`), so every
 * argument there has to be of a form that is listed here. SQL text also comes
 * in through `text()`, `literal_column()` and the few calls that take raw
 * fragments: a function that uses one of those, or names something that does,
 * is not judged.
 */
import { balancedEnd, expressionAt, skipLiteral } from './passes/_source-text.js';
import { pythonCodeOnly } from './python-imported-name.js';
import { pythonBlocks, pythonNameValues } from './python-name-values.js';

const IMPORT_RE = /^[ \t]*(?:from|import)[ \t]+(?:sqlalchemy|sqlmodel)\b/m;
const FROM_RE = /^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^()]*\)|[^\n]*)/gm;
const MODULE_RE = /^[ \t]*import[ \t]+(?:sqlalchemy|sqlmodel)(?:\.\w+)*(?:[ \t]+as[ \t]+(\w+))?/gm;

/** Calls that put a string into the statement as SQL. */
const RAW_SQL = 'text|literal_column|TextClause|DDL|quoted_name|from_statement|prefix_with|suffix_with|with_hint|with_statement_hint|op|bool_op|custom_op|extract';
const RAW_SQL_RE = new RegExp(`\\b(?:${RAW_SQL})\\s*\\(|\\bis_literal\\b`);
/** Under another name it is not seen where it is used. */
const RAW_SQL_RENAMED_RE = new RegExp(`\\bimport\\b[^\\n]*\\b(?:${RAW_SQL})\\s+as\\b|=\\s*(?:\\w+\\.)*(?:text|literal_column|TextClause|DDL)\\s*(?:$|[\\n;,)])`);

/** Start a statement. */
const ROOTS: ReadonlySet<string> = new Set(['select', 'insert', 'update', 'delete', 'union', 'union_all', 'intersect', 'except_']);

/** Statement methods that return a statement and expect columns, conditions or tables. */
const COLUMN_CHAIN: ReadonlySet<string> = new Set([
  'where', 'filter', 'having', 'join', 'outerjoin', 'join_from', 'select_from', 'order_by', 'group_by', 'distinct', 'with_only_columns',
  'add_columns', 'returning', 'on_conflict_do_nothing', 'on_conflict_do_update', 'union', 'union_all',
]);
/** Statement methods that take values, numbers, loader options or a name; a string there is never SQL. */
const VALUE_CHAIN: ReadonlySet<string> = new Set([
  'filter_by', 'options', 'limit', 'offset', 'values', 'correlate', 'execution_options', 'with_for_update',
  'exists', 'scalar_subquery', 'subquery', 'cte', 'alias',
]);

/** Of SQLAlchemy, around columns and conditions. */
const AROUND_COLUMNS: ReadonlySet<string> = new Set([
  'or_', 'and_', 'not_', 'desc', 'asc', 'nullslast', 'nullsfirst', 'nulls_last', 'nulls_first', 'distinct', 'exists', 'aliased', 'col',
]);
/** Methods of a column, or of a condition; what they are given is bound. */
const COLUMN_METHODS: ReadonlySet<string> = new Set([
  'in_', 'not_in', 'notin_', 'is_', 'is_not', 'isnot', 'is_distinct_from', 'like', 'ilike', 'not_like', 'not_ilike', 'notlike', 'notilike',
  'contains', 'startswith', 'endswith', 'icontains', 'istartswith', 'iendswith', 'between', 'any', 'has', 'desc', 'asc', 'nulls_last', 'nulls_first', 'nullslast', 'nullsfirst', 'label',
  'of_type', 'and_', 'distinct', 'overlap',
]);
/** Keywords that hold a condition themselves; every other keyword names a column or an option. */
const CONDITION_KEYWORD_RE = /^(?:\w*clauses?|onclause|where|index_where|entities|columns|criteria|criterion|order_by|group_by|having|from_obj|distinct|prefixes|suffixes)$/;

/** `a, b(c, d)` → `a` and `b(c, d)`, on one row each; empty ones are left out. */
function splitArguments(args: string): string[] {
  const text = args.replace(/\n/g, ' ');
  const found: string[] = [];
  for (let at = 0; at < text.length;) {
    const argument = expressionAt(text, at);
    if (argument.trim()) found.push(argument.trim());
    at += argument.length + 1;
  }
  return found;
}

/** The parts of `text` between the signs `at` finds outside of brackets and strings. */
function splitAt(text: string, sign: RegExp): string[] {
  const parts: string[] = [];
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipLiteral(text, i) - 1; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { i = balancedEnd(text, i) - 1; continue; }
    sign.lastIndex = i;
    const m = sign.exec(text);
    if (!m) continue;
    parts.push(text.slice(from, i));
    i += m[0].length - 1;
    from = i + 1;
  }
  parts.push(text.slice(from));
  return parts;
}

/**
 * The functions that write SQL text, and those that name one of them or an
 * attribute it sets; undefined where the text is not inside a function, or in
 * one that Python calls by itself.
 */
function writersOfSqlText(blank: string): Set<string> | undefined {
  const writers = new Set<string>();
  if (!RAW_SQL_RE.test(blank)) return writers;
  const rows = blank.split('\n');
  const inside = new Set<number>();
  const defs = pythonBlocks(blank, 'def').map((def) => {
    for (let row = def.from; row <= def.to; row++) inside.add(row);
    return { name: def.name, text: rows.slice(def.from - 1, def.to).join('\n') };
  });
  if (RAW_SQL_RE.test(rows.filter((_, i) => !inside.has(i + 1)).join('\n'))) return undefined;
  const namedIn = new Map<string, typeof defs>();
  for (const def of defs) {
    for (const word of new Set(def.text.match(/[A-Za-z_]\w*/g))) {
      const there = namedIn.get(word);
      if (there) there.push(def); else namedIn.set(word, [def]);
    }
  }
  const defined = new Set(defs.map((def) => def.name));
  const read = new Set<(typeof defs)[number]>();
  // What such a function calls may be handed the text.
  const called = new Set<string>();
  const queue = defs.filter((def) => RAW_SQL_RE.test(def.text));
  for (let def; (def = queue.pop());) {
    if (read.has(def)) continue;
    read.add(def);
    if (/^__/.test(def.name)) return undefined;
    const attributes = [...def.text.matchAll(/\.[ \t]{0,9}(\w+)[ \t]{0,9}(?::[^=\n]{0,200})?[-+|&]?=(?!=)/g)].map((m) => m[1]);
    const shared = [...def.text.matchAll(/\b(?:global|nonlocal)[ \t]+([^\n]*)/g)].flatMap((m) => m[1].match(/\w+/g) ?? []);
    const nested = [...def.text.matchAll(/\bdef[ \t]+(\w+)/g)].map((m) => m[1]);
    for (const m of def.text.matchAll(/\b(\w+)[ \t]{0,9}\(/g)) if (defined.has(m[1])) called.add(m[1]);
    for (const name of [...nested, ...attributes, ...shared]) {
      if (writers.has(name)) continue;
      writers.add(name);
      queue.push(...(namedIn.get(name) ?? []));
    }
  }
  for (const name of called) writers.add(name);
  return writers;
}

/** The code of a function, its parameters, and the values its names are set to. */
interface Scope { start: number; text: string; params: string; valuesOf: (name: string) => number[] | undefined; decided: Map<string, boolean>; code: string; loopNames: Map<string, boolean> }

/** `name` in `(self, name: str = "")`, and not the type in `(user: User)`. */
function isParameter(name: string, scope: Scope): boolean {
  return new RegExp(`[(,] ?\\*{0,2} ?${name} ?[:,=)]`).test(scope.params);
}

class StatementReader {
  /** `sa` of `import sqlalchemy as sa`, and `from sqlalchemy import orm`. */
  private readonly modules = new Set<string>();
  /** Names imported from SQLAlchemy. */
  private readonly own: ReadonlySet<string>;
  /** Names imported from elsewhere. */
  private readonly imported = new Set<string>();

  constructor(private readonly code: string, private readonly blank: string, private readonly writers: ReadonlySet<string>) {
    const named = new Set<string>();
    for (const m of blank.matchAll(MODULE_RE)) this.modules.add(m[1] ?? 'sqlalchemy').add('sqlmodel');
    for (const m of blank.matchAll(FROM_RE)) {
      const ofLibrary = /^(?:sqlalchemy|sqlmodel)(?:\.|$)/.test(m[1]);
      for (const part of m[2].replace(/[()\\]/g, ' ').split(',')) {
        const [name, as, alias] = part.trim().split(/\s+/);
        if (!name) continue;
        if (!ofLibrary) this.imported.add(as === 'as' ? alias : name);
        else if (as !== 'as' || alias === name) named.add(name);
      }
    }
    for (const module of ['orm', 'sql', 'func']) if (named.has(module)) this.modules.add(module);
    // A method called `update` does not hide the function of that name.
    const rest = blank.replace(FROM_RE, (row) => row.replace(/[^\n]/g, ' ')).replace(/^[ \t]+(?:async[ \t]+)?def[ \t]+\w+/gm, '');
    const valuesOf = pythonNameValues(rest);
    this.own = new Set([...named].filter((name) => !this.imported.has(name) && valuesOf(name)?.length === 0));
  }

  /** Does the function hold SQL text, or name something that does? */
  writesText(scope: Scope): boolean {
    return this.writers.size > 0 && this.writers.has(/\bdef[ \t]+(\w+)/.exec(scope.params)?.[1] ?? '');
  }

  /** The function around `line` (from 0), whole. */
  scopeAt(line: number): Scope | undefined {
    const lines = this.blank.split('\n');
    const indentOf = (row: string): number => /^\s*/.exec(row)![0].length;
    let def = line;
    const indent = indentOf(lines[line] ?? '');
    while (def >= 0 && !(/^\s*(?:async\s+)?def\s/.test(lines[def]) && indentOf(lines[def]) < indent)) def--;
    return def < 0 ? undefined : this.scopeFrom(lines.slice(0, def).join('\n').length + (def > 0 ? 1 : 0));
  }

  private readonly scopes = new Map<number, Scope>();

  private scopeFrom(start: number): Scope {
    let scope = this.scopes.get(start);
    if (!scope) this.scopes.set(start, (scope = this.readScope(start)));
    return scope;
  }

  private readScope(start: number): Scope {
    const body = this.blank.slice(start);
    const indent = /^[ \t]*/.exec(body)![0].length;
    const params = body.slice(0, balancedEnd(body, body.indexOf('(')));
    let stop = body.length;
    for (let i = params.length; i < body.length; i++) {
      if ('([{'.includes(body[i])) { i = balancedEnd(body, i) - 1; continue; }
      if (body[i] !== '\n' || body[i - 1] === '\\') continue;
      const row = /^[ \t]*(?=[^\s#])/.exec(body.slice(i + 1, i + 400));
      if (row && row[0].length <= indent) { stop = i; break; }
    }
    const text = this.code.slice(start + params.length, start + stop);
    // Without the imports in it, which `imported` and `own` know.
    const code = pythonCodeOnly(text).replace(FROM_RE, (row) => row.replace(/[^\n]/g, ' '));
    return { start, text, params: params.replace(/\s+/g, ' '), valuesOf: pythonNameValues(code), decided: new Map(), code, loopNames: new Map() };
  }

  /** `select(` or `sa.select(` at the start of `e`, meant as SQLAlchemy's: the name, and where its bracket opens. */
  private libraryCall(e: string): { name: string; open: number } | undefined {
    const m = /^((?:\w+\s*\.\s*)*)(\w+)\s*\(/.exec(e);
    if (!m) return undefined;
    const path = /^\w*/.exec(m[1])![0];
    return (path ? this.modules.has(path) : this.own.has(m[2])) ? { name: m[2], open: m[0].length - 1 } : undefined;
  }

  /**
   * Is the expression a statement? `scope` is the whole function, read for the
   * assignments of a name; `open` are the names and helpers being decided
   * already (`q = q.limit(n)` says nothing on its own).
   */
  isStatement(expression: string, scope: Scope, open: ReadonlySet<string>): boolean {
    let e = expression.trim();
    if (e.startsWith('(') && balancedEnd(e, 0) === e.length) e = e.slice(1, -1).trim();
    const root = this.libraryCall(e);
    if (root) {
      const end = balancedEnd(e, root.open);
      return ROOTS.has(root.name) && this.allBound(e.slice(root.open + 1, end - 1), scope, open) && this.onlyChain(e.slice(end), scope, open);
    }

    const helper = /^(self\s*\.\s*)?([A-Za-z_]\w*)\s*\(/.exec(e);
    if (helper) {
      const end = balancedEnd(e, helper[0].length - 1);
      return this.onlyChain(e.slice(end), scope, open) && this.returnsStatement(helper[2], helper[1] ? this.classAround(scope.start) : undefined, open);
    }

    // `users.update()` on a `Table`.
    const ofTable = /^([A-Za-z_]\w*)\s*\.\s*(\w+)\s*\(/.exec(e);
    if (ofTable && /^(?:select|insert|update|delete)$/.test(ofTable[2]) && this.isTable(ofTable[1], scope)) {
      const end = balancedEnd(e, ofTable[0].length - 1);
      return this.allBound(e.slice(ofTable[0].length, end - 1), scope, open) && this.onlyChain(e.slice(end), scope, open);
    }

    const name = /^[A-Za-z_]\w*/.exec(e)?.[0];
    if (!name || !this.onlyChain(e.slice(name.length), scope, open)) return false;
    return open.has(name) || this.nameIsStatement(name, scope, open);
  }

  private isTable(name: string, scope: Scope): boolean {
    const values = scope.valuesOf(name);
    return !!values?.length && values.every((at) => /^(?:Table|table)$/.test(this.libraryCall(expressionAt(scope.text, at).trim())?.name ?? ''));
  }

  /** Are the calls that follow a statement all statement methods, up to the end of the expression? */
  private onlyChain(rest: string, scope: Scope, open: ReadonlySet<string>): boolean {
    let at = 0;
    while (rest.slice(at).trim() !== '') {
      const call = /^\s*\.\s*(\w+)\s*\(/.exec(rest.slice(at));
      if (!call || !(COLUMN_CHAIN.has(call[1]) || VALUE_CHAIN.has(call[1]))) return false;
      const end = balancedEnd(rest, at + call[0].length - 1);
      if (COLUMN_CHAIN.has(call[1]) && !this.allBound(rest.slice(at + call[0].length, end - 1), scope, open)) return false;
      at = end;
    }
    return true;
  }

  private allBound(args: string, scope: Scope, open: ReadonlySet<string>): boolean {
    return splitArguments(args).every((argument) => {
      const keyword = /^(\w+)\s*=(?!=)\s*/.exec(argument);
      if (keyword && !CONDITION_KEYWORD_RE.test(keyword[1])) return true;
      return this.isBound(argument.slice(keyword?.[0].length ?? 0), scope, open);
    });
  }

  /**
   * Is this a column, a table, a condition or a number, and no string in any
   * case? `User.name == name` is a condition whatever stands on its sides.
   */
  private isBound(expression: string, scope: Scope, open: ReadonlySet<string>, depth = 0): boolean {
    let e = expression.trim();
    if (depth > 8 || e === '') return false;
    const inside = (part: string): boolean => this.isBound(part, scope, open, depth + 1);
    while (/^[~*(]/.test(e)) {
      if (e[0] !== '(') e = e.slice(1).trim();
      else if (balancedEnd(e, 0) === e.length) e = e.slice(1, -1).trim();
      else break;
    }
    if (splitArguments(e).length > 1) return splitArguments(e).every(inside);
    if (splitAt(e, /(?<!\w)(?:if|else|or|and|lambda)(?!\w)/y).length > 1) return false;
    const parts = splitAt(e, /[&|]/y);
    if (parts.length > 1) return parts.every(inside);
    const sides = splitAt(e, /[=!]=|(?<![<>])[<>]=?(?![<>])/y);
    if (sides.length > 1) return sides.some((side) => this.isColumnSide(side.trim(), scope, open, depth));
    if (/^(?:\d+|True|False|None)$/.test(e)) return true;
    if (e.startsWith('[') && balancedEnd(e, 0) === e.length) {
      // `[User.id == i for i in ids]`: the condition in front of the loop; with two outcomes, both.
      const [element, ...loops] = splitAt(e.slice(1, -1).replace(/\n/g, ' '), /(?<!\w)(?:async +)?for(?!\w)/y);
      if (loops.length === 0) return splitArguments(e.slice(1, -1)).every(inside);
      const outcomes = splitAt(element, /(?<!\w)(?:if|else)(?!\w)/y);
      return (outcomes.length === 1 || outcomes.length === 3) && outcomes.filter((_, i) => i !== 1).every(inside);
    }
    if (e.startsWith('(')) return inside(e.slice(0, balancedEnd(e, 0))) && this.onlyColumnMethods(e.slice(balancedEnd(e, 0)), scope, open); // `(User.a == b).desc()`
    if (this.isStatement(e, scope, open)) return true;
    const call = this.libraryCall(e);
    if (call) {
      const end = balancedEnd(e, call.open);
      const bound = /^(?:\w+\s*\.\s*)?func\s*\./.test(e) || call.name === 'literal' || call.name === 'Table' || call.name === 'table'
        || (AROUND_COLUMNS.has(call.name) && splitArguments(e.slice(call.open + 1, end - 1)).every(inside));
      return bound && this.onlyColumnMethods(e.slice(end), scope, open);
    }
    const column = /^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*(?!\s*\(|\w))*/.exec(e)?.[0];
    return !!column && this.isColumn(column.replace(/\s/g, '').split('.'), scope, open, depth) && this.onlyColumnMethods(e.slice(column.length), scope, open);
  }

  /** One side of a comparison that is a column for certain, so that the other side is bound. */
  private isColumnSide(side: string, scope: Scope, open: ReadonlySet<string>, depth: number): boolean {
    let e = side;
    while (e.startsWith('(')) e = e.slice(1).trim();
    if (/^getattr\s*\(/.test(e) || this.libraryCall(e)) return true;
    const column = /^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*(?!\s*\(|\w))*(?!\s*\(|\w)/.exec(e)?.[0];
    if (!column) return false;
    const path = column.replace(/\s/g, '').split('.');
    // `User.raw(name)` is a method of the model, `User.a.lower()` one of a column.
    if (path.length <= (path[0] === 'self' || path[0] === 'cls' ? 2 : 1) && /^\s*\.\s*\w+\s*\(/.test(e.slice(column.length)) && !scope.valuesOf(path[0])?.length) return false;
    const values = scope.valuesOf(path[0]);
    // `for model in models: … model.hidden == flag`: a field of an object; a text has none.
    if (!values && path.length === 2 && !isParameter(path[0], scope) && this.isOnlyLoopName(path[0], scope)) return true;
    if (values?.length && !open.has(path[0]) && values.every((at) => /^\s*getattr\s*\(/.test(scope.text.slice(at)))) return true;
    return this.isColumn(path, scope, open, depth);
  }

  /** Is the name bound by `for name in …` and by nothing else? */
  private isOnlyLoopName(name: string, scope: Scope): boolean {
    let answer = scope.loopNames.get(name);
    if (answer === undefined) {
      const loop = new RegExp(`\\bfor\\s+${name}\\s+in\\b`, 'g');
      answer = loop.test(scope.code) && pythonNameValues(scope.code.replace(loop, ' '))(name)?.length === 0;
      scope.loopNames.set(name, answer);
    }
    return answer;
  }

  private onlyColumnMethods(rest: string, scope: Scope, open: ReadonlySet<string>): boolean {
    let at = 0;
    while (rest.slice(at).trim() !== '') {
      const call = /^\s*\.\s*(\w+)\s*\(/.exec(rest.slice(at));
      if (!call || !COLUMN_METHODS.has(call[1])) return false;
      const end = balancedEnd(rest, at + call[0].length - 1);
      if (/^(?:any|has|and_|of_type)$/.test(call[1]) && !this.allBound(rest.slice(at + call[0].length, end - 1), scope, open)) return false;
      at = end;
    }
    return true;
  }

  /** Is a list also given to a call or to another name, where it can be filled? */
  private isFilledElsewhere(list: string, scope: Scope): boolean {
    const code = pythonCodeOnly(scope.text);
    if (new RegExp(`(?<![\\w.])${list}\\s*\\.\\s*(?!(?:append|extend|insert|pop|clear|remove|reverse|copy)\\s*\\()`).test(code)) return true;
    return [...code.matchAll(new RegExp(`(?:([\\w.]*)\\s*\\(|[,=\\[{:])\\s*${list}\\s*(?=[,)\\]}\\n;]|$)`, 'g'))]
      .some((m) => !/(?:^|\.)(?:len|bool|any|all|and_|or_|where|filter)$/.test(m[1] ?? ''));
  }

  /** Is every value of `self.name` in the file a parameter, or a column or a table? */
  private attributeIsSafe(name: string): boolean {
    const known = this.attributes.get(name);
    if (known !== undefined) return known;
    this.attributes.set(name, false); // while it is read: `self.model = self.model` says nothing
    const safe = this.readsAttribute(name);
    this.attributes.set(name, safe);
    return safe;
  }

  private readonly attributes = new Map<string, boolean>();

  private readsAttribute(name: string): boolean {
    return [...this.blank.matchAll(new RegExp(`\\b(?:self|cls)\\s*\\.\\s*${name}\\s*(?::[^=\\n]*)?=(?!=)`, 'g'))].every((m) => {
      const scope = this.scopeAt(this.blank.slice(0, m.index).split('\n').length - 1);
      const value = expressionAt(this.code, m.index + m[0].length).trim();
      return !!scope && !this.writesText(scope) && ((/^\w+$/.test(value) && isParameter(value, scope) && scope.valuesOf(value)?.length === 0) || this.isBound(value, scope, new Set()));
    });
  }

  /** `User`, `User.name`, `self.model.id`, `users.c.name`, or a name of the function that holds one. */
  private isColumn(path: string[], scope: Scope, open: ReadonlySet<string>, depth: number): boolean {
    const [root, ...rest] = path;
    if (root === 'cls' && rest.length === 0) return true;
    if (root === 'self' || root === 'cls') return (/^_?\w*(?:model|table|entity)$/i.test(rest[0] ?? '') || /^[A-Z]/.test(rest[0] ?? '')) && this.attributeIsSafe(rest[0]);
    const values = scope.valuesOf(root);
    if (!values) return false;
    if (values.length > 0) {
      const inner = new Set([...open, root]);
      for (const m of scope.text.matchAll(new RegExp(`(?<![\\w.])${root}\\s*\\.\\s*(?:append|extend|insert)\\s*\\(`, 'g'))) {
        const from = m.index + m[0].length;
        if (!this.allBound(scope.text.slice(from, balancedEnd(scope.text, from - 1) - 1), scope, inner)) return false;
      }
      if (values.some((at) => /^\s*\[/.test(scope.text.slice(at))) && this.isFilledElsewhere(root, scope)) return false;
      return !open.has(root) && values.every((at) => this.isBound(expressionAt(scope.text, at), scope, inner, depth + 1));
    }
    if (isParameter(root, scope)) {
      return new RegExp(`(?<![\\w.])${root}\\s*:\\s*(?:(?:\\w+\\.)*(?:type|Type)\\s*\\[|(?:\\w+\\.)*_?(?:ColumnExpressionArgument|ColumnElement|InstrumentedAttribute)\\b)`).test(scope.params);
    }
    // A class, a table, or a name of another file, which no request sets.
    return /^_?[A-Z]/.test(root) || (this.imported.has(root) && (rest.length === 0 || rest[0] === 'c' || /^[A-Z]/.test(rest[0])));
  }

  private nameIsStatement(name: string, scope: Scope, open: ReadonlySet<string>): boolean {
    if (open.size > 0) return this.readsAsStatement(name, scope, open);
    let answer = scope.decided.get(name);
    if (answer === undefined) scope.decided.set(name, (answer = this.readsAsStatement(name, scope, open)));
    return answer;
  }

  private readsAsStatement(name: string, scope: Scope, open: ReadonlySet<string>): boolean {
    const inner = new Set([...open, name]);
    const given = new RegExp(`(?<![\\w.])${name}\\s*:\\s*(?:\\w+\\.)*(?:Select|Update|Delete|Insert)\\b`).test(scope.params);
    if (!given && isParameter(name, scope)) return false;
    const values = scope.valuesOf(name);
    if (!values) return false;
    let started = given;
    for (const at of values) {
      const value = expressionAt(scope.text, at);
      if (!this.isStatement(value, scope, inner)) return false;
      if (!new RegExp(`^\\s*\\(?\\s*${name}\\b`).test(value)) started = true;
    }
    return started;
  }

  /** Where the class around the function at `start` begins; -1 without one. */
  private classAround(start: number): number {
    let at = this.classes.get(start);
    if (at === undefined) this.classes.set(start, (at = this.findsClass(start)));
    return at;
  }

  private readonly classes = new Map<number, number>();

  private findsClass(start: number): number {
    let indent = /^[ \t]*/.exec(this.blank.slice(start))![0].length;
    const rows = [...this.blank.slice(0, start).matchAll(/^([ \t]*)(?=[^\s#])(class\b)?/gm)].reverse();
    for (const row of rows) {
      if (row[1].length >= indent) continue;
      if (row[2]) return row.index;
      indent = row[1].length;
    }
    return -1;
  }

  /** Does a decorator stand above the function at `def` that can change what it returns? */
  private isWrapped(def: number): boolean {
    const above = this.blank.slice(0, def);
    const at = Math.max(above.lastIndexOf('\n@'), above.startsWith('@') ? 0 : -1, ...[...above.matchAll(/\n[ \t]+@/g)].slice(-1).map((m) => m.index));
    if (at < 0) return false;
    const from = above.indexOf('@', at) + 1;
    const decorator = expressionAt(above, from);
    if (above.slice(from + decorator.length).trim() !== '') return false;
    return !/^\s*(?:staticmethod|classmethod)\s*$/.test(decorator) || this.isWrapped(at + 1);
  }

  /** A function of this file (`owner` undefined), or a method of the class at `owner`, whose every `return` is a statement. */
  private returnsStatement(helper: string, owner: number | undefined, open: ReadonlySet<string>): boolean {
    const key = `${helper}()`;
    if (open.has(key)) return false;
    const defs = [...this.blank.matchAll(new RegExp(`^[ \\t]*(?:async[ \\t]+)?def[ \\t]+${helper}[ \\t]*(?:\\[[^\\]\\n]*\\][ \\t]*)?\\(`, 'gm'))];
    if (defs.length !== 1) return false;
    if (owner === undefined ? this.imported.has(helper) || !/^(?:async|def)/.test(defs[0][0]) : owner < 0 || this.classAround(defs[0].index) !== owner) return false;
    if (this.isWrapped(defs[0].index)) return false;
    const scope = this.scopeFrom(defs[0].index);
    if (this.writesText(scope)) return false;
    const returns = [...pythonCodeOnly(scope.text).matchAll(/(?<!\w)return\b[ \t]*/g)];
    return returns.length > 0 && returns.every((r) => this.isStatement(expressionAt(scope.text, r.index + r[0].length), scope, new Set([key])));
  }
}

/** A test for "the first argument of `execute(` on this line is a built statement", for one file. */
export function builtStatementReader(source: string): ((line: number) => boolean) | undefined {
  if (!IMPORT_RE.test(source)) return undefined;
  const code = pythonCodeOnly(source, 'keep');
  const blank = pythonCodeOnly(source);
  if (RAW_SQL_RENAMED_RE.test(blank)) return undefined;
  const writers = writersOfSqlText(blank);
  if (!writers) return undefined;
  const lines = blank.split('\n');
  const reader = new StatementReader(code, blank, writers);
  return line => {
    const text = lines[line - 1] ?? '';
    const calls = [...text.matchAll(/\.\s*execute\s*\(/g)];
    if (calls.length !== 1) return false;
    const scope = reader.scopeAt(line - 1);
    if (!scope || reader.writesText(scope)) return false;
    const from = lines.slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0) + calls[0].index + calls[0][0].length;
    return reader.isStatement(expressionAt(code, from), scope, new Set());
  };
}
