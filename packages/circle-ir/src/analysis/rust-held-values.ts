/**
 * Rust: which values of the request does a call receive (#2165)?
 *
 *   if let Some(name) = query.strip_prefix("name=") {
 *       Command::new("sh").arg("-c").arg(format!("ls {name}")).output()?;
 *   }
 *
 * Each function is read in the order of its rows, and each name keeps the
 * sources that its value was made of: through patterns (`if let`, `match`,
 * `let (a, b)`), closures, format strings and the methods that add to a text
 * or a command. A length, a comparison, a parsed number and a text in quotes
 * hold nothing of it. What a parameter, `self` or a name of another place
 * holds is not known.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { RUST_HANDLER_RETURN, RUST_ROUTE_ATTR } from './passes/param-source-flow-gate-pass.js';
import type { TaintFlowInfo, TaintSanitizer, TaintSink, TaintSource } from '../types/index.js';

/** The sources a value was made of, by their place in the list; `UNKNOWN` for a value nothing is known about. */
type Held = ReadonlySet<number>;
const UNKNOWN = -1;
const NOTHING: Held = new Set();
const SOMETHING: Held = new Set([UNKNOWN]);

/** Methods that tell something about a value. */
const TELLS = new Set([
  'len', 'is_empty', 'contains', 'contains_key', 'starts_with', 'ends_with', 'eq', 'ne', 'cmp', 'partial_cmp', 'eq_ignore_ascii_case',
  'position', 'count', 'capacity', 'any', 'all', 'is_some', 'is_none', 'is_ok', 'is_err', 'is_some_and', 'is_ok_and', 'is_none_or',
  'is_ascii', 'is_ascii_digit', 'is_ascii_alphabetic', 'is_ascii_alphanumeric', 'is_alphabetic', 'is_alphanumeric', 'is_numeric',
  'is_char_boundary', 'is_match', 'exists', 'is_file', 'is_dir', 'is_absolute', 'is_relative',
]);
/** Methods that hand out a part of their receiver, chosen by the argument. */
const PICKS = new Set(['get', 'get_mut', 'nth', 'remove', 'get_or_insert', 'get_key_value']);
/** Methods that put their arguments into the receiver. */
const FILLS = new Set([
  'push_str', 'push', 'push_back', 'push_front', 'insert', 'insert_str', 'extend', 'extend_from_slice', 'append', 'write_str', 'write_all',
  'replace_range', 'arg', 'args', 'env', 'envs', 'current_dir',
]);
/** Methods whose result is what their closure gives; of the others, a closure gives only a part of it or nothing. */
const MAPS = new Set(['map', 'and_then', 'filter_map', 'flat_map', 'map_or', 'map_or_else', 'fold', 'then', 'map_while']);
/** Methods whose closure is given the error. */
const OF_ERROR = /_err$|_else$/;
const OR_ELSE = new Set(['unwrap_or_else', 'or_else', 'or_insert_with', 'get_or_insert_with']);
/** Parts of an outgoing request beside its address. */
const REQUEST_PARTS = new Set(['body', 'json', 'form', 'header', 'headers', 'query', 'bearer_auth', 'basic_auth', 'multipart', 'timeout']);
const BINDS = new Set(['bind', 'bind_all', 'push_bind']);
/** Methods that take the line breaks out of a text, by the type of sink. */
const ESCAPES: Readonly<Record<string, RegExp>> = { log_injection: /^escape_(?:debug|default|unicode)$/ };
/** `sqlx::query(text)`, whose `execute(&pool)` is given the connection only. */
const QUERY_CHAIN = /^(?:sqlx\s*::\s*)?(?:query|raw_sql)\w*\s*(?:::\s*<[^(]*>\s*)?\(/;
const FORMATS = /^(?:format|format_args|print|println|eprint|eprintln|write|writeln|panic|trace|debug|info|warn|error|log|bail|anyhow|ensure)$/;
/** Macros that give a truth value, and those that bind what they are given to a written query. */
const TELLING_MACROS = /^(?:matches|assert\w*|debug_assert\w*|cfg|query\w*)$/;
const COMPARES = /^(?:[=!<>]=|[<>]|&&|\|\|)$/;
/** Types whose values are no text a client could write. */
const NUMBER_TYPE = /^(?:(?:std::result::|std::option::)?(?:Result|Option)<\s*)?(?:[iuf](?:8|16|32|64|128)|[iu]size|bool|(?:uuid::)?Uuid|(?:std::net::)?(?:Ip|Ipv4|Ipv6|Socket)Addr|(?:\w+::)*(?:NonZero\w+|NaiveDate(?:Time)?|DateTime<.*|Decimal))\b/;
const MAX_DEPTH = 300;

const squeeze = (text: string): string => text.replace(/\s+/g, '').replace(/::/g, '.');
/** `fetch_all` for `sqlx::query(q).fetch_all()`, `info` for `log::info!`, `bind` for `q.bind::<Text, _>`. */
function lastName(path: string): string {
  const called = path.replace(/\(\)$/, '').replace(/!$/, '');
  return (called.endsWith('>') ? called.slice(0, called.lastIndexOf('::<')) : called).split(/\W+/).at(-1) || path;
}
const children = (node: SyntaxNode): SyntaxNode[] => node.namedChildren.filter((c): c is SyntaxNode => c !== null && !/comment$/.test(c.type));

function union(...all: readonly Held[]): Held {
  const given = all.filter(h => h.size > 0);
  if (given.length < 2) return given[0] ?? NOTHING;
  return new Set(given.flatMap(h => [...h]));
}

const toUnknown = (held: Held): Held => (held.size > 0 ? SOMETHING : NOTHING);

interface Name { held: Held; branch: number }
interface Received { receiver: Held; args: readonly Held[] }

/** Functions whose result is their argument in another form; what any other gives for a value is not known. */
const KEEPS = /^(?:[A-Z]\w*|from|new|into|to_string|to_owned|format|from_utf8\w*|from_str|from_slice|decode|url_decode|percent_decode\w*|urldecode|join|concat|max|min|once|from_iter|identity)$/;
/** Types of a parameter whose value is a text. */
const TEXT_TYPE = /\b(?:String|str|Cow|PathBuf|Path)\b/;

/**
 * What reaches a sink: `all` with everything around it, `given` in the
 * arguments it is about. `unmetRows`: the rows of sources that were not found.
 */
interface RustReach { unmetRows: ReadonlySet<number>; all: Held; given: readonly number[] }

/** One reading of a file, for one type of sink. */
class Reading {
  /** What each call was given, by row and name. */
  readonly received = new Map<string, Received[]>();
  /** The sources that were found in the code. */
  readonly met = new Set<number>();
  private scopes: Map<string, Name>[] = [new Map()];
  /** In how many branches and loops the row stands that is read. */
  private branch = 0;
  private depth = 0;
  private inLoop = false;
  private readonly sourcesByRow = new Map<number, { index: number; text: string; variable?: string }[]>();
  /** Parameters that are no text of a request for certain. */
  readonly plain = new Set<number>();
  private readonly cleanersByRow = new Map<number, Set<string>>();

  constructor(private readonly type: string, sources: readonly TaintSource[], sanitizers: readonly TaintSanitizer[]) {
    sources.forEach((source, index) => {
      const text = squeeze((source.location ?? '').replace(/ in \S+$/, ''));
      // `HttpRequest req in handler`
      const words = (source.location ?? '').split(' ');
      const variable = source.variable ?? (source.type === 'interprocedural_param' ? words[words.lastIndexOf('in') - 1] : undefined);
      const row = this.sourcesByRow.get(source.line - 1) ?? [];
      row.push({ index, text, variable });
      this.sourcesByRow.set(source.line - 1, row);
    });
    for (const { line, method, sanitizes } of sanitizers) {
      if (!(sanitizes as readonly string[]).includes(type)) continue;
      const row = this.cleanersByRow.get(line - 1) ?? new Set();
      this.cleanersByRow.set(line - 1, row.add(lastName(method)));
    }
  }

  readFunction(fn: SyntaxNode): void {
    const body = fn.childForFieldName('body');
    if (!body) return;
    this.scopes = [new Map()];
    const isHandler = RUST_HANDLER_RETURN.test(fn.childForFieldName('return_type')?.text ?? '') || attributesOf(fn).some(a => RUST_ROUTE_ATTR.test(a));
    for (const parameter of children(fn.childForFieldName('parameters') ?? fn)) {
      if (parameter.type !== 'parameter') continue;
      const rows = [parameter.startPosition.row, fn.startPosition.row].flatMap(row => this.sourcesByRow.get(row) ?? []);
      const names = namesIn(parameter.childForFieldName('pattern'));
      for (const name of names) {
        const own = rows.filter(s => s.variable === name || (s.variable === undefined && names.length === 1)).map(s => s.index);
        const isText = isHandler && TEXT_TYPE.test(parameter.childForFieldName('type')?.text ?? '');
        for (const index of own) {
          this.met.add(index);
          if (!isText) this.plain.add(index);
        }
        this.declare(name, own.length > 0 ? new Set(own) : SOMETHING);
      }
    }
    this.value(body);
  }

  // --- names --------------------------------------------------------------

  private declare(name: string, held: Held): void {
    this.scopes.at(-1)!.set(name, { held, branch: this.branch });
  }

  private find(name: string): Name | undefined {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const found = this.scopes[i]!.get(name);
      if (found) return found;
    }
    return undefined;
  }

  /** The local a place belongs to: `cmd` for `cmd.arg("-c")`, `user` for `user.name`, `*text`. */
  private ownerOf(node: SyntaxNode | null): Name | undefined {
    let at = node;
    while (at && at.type !== 'identifier') {
      at = at.type === 'call_expression' ? at.childForFieldName('function')
        : at.type === 'field_expression' ? at.childForFieldName('value')
          : /^(?:index|unary|reference|parenthesized|try|await)_expression$|^generic_function$/.test(at.type) ? children(at)[0] ?? null : null;
    }
    return at ? this.find(at.text) : undefined;
  }

  private add(name: Name | undefined, held: Held): void {
    if (name && held.size > 0) name.held = union(name.held, held);
  }

  private inScope<T>(read: () => T, isBranch = false): T {
    this.scopes.push(new Map());
    if (isBranch) this.branch++;
    const result = read();
    if (isBranch) this.branch--;
    this.scopes.pop();
    return result;
  }

  /** `Err(e)` binds no part of the value that the call was given. */
  private bind(pattern: SyntaxNode | null, held: Held): void {
    const isError = /^Err\b/.test(pattern?.text ?? '');
    for (const name of namesIn(pattern)) this.declare(name, isError ? SOMETHING : held);
  }

  /** The value of `node`, and what binds it to a pattern: `(a, b)` one by one. */
  private taken(node: SyntaxNode | null): { held: Held; bindTo: (pattern: SyntaxNode | null) => void } {
    if (node?.type !== 'tuple_expression') {
      const held = this.value(node);
      return { held, bindTo: pattern => this.bind(pattern, held) };
    }
    const each = children(node).map(c => this.value(c));
    const held = union(...each);
    return {
      held,
      bindTo: pattern => {
        const parts = pattern?.type === 'match_pattern' ? children(pattern)[0] ?? null : pattern;
        const places = parts?.type === 'tuple_pattern' ? parts.children.filter((c): c is SyntaxNode => c !== null && !/^(?:[(),]|.*comment)$/.test(c.type)) : [];
        if (places.length === each.length) places.forEach((place, i) => this.bind(place, each[i]!)); else this.bind(pattern, held);
      },
    };
  }

  // --- values -------------------------------------------------------------

  private value(node: SyntaxNode | null | undefined): Held {
    if (!node) return NOTHING;
    if (this.depth >= MAX_DEPTH) return SOMETHING;
    this.depth++;
    const held = (this.readers[node.type] ?? this.parts)(node);
    this.depth--;
    return this.sourceAt(node) ?? held;
  }

  /** The source that this very expression is: `req.query_string()`, `env::var("X")`. */
  private sourceAt(node: SyntaxNode): Held | undefined {
    const here = this.sourcesByRow.get(node.startPosition.row);
    if (!here || !/^(?:call|field|index|macro)/.test(node.type)) return undefined;
    const text = squeeze(node.text);
    const called = node.type === 'call_expression' ? `${squeeze(node.childForFieldName('function')?.text ?? '')}()` : text;
    const found = here.filter(s => s.text === text || s.text === called).map(s => s.index);
    for (const index of found) this.met.add(index);
    return found.length > 0 ? new Set(found) : undefined;
  }

  /** What an expression holds that is made of its parts. */
  private readonly parts = (node: SyntaxNode): Held => union(...children(node).map(c => this.value(c)));
  private readonly first = (node: SyntaxNode): Held => this.value(children(node)[0]);
  private readonly nothing = (): Held => NOTHING;

  private readonly readers: Readonly<Record<string, (node: SyntaxNode) => Held>> = {
    identifier: node => this.find(node.text)?.held ?? (/^[A-Z]/.test(node.text) ? NOTHING : SOMETHING),
    self: () => SOMETHING,
    scoped_identifier: this.nothing,
    function_item: this.nothing,
    shorthand_field_initializer: this.first,
    field_initializer: node => this.value(node.childForFieldName('value')),
    struct_expression: node => this.value(node.childForFieldName('body')),
    field_expression: node => this.value(node.childForFieldName('value')),
    index_expression: node => { children(node).slice(1).forEach(c => this.value(c)); return this.first(node); },
    unary_expression: node => { const held = this.first(node); return node.text.startsWith('!') ? NOTHING : held; },
    type_cast_expression: node => { const held = this.first(node); return NUMBER_TYPE.test(node.childForFieldName('type')?.text ?? '') ? NOTHING : held; },
    binary_expression: node => { const held = this.parts(node); return COMPARES.test(node.childForFieldName('operator')?.text ?? '') ? NOTHING : held; },
    assignment_expression: node => this.assign(node),
    compound_assignment_expr: node => { this.add(this.ownerOf(node.childForFieldName('left')), this.value(node.childForFieldName('right'))); return NOTHING; },
    let_declaration: node => this.declareLet(node),
    let_condition: node => { this.taken(node.childForFieldName('value')).bindTo(node.childForFieldName('pattern')); return NOTHING; },
    expression_statement: node => { const held = this.parts(node); return node.text.endsWith(';') ? NOTHING : held; },
    block: node => this.inScope(() => children(node).reduce<Held>((_, statement) => this.value(statement), NOTHING)),
    if_expression: node => this.inScope(() => {
      this.value(node.childForFieldName('condition'));
      const held = this.inScope(() => this.value(node.childForFieldName('consequence')), true);
      return union(held, this.inScope(() => this.value(node.childForFieldName('alternative')), true));
    }),
    match_expression: node => this.match(node),
    for_expression: node => this.loop(node, () => this.bind(node.childForFieldName('pattern'), this.value(node.childForFieldName('value')))),
    while_expression: node => this.loop(node, () => this.value(node.childForFieldName('condition'))),
    loop_expression: node => this.loop(node, () => undefined),
    return_expression: node => { this.parts(node); return NOTHING; },
    break_expression: node => { this.parts(node); return NOTHING; },
    closure_expression: node => this.closure(node, SOMETHING),
    call_expression: node => this.call(node),
    macro_invocation: node => this.macro(node),
  };

  private declareLet(node: SyntaxNode): Held {
    const pattern = node.childForFieldName('pattern');
    const { bindTo } = this.taken(node.childForFieldName('value'));
    if (NUMBER_TYPE.test(node.childForFieldName('type')?.text ?? '')) this.bind(pattern, NOTHING); else bindTo(pattern);
    for (const name of namesIn(pattern)) this.add(this.find(name), this.unmetAt(node, name));
    if (node.childForFieldName('alternative')) this.inScope(() => this.value(node.childForFieldName('alternative')), true);
    return NOTHING;
  }

  /** The sources that are listed for `name` in a statement, and were not found in its value. */
  private unmetAt(statement: SyntaxNode, name: string): Held {
    const found: number[] = [];
    for (let row = statement.startPosition.row; row <= statement.endPosition.row; row++) {
      for (const source of this.sourcesByRow.get(row) ?? []) if (source.variable === name && !this.met.has(source.index)) found.push(source.index);
    }
    for (const index of found) this.met.add(index);
    return new Set(found);
  }

  private assign(node: SyntaxNode): Held {
    const left = node.childForFieldName('left');
    const held = this.value(node.childForFieldName('right'));
    const name = this.ownerOf(left);
    // In a branch, or for a field, the value from before may stay.
    if (name && left?.type === 'identifier' && name.branch === this.branch) name.held = held;
    else this.add(name, held);
    return NOTHING;
  }

  private match(node: SyntaxNode): Held {
    const { bindTo } = this.taken(node.childForFieldName('value'));
    const arms = children(node.childForFieldName('body') ?? node).filter(c => c.type === 'match_arm');
    return union(...arms.map(arm => this.inScope(() => {
      const pattern = arm.childForFieldName('pattern');
      bindTo(pattern);
      this.value(pattern?.childForFieldName('condition'));
      return this.value(arm.childForFieldName('value'));
    }, true)));
  }

  /** The body is read twice, since a later round sees what an earlier one left; once within another loop. */
  private loop(node: SyntaxNode, head: () => void): Held {
    const isOuter = !this.inLoop;
    this.inLoop = true;
    for (let round = isOuter ? 0 : 1; round < 2; round++) {
      this.inScope(() => { head(); this.value(node.childForFieldName('body')); }, true);
    }
    if (isOuter) this.inLoop = false;
    return node.type === 'loop_expression' ? SOMETHING : NOTHING;
  }

  private closure(node: SyntaxNode, given: Held): Held {
    return this.inScope(() => {
      this.bind(node.childForFieldName('parameters'), given);
      const held = this.value(node.childForFieldName('body'));
      return /\breturn\b/.test(node.text) ? union(held, SOMETHING) : held;
    }, true);
  }

  // --- calls --------------------------------------------------------------

  private note(node: SyntaxNode, name: string, received: Received): void {
    const key = `${node.startPosition.row} ${name}`;
    const here = this.received.get(key);
    if (here) here.push(received); else this.received.set(key, [received]);
  }

  private isCleaner(node: SyntaxNode, name: string): boolean {
    return (ESCAPES[this.type]?.test(name) || this.cleanersByRow.get(node.startPosition.row)?.has(name)) ?? false;
  }

  private call(node: SyntaxNode): Held {
    let callee = node.childForFieldName('function');
    const types = callee?.type === 'generic_function' ? callee.childForFieldName('type_arguments')?.text.slice(1, -1) : undefined;
    if (callee?.type === 'generic_function') callee = callee.childForFieldName('function');
    const object = callee?.type === 'field_expression' ? callee.childForFieldName('value') : null;
    const name = object ? callee!.childForFieldName('field')?.text ?? '' : lastName(callee?.text ?? '');
    const receiver = object ? this.value(object) : callee?.type === 'identifier' ? this.find(callee.text)?.held ?? NOTHING : NOTHING;
    const nodes = children(node.childForFieldName('arguments') ?? node);
    const closures: Held[] = [];
    const args = nodes.map(arg => {
      if (arg.type !== 'closure_expression') return this.value(arg);
      closures.push(this.closure(arg, object && !OF_ERROR.test(name) ? receiver : SOMETHING));
      return NOTHING;
    });
    this.note(node, name, { receiver, args: this.type === 'sql_injection' && QUERY_CHAIN.test(object?.text ?? '') ? [] : args });
    const given = union(...args);
    // `read_line(&mut text)`
    nodes.forEach(arg => {
      if (arg.type === 'reference_expression' && /^&\s*mut\b/.test(arg.text)) this.add(this.ownerOf(arg), union(SOMETHING, receiver, given));
    });
    if (this.isCleaner(node, name) || (name === 'parse' && types !== undefined && NUMBER_TYPE.test(types))) return NOTHING;
    if (!object) return union(receiver, KEEPS.test(name) ? given : toUnknown(given), ...closures);
    if (TELLS.has(name)) return NOTHING;
    if (this.keepsApart(name)) return receiver;
    if (MAPS.has(name) && closures.length > 0) return union(given, ...closures);
    if (OR_ELSE.has(name)) return union(receiver, given, ...closures);
    if (given.size > 0) this.add(this.ownerOf(object), FILLS.has(name) ? given : SOMETHING);
    return union(receiver, receiver.has(UNKNOWN) && !FILLS.has(name) ? toUnknown(given) : given);
  }

  /** Do the arguments of the method stay out of what this type of sink is about? */
  private keepsApart(name: string): boolean {
    if (this.type === 'ssrf') return REQUEST_PARTS.has(name);
    return PICKS.has(name) || (this.type === 'sql_injection' && BINDS.has(name));
  }

  private macro(node: SyntaxNode): Held {
    const name = lastName(node.childForFieldName('macro')?.text ?? '');
    const tree = children(node).find(c => c.type === 'token_tree');
    if (!tree) return NOTHING;
    const held = this.tokens(tree, FORMATS.test(name));
    this.note(node, name, { receiver: NOTHING, args: [held] });
    if (/^write(?:ln)?$/.test(name)) this.add(this.ownerOf(children(tree).find(c => c.type === 'identifier') ?? null), held);
    return TELLING_MACROS.test(name) || this.isCleaner(node, name) ? NOTHING : held;
  }

  /** What the tokens of a macro hold. The parser gives them in a row: `n`, `.`, `len`, `()`. */
  private tokens(tree: SyntaxNode, isFormat: boolean): Held {
    const all: Held[] = [];
    const tokens = tree.children.filter((c): c is SyntaxNode => c !== null);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      const [before, after] = [tokens[i - 1]?.text, tokens[i + 1]];
      if (token.type === 'token_tree') {
        all.push(this.tokens(token, isFormat || (before === '!' && FORMATS.test(tokens[i - 2]?.text ?? ''))));
      } else if (isFormat && /string_literal$/.test(token.type)) {
        for (const [, name] of token.text.replace(/\{\{|\}\}/g, '').matchAll(/\{([a-z_]\w*)(?=[:}])/g)) all.push(this.find(name!)?.held ?? SOMETHING);
      } else if (token.type === 'self') all.push(SOMETHING);
      else if (token.type === 'identifier' && before !== '.' && before !== '::' && !/^(?:::|!)$/.test(after?.text ?? '')) {
        if (after?.type === 'token_tree') {
          // `encode(n)`
          if (this.isCleaner(token, token.text)) i++;
          continue;
        }
        if (after?.text === '=' && tokens[i + 2]?.text !== '=') continue;
        const end = this.endOfChain(tokens, i);
        if (end.isTold) i = end.at;
        else all.push(this.value(token));
      }
    }
    return union(...all);
  }

  /** Does `.trim().len()` after the token at `at` only tell something about it? */
  private endOfChain(tokens: readonly SyntaxNode[], at: number): { at: number; isTold: boolean } {
    let isTold = false;
    let i = at;
    while (tokens[i + 1]?.text === '.' && tokens[i + 2]) {
      i += 2;
      const name = tokens[i]!.text;
      // `parse::<u32>()`
      if (tokens[i + 1]?.text === '::' && tokens[i + 2]?.text === '<') {
        isTold ||= name === 'parse' && NUMBER_TYPE.test(tokens[i + 3]?.text ?? '');
        while (tokens[i + 1] && !/>$/.test(tokens[i]!.text)) i++;
      }
      if (tokens[i + 1]?.type === 'token_tree') { isTold ||= TELLS.has(name) || this.isCleaner(tokens[i]!, name); i++; }
    }
    return { at: i, isTold };
  }
}

/** `#[get("/<name>")]` above a function. */
function attributesOf(fn: SyntaxNode): string[] {
  const found: string[] = [];
  for (let at = fn.previousNamedSibling; at && /^(?:attribute_item|.*comment)$/.test(at.type); at = at.previousNamedSibling) found.push(at.text);
  return found;
}

/** The names a pattern binds: `Some(a)`, `(a, _)`, `User { name, id: n }`, `all @ [..]`. */
function namesIn(pattern: SyntaxNode | null): string[] {
  const names: string[] = [];
  const read = (node: SyntaxNode): void => {
    if (/^(?:shorthand_field_)?identifier$/.test(node.type)) {
      if (!/^[A-Z]/.test(node.text)) names.push(node.text);
      return;
    }
    const skipped = [node.childForFieldName('type'), node.childForFieldName('condition')].map(c => c?.id);
    for (const child of children(node)) if (!skipped.includes(child.id) && !/^(?:scoped_identifier|field_identifier|mutable_specifier)$|_literal$/.test(child.type)) read(child);
  };
  if (pattern) read(pattern);
  return names;
}

/**
 * What reaches each sink of a Rust file. Undefined for a sink whose call is in
 * no function that was read, and when a source on its row was not found.
 */
function rustReach(
  root: SyntaxNode, sources: readonly TaintSource[], sanitizers: readonly TaintSanitizer[],
): (sink: TaintSink) => RustReach | undefined {
  const functions = root.descendantsOfType('function_item').filter((f): f is SyntaxNode => f !== null);
  const readings = new Map<string, { reading: Reading; unmetRows: ReadonlySet<number> }>();
  return sink => {
    let read = readings.get(sink.type);
    if (!read) {
      const reading = new Reading(sink.type, sources, sanitizers);
      for (const fn of functions) reading.readFunction(fn);
      readings.set(sink.type, read = { reading, unmetRows: new Set(sources.filter((_, i) => !reading.met.has(i)).map(s => s.line)) });
    }
    const { received, plain } = read.reading;
    const calls = received.get(`${sink.line - 1} ${lastName(sink.method ?? '')}`);
    if (!calls || read.unmetRows.has(sink.line)) return undefined;
    const positions = sink.argPositions ?? [];
    return {
      unmetRows: read.unmetRows,
      all: union(...calls.flatMap(c => [c.receiver, ...c.args])),
      given: [...union(...calls.flatMap(c => (c.args.length === 0 ? [c.receiver] : c.args.filter((_, i) => positions.length === 0 || positions.includes(i)))))]
        .filter(index => !plain.has(index) || sources[index]?.type !== 'interprocedural_param'),
    };
  };
}

/** Is the sink a request that is sent, or an answer that no browser shows as a page? */
function isOutgoing(sink: TaintSink): boolean {
  const chain = sink.location ?? '';
  if (sink.type === 'ssrf') return lastName(sink.method ?? '') === 'send';
  if (sink.type !== 'xss') return false;
  const shownAs = /content_type\(\s*"([^"]*)"/.exec(chain)?.[1];
  return /^(?:self\.)?(?:reqwest|\w*client|req|request|req\w*_?builder)\b/i.test(chain) || (shownAs !== undefined && !/html|svg/.test(shownAs));
}

/** Puts the flows of a Rust file right: see `rustFlows`. */
export type RustFlows = (flows: TaintFlowInfo[], sources: readonly TaintSource[], sinks: readonly TaintSink[], sanitizers: readonly TaintSanitizer[]) => TaintFlowInfo[];

/**
 * Takes out the flows to a call that is given nothing of any source, and adds
 * one for a source that reaches a call for which no flow is listed.
 */
export function rustFlows(root: SyntaxNode, language: string): RustFlows | undefined {
  if (language !== 'rust') return undefined;
  return (flows, sources, sinks, sanitizers) => {
    const reachOf = rustReach(root, sources, sanitizers);
    const keyOf = (line: number, type: string): string => `${line} ${type}`;
    const reached = new Map<string, { sink: TaintSink; reach: RustReach | undefined }[]>();
    for (const sink of sinks) {
      const key = keyOf(sink.line, sink.type);
      const here = reached.get(key) ?? [];
      here.push({ sink, reach: reachOf(sink) });
      reached.set(key, here);
    }
    const kept = flows.filter(f => {
      const here = reached.get(keyOf(f.sink_line, f.sink_type));
      return !here || here.some(({ reach }) => !reach || reach.all.size > 0 || reach.unmetRows.has(f.source_line));
    });
    const listed = new Set(kept.map(f => keyOf(f.sink_line, f.sink_type)));
    for (const [key, here] of reached) {
      if (listed.has(key)) continue;
      const added = new Set<number>();
      for (const { sink, reach } of here) {
        for (const index of (!isOutgoing(sink) && reach?.given) || []) {
          const source = sources[index];
          if (!source || added.has(source.line)) continue;
          added.add(source.line);
          kept.push({
            source_line: source.line, sink_line: sink.line, source_type: source.type, sink_type: sink.type,
            path: [
              { variable: source.variable ?? lastName(source.location ?? ''), line: source.line, type: 'source' },
              { variable: lastName(sink.method ?? ''), line: sink.line, type: 'sink' },
            ],
            confidence: source.confidence * sink.confidence * 0.7, sanitized: false,
          });
        }
      }
    }
    return kept;
  };
}
