/**
 * JS/TS calls that share a name with a dangerous one:
 *
 *   Promise.resolve(response.body)     // not `dns.promises.resolve`
 *   _.find(clients, { token })         // a search in memory, not in a database
 *   html`<p>${question}</p>`           // lit escapes what it fills in
 *   box.append(...panel.children)      // moves nodes, parses no markup
 *   spawn(process.env.EDITOR || 'vi')  // the user's own editor
 *   seen.set(id, req.query.v)          // a Map that is gone when the function returns
 *   db.query(sql, [id])                // bound values beside a text of the program
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';
import { isFixedJsText } from './js-fixed-text.js';
import { isLocalMapWrite } from './js-local-map.js';

const LODASH_RE = /^lodash(?:-es)?$/;
const LIT_RE = /^(?:lit|lit-html|lit-element|@lit\/[\w-]+)(?:\/|$)/;
/** lit's own way to fill in markup, or a word that belongs to it. */
const LIT_RAW_RE = /\bunsafe/i;
/** Attributes that hold text only; not an address, a style, or a property a component may read as markup. */
const TEXT_ATTRIBUTE_RE = /^(?:[@?][\w:.-]+|\.(?:value|checked|selected|disabled)|(?:aria|data)-[\w-]+|class|id|title|alt|name|value|placeholder|label|for|role|part|slot|lang|dir|width|height|tabindex|autocomplete|min|max|step)$/i;
const TEXT_METHODS = new Set(['map', 'filter', 'slice', 'join', 'trim', 'toString', 'toFixed', 'toLowerCase', 'toUpperCase', 'toLocaleString', 'toLocaleDateString']);
const NODE_ADDERS = new Set(['append', 'prepend', 'before', 'after', 'replaceWith', 'replaceChildren']);
const FINDS_NODE_RE = /^(?:querySelector|closest|cloneNode)$/;
const DOCUMENT_NODE_RE = /^(?:getElementById|createElement)$/;
const EDITOR_SETTING_RE = /^process\.env\.(?:EDITOR|VISUAL|PAGER)$/;
const EDITOR_RE = /^["'](?:\/usr\/bin\/)?(?:vim?|nvim|nano|pico|emacs|micro|less|more|code|notepad(?:\.exe)?)["']$/;
/** Names that hold what a client sent: `req.query.file`, `ctx.params.id`, `url.searchParams`. */
const REQUEST_RE = /^(?:req|request|ctx|query|body|params|headers|cookies|searchParams|queryStringParameters)$/;
/** The names followed for one parameter before the call simply stays a sink. */
const MAX_NAMES = 200;
const EDITOR_NAME_RE = /^(?:EDITOR|VISUAL|PAGER)$/;

const isFunction = (node: SyntaxNode | null): boolean => /^(?:arrow_function|function_expression|function)$/.test(node?.type ?? '');

class LookalikeCalls {
  private readonly source: string;
  private settingsKept: boolean | undefined;

  constructor(private readonly names: JsBindings, private readonly root: SyntaxNode) { this.source = root.text; }

  is(type: string, method: string, row: number, column: number | undefined): boolean {
    const found = this.names.callsOnRow(row).filter((c) => (column === undefined || c.startPosition.column === column) && calledName(c) === method);
    return found.length > 0 && found.every((call) => this.callIs(type, method, call));
  }

  private callIs(type: string, method: string, call: SyntaxNode): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    const owner = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    switch (type) {
      case 'ssrf':
        return method === 'resolve' && owner?.text === 'Promise' && !this.names.of(owner);
      case 'nosql_injection':
        return this.isLodash(owner);
      case 'command_injection':
        return /^(?:spawn|execFile)(?:Sync)?$/.test(method) && this.startsEditor(callArguments(call));
      case 'xss':
        if (method === 'html') return this.isLitTag(callee) && !LIT_RAW_RE.test(this.source) && this.litEscapes(call);
        return NODE_ADDERS.has(method) && this.movesNodes(callArguments(call));
      case 'sql_injection': {
        const [query, values] = callArguments(call);
        return values?.type === 'array' && values.namedChildCount > 0 && isFixedJsText(this.names, query);
      }
      case 'cache_poisoning':
        return isLocalMapWrite(this.names, call);
      default:
        return false;
    }
  }

  private isLodash(owner: SyntaxNode | null): boolean {
    const binding = owner?.type === 'identifier' ? this.names.of(owner) : undefined;
    if (!binding || binding.changes) return false;
    if (binding.kind === 'import') return LODASH_RE.test(binding.module ?? '') && (binding.exported === undefined || binding.exported === 'default');
    return binding.kind === 'value' && !binding.part && /^require\(\s*["']lodash["']\s*\)$/.test(binding.init?.text ?? '');
  }

  /**
   * Only the program comes from the setting. The arguments and the options must
   * be written in the call, so that `-c`, `+!command` and `shell: true` are seen.
   */
  private startsEditor(args: SyntaxNode[]): boolean {
    const [program, list, options] = args;
    if (!program || args.length > 3 || !this.isEditor(program)) return false;
    if (list && (list.type !== 'array' || !list.namedChildren.every((e) => e?.type === 'comment' || this.isFileName(e, 0)))) return false;
    if (options && (options.type !== 'object'
      || !options.namedChildren.every((p) => p?.type === 'pair' && /^["']?(?:stdio|cwd|encoding|detached|windowsHide)["']?$/.test(p.childForFieldName('key')?.text ?? '')))) return false;
    return (this.settingsKept ??= this.keepsSettings());
  }

  /** A plain text, a parameter that no call in the file gives request data, or a path made of these by `path` or by a module of the project (`config.userPath(name)`); what a request holds is read from an object and is none. */
  private isFileName(expression: SyntaxNode | null, depth: number): boolean {
    const node = unwrap(expression);
    if (!node || depth > 8) return false;
    if (node.type === 'string' || node.type === 'template_string') {
      // `vi -c …` and `vi +…` run a command of the editor.
      return /^["'`][\w./~]/.test(node.text)
        && node.namedChildren.every((c) => c?.type !== 'template_substitution' || this.isFileName(c.namedChild(0), depth + 1));
    }
    if (node.type === 'identifier') {
      const binding = this.names.of(node);
      if (!binding || binding.changes) return false;
      if (binding.kind === 'param') return !this.givenRequest(binding, new Set([binding]));
      return (binding.kind === 'value' && !binding.part && this.isFileName(binding.init ?? null, depth + 1));
    }
    if (node.type !== 'call_expression') return false;
    const callee = unwrap(node.childForFieldName('function'));
    const owner = this.names.of((callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : callee) ?? node);
    const module = owner?.module ?? /^require\(\s*["']([\w:./-]+)["']\s*\)$/.exec(owner?.init?.text ?? '')?.[1] ?? '';
    const makesPath = /^(?:node:)?path$/.test(module) ? /^(?:join|resolve)$/ : /^\.{1,2}\//.test(module) ? /[a-z](?:Path|File|Filename)$/ : null;
    return !!owner && !owner.changes && !!makesPath?.test(calledName(node)) && callArguments(node).every((a) => this.isFileName(a, depth + 1));
  }

  /**
   * `open(req.query.file)`: does this file give the function of this parameter
   * request data? A file name that begins with `+` or `-` is a command to vi.
   */
  private givenRequest(parameter: JsBinding, seen: Set<JsBinding>): boolean {
    if (!parameter.owner) return false;
    // `req.body.files.forEach((f) => open(f))`
    const list = this.names.parent(parameter.owner);
    const callee = list?.type === 'arguments' ? unwrap(this.names.parent(list)?.childForFieldName('function')) : null;
    const from = callee?.type === 'member_expression' ? callee.childForFieldName('object') : null;
    return (!!from && this.holdsRequest(from, seen)) || this.functionNames(parameter.owner).some((name) => this.nameGetsRequest(name, seen));
  }

  /** `open(x)` anywhere, and `files.forEach(open)`, `open.call(null, x)` and `const go = open` where `open` is a name of the file. */
  private nameGetsRequest(name: SyntaxNode, seen: Set<JsBinding>): boolean {
    if (this.names.callsNamed(name.text).some((call) => callArguments(call).some((a) => this.holdsRequest(a, seen)))) return true;
    const binding = name.type === 'identifier' ? this.names.declaredAt(name) : undefined;
    if (!binding || seen.has(binding)) return false;
    seen.add(binding);
    return binding.uses.some((use) => {
      const around = this.names.parent(use);
      if (around?.type === 'call_expression' && around.childForFieldName('function')?.id === use.id) return false;
      // `const go = open`, `const go = open.bind(null)`
      const bind = around?.type === 'member_expression' && around.childForFieldName('property')?.text === 'bind' ? this.names.parent(around) : undefined;
      const set = bind?.type === 'call_expression' ? this.names.parent(bind) : around;
      const other = set?.type === 'variable_declarator' ? set.childForFieldName('name') : null;
      return other ? this.nameGetsRequest(other, seen) : this.holdsRequest(this.statementOf(use), seen);
    });
  }

  /** `open` for `function open() {}`, `const open = () => {}`, `{ open: () => {} }` and `api.open = () => {}`. */
  private functionNames(made: SyntaxNode): SyntaxNode[] {
    const around = this.names.parent(made);
    const names = [made.childForFieldName('name'), ...['name', 'key', 'left', 'property'].map((field) => around?.childForFieldName(field))];
    return names.map((name) => (name?.type === 'member_expression' ? name.childForFieldName('property') : name)).filter((name): name is SyntaxNode => !!name);
  }

  /** The statement around a node, or the body of `(x) => body`. */
  private statementOf(node: SyntaxNode): SyntaxNode {
    let at = node;
    for (let up = this.names.parent(at); up && !/^(?:statement_block|program)$/.test(up.type) && !isFunction(up); up = this.names.parent(at)) at = up;
    return at;
  }

  /** Is request data read anywhere in the expression, here or where its names are set? */
  private holdsRequest(node: SyntaxNode, seen: Set<JsBinding>): boolean {
    if (isFunction(node)) return false;
    if (node.type === 'property_identifier') return REQUEST_RE.test(node.text);
    // `{ body: text }` and `job.body = text` only name what is set.
    const given = node.type === 'pair' ? node.childForFieldName('value') : node.type === 'assignment_expression' ? node.childForFieldName('right') : null;
    if (given) return this.holdsRequest(given, seen);
    if (/^(?:identifier|shorthand_property_identifier)$/.test(node.type)) {
      const binding = this.names.of(node);
      if (binding && seen.has(binding)) return false;
      if (binding) seen.add(binding);
      if (seen.size > MAX_NAMES) return true;
      if (binding?.init && !binding.changes) {
        // `job.file = req.query.file` and `list.push(req.query.file)` fill it later.
        return this.holdsRequest(binding.init, seen) || binding.uses.some((use) => {
          const statement = this.statementOf(use);
          return statement.type === 'expression_statement' && statement.startIndex === use.startIndex && this.holdsRequest(statement, seen);
        });
      }
      if (binding?.owner?.type === 'for_in_statement') {
        const list = binding.owner.childForFieldName('right');
        return !!list && this.holdsRequest(list, seen);
      }
      return REQUEST_RE.test(node.text) || binding?.kind === 'value' && binding.changes
        || binding?.kind === 'param' && this.givenRequest(binding, seen);
    }
    return node.namedChildren.some((child) => !!child && this.holdsRequest(child, seen));
  }

  /** Is `process.env` only read in this file, setting by setting, and under no other name? */
  private keepsSettings(): boolean {
    const stack: SyntaxNode[] = [this.root];
    while (stack.length > 0) {
      const node = stack.pop()!;
      for (const child of node.namedChildren) if (child) stack.push(child);
      if (node.type === 'string' && /^["'](?:node:)?process["']$/.test(node.text)) return false;
      if (node.type === 'property_identifier' && (node.text === 'process' || (EDITOR_NAME_RE.test(node.text) && !this.isRead(this.names.parent(node) ?? node)))) return false;
      if (node.text === 'process' && /^(?:identifier|shorthand_property_identifier(?:_pattern)?)$/.test(node.type) && !this.isSettingsRead(node)) return false;
    }
    return true;
  }

  /** `process.env.NAME`, `{ ...process.env }`, `const { NAME } = process.env` or another member of `process`. */
  private isSettingsRead(process: SyntaxNode): boolean {
    const member = this.names.parent(process);
    if (this.names.of(process) || member?.type !== 'member_expression' || member.childForFieldName('object')?.id !== process.id) return false;
    if (member.childForFieldName('property')?.text !== 'env') return true;
    const around = this.names.parent(member);
    if (around?.type === 'member_expression' || around?.type === 'spread_element') return true;
    return around?.type === 'variable_declarator' && around.childForFieldName('name')?.type === 'object_pattern';
  }

  private isEditor(program: SyntaxNode | null): boolean {
    const node = unwrap(program);
    if (node?.type === 'binary_expression') {
      return /^(?:\|\||\?\?)$/.test(node.childForFieldName('operator')?.text ?? '') && this.isEditor(node.childForFieldName('left'))
        && (EDITOR_RE.test(unwrap(node.childForFieldName('right'))?.text ?? '') || this.isEditor(node.childForFieldName('right')));
    }
    return EDITOR_SETTING_RE.test(node?.text ?? '');
  }

  /** `append(...panel.children)` with `panel` a node the page looked up; a `children` list from elsewhere may hold texts. */
  private movesNodes(args: SyntaxNode[]): boolean {
    return args.length > 0 && args.every((arg) => {
      const list = arg.type === 'spread_element' ? unwrap(arg.namedChild(0)) : null;
      if (list?.type !== 'member_expression' || !/^(?:children|childNodes)$/.test(list.childForFieldName('property')?.text ?? '')) return false;
      let node = unwrap(list.childForFieldName('object'));
      if (node?.type === 'identifier') {
        const binding = this.names.of(node);
        if (binding?.kind !== 'value' || binding.part || binding.changes) return false;
        node = unwrap(binding.init);
      }
      if (node?.type !== 'call_expression') return false;
      if (!DOCUMENT_NODE_RE.test(calledName(node))) return FINDS_NODE_RE.test(calledName(node));
      const owner = unwrap(node.childForFieldName('function'))?.childForFieldName('object');
      return owner?.type === 'identifier' && owner.text === 'document' && !this.names.of(owner);
    });
  }

  private isLitTag(callee: SyntaxNode | null): boolean {
    const binding = callee?.type === 'identifier' ? this.names.of(callee) : undefined;
    return binding?.kind === 'import' && !binding.changes && LIT_RE.test(binding.module ?? '') && /^(?:html|svg)$/.test(binding.exported ?? '');
  }

  /** Does every value stand where lit escapes it, and is none the result of a function that may hand over markup? */
  private litEscapes(call: SyntaxNode, depth = 0): boolean {
    const template = call.childForFieldName('arguments');
    if (template?.type !== 'template_string' || depth > 8) return false;
    let before = '';
    let from = template.startIndex + 1;
    for (const value of template.namedChildren) {
      if (value?.type !== 'template_substitution') continue;
      before += template.text.slice(from - template.startIndex, value.startIndex - template.startIndex);
      from = value.endIndex;
      const attribute = attributeAt(before);
      if (attribute === null) return false;
      if (attribute === '' ? !this.isText(value.namedChild(0), depth) : !TEXT_ATTRIBUTE_RE.test(attribute)) return false;
      before += '$';
    }
    return true;
  }

  private isText(expression: SyntaxNode | null, depth: number): boolean {
    const node = unwrap(expression);
    if (!node || depth > 8) return false;
    const inside = (n: SyntaxNode | null): boolean => this.isText(n, depth + 1);
    switch (node.type) {
      case 'string': case 'number': case 'null': case 'undefined': case 'true': case 'false': case 'this':
        return true;
      case 'member_expression': case 'subscript_expression':
        return this.partIsText(node, depth);
      case 'template_string':
        return node.namedChildren.every((c) => c?.type !== 'template_substitution' || inside(c.namedChild(0)));
      case 'object': case 'array':
        return node.namedChildren.every((c) => c?.type === 'comment' || inside(c?.type === 'pair' ? c.childForFieldName('value') : c));
      case 'binary_expression':
        return inside(node.childForFieldName('left')) && inside(node.childForFieldName('right'));
      case 'ternary_expression':
        return inside(node.childForFieldName('consequence')) && inside(node.childForFieldName('alternative'));
      case 'identifier': {
        const binding = this.names.of(node);
        if (!binding) return false;
        if (binding.kind === 'import') return LIT_RE.test(binding.module ?? '');
        if (binding.kind === 'value') return this.isLeftAlone(binding) && (binding.part ? this.partIsText(binding.init ?? null, depth + 1) : inside(binding.init ?? null));
        return binding.kind === 'param' && !binding.changes;
      }
      case 'call_expression': {
        const callee = unwrap(node.childForFieldName('function'));
        if (this.isLitTag(callee)) return this.litEscapes(node, depth + 1);
        return callee?.type === 'member_expression' && TEXT_METHODS.has(calledName(node)) && inside(callee.childForFieldName('object'))
          && callArguments(node).every((a) => (isFunction(a) ? this.answersText(a, depth) : inside(a)));
      }
      default:
        return false;
    }
  }

  /**
   * A part of `owner`, or of what it is a member of. `this`, a parameter and a
   * name from outside the file's own values are taken to hold text; the answer
   * of a function, or an object that holds one or is filled later, is not.
   */
  private partIsText(owner: SyntaxNode | null, depth: number): boolean {
    let node = unwrap(owner);
    while (node?.type === 'member_expression' || node?.type === 'subscript_expression') node = unwrap(node.childForFieldName('object'));
    if (!node || depth > 8) return false;
    if (node.type === 'this') return true;
    if (node.type !== 'identifier') return /^(?:object|array|call_expression|binary_expression|ternary_expression)$/.test(node.type) && this.isText(node, depth + 1);
    const binding = this.names.of(node);
    if (!binding) return true;
    if (!this.isLeftAlone(binding)) return false;
    return binding.kind !== 'value' || this.partIsText(binding.init ?? null, depth + 1);
  }

  /** Never set again, in no part; a list or an object written here is not filled by a call either. */
  private isLeftAlone(binding: JsBinding): boolean {
    const literal = /^(?:object|array)$/.test(unwrap(binding.init)?.type ?? '');
    return !binding.changes && binding.uses.every((use) => {
      let node = use;
      let around = this.names.parent(node);
      while (around && /^(?:member|subscript)_expression$/.test(around.type) && around.childForFieldName('object')?.id === node.id) {
        node = around;
        around = this.names.parent(node);
      }
      if (!around || !this.isRead(node)) return false;
      if (!literal) return true;
      return around.type === 'call_expression' ? TEXT_METHODS.has(calledName(around)) : around.type !== 'arguments';
    });
  }

  /** Is this expression only read: not set, counted up, deleted, or filled by a pattern? */
  private isRead(node: SyntaxNode): boolean {
    const around = this.names.parent(node);
    if (!around) return false;
    if (/^(?:augmented_)?assignment_expression$/.test(around.type)) return around.childForFieldName('left')?.id !== node.id;
    if (around.type === 'unary_expression') return around.childForFieldName('operator')?.text !== 'delete';
    return !/^(?:update_expression|pair_pattern|array_pattern|rest_pattern|assignment_pattern|for_in_statement)$/.test(around.type);
  }

  /** `(tag) => html`…``: an arrow function with an expression for a body. */
  private answersText(fn: SyntaxNode, depth: number): boolean {
    const body = fn.childForFieldName('body');
    return body?.type !== 'statement_block' && this.isText(body, depth + 1);
  }
}

/** The attribute a value stands in after this markup, '' between tags, null where neither is certain. */
function attributeAt(markup: string): string | null {
  const open = markup.lastIndexOf('<');
  if (/<(?:script|style|iframe|noscript|template|plaintext|xmp)\b/i.test(markup) || markup.lastIndexOf('<!--') > markup.lastIndexOf('-->')) return null;
  if (open < 0 || markup.indexOf('>', open) >= 0) {
    // A `>` inside a quoted attribute does not end the tag.
    return open >= 0 && /=\s{0,5}(?:"[^"]*|'[^']*)$/.test(markup.slice(open)) ? null : '';
  }
  return /\s([^\s"'<>=]+)\s{0,5}=\s{0,5}(?:"[^"]*|'[^']*|[^\s"'<>=]*)$/.exec(markup.slice(open))?.[1] ?? null;
}

/**
 * Returns a test for a sink, by its type, the called name and the row and
 * column of the call (from 0): does the call only share its name with it?
 */
export function jsLookalikeCalls(root: SyntaxNode, names: () => JsBindings): (type: string, method: string, row: number, column: number | undefined) => boolean {
  let calls: LookalikeCalls | undefined;
  return (type, method, row, column) => (calls ??= new LookalikeCalls(names(), root)).is(type, method, row, column);
}
