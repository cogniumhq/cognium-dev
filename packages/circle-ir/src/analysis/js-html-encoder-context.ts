/**
 * JS/TS: an HTML encoder (`escapeHtml`, `he.encode`, …) only makes a value safe
 * in the text of an element and in a quoted attribute (cognium-dev#1901). In a
 * script, a style, an event handler, an attribute without quotes, or at the
 * start of a URL, a value holds no character that the encoder changes and still
 * runs (`<script>var x = ${escapeHtml(m)};</script>` with `m = alert(1)`). A
 * value that is decoded again (`decodeURIComponent(escapeHtml(m))`,
 * `he.decode(he.encode(m))`) is raw too.
 *
 * The markup before an encoder call is read from the syntax tree: the
 * expression the call is a part of, a template literal or a chain of `+`, with
 * the templates and chains inside it that write into the same text. Its text is
 * read once, in order, by a small HTML scanner whose state is carried forward;
 * every other value counts as one character of text.
 *
 * The answer is per call: each encoder call whose output is not clean, with the
 * names and reads in its arguments. A value counts as raw only when it is one
 * of them, so a link built from a database value beside an encoded request
 * value in text leaves that value clean.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';

/** An HTML encoder call whose output is not clean where it lands. */
export interface JsUncoveredEncoder {
  /** 1-based row of the call. */
  row: number;
  /** 1-based rows of the statement the call is part of: the sinks it can reach on the spot. */
  from: number;
  to: number;
  /**
   * The values of its arguments: names (`m`) and member reads (`req.query.m`,
   * with `req.query`), never the bare object of a longer read or of a method
   * call. At the start of a URL only the values the argument starts with.
   */
  names: ReadonlySet<string>;
  /**
   * The objects those reads and method calls are made on (`req` of
   * `req.csrfToken()`, `o` of `o.name`): a value only when the object is
   * itself one, a tainted local, never the request.
   */
  roots: ReadonlySet<string>;
}

/** Encoders by the name they are called by; `he.encode` and the like by the object too. */
const ENCODER_NAMES = new Set(['escapeHtml', 'escapeHTML', 'htmlEscape']);
const ENCODER_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  he: ['encode', 'escape'], entities: ['encode', 'escape', 'encodeHTML'], validator: ['escape'],
};
/** Calls that turn encoded text back, by the last part of their name. */
const DECODERS = new Set([
  'decodeURIComponent', 'decodeURI', 'unescape', 'decode', 'decodeHTML', 'decodeHtml', 'decodeHTMLStrict',
  'decodeEntities', 'decodeXML', 'unescapeHtml', 'unescapeHTML', 'htmlDecode', 'htmlUnescape',
]);
/** Attributes whose value HTML parses as a URL. */
const URL_ATTRIBUTES = new Set([
  'href', 'src', 'action', 'formaction', 'cite', 'poster', 'data', 'background',
  'longdesc', 'codebase', 'manifest', 'icon', 'srcset', 'xlink:href',
]);
/** `type` values of a `<script>` that a browser runs; any other one is a data block. */
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'text/jscript', 'text/livescript']);
/** The names an encoder can be called by, to skip files without one. */
const ENCODER_IN_TEXT = /escapeHtml|escapeHTML|htmlEscape|\.\s*encode|\.\s*escape/;

type State =
  | { k: 'text' }
  | { k: 'tag'; name: string; attr: string; afterEq: boolean; type: string }
  | { k: 'value'; tag: string; attr: string; quote: string; text: string; type: string }
  | { k: 'unquoted'; tag: string; attr: string; text: string; type: string }
  | { k: 'raw'; end: string; runs: boolean }
  | { k: 'comment' };

/**
 * The HTML tokenizer as far as these contexts need, fed in pieces. It follows
 * `htmlContextAt` of `remedy-class/output-context.ts`, and knows `<style>`, a
 * `<script>` whose `type` makes it a data block, and `<!-- … -->`. A script or
 * a style ends at the first `</script` or `</style`, whatever quotes or
 * comments of its own language it holds, as in an HTML parser.
 */
class HtmlScanner {
  private st: State = { k: 'text' };

  /** A scanner at the same place, for one arm of a choice (`n ? a : b`). */
  copy(): HtmlScanner {
    const other = new HtmlScanner();
    other.st = { ...this.st };
    return other;
  }

  feed(markup: string): void {
    const lower = markup.toLowerCase();
    let i = 0;
    while (i < markup.length) {
      const c = markup[i]!;
      const st = this.st;
      switch (st.k) {
        case 'text': {
          if (c === '<' && lower.startsWith('<!--', i)) {
            this.st = { k: 'comment' };
            i += 4;
            continue;
          }
          if (c === '<') {
            const m = /^<\/?([a-z][a-z0-9:-]*)/.exec(lower.slice(i, i + 40));
            if (m) {
              this.st = { k: 'tag', name: lower[i + 1] === '/' ? '/' : m[1]!, attr: '', afterEq: false, type: '' };
              i += m[0].length;
              continue;
            }
          }
          break;
        }
        case 'tag': {
          if (c === '>') this.st = this.afterTag(st.name, st.type);
          else if (c === '=') this.st = { ...st, afterEq: true };
          else if (c === '"' || c === "'") {
            if (st.afterEq) this.st = { k: 'value', tag: st.name, attr: st.attr, quote: c, text: '', type: st.type };
          } else if (/\s/.test(c)) {
            // between attributes
          } else if (st.afterEq) {
            this.st = { k: 'unquoted', tag: st.name, attr: st.attr, text: '', type: st.type };
            continue;
          } else {
            const m = /^[^\s=>/"']+/.exec(lower.slice(i));
            if (m) {
              this.st = { ...st, attr: m[0], afterEq: false };
              i += m[0].length;
              continue;
            }
          }
          break;
        }
        case 'value': {
          if (c === st.quote) {
            this.st = { k: 'tag', name: st.tag, attr: '', afterEq: false, type: st.attr === 'type' ? st.text.trim().toLowerCase() : st.type };
          } else st.text += c;
          break;
        }
        case 'unquoted': {
          if (/\s/.test(c) || c === '>') {
            const type = st.attr === 'type' ? st.text.toLowerCase() : st.type;
            this.st = { k: 'tag', name: st.tag, attr: '', afterEq: false, type };
            if (c === '>') continue;
          } else st.text += c;
          break;
        }
        case 'comment': {
          if (lower.startsWith('-->', i)) {
            this.st = { k: 'text' };
            i += 3;
            continue;
          }
          break;
        }
        case 'raw': {
          if (lower.startsWith(st.end, i) && !/[a-z0-9:-]/.test(lower[i + st.end.length] ?? '')) {
            this.st = { k: 'tag', name: '/', attr: '', afterEq: false, type: '' };
            i += st.end.length;
            continue;
          }
          break;
        }
      }
      i++;
    }
  }

  private afterTag(name: string, type: string): State {
    if (name === 'script') return { k: 'raw', end: '</script', runs: SCRIPT_TYPES.has(type) };
    if (name === 'style') return { k: 'raw', end: '</style', runs: true };
    return { k: 'text' };
  }

  /**
   * Is encoding a value written here not enough: a script or a style, an event
   * handler or a `style` attribute, an attribute without quotes, inside a tag
   * outside any value, or at the start of a URL?
   */
  /** Is the scanner at the start of the quoted value of a URL attribute? */
  atUrlStart(): boolean {
    const st = this.st;
    return st.k === 'value' && URL_ATTRIBUTES.has(st.attr) && st.text.trim() === '';
  }

  encodingIsNotEnough(): boolean {
    const st = this.st;
    switch (st.k) {
      case 'text':
      case 'comment':
        return false;
      case 'raw':
        return st.runs;
      case 'value':
        // `srcdoc` is a page of its own: the browser decodes the entities, then parses it.
        if (st.attr.startsWith('on') || st.attr === 'style' || st.attr === 'srcdoc') return true;
        return URL_ATTRIBUTES.has(st.attr) && st.text.trim() === '';
      default:
        return true;
    }
  }
}

/** The text of a string or template piece as the program has it: escapes read, a line continuation dropped. */
function unescaped(raw: string): string {
  return raw.replace(/\\(\r\n|[^])/g, (_, c: string) => (c === '\n' || c === '\r' || c === '\r\n' ? '' : c === 'n' ? '\n' : c === 't' ? '\t' : c));
}

/** Is `node` a `+` that joins text (one written into the same markup)? */
function isPlus(node: SyntaxNode): boolean {
  return node.type === 'binary_expression' && node.childForFieldName('operator')?.type === '+';
}

/** The encoder call that a value is, also with methods called on its result (`escapeHtml(m).trim()`). */
function encoderCallOf(node: SyntaxNode): SyntaxNode | undefined {
  let n: SyntaxNode | null = node;
  while (n) {
    if (n.type === 'parenthesized_expression' || n.type === 'as_expression' || n.type === 'non_null_expression' || n.type === 'satisfies_expression') {
      n = n.namedChild(0);
      continue;
    }
    if (n.type === 'call_expression') {
      if (isEncoderCall(n)) return n;
      const callee = n.childForFieldName('function');
      if (callee?.type === 'member_expression') { n = callee.childForFieldName('object'); continue; }
    }
    return undefined;
  }
  return undefined;
}

function isEncoderCall(call: SyntaxNode): boolean {
  const callee = call.childForFieldName('function');
  if (!callee) return false;
  if (callee.type === 'identifier') return ENCODER_NAMES.has(callee.text);
  if (callee.type !== 'member_expression') return false;
  const object = callee.childForFieldName('object');
  const property = callee.childForFieldName('property')?.text ?? '';
  return object?.type === 'identifier' && (ENCODER_MEMBERS[object.text]?.includes(property) ?? false);
}

/** The last part of a call's callee name (`decode` in `he.decode`). */
function calleeName(call: SyntaxNode): string {
  const callee = call.childForFieldName('function');
  if (callee?.type === 'identifier') return callee.text;
  if (callee?.type === 'member_expression') return callee.childForFieldName('property')?.text ?? '';
  return '';
}

/** Nodes that end the reach of a decoder around a call: the decoded value is no longer the call's. */
const DECODER_REACH_ENDS = /statement|declaration|function|arrow|method|class|program/;

/** `req.query.a` for `req.query['a']`, `req?.query.a` and `req . query.a`. */
function readPath(text: string): string {
  return text.replace(/\s+/g, '').replace(/\?\./g, '.').replace(/\[(?:'([^'\]]*)'|"([^"\]]*)"|(\d+))\]/g, (_, a, b, c) => `.${a ?? b ?? c}`);
}

/** Members of a request object that are reads of their own (`req.query` of `req.query.m`). */
const REQUEST_READS = new Set(['query', 'body', 'params', 'headers', 'cookies', 'signedCookies', 'files', 'request']);
/** Text methods whose result starts as the text they are called on. */
const KEEPS_START = new Set([
  'trim', 'trimStart', 'trimEnd', 'trimLeft', 'trimRight', 'toString', 'valueOf', 'normalize',
  'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase', 'padEnd', 'concat',
]);
/** Nodes that start a function: the scope of the locals a value is read from. */
const FUNCTION = /^(?:function_declaration|function_expression|function|arrow_function|method_definition|generator_function_declaration|generator_function)$/;

interface Values { names: Set<string>; roots: Set<string> }

/** Methods of a request object that read a value of the request (`req.header('x')`). */
const REQUEST_READ_CALLS = new Set(['get', 'header', 'param', 'cookie']);

/**
 * Adds a member read: its path, the prefixes that are request reads, and its
 * object. For the callee of a method call (`method`), what it is called on,
 * and the path of a request read by call (`req.header`).
 */
function addRead(node: SyntaxNode, values: Values, method: boolean): void {
  if (method) {
    const object = node.childForFieldName('object');
    if (node.type === 'member_expression' && REQUEST_READ_CALLS.has(node.childForFieldName('property')?.text ?? '')) values.names.add(readPath(node.text));
    if (object?.type === 'member_expression' || object?.type === 'subscript_expression') addRead(object, values, false);
    else if (object?.type === 'identifier' || object?.type === 'this') values.roots.add(object.text);
    return;
  }
  let root: SyntaxNode | null = node;
  while (root && (root.type === 'member_expression' || root.type === 'subscript_expression')) {
    const object: SyntaxNode | null = root.childForFieldName('object');
    if (root !== node && root.type === 'member_expression' && REQUEST_READS.has(root.childForFieldName('property')?.text ?? '')) values.names.add(readPath(root.text));
    root = object;
  }
  values.names.add(readPath(node.text));
  if (root?.type === 'identifier' || root?.type === 'this') values.roots.add(root.text);
}

/** The values written in the arguments of `call`. */
function valuesIn(call: SyntaxNode): Values {
  const values: Values = { names: new Set(), roots: new Set() };
  const args = call.childForFieldName('arguments');
  if (!args) return values;
  const cursor = args.walk();
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (type === 'identifier' || type === 'shorthand_property_identifier' || type === 'this'
        || type === 'member_expression' || type === 'subscript_expression') {
        const node = cursor.currentNode;
        const parent = node.parent;
        const field = cursor.currentFieldName;
        const isCallee = parent?.type === 'call_expression' && field === 'function';
        const isObject = (parent?.type === 'member_expression' || parent?.type === 'subscript_expression') && field === 'object';
        if (type === 'member_expression' || type === 'subscript_expression') {
          // The outermost read of a chain; a method call reads only what it is called on.
          if (!isObject) addRead(node, values, isCallee);
        } else if (!isCallee && !isObject) values.names.add(node.text);
      }
      if (cursor.gotoFirstChild()) continue;
      for (;;) {
        if (cursor.gotoNextSibling()) break;
        if (!cursor.gotoParent()) return values;
      }
    }
  } finally {
    cursor.delete();
  }
}

/** The definitions of the locals of a function, by name; `undefined` for a name bound in a pattern or as a parameter. */
type Definitions = Map<string, SyntaxNode[] | undefined>;
const definitionsOf = new WeakMap<SyntaxNode, Definitions>();

function definitionsIn(scope: SyntaxNode): Definitions {
  const cached = definitionsOf.get(scope);
  if (cached) return cached;
  const defs: Definitions = new Map();
  const unknown = (name: string): void => { defs.set(name, undefined); };
  const add = (name: string, value: SyntaxNode | null): void => {
    if (!value) return;
    const list = defs.has(name) ? defs.get(name) : [];
    if (list) { list.push(value); defs.set(name, list); }
  };
  const cursor = scope.walk();
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (type === 'variable_declarator' || type === 'assignment_expression') {
        const node = cursor.currentNode;
        const target = node.childForFieldName(type === 'variable_declarator' ? 'name' : 'left');
        const value = node.childForFieldName(type === 'variable_declarator' ? 'value' : 'right');
        if (target?.type === 'identifier') add(target.text, value);
      } else if (type === 'object_pattern' || type === 'array_pattern' || type === 'formal_parameters' || type === 'for_in_statement') {
        const node = cursor.currentNode;
        const bound = type === 'for_in_statement' ? node.childForFieldName('left') : node;
        for (const name of bound?.descendantsOfType(['identifier', 'shorthand_property_identifier_pattern']) ?? []) if (name) unknown(name.text);
      }
      if (cursor.gotoFirstChild()) continue;
      for (;;) {
        if (cursor.gotoNextSibling()) break;
        if (!cursor.gotoParent()) { definitionsOf.set(scope, defs); return defs; }
      }
    }
  } finally {
    cursor.delete();
  }
}

/** The request objects of Express, Koa and Node by their usual names. */
const REQUEST_OBJECT = /^(?:req|request|ctx|context)$/;
/** Their members that hold the path of the request, which starts with `/` (or `http:` in a proxy request). */
const REQUEST_PATHS = new Set(['baseUrl', 'originalUrl', 'path', 'url']);

/** `req.baseUrl`, `ctx.path`, `ctx.request.url`: text that starts with `/`, never `javascript:`. */
function startsWithSlash(node: SyntaxNode): boolean {
  if (node.type !== 'member_expression' || !REQUEST_PATHS.has(node.childForFieldName('property')?.text ?? '')) return false;
  let object = node.childForFieldName('object');
  if (object?.type === 'member_expression' && object.childForFieldName('property')?.text === 'request') object = object.childForFieldName('object');
  return object?.type === 'identifier' && REQUEST_OBJECT.test(object.text);
}

/** Is `text` written in front of a value, and not only space? */
function fixedStart(text: string): boolean {
  return unescaped(text).trim() !== '';
}

/**
 * The values that the text of `node` is shown to start with. Fixed text in
 * front, or anything that is not plainly the value (another function's result),
 * gives none.
 */
function leadingValues(node: SyntaxNode | null, scope: SyntaxNode, into: Values, depth = 0): void {
  if (!node || depth > 8) return;
  switch (node.type) {
    case 'parenthesized_expression':
    case 'await_expression':
    case 'as_expression':
    case 'non_null_expression':
    case 'satisfies_expression':
      leadingValues(node.namedChild(0), scope, into, depth + 1);
      return;
    case 'identifier': {
      const defs = definitionsIn(scope);
      const values = defs.has(node.text) ? defs.get(node.text) : undefined;
      // A name bound in a pattern, as a parameter or outside the function counts as itself.
      if (!values) { into.names.add(node.text); return; }
      const before = into.names.size + into.roots.size;
      for (const value of values) if (value.id !== node.id) leadingValues(value, scope, into, depth + 1);
      if (into.names.size + into.roots.size > before) into.names.add(node.text);
      return;
    }
    case 'member_expression':
    case 'subscript_expression':
      if (!startsWithSlash(node)) addRead(node, into, false);
      return;
    case 'string':
      return;
    case 'template_string': {
      let at = node.startIndex + 1;
      for (const child of node.namedChildren) {
        if (child?.type !== 'template_substitution') continue;
        if (fixedStart(node.text.slice(at - node.startIndex, child.startIndex - node.startIndex))) return;
        leadingValues(child.namedChild(0), scope, into, depth + 1);
        return;
      }
      return;
    }
    case 'binary_expression': {
      const operator = node.childForFieldName('operator')?.type;
      if (operator === '||' || operator === '??' || operator === '&&') {
        leadingValues(node.childForFieldName('left'), scope, into, depth + 1);
        leadingValues(node.childForFieldName('right'), scope, into, depth + 1);
        return;
      }
      if (operator !== '+') return;
      // The first operand that is not only space.
      const operands: SyntaxNode[] = [];
      let left: SyntaxNode | null = node;
      while (left && isPlus(left)) {
        const right = left.childForFieldName('right');
        if (right) operands.unshift(right);
        left = left.childForFieldName('left');
      }
      if (left) operands.unshift(left);
      for (const operand of operands) {
        if (operand.type === 'string' && !fixedStart(operand.text.slice(1, -1))) continue;
        leadingValues(operand, scope, into, depth + 1);
        return;
      }
      return;
    }
    case 'ternary_expression':
      leadingValues(node.childForFieldName('consequence'), scope, into, depth + 1);
      leadingValues(node.childForFieldName('alternative'), scope, into, depth + 1);
      return;
    case 'call_expression': {
      const callee = node.childForFieldName('function');
      if (callee?.type === 'identifier' && callee.text === 'String') {
        leadingValues(node.childForFieldName('arguments')?.namedChild(0) ?? null, scope, into, depth + 1);
      } else if (callee?.type === 'member_expression' && KEEPS_START.has(callee.childForFieldName('property')?.text ?? '')) {
        leadingValues(callee.childForFieldName('object'), scope, into, depth + 1);
      }
      return;
    }
    default:
      return;
  }
}

/** Where the uncovered calls of one statement go. */
interface Found { list: JsUncoveredEncoder[]; from: number; to: number; scope: SyntaxNode }

function addUncovered(call: SyntaxNode, found: Found, urlStart = false): void {
  let values: Values;
  if (urlStart) {
    // At the start of a URL only a value the encoded text is shown to start with can be `javascript:`.
    values = { names: new Set(), roots: new Set() };
    leadingValues(call.childForFieldName('arguments')?.namedChild(0) ?? null, found.scope, values);
    if (values.names.size === 0 && values.roots.size === 0) return;
  } else values = valuesIn(call);
  found.list.push({ row: call.startPosition.row + 1, from: found.from, to: found.to, ...values });
}

/**
 * Reads one expression that writes markup (a template or a `+` chain) into
 * `scanner`, in order, and marks the encoder calls written where encoding is
 * not enough.
 */
function readMarkup(outer: SyntaxNode, scanner: HtmlScanner, uncovered: Found): void {
  let node = outer;
  while (node.type === 'parenthesized_expression') {
    const inner = node.namedChild(0);
    if (!inner || inner.type === 'comment') break;
    node = inner;
  }
  if (isPlus(node)) {
    // A long chain nests to the left: read its operands without a call each.
    const rights: SyntaxNode[] = [];
    let left: SyntaxNode | null = node;
    while (left && isPlus(left)) {
      const right = left.childForFieldName('right');
      if (right) rights.push(right);
      left = left.childForFieldName('left');
    }
    if (left) readMarkup(left, scanner, uncovered);
    for (let i = rights.length - 1; i >= 0; i--) readMarkup(rights[i]!, scanner, uncovered);
    return;
  }
  if (node.type === 'string') {
    scanner.feed(unescaped(node.text.slice(1, -1)));
    return;
  }
  if (node.type === 'template_string') {
    let at = node.startIndex + 1;
    const text = node.text;
    for (const child of node.namedChildren) {
      if (!child || child.type !== 'template_substitution') continue;
      scanner.feed(unescaped(text.slice(at - node.startIndex, child.startIndex - node.startIndex)));
      const value = child.namedChild(0);
      if (value) readMarkup(value, scanner, uncovered);
      at = child.endIndex;
    }
    scanner.feed(unescaped(text.slice(at - node.startIndex, text.length - 1)));
    return;
  }
  // A choice: each arm is written at this place (`${n ? escapeHtml(m) : ''}`).
  if (node.type === 'ternary_expression') {
    for (const field of ['consequence', 'alternative']) {
      const arm = node.childForFieldName(field);
      if (arm) readMarkup(arm, scanner.copy(), uncovered);
    }
    scanner.feed('x');
    return;
  }
  // Any other value: one character of text, checked if it is an encoder call.
  const call = encoderCallOf(node);
  if (call && scanner.encodingIsNotEnough()) addUncovered(call, uncovered, scanner.atUrlStart());
  scanner.feed('x');
}

/** Nodes whose rows are those of the statement a call is part of. */
const STATEMENT = /_statement$|^lexical_declaration$|^variable_declaration$|^public_field_definition$|^field_definition$/;

/**
 * The HTML encoder calls whose output lands where encoding is not enough. One
 * walk down the tree: what a node's ancestors make of it (part of an outer
 * markup, inside a decoder, the rows of its statement) is carried down, not
 * looked up.
 */
export function jsHtmlEncoderUncovered(root: SyntaxNode, code: string): JsUncoveredEncoder[] {
  const list: JsUncoveredEncoder[] = [];
  if (!ENCODER_IN_TEXT.test(code)) return list;
  // Per depth: is the node written into an outer markup, is it inside the
  // arguments of a decoder, the rows of its statement; and what it passes to
  // its children.
  const inMarkup: boolean[] = [false];
  const decoded: boolean[] = [false];
  const from: number[] = [root.startPosition.row + 1];
  const to: number[] = [root.endPosition.row + 1];
  const scope: SyntaxNode[] = [root];
  const passMarkup: boolean[] = [];
  const passDecoded: boolean[] = [];
  const isDecoder: boolean[] = [];
  let depth = 0;
  const cursor = root.walk();
  const enterChild = (): void => {
    inMarkup[depth] = passMarkup[depth - 1]!;
    decoded[depth] = passDecoded[depth - 1]! || (isDecoder[depth - 1]! && cursor.currentFieldName === 'arguments');
    from[depth] = from[depth - 1]!;
    to[depth] = to[depth - 1]!;
    scope[depth] = scope[depth - 1]!;
  };
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (DECODER_REACH_ENDS.test(type)) decoded[depth] = false;
      if (FUNCTION.test(type)) scope[depth] = cursor.currentNode;
      if (STATEMENT.test(type)) {
        from[depth] = cursor.startPosition.row + 1;
        to[depth] = cursor.endPosition.row + 1;
      }
      let joins = type === 'template_string';
      let decoder = false;
      if (type === 'call_expression' || type === 'template_string' || type === 'binary_expression') {
        const node = cursor.currentNode;
        const found = { list, from: from[depth]!, to: to[depth]!, scope: scope[depth]! };
        if (type === 'call_expression') {
          if (decoded[depth] && isEncoderCall(node)) addUncovered(node, found);
          decoder = DECODERS.has(calleeName(node));
        }
        joins ||= isPlus(node);
        // The outermost expression that writes this markup: read once, from its start.
        if (joins && !inMarkup[depth]) readMarkup(node, new HtmlScanner(), found);
      }
      passMarkup[depth] = joins || type === 'template_substitution'
        || ((type === 'parenthesized_expression' || type === 'ternary_expression') && inMarkup[depth]!);
      passDecoded[depth] = decoded[depth]!;
      isDecoder[depth] = decoder;
      if (cursor.gotoFirstChild()) { depth++; enterChild(); continue; }
      for (;;) {
        if (cursor.gotoNextSibling()) { enterChild(); break; }
        if (!cursor.gotoParent()) return list;
        depth--;
      }
    }
  } finally {
    cursor.delete();
  }
}

/** The uncovered calls by the rows of their statements. */
const byRow = new WeakMap<readonly JsUncoveredEncoder[], Map<number, JsUncoveredEncoder[]>>();

function callsAt(uncovered: readonly JsUncoveredEncoder[], line: number): readonly JsUncoveredEncoder[] {
  let index = byRow.get(uncovered);
  if (!index) {
    index = new Map();
    // The calls of one statement share its rows: each row once a statement.
    const statements = new Map<string, JsUncoveredEncoder[]>();
    for (const u of uncovered) {
      const key = `${u.from}:${u.to}`;
      const list = statements.get(key);
      if (list) list.push(u); else statements.set(key, [u]);
    }
    for (const list of statements.values()) {
      for (let row = list[0]!.from; row <= list[0]!.to; row++) {
        const at = index.get(row);
        if (at) at.push(...list); else index.set(row, [...list]);
      }
    }
    byRow.set(uncovered, index);
  }
  return index.get(line) ?? [];
}

/** Does `name` read a value of the request through `object` (`req.query.m`, `req.header`)? */
function readsRequest(name: string, object: string): boolean {
  if (!name.startsWith(`${object}.`)) return false;
  const member = name.slice(object.length + 1).split('.', 1)[0]!;
  return REQUEST_READS.has(member) || REQUEST_READ_CALLS.has(member);
}

/**
 * How a value is looked for in the uncovered calls: `read`, a request read as
 * `jsReadPath` writes it (`req.query.m`); `name`, a variable, also as the
 * object of a read or a call (`o` of `escapeHtml(o.name)`); `request`, the
 * request object, only through a read of the request (`req.query.m`, not
 * `req.csrfToken()` or `req.user.id`).
 */
export type JsEncodedValue = 'read' | 'name' | 'request';

/** Is `value` in the arguments of an uncovered encoder call of the statement at `line`? */
export function jsEncoderLeavesRaw(uncovered: readonly JsUncoveredEncoder[] | undefined, line: number, value: string, kind: JsEncodedValue): boolean {
  if (!uncovered || uncovered.length === 0) return false;
  return callsAt(uncovered, line).some(u => kind === 'request'
    ? [...u.names].some(n => readsRequest(n, value))
    : u.names.has(value) || (kind === 'name' && u.roots.has(value)));
}

/**
 * Does an uncovered encoder call of the statement at `line` read one of
 * `names` (variables and request reads), or a value of the request through one
 * of `requestObjects`?
 */
export function jsEncoderLeavesAnyRaw(
  uncovered: readonly JsUncoveredEncoder[] | undefined, line: number, names: ReadonlySet<string>, requestObjects: ReadonlySet<string>,
): boolean {
  if (!uncovered || uncovered.length === 0) return false;
  return callsAt(uncovered, line).some(u => [...u.names].some(n => names.has(n) || [...requestObjects].some(r => readsRequest(n, r)))
    || [...u.roots].some(n => names.has(n) && !requestObjects.has(n)));
}
