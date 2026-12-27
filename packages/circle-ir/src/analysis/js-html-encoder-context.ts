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
 *
 * At the start of a URL a call is left alone when its value is checked before
 * it in the same function or one around it (`if (!/^https?:/.test(m)) return`,
 * `isSafeUrl(m)`, `u.protocol` of its `URL`); a check of its truth, `typeof`,
 * `.length` or emptiness is none. Whether the check is right is not judged.
 *
 * Every walk is linear: each function's locals, tests and answers are worked
 * out once and remembered, and no node is asked for its parent (which walks
 * down from the root of the tree).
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
  /**
   * Where a value written now lands, for the places that are not clean:
   * `url`, the start of a quoted URL value; `code`, a running script or an
   * event handler, where a JSON text stays one string; `other`.
   */
  place(): 'url' | 'code' | 'other' {
    const st = this.st;
    if (st.k === 'value' && URL_ATTRIBUTES.has(st.attr) && st.text.trim() === '') return 'url';
    if ((st.k === 'raw' && st.end === '</script') || (st.k === 'value' && st.attr.startsWith('on'))) return 'code';
    return 'other';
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

/** The last part of a call's callee name (`decode` in `he.decode`, `URL` in `new URL(…)`). */
function calleeName(call: SyntaxNode): string {
  const callee = call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function');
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

/**
 * Visits `start` and every node in it, in order, with its parent and its field
 * there; `visit` returns false to leave a node's children out. Asking a node
 * for its parent walks down from the root of the tree, so the walk keeps the
 * parents itself.
 */
function walkTree(start: SyntaxNode, visit: (node: SyntaxNode, parent: SyntaxNode | null, field: string | null) => boolean | void): void {
  const cursor = start.walk();
  const parents: SyntaxNode[] = [];
  try {
    for (;;) {
      const node = cursor.currentNode;
      if (visit(node, parents.length > 0 ? parents[parents.length - 1]! : null, cursor.currentFieldName) !== false && cursor.gotoFirstChild()) {
        parents.push(node);
        continue;
      }
      for (;;) {
        if (parents.length > 0 && cursor.gotoNextSibling()) break;
        if (parents.length === 0 || !cursor.gotoParent()) return;
        parents.pop();
      }
    }
  } finally {
    cursor.delete();
  }
}

/** The values written in the arguments of `call`. */
function valuesIn(call: SyntaxNode): Values {
  const values: Values = { names: new Set(), roots: new Set() };
  const args = call.childForFieldName('arguments');
  if (!args) return values;
  walkTree(args, (node, parent, field) => {
    const type = node.type;
    if (type === 'identifier' || type === 'shorthand_property_identifier' || type === 'this'
      || type === 'member_expression' || type === 'subscript_expression') {
      const isCallee = parent?.type === 'call_expression' && field === 'function';
      const isObject = (parent?.type === 'member_expression' || parent?.type === 'subscript_expression') && field === 'object';
      if (type === 'member_expression' || type === 'subscript_expression') {
        // The outermost read of a chain; a method call reads only what it is called on.
        if (!isObject) addRead(node, values, isCallee);
      } else if (!isCallee && !isObject) values.names.add(node.text);
    }
  });
  return values;
}

/** The definitions of the locals of a function, by name; `undefined` for a name bound in a pattern or as a parameter. */
type Definitions = Map<string, SyntaxNode[] | undefined>;
const definitionsOf = new WeakMap<SyntaxNode, Definitions>();
/** By name: the locals of a function whose definitions read it (`u` of `const u = new URL(m)` for `m`). */
const madeFromOf = new WeakMap<SyntaxNode, Map<string, Set<string>>>();

/** The names and member reads an expression reads, but not through `.length`. */
function namesRead(node: SyntaxNode, into: Set<string>): void {
  walkTree(node, (n, parent, field) => {
    if (n.type !== 'identifier' && n.type !== 'member_expression') return;
    if (parent?.type === 'member_expression' && field === 'object') {
      if (parent.childForFieldName('property')?.text === 'length') return;
      if (n.type === 'identifier') { into.add(n.text); return; }
    }
    into.add(n.type === 'identifier' ? n.text : readPath(n.text));
  });
}

function madeFromIn(scope: SyntaxNode): Map<string, Set<string>> {
  definitionsIn(scope);
  return madeFromOf.get(scope)!;
}

function definitionsIn(scope: SyntaxNode): Definitions {
  const cached = definitionsOf.get(scope);
  if (cached) return cached;
  const defs: Definitions = new Map();
  const madeFrom = new Map<string, Set<string>>();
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
        if (target?.type === 'identifier') {
          add(target.text, value);
          if (value) {
            const read = new Set<string>();
            namesRead(value, read);
            for (const name of read) {
              const locals = madeFrom.get(name);
              if (locals) locals.add(target.text); else madeFrom.set(name, new Set([target.text]));
            }
          }
        }
      } else if (type === 'object_pattern' || type === 'array_pattern' || type === 'formal_parameters' || type === 'for_in_statement') {
        const node = cursor.currentNode;
        const bound = type === 'for_in_statement' ? node.childForFieldName('left') : node;
        for (const name of bound?.descendantsOfType(['identifier', 'shorthand_property_identifier_pattern']) ?? []) if (name) unknown(name.text);
      }
      if (cursor.gotoFirstChild()) continue;
      for (;;) {
        if (cursor.gotoNextSibling()) break;
        if (!cursor.gotoParent()) { definitionsOf.set(scope, defs); madeFromOf.set(scope, madeFrom); return defs; }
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

/** No value. */
const NONE: Values = { names: new Set(), roots: new Set() };
/**
 * The answers of one function, one per name: `done` holds the final ones;
 * `open` the names being worked out, by their place in `stack`; `low` the
 * earliest open name each name being worked out was found to reach.
 */
interface Leading { done: Map<string, Values>; open: Map<string, number>; stack: string[]; low: number[] }
const leadingOf = new WeakMap<SyntaxNode, Leading>();
/** How deep the expressions and the locals behind one value may be followed; deeper is "not shown". */
const MAX_DEPTH = 300;

function merge(into: Values, from: Values): void {
  for (const n of from.names) into.names.add(n);
  for (const n of from.roots) into.roots.add(n);
}

/**
 * The values the text of local `name` is shown to start with, through all its
 * definitions in `scope`. Each name is worked out once. A name met again while
 * it is being worked out adds nothing there, so a cycle ends; the names of a
 * cycle (`u = v + 'a'; v = u + 'b'`) all get the answer of its first name,
 * which holds every value the cycle reaches.
 */
function leadingOfName(name: string, scope: SyntaxNode, depth: number): Values {
  let state = leadingOf.get(scope);
  if (!state) { state = { done: new Map(), open: new Map(), stack: [], low: [] }; leadingOf.set(scope, state); }
  const known = state.done.get(name);
  if (known) return known;
  const open = state.open.get(name);
  if (open !== undefined) {
    const top = state.low.length - 1;
    if (top >= 0 && open < state.low[top]!) state.low[top] = open;
    return NONE;
  }
  const defs = definitionsIn(scope);
  const values = defs.has(name) ? defs.get(name) : undefined;
  // A name bound in a pattern, as a parameter or outside the function counts as itself.
  if (!values) {
    const itself = { names: new Set([name]), roots: new Set<string>() };
    state.done.set(name, itself);
    return itself;
  }
  const index = state.stack.length;
  state.open.set(name, index);
  state.stack.push(name);
  state.low.push(index);
  const mine: Values = { names: new Set(), roots: new Set() };
  for (const value of values) leadingValues(value, scope, mine, depth + 1);
  const low = state.low.pop()!;
  if (mine.names.size + mine.roots.size > 0) mine.names.add(name);
  if (low < index) {
    // Part of a cycle that an earlier open name closes: that name answers for it.
    const top = state.low.length - 1;
    if (top >= 0 && low < state.low[top]!) state.low[top] = low;
    return mine;
  }
  const members = state.stack.splice(index);
  const shown = mine.names.size + mine.roots.size > 0;
  for (const member of members) {
    state.open.delete(member);
    if (shown) mine.names.add(member);
    state.done.set(member, mine);
  }
  return mine;
}

/**
 * The values that the text of `node` is shown to start with. Fixed text in
 * front, or anything that is not plainly the value (another function's result),
 * gives none.
 */
function leadingValues(node: SyntaxNode | null, scope: SyntaxNode, into: Values, depth = 0): void {
  if (!node || depth > MAX_DEPTH) return;
  switch (node.type) {
    case 'parenthesized_expression':
    case 'await_expression':
    case 'as_expression':
    case 'non_null_expression':
    case 'satisfies_expression':
      leadingValues(node.namedChild(0), scope, into, depth + 1);
      return;
    case 'identifier':
      merge(into, leadingOfName(node.text, scope, depth));
      return;
    case 'member_expression':
    case 'subscript_expression':
      if (!startsWithSlash(node) && !fixedOrLookup(node, scope)) addRead(node, into, false);
      return;
    case 'string':
      return;
    case 'template_string': {
      // The first value, when only space is written before it.
      const first = node.namedChildren.find(c => c?.type === 'template_substitution');
      if (first && !fixedStart(node.text.slice(1, first.startIndex - node.startIndex))) leadingValues(first.namedChild(0), scope, into, depth + 1);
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

/**
 * Calls that check what they are given, by name (`assert(…)`, `validateUrl(…)`,
 * `schema.parse(…)`), when they are a statement of their own or the value of a
 * local: they throw on a value that does not pass.
 */
const CHECKING_CALL = /^(?:assert|validate|check|ensure|verify)|^parse(?:Async)?$/i;
/** A check of the whole request (`validationResult(req)` of express-validator, `validateRequest(req)`). */
const REQUEST_CHECK = /^(?:assert|validat|check|ensure|verify)/i;

/** The arguments of a checking call (`assert(…)`, `await validate(…)`) or of `new URL(…)`, which throws on what is no URL. */
function checkingArguments(expression: SyntaxNode | null): SyntaxNode | null {
  let call = expression;
  if (call?.type === 'await_expression') call = call.namedChild(0);
  if (!call || (call.type !== 'call_expression' && call.type !== 'new_expression')) return null;
  const name = calleeName(call);
  if (!name || !(CHECKING_CALL.test(name) || (call.type === 'new_expression' && name === 'URL'))) return null;
  return call.childForFieldName('arguments');
}
/** Parts of a `URL` object: reading one in a condition tests the URL. */
const URL_PARTS = new Set(['protocol', 'host', 'hostname', 'origin', 'href', 'pathname', 'port', 'username', 'password', 'search', 'hash']);
const COMPARISON = new Set(['==', '===', '!=', '!==', '<', '>', '<=', '>=', 'instanceof', 'in']);

/** `null`, `undefined`, `''`, `void 0`: comparing with one tests nothing of a URL. */
function isEmptyValue(node: SyntaxNode | null): boolean {
  if (!node) return false;
  if (node.type === 'null' || node.type === 'undefined' || (node.type === 'identifier' && node.text === 'undefined')) return true;
  if (node.type === 'string') return node.text.length === 2;
  if (node.type === 'template_string') return node.text === '``';
  return node.type === 'unary_expression' && node.text.replace(/\s+/g, '') === 'void0';
}

/** Does `parent` pass on whether its child is tested (`(…)`, `!`, `&&`, `||`, `??`)? */
function passesTest(parent: SyntaxNode): boolean {
  if (parent.type === 'parenthesized_expression') return true;
  const operator = parent.childForFieldName('operator')?.type;
  if (parent.type === 'unary_expression') return operator === '!';
  return parent.type === 'binary_expression' && (operator === '&&' || operator === '||' || operator === '??');
}

/**
 * Is the child in `field` of `parent` (in a condition) tested there in a way
 * other than its plain truth, `typeof`, a comparison with an empty value or
 * its `.length`? `parent` does not pass the question on.
 */
function testsChild(parent: SyntaxNode, field: string | null): boolean {
  switch (parent.type) {
    case 'unary_expression':
      return parent.childForFieldName('operator')?.type !== 'typeof';
    case 'binary_expression': {
      const operator = parent.childForFieldName('operator')?.type ?? '';
      if (!COMPARISON.has(operator)) return true;
      const other = parent.childForFieldName(field === 'left' ? 'right' : 'left');
      return operator === 'instanceof' || operator === 'in' || !isEmptyValue(other);
    }
    case 'member_expression':
      return parent.childForFieldName('property')?.text !== 'length';
    default:
      return true;
  }
}

/** The names a function tests (`tested`), with where the first test starts. Nested functions are left to their own. */
const testsOf = new WeakMap<SyntaxNode, Map<string, number>>();

function testsIn(scope: SyntaxNode): Map<string, number> {
  const cached = testsOf.get(scope);
  if (cached) return cached;
  const tested = new Map<string, number>();
  const roots: SyntaxNode[] = [];
  const conditionNames = new Set<string>();
  const declared: { names: string[]; value: SyntaxNode }[] = [];
  walkTree(scope, (node, parent, field) => {
    const type = node.type;
    if (node.id !== scope.id && FUNCTION.test(type)) return false;
    if ((field === 'condition' && type !== 'statement_block') || (field === 'value' && parent?.type === 'switch_statement')) {
      roots.push(node);
    } else if (type === 'binary_expression') {
      const operator = node.childForFieldName('operator')?.type;
      // The outermost of `a && b && c` only: it holds the others.
      const outer = parent?.type === 'binary_expression' ? parent.childForFieldName('operator')?.type : undefined;
      if ((operator === '&&' || operator === '||') && outer !== '&&' && outer !== '||' && outer !== '??') roots.push(node);
    } else if (type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      const value = node.childForFieldName('value');
      if (value) {
        // `const v = await schema.validateAsync(m)`.
        const args = checkingArguments(value);
        if (args) roots.push(args);
        if (name?.type === 'identifier') declared.push({ names: [name.text], value });
        else if (name) {
          // `const { error } = schema.validate(m)`.
          const names: string[] = [];
          for (const bound of name.descendantsOfType(['identifier', 'shorthand_property_identifier_pattern'])) if (bound) names.push(bound.text);
          declared.push({ names, value });
        }
      }
    } else if (type === 'expression_statement') {
      // `assert(ok(m))`, `await validate(m)`, and `new URL(m)` on its own (in a `try`).
      const args = checkingArguments(node.namedChild(0));
      if (args) roots.push(args);
    }
    return true;
  });
  const mark = (name: string, at: number): void => {
    const first = tested.get(name);
    if (first === undefined || at < first) tested.set(name, at);
  };
  const readRoot = (root: SyntaxNode): void => {
    // Whether each node is tested, worked out from the root down: the root is
    // not; a child of `(…)`, `!`, `&&`, `||` or `??` is as its parent is.
    const testedOf = new Map<number, boolean>();
    const callees = new Set<number>();
    // The arguments of a call that checks the whole request, by node.
    const requestChecks = new Set<number>();
    if (root.type === 'arguments') requestChecks.add(root.id);
    walkTree(root, (unit, parent, field) => {
      const tested = parent === null ? false : passesTest(parent) ? testedOf.get(parent.id) ?? false : testsChild(parent, field);
      testedOf.set(unit.id, tested);
      if (parent?.type === 'call_expression' && field === 'function') { callees.add(unit.id); return; }
      if (unit.type === 'arguments' && parent?.type === 'call_expression' && REQUEST_CHECK.test(calleeName(parent))) requestChecks.add(unit.id);
      if (unit.type !== 'identifier' && unit.type !== 'member_expression' && unit.type !== 'subscript_expression') return;
      // `parsed` of `parsed.success`: a local that is read in a condition.
      if (unit.type === 'identifier') conditionNames.add(unit.text);
      // Part of a longer read: the outer read is the value, except where the
      // read is a method called on it (`m.startsWith(…)`) or a URL part (`u.protocol`).
      if ((parent?.type === 'member_expression' || parent?.type === 'subscript_expression') && field === 'object') {
        const property = parent.type === 'member_expression' ? parent.childForFieldName('property')?.text ?? '' : '';
        if (!callees.has(parent.id) && !URL_PARTS.has(property)) return;
      }
      const name = unit.type === 'identifier' ? unit.text : readPath(unit.text);
      conditionNames.add(name);
      // The request object itself is tested only by a check of the whole request.
      if (unit.type === 'identifier' && REQUEST_OBJECT.test(name) && !(parent && requestChecks.has(parent.id))) return;
      if (tested) mark(name, root.startIndex);
    });
  };
  for (const root of roots) readRoot(root);
  // A local that is a condition later (`const ok = isSafe(m); if (!ok) …`) is one too.
  for (const { names, value } of declared) if (names.some(name => conditionNames.has(name))) readRoot(value);
  testsOf.set(scope, tested);
  return tested;
}

/** The function around each function, up to the file. */
const enclosingScope = new WeakMap<SyntaxNode, SyntaxNode>();

/**
 * Is a value of the URL tested before `end` in its function or one around it:
 * the value, a local it is made from, a local made from it, or the `URL`
 * object of a URL part it reads (`u` of `u.href`)?
 */
function testedBefore(values: Values, scope: SyntaxNode, end: number): boolean {
  // Not `req.query` of `req.query.m`: it holds other values too.
  const names = new Set([...values.names].filter(name => ![...values.names].some(other => other.startsWith(name + '.'))));
  for (const name of [...names]) {
    const dot = name.lastIndexOf('.');
    if (dot > 0 && URL_PARTS.has(name.slice(dot + 1))) names.add(name.slice(0, dot));
  }
  for (let s: SyntaxNode | undefined = scope; s; s = enclosingScope.get(s)) {
    const related = new Set(names);
    const madeFrom = madeFromIn(s);
    for (const name of names) for (const local of madeFrom.get(name) ?? []) related.add(local);
    // A check of the whole request covers each value read from it.
    for (const root of values.roots) if (REQUEST_OBJECT.test(root)) related.add(root);
    const tests = testsIn(s);
    for (const name of related) {
      const at = tests.get(name);
      if (at !== undefined && at < end) return true;
    }
  }
  return false;
}

/** Is `name` a table in `scope` or around it: written in capitals (`PAGES`), or defined only as an object, an array or a `Map`? */
function isTable(name: string, scope: SyntaxNode): boolean {
  if (/^[A-Z][A-Z0-9_]*$/.test(name)) return true;
  for (let s: SyntaxNode | undefined = scope; s; s = enclosingScope.get(s)) {
    const defs = definitionsIn(s);
    if (!defs.has(name)) continue;
    const values = defs.get(name);
    return !!values && values.length > 0 && values.every(v => v.type === 'object' || v.type === 'array'
      || (v.type === 'new_expression' && /^(?:Map|Set)$/.test(v.childForFieldName('constructor')?.text ?? '')));
  }
  return false;
}

/** One answer per name and function for `fixedOrLookup`. */
const fixedOf = new WeakMap<SyntaxNode, Map<string, boolean>>();

/**
 * Is the value fixed text, or a value looked up in a table (`PAGES[m]`,
 * `ROUTES.get(m)`), also through `||`, `??`, a choice and the definitions of a
 * local? A name being worked out counts as not shown.
 */
function fixedOrLookup(node: SyntaxNode | null, scope: SyntaxNode, depth = 0): boolean {
  if (!node || depth > MAX_DEPTH) return false;
  switch (node.type) {
    case 'string': case 'number': case 'true': case 'false': case 'null':
      return true;
    case 'template_string':
      return !node.namedChildren.some(c => c?.type === 'template_substitution');
    case 'parenthesized_expression':
      return fixedOrLookup(node.namedChild(0), scope, depth + 1);
    case 'subscript_expression': {
      const object = node.childForFieldName('object');
      const index = node.childForFieldName('index');
      return object?.type === 'identifier' && !!index && index.type !== 'string' && index.type !== 'number' && isTable(object.text, scope);
    }
    case 'call_expression': {
      const callee = node.childForFieldName('function');
      const object = callee?.type === 'member_expression' ? callee.childForFieldName('object') : null;
      return callee?.type === 'member_expression' && callee.childForFieldName('property')?.text === 'get'
        && object?.type === 'identifier' && isTable(object.text, scope);
    }
    case 'binary_expression': {
      const operator = node.childForFieldName('operator')?.type;
      return (operator === '||' || operator === '??')
        && fixedOrLookup(node.childForFieldName('left'), scope, depth + 1) && fixedOrLookup(node.childForFieldName('right'), scope, depth + 1);
    }
    case 'ternary_expression':
      return fixedOrLookup(node.childForFieldName('consequence'), scope, depth + 1) && fixedOrLookup(node.childForFieldName('alternative'), scope, depth + 1);
    case 'identifier': {
      let memo = fixedOf.get(scope);
      if (!memo) { memo = new Map(); fixedOf.set(scope, memo); }
      const known = memo.get(node.text);
      if (known !== undefined) return known;
      const values = definitionsIn(scope).get(node.text);
      memo.set(node.text, false);
      const answer = !!values && values.length > 0 && values.every(v => fixedOrLookup(v, scope, depth + 1));
      memo.set(node.text, answer);
      return answer;
    }
    default:
      return false;
  }
}

/** Where the uncovered calls of one statement go. */
interface Found { list: JsUncoveredEncoder[]; from: number; to: number; scope: SyntaxNode }

function addUncovered(call: SyntaxNode, found: Found, place: 'url' | 'code' | 'other' = 'other'): void {
  let values: Values;
  const arg = call.childForFieldName('arguments')?.namedChild(0) ?? null;
  // A value of a fixed table (`LABELS[m] || 'none'`) is no value of the request.
  if (arg && fixedOrLookup(arg, found.scope)) return;
  // `JSON.stringify(m)` in a script or a handler: one string, its quotes encoded.
  if (place === 'code' && arg?.type === 'call_expression' && arg.childForFieldName('function')?.text.replace(/\s+/g, '') === 'JSON.stringify') return;
  if (place === 'url') {
    // At the start of a URL only a value the encoded text is shown to start with can be `javascript:`.
    values = { names: new Set(), roots: new Set() };
    leadingValues(call.childForFieldName('arguments')?.namedChild(0) ?? null, found.scope, values);
    if (values.names.size === 0 && values.roots.size === 0) return;
    // A URL that is checked before it is written (`if (!/^https?:/.test(m)) return`) is left to that check.
    if (testedBefore(values, found.scope, call.endIndex)) return;
  } else values = valuesIn(call);
  if (values.names.size === 0 && values.roots.size === 0) return;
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
  if (call && scanner.encodingIsNotEnough()) addUncovered(call, uncovered, scanner.place());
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
      if (FUNCTION.test(type)) {
        const fn = cursor.currentNode;
        enclosingScope.set(fn, scope[depth]!);
        scope[depth] = fn;
      }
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
