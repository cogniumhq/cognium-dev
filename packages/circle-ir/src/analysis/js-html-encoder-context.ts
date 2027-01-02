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
 * At the start of a URL a call counts only when its text is shown to start
 * with a read of the request input (`req.query.next`, a name destructured from
 * `req.query`, a local made of such a read), and only in a handler that checks
 * no value of its request at all: any check there leaves every link of the
 * handler to it. Which value is checked, and whether the check is right, is
 * not judged.
 *
 * Every walk is linear: each function's locals and checks are worked out once
 * and remembered (the names of a cycle together, with a work list), and no
 * node is asked for its parent (which walks down from the root of the tree).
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
export class HtmlScanner {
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
/** By name: where a local bound in an object pattern comes from (`next` of `const { next } = req.query`). */
interface PatternBinding { key: string; value: SyntaxNode }
const patternsOf = new WeakMap<SyntaxNode, Map<string, PatternBinding>>();

function definitionsIn(scope: SyntaxNode): Definitions {
  const cached = definitionsOf.get(scope);
  if (cached) return cached;
  const defs: Definitions = new Map();
  const patterns = new Map<string, PatternBinding>();
  const unknown = (name: string): void => { defs.set(name, undefined); };
  const add = (name: string, value: SyntaxNode | null): void => {
    if (!value) return;
    const list = defs.has(name) ? defs.get(name) : [];
    if (list) { list.push(value); defs.set(name, list); }
  };
  walkTree(scope, (node, parent, field) => {
    const type = node.type;
    if (type === 'variable_declarator' || type === 'assignment_expression') {
      const target = node.childForFieldName(type === 'variable_declarator' ? 'name' : 'left');
      const value = node.childForFieldName(type === 'variable_declarator' ? 'value' : 'right');
      if (target?.type === 'identifier') add(target.text, value);
    } else if (type === 'object_pattern' || type === 'array_pattern' || type === 'formal_parameters' || type === 'for_in_statement') {
      const bound = type === 'for_in_statement' ? node.childForFieldName('left') : node;
      for (const name of bound?.descendantsOfType(['identifier', 'shorthand_property_identifier_pattern']) ?? []) if (name) unknown(name.text);
      // `const { next, query: q } = value`: one level deep.
      const value = type === 'object_pattern' && parent?.type === 'variable_declarator' && field === 'name' ? parent.childForFieldName('value') : null;
      if (value) {
        for (const part of node.namedChildren) {
          if (part?.type === 'shorthand_property_identifier_pattern') patterns.set(part.text, { key: part.text, value });
          else if (part?.type === 'pair_pattern') {
            const local = part.childForFieldName('value');
            const key = part.childForFieldName('key');
            if (local?.type === 'identifier' && key) patterns.set(local.text, { key: key.text, value });
          }
        }
      }
    }
  });
  definitionsOf.set(scope, defs);
  patternsOf.set(scope, patterns);
  return defs;
}

/** The function around each function, up to the file. */
const enclosingScope = new WeakMap<SyntaxNode, SyntaxNode>();

/** The function, from `scope` outwards, where `name` is a local or a parameter. */
function definingScope(name: string, scope: SyntaxNode): SyntaxNode | undefined {
  for (let s: SyntaxNode | undefined = scope; s; s = enclosingScope.get(s)) if (definitionsIn(s).has(name)) return s;
  return undefined;
}

/** The request objects of Express, Koa and Node by their usual names. */
const REQUEST_OBJECT = /^(?:req|request|ctx|context)$/;
/** Members of a request object that hold its input. */
const REQUEST_PARTS = new Set(['query', 'body', 'params', 'headers', 'cookies', 'signedCookies', 'files']);

/**
 * The member names of a chain of reads from its object out, and that object:
 * `['query', 'next']` and `req` for `req.query.next`; `null` for a computed
 * member.
 */
function chainOf(node: SyntaxNode): { root: SyntaxNode | null; members: (string | null)[] } {
  const members: (string | null)[] = [];
  let root: SyntaxNode | null = node;
  while (root && (root.type === 'member_expression' || root.type === 'subscript_expression')) {
    members.push(root.type === 'member_expression' ? root.childForFieldName('property')?.text ?? null : null);
    root = root.childForFieldName('object');
  }
  return { root, members: members.reverse() };
}

/** How many members of a request read come before its input: 1 for `req.query`, 2 for `ctx.request.body`; -1 for no part of the input. */
function partDepth(members: readonly (string | null)[]): number {
  const at = members[0] === 'request' ? 1 : 0;
  return REQUEST_PARTS.has(members[at] ?? '') ? at + 1 : -1;
}

/** Is local `name` a part of the input of the request itself (`const q = req.query`, `const { query } = req`)? */
function isPartLocal(name: string, scope: SyntaxNode): boolean {
  const s = definingScope(name, scope);
  if (!s) return false;
  const values = definitionsIn(s).get(name);
  if (values) {
    return values.length > 0 && values.every(v => {
      const { root, members } = chainOf(v);
      return root?.type === 'identifier' && REQUEST_OBJECT.test(root.text) && partDepth(members) === members.length;
    });
  }
  const binding = patternsOf.get(s)?.get(name);
  return !!binding && binding.value.type === 'identifier' && REQUEST_OBJECT.test(binding.value.text) && REQUEST_PARTS.has(binding.key);
}

/** Is local `name` bound from a part of the input (`const { next } = req.query`, `const { next } = q`)? */
function isRequestName(name: string, scope: SyntaxNode): boolean {
  const s = definingScope(name, scope);
  const binding = s && patternsOf.get(s)?.get(name);
  if (!binding) return false;
  const { root, members } = chainOf(binding.value);
  if (binding.value.type === 'identifier') return isPartLocal(binding.value.text, s);
  return root?.type === 'identifier' && REQUEST_OBJECT.test(root.text) && partDepth(members) === members.length;
}

/** Is `node` a read of the input of the request: `req.query.next`, `ctx.request.body.u`, `q.next` of a part local? */
function isRequestRead(node: SyntaxNode, scope: SyntaxNode): boolean {
  const { root, members } = chainOf(node);
  if (root?.type !== 'identifier' || members.length === 0) return false;
  if (REQUEST_OBJECT.test(root.text)) {
    const depth = partDepth(members);
    return depth > 0 && members.length > depth;
  }
  return isPartLocal(root.text, scope);
}

/** Is `text` written in front of a value, and not only space? */
function fixedStart(text: string): boolean {
  return unescaped(text).trim() !== '';
}

/**
 * A question asked of the locals of one function, answered once per name.
 * `expand` gives, for a name with definitions there, what they give on their
 * own and the locals they lead to; for any other name, its answer. `close`
 * gives the one answer of a cycle of names (or of one name) from their own
 * parts and the answers of the names outside it that they lead to.
 */
interface NameQuestion<O, A> {
  memo: Map<string, A>;
  expand(name: string): { own: O; edges: readonly string[] } | { answer: A };
  close(own: readonly O[], outside: readonly A[]): A;
}

/**
 * The answer for `start`, with a work list rather than recursion, so a long
 * chain of locals cannot overflow the stack. The names of a cycle are found as
 * one (Tarjan) and get one answer, so no answer depends on which name is asked
 * first.
 */
function answerFor<O, A>(start: string, q: NameQuestion<O, A>): A {
  if (q.memo.has(start)) return q.memo.get(start) as A;
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const own = new Map<string, O>();
  const edgesOf = new Map<string, readonly string[]>();
  const stack: string[] = [];
  const onStack = new Set<string>();
  const frames: { name: string; next: number }[] = [];
  const open = (name: string): void => {
    const e = q.expand(name);
    if ('answer' in e) { q.memo.set(name, e.answer); return; }
    index.set(name, index.size);
    low.set(name, index.size - 1);
    own.set(name, e.own);
    edgesOf.set(name, e.edges);
    stack.push(name);
    onStack.add(name);
    frames.push({ name, next: 0 });
  };
  open(start);
  while (frames.length > 0) {
    const frame = frames[frames.length - 1]!;
    const edges = edgesOf.get(frame.name)!;
    if (frame.next < edges.length) {
      const to = edges[frame.next++]!;
      if (q.memo.has(to)) continue;
      if (onStack.has(to)) { low.set(frame.name, Math.min(low.get(frame.name)!, index.get(to)!)); continue; }
      open(to);
      continue;
    }
    frames.pop();
    const lowest = low.get(frame.name)!;
    const parent = frames[frames.length - 1];
    if (parent) low.set(parent.name, Math.min(low.get(parent.name)!, lowest));
    if (lowest !== index.get(frame.name)) continue;
    const members: string[] = [];
    for (;;) {
      const member = stack.pop()!;
      onStack.delete(member);
      members.push(member);
      if (member === frame.name) break;
    }
    const inCycle = new Set(members);
    const outside: A[] = [];
    for (const member of members) for (const to of edgesOf.get(member)!) if (!inCycle.has(to)) outside.push(q.memo.get(to) as A);
    const answer = q.close(members.map(m => own.get(m)!), outside);
    for (const member of members) q.memo.set(member, answer);
  }
  return q.memo.get(start) as A;
}

/** How deep one expression is followed; deeper is "not shown". */
const MAX_DEPTH = 300;
/** The most locals kept in the names of one answer. */
const MAX_LOCALS = 64;

/**
 * What the text of a value is shown to start with: whether that is a read of
 * the request input (`request`), those reads (`reads`, `roots`, as `addRead`
 * writes them) and the locals on the way (`locals`, `null` past
 * `MAX_LOCALS`).
 */
interface Leading { request: boolean; reads: ReadonlySet<string>; roots: ReadonlySet<string>; locals: ReadonlySet<string> | null }
const NO_SET: ReadonlySet<string> = new Set();
const NOT_SHOWN: Leading = { request: false, reads: NO_SET, roots: NO_SET, locals: NO_SET };

/** The union of sets, sharing a set where one holds all the others. */
function unionOf(sets: readonly ReadonlySet<string>[]): ReadonlySet<string> {
  let acc = NO_SET;
  for (const s of sets) {
    if (s.size === 0 || s === acc) continue;
    if (acc.size === 0) { acc = s; continue; }
    let inside = true;
    for (const v of s) if (!acc.has(v)) { inside = false; break; }
    if (!inside) acc = new Set([...acc, ...s]);
  }
  return acc;
}

function localsOf(sets: readonly (ReadonlySet<string> | null)[]): ReadonlySet<string> | null {
  if (sets.some(s => s === null)) return null;
  const all = unionOf(sets as ReadonlySet<string>[]);
  return all.size > MAX_LOCALS ? null : all;
}

function combine(parts: readonly Leading[]): Leading {
  return {
    request: parts.some(p => p.request),
    reads: unionOf(parts.map(p => p.reads)),
    roots: unionOf(parts.map(p => p.roots)),
    locals: localsOf(parts.map(p => p.locals)),
  };
}

/** What `leadingValues` gathers: the parts it found and, while a name is expanded, the locals it leads to. */
interface LeadingParts { parts: Leading[]; edges?: string[]; names?: string[] }

const leadingQuestions = new WeakMap<SyntaxNode, NameQuestion<Leading, Leading>>();

/** What the text of local `name` is shown to start with, through all its definitions. */
function leadingOfName(name: string, scope: SyntaxNode): Leading {
  let q = leadingQuestions.get(scope);
  if (!q) {
    const question: NameQuestion<Leading, Leading> = {
      memo: new Map(),
      expand(local) {
        const defs = definitionsIn(scope);
        if (!defs.has(local)) {
          const outer = enclosingScope.get(scope);
          return { answer: outer ? leadingOfName(local, outer) : NOT_SHOWN };
        }
        const values = defs.get(local);
        const itself = new Set([local]);
        // Bound in a pattern or as a parameter: shown only when bound from the request input.
        if (!values) return { answer: isRequestName(local, scope) ? { request: true, reads: NO_SET, roots: NO_SET, locals: itself } : NOT_SHOWN };
        const gathered: LeadingParts = { parts: [], edges: [] };
        for (const value of values) leadingValues(value, scope, gathered, 0);
        return { own: combine([...gathered.parts, { request: false, reads: NO_SET, roots: NO_SET, locals: itself }]), edges: gathered.edges! };
      },
      close: (owns, outside) => combine([...owns, ...outside]),
    };
    q = question;
    leadingQuestions.set(scope, q);
  }
  return answerFor(name, q);
}

/**
 * Gathers what the text of `node` is shown to start with. Fixed text in front,
 * or anything that is not plainly the value (another function's result, a
 * member of one), gives nothing.
 */
function leadingValues(node: SyntaxNode | null, scope: SyntaxNode, into: LeadingParts, depth: number): void {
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
      if (into.edges) into.edges.push(node.text);
      else {
        const answer = leadingOfName(node.text, scope);
        into.parts.push(answer);
        if (answer.request) (into.names ??= []).push(node.text);
      }
      return;
    case 'member_expression':
    case 'subscript_expression':
      if (isRequestRead(node, scope)) {
        const read: Values = { names: new Set(), roots: new Set() };
        addRead(node, read, false);
        into.parts.push({ request: true, reads: read.names, roots: read.roots, locals: NO_SET });
      }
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
 * Calls that check what they are given, by name: `assert(…)`, `validateUrl(…)`,
 * `schema.parse(…)`, `schema.safeParse(…)`, `Joi.attempt(…)`,
 * `validationResult(req)`.
 */
const CHECKING_CALL = /^(?:assert|validate|check|ensure|verify)|^(?:parse|parseAsync|safeParse|safeParseAsync|attempt|validationResult)$/i;
const COMPARISON = new Set(['==', '===', '!=', '!==', '<', '>', '<=', '>=', 'instanceof', 'in']);

/** `null`, `undefined`, `''`, `void 0`: comparing with one checks nothing of a URL. */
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

/** Does a condition start at `node`: an `if`, `while`, `for` or `?:` condition, a `switch` or `case` value, or a `&&`/`||`? */
function startsCondition(node: SyntaxNode, parent: SyntaxNode | null, field: string | null): boolean {
  if (field === 'condition') return node.type !== 'statement_block';
  if (field === 'value') return parent?.type === 'switch_statement' || parent?.type === 'switch_case';
  if (node.type !== 'binary_expression') return false;
  const operator = node.childForFieldName('operator')?.type;
  return operator === '&&' || operator === '||';
}

/** Does `fn` take the request object (`(req, res) => …`, `async (ctx) => …`)? */
function takesRequest(fn: SyntaxNode): boolean {
  const single = fn.childForFieldName('parameter');
  if (single) return single.type === 'identifier' && REQUEST_OBJECT.test(single.text);
  const params = fn.childForFieldName('parameters');
  return !!params && params.namedChildren.some(p => p?.type === 'identifier' && REQUEST_OBJECT.test(p.text));
}

/** One record per definition while a function is walked for checks. */
interface Definition { targets: string[]; request: boolean; reads: Set<string>; argRequest: boolean; argNames: Set<string> }

const checksOf = new WeakMap<SyntaxNode, boolean>();

/**
 * Does `top` (with the functions in it) check any value of the request? A
 * check is a request read, a part of the input, the request object itself, or
 * a local made from one of them by any expression, that is
 * - used in a condition in any way but its plain truth, `typeof`, a comparison
 *   with an empty value or `.length`;
 * - given to a call whose result a condition uses, directly or through a local;
 * - given to a call with a checking name (`CHECKING_CALL`) or to `new URL(…)`.
 * One walk: what its ancestors make of a node (inside a condition and tested
 * there, given to a check, part of a definition) is carried down.
 */
function checksRequest(top: SyntaxNode): boolean {
  const cached = checksOf.get(top);
  if (cached !== undefined) return cached;
  const definitions: Definition[] = [];
  const testedNames = new Set<string>();
  const conditionNames = new Set<string>();
  let direct = false;
  const nodes: SyntaxNode[] = [];
  const inCondition: boolean[] = [];
  const tested: boolean[] = [];
  const checked: boolean[] = [];
  const definition: number[] = [];
  const inArguments: boolean[] = [];
  const shadowed: ReadonlySet<string>[] = [];
  const callees = new Set<number>();
  const cursor = top.walk();
  let depth = 0;
  try {
    for (;;) {
      const node = cursor.currentNode;
      const type = node.type;
      const field = cursor.currentFieldName;
      const parent = depth > 0 ? nodes[depth - 1]! : null;
      nodes[depth] = node;
      if (parent && inCondition[depth - 1]) {
        inCondition[depth] = true;
        tested[depth] = passesTest(parent) ? tested[depth - 1]! : testsChild(parent, field);
      } else {
        inCondition[depth] = startsCondition(node, parent, field);
        // A `switch` value is compared with each `case`.
        tested[depth] = parent?.type === 'switch_statement' && field === 'value';
      }
      checked[depth] = (depth > 0 && checked[depth - 1]!) || (type === 'arguments' && !!parent
        && (parent.type === 'call_expression' || parent.type === 'new_expression')
        && (CHECKING_CALL.test(calleeName(parent)) || (parent.type === 'new_expression' && calleeName(parent) === 'URL')));
      definition[depth] = depth > 0 ? definition[depth - 1]! : -1;
      inArguments[depth] = depth > 0 && inArguments[depth - 1]!;
      if (parent && ((parent.type === 'variable_declarator' && field === 'value') || (parent.type === 'assignment_expression' && field === 'right'))) {
        const target = parent.childForFieldName(parent.type === 'variable_declarator' ? 'name' : 'left');
        const targets = target?.type === 'identifier' ? [target.text]
          : (target?.descendantsOfType(['identifier', 'shorthand_property_identifier_pattern']) ?? []).flatMap(t => t ? [t.text] : []);
        definition[depth] = definitions.push({ targets, request: false, reads: new Set(), argRequest: false, argNames: new Set() }) - 1;
        inArguments[depth] = false;
      }
      if (type === 'arguments' && definition[depth]! >= 0) inArguments[depth] = true;
      // A parameter of a function inside is another value of the same name.
      shadowed[depth] = depth > 0 ? shadowed[depth - 1]! : NO_SET;
      if (depth > 0 && FUNCTION.test(type)) {
        const params = node.childForFieldName('parameters') ?? node.childForFieldName('parameter');
        const names = params?.type === 'identifier' ? [params.text] : (params?.descendantsOfType('identifier') ?? []).flatMap(p => p ? [p.text] : []);
        if (names.length > 0) shadowed[depth] = new Set([...shadowed[depth]!, ...names]);
      }
      if (parent?.type === 'call_expression' && field === 'function') callees.add(node.id);
      else if (type === 'identifier' || type === 'member_expression' || type === 'subscript_expression') {
        // The outermost read of a chain; what a method is called on; what `.length` is read of.
        const objectOf = (parent?.type === 'member_expression' || parent?.type === 'subscript_expression') && field === 'object';
        const lengthOf = type === 'member_expression' && node.childForFieldName('property')?.text === 'length';
        if (!lengthOf && (!objectOf || callees.has(parent!.id) || parent!.childForFieldName('property')?.text === 'length')) {
          let request = false;
          let root: string | null = null;
          if (type === 'identifier') {
            // The request object itself (`validationResult(req)`), or a read by method (`req.get('referer')`).
            if (REQUEST_OBJECT.test(node.text)) request = !objectOf || /^(?:get|header|param|cookie)$/.test(parent!.childForFieldName('property')?.text ?? '');
            else root = node.text;
          } else {
            const chain = chainOf(node);
            if (chain.root?.type === 'identifier') {
              if (REQUEST_OBJECT.test(chain.root.text)) request = partDepth(chain.members) > 0;
              else root = chain.root.text;
            }
          }
          if (root && shadowed[depth]!.has(root)) root = null;
          if (inCondition[depth] && root) conditionNames.add(root);
          if ((inCondition[depth] && tested[depth]) || checked[depth]) {
            if (request) direct = true;
            else if (root) testedNames.add(root);
          }
          const d = definition[depth]!;
          if (d >= 0) {
            const record = definitions[d]!;
            if (request) record.request = true; else if (root) record.reads.add(root);
            if (inArguments[depth]) { if (request) record.argRequest = true; else if (root) record.argNames.add(root); }
          }
        }
      }
      if (direct) break;
      if (cursor.gotoFirstChild()) { depth++; continue; }
      let done = false;
      for (;;) {
        if (cursor.gotoNextSibling()) break;
        if (!cursor.gotoParent()) { done = true; break; }
        depth--;
      }
      if (done) break;
    }
  } finally {
    cursor.delete();
  }
  let answer = direct;
  if (!answer) {
    // The locals made from the request: from a definition that reads it, and on through every local read.
    const made = new Set<string>();
    const readers = new Map<string, Definition[]>();
    const work: Definition[] = [];
    for (const record of definitions) {
      for (const name of record.reads) {
        const list = readers.get(name);
        if (list) list.push(record); else readers.set(name, [record]);
      }
      if (record.request) work.push(record);
    }
    while (work.length > 0) {
      for (const target of work.pop()!.targets) {
        if (made.has(target)) continue;
        made.add(target);
        work.push(...(readers.get(target) ?? []));
      }
    }
    answer = [...testedNames].some(n => made.has(n))
      || definitions.some(r => r.targets.some(t => conditionNames.has(t)) && (r.argRequest || [...r.argNames].some(n => made.has(n))));
  }
  checksOf.set(top, answer);
  return answer;
}

/**
 * Is a value of the request checked in the function of `scope`? That is the
 * handler that takes the request, or, without one, the outermost function
 * around `scope` (the file for a call outside any function), with all the
 * functions in it.
 */
function requestCheckedAround(scope: SyntaxNode): boolean {
  let top = scope;
  for (let s: SyntaxNode | undefined = scope; s && enclosingScope.get(s); s = enclosingScope.get(s)) {
    top = s;
    if (takesRequest(s)) break;
  }
  return checksRequest(top);
}

/** Is `name` a table in `scope` or around it: written in capitals (`PAGES`), or defined only as an object, an array or a `Map`? */
function isTable(name: string, scope: SyntaxNode): boolean {
  if (/^[A-Z][A-Z0-9_]*$/.test(name)) return true;
  const s = definingScope(name, scope);
  const values = s && definitionsIn(s).get(name);
  return !!values && values.length > 0 && values.every(v => v.type === 'object' || v.type === 'array'
    || (v.type === 'new_expression' && /^(?:Map|Set)$/.test(v.childForFieldName('constructor')?.text ?? '')));
}

const fixedQuestions = new WeakMap<SyntaxNode, NameQuestion<boolean, boolean>>();

/** Is local `name` fixed, or looked up in a table, through all its definitions? */
function fixedName(name: string, scope: SyntaxNode): boolean {
  let q = fixedQuestions.get(scope);
  if (!q) {
    const question: NameQuestion<boolean, boolean> = {
      memo: new Map(),
      expand(local) {
        if (isTable(local, scope)) return { answer: true };
        const defs = definitionsIn(scope);
        if (!defs.has(local)) {
          const outer = enclosingScope.get(scope);
          return { answer: outer ? fixedName(local, outer) : false };
        }
        const values = defs.get(local);
        if (!values || values.length === 0) return { answer: false };
        const edges: string[] = [];
        return { own: values.every(v => fixedOrLookup(v, scope, edges)), edges };
      },
      // A cycle of locals that only pass fixed values round stays fixed.
      close: (owns, outside) => owns.every(Boolean) && outside.every(Boolean),
    };
    q = question;
    fixedQuestions.set(scope, q);
  }
  return answerFor(name, q);
}

/**
 * Is the value fixed text, a table (`LINKS`) or a member of one (`links.home`,
 * `PAGES[m]`, `ROUTES.get(m)`, `pages[m].url`), also through `||`, `??`, a
 * choice and the definitions of a local? While a name is expanded, the locals
 * met are left to `edges`.
 */
function fixedOrLookup(node: SyntaxNode | null, scope: SyntaxNode, edges: string[] | null = null, depth = 0): boolean {
  if (!node || depth > MAX_DEPTH) return false;
  switch (node.type) {
    case 'string': case 'number': case 'true': case 'false': case 'null':
      return true;
    case 'template_string':
      return !node.namedChildren.some(c => c?.type === 'template_substitution');
    case 'parenthesized_expression':
      return fixedOrLookup(node.namedChild(0), scope, edges, depth + 1);
    case 'identifier':
      if (edges) { edges.push(node.text); return true; }
      return fixedName(node.text, scope);
    case 'member_expression':
      return fixedOrLookup(node.childForFieldName('object'), scope, edges, depth + 1);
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
        && fixedOrLookup(node.childForFieldName('left'), scope, edges, depth + 1) && fixedOrLookup(node.childForFieldName('right'), scope, edges, depth + 1);
    }
    case 'ternary_expression':
      return fixedOrLookup(node.childForFieldName('consequence'), scope, edges, depth + 1) && fixedOrLookup(node.childForFieldName('alternative'), scope, edges, depth + 1);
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
    // At the start of a URL: only text shown to start with a read of the request input can be `javascript:`.
    const gathered: LeadingParts = { parts: [] };
    leadingValues(arg, found.scope, gathered, 0);
    const shown = combine(gathered.parts);
    if (!shown.request) return;
    // A handler that checks any value of its request is left to its checks.
    if (requestCheckedAround(found.scope)) return;
    values = { names: new Set([...shown.reads, ...(shown.locals ?? []), ...(gathered.names ?? [])]), roots: new Set(shown.roots) };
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
