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
  /** The names and reads in its arguments (`m`, `req`, `req.query`, `req.query.m`). */
  names: ReadonlySet<string>;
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

/** The names and member reads written in the arguments of `call`. */
function namesIn(call: SyntaxNode): Set<string> {
  const names = new Set<string>();
  const args = call.childForFieldName('arguments');
  if (!args) return names;
  const cursor = args.walk();
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (type === 'identifier' || type === 'shorthand_property_identifier' || type === 'this') names.add(cursor.nodeText);
      else if (type === 'member_expression' || type === 'subscript_expression') names.add(readPath(cursor.nodeText));
      if (cursor.gotoFirstChild()) continue;
      for (;;) {
        if (cursor.gotoNextSibling()) break;
        if (!cursor.gotoParent() || cursor.nodeId === args.id) return names;
      }
    }
  } finally {
    cursor.delete();
  }
}

/** Where the uncovered calls of one statement go. */
interface Found { list: JsUncoveredEncoder[]; from: number; to: number }

function addUncovered(call: SyntaxNode, found: Found): void {
  found.list.push({ row: call.startPosition.row + 1, from: found.from, to: found.to, names: namesIn(call) });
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
  if (call && scanner.encodingIsNotEnough()) addUncovered(call, uncovered);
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
  };
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (DECODER_REACH_ENDS.test(type)) decoded[depth] = false;
      if (STATEMENT.test(type)) {
        from[depth] = cursor.startPosition.row + 1;
        to[depth] = cursor.endPosition.row + 1;
      }
      let joins = type === 'template_string';
      let decoder = false;
      if (type === 'call_expression' || type === 'template_string' || type === 'binary_expression') {
        const node = cursor.currentNode;
        const found = { list, from: from[depth]!, to: to[depth]! };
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

/**
 * Is `value` (a name, or a read as `jsReadPath` writes it) in the arguments of
 * an uncovered encoder call of the statement at `line`?
 */
export function jsEncoderLeavesRaw(uncovered: readonly JsUncoveredEncoder[] | undefined, line: number, value: string): boolean {
  if (!uncovered || uncovered.length === 0) return false;
  return uncovered.some(u => u.from <= line && line <= u.to && u.names.has(value));
}
