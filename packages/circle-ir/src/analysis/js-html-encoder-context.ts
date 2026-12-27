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
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { TaintSanitizer } from '../types/index.js';

/** Encoders by the name they are called by; `he.encode` and the like by the object too. */
const ENCODER_NAMES = new Set(['escapeHtml', 'escapeHTML', 'htmlEscape']);
const ENCODER_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  he: ['encode', 'escape'], entities: ['encode', 'escape', 'encodeHTML'], validator: ['escape'],
};
/** Sanitizer method names of those calls. */
const ENCODER_METHODS = new Set(['escapeHtml', 'escapeHTML', 'htmlEscape', 'encode', 'escape', 'encodeHTML']);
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
  | { k: 'script'; quote: string | null }
  | { k: 'raw'; end: string; runs: boolean };

/**
 * The HTML tokenizer as far as these contexts need, fed in pieces. It follows
 * `htmlContextAt` of `remedy-class/output-context.ts`, and knows `<style>` and
 * a `<script>` whose `type` makes it a data block.
 */
class HtmlScanner {
  private st: State = { k: 'text' };

  feed(markup: string): void {
    const lower = markup.toLowerCase();
    let i = 0;
    while (i < markup.length) {
      const c = markup[i]!;
      const st = this.st;
      switch (st.k) {
        case 'text': {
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
        case 'script': {
          if (st.quote === null && lower.startsWith('</script', i) && !/[a-z0-9:-]/.test(lower[i + 8] ?? '')) {
            this.st = { k: 'tag', name: '/', attr: '', afterEq: false, type: '' };
            i += '</script'.length;
            continue;
          }
          if (st.quote !== null && c === '\\') { i += 2; continue; }
          if (c === '"' || c === "'" || c === '`') this.st = { k: 'script', quote: st.quote === null ? c : st.quote === c ? null : st.quote };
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
    if (name === 'script') return SCRIPT_TYPES.has(type) ? { k: 'script', quote: null } : { k: 'raw', end: '</script', runs: false };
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
        return false;
      case 'raw':
        return st.runs;
      case 'script':
        return true;
      case 'value':
        if (st.attr.startsWith('on') || st.attr === 'style') return true;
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
  if (!callee || encodesOnlyFixedText(call)) return false;
  if (callee.type === 'identifier') return ENCODER_NAMES.has(callee.text);
  if (callee.type !== 'member_expression') return false;
  const object = callee.childForFieldName('object');
  const property = callee.childForFieldName('property')?.text ?? '';
  return object?.type === 'identifier' && (ENCODER_MEMBERS[object.text]?.includes(property) ?? false);
}

/**
 * Does the call encode only text written in the program (`escapeHtml('a')`)?
 * Rows are what a sanitizer is known by, so a call like that must not take the
 * cover from another one on its row.
 */
function encodesOnlyFixedText(call: SyntaxNode): boolean {
  const args = call.childForFieldName('arguments')?.namedChildren.filter((a): a is SyntaxNode => !!a && a.type !== 'comment') ?? [];
  return args.length > 0 && args.every(a => a.type === 'string' || a.type === 'number'
    || (a.type === 'template_string' && !a.namedChildren.some(c => c?.type === 'template_substitution')));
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

/**
 * Reads one expression that writes markup (a template or a `+` chain) into
 * `scanner`, in order, and marks the encoder calls written where encoding is
 * not enough.
 */
function readMarkup(outer: SyntaxNode, scanner: HtmlScanner, uncovered: Set<number>): void {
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
  // Any other value: one character of text, checked if it is an encoder call.
  const call = encoderCallOf(node);
  if (call && scanner.encodingIsNotEnough()) uncovered.add(call.startPosition.row + 1);
  scanner.feed('x');
}

/**
 * The 1-based rows of HTML encoder calls whose output lands where encoding is
 * not enough. One walk down the tree: what a node's ancestors make of it (part
 * of an outer markup, inside a decoder) is carried down, not looked up.
 */
export function jsHtmlEncoderUncoveredRows(root: SyntaxNode, code: string): Set<number> {
  const uncovered = new Set<number>();
  if (!ENCODER_IN_TEXT.test(code)) return uncovered;
  // Per depth: is the node written into an outer markup, is it inside the
  // arguments of a decoder; and what it passes to its children.
  const inMarkup: boolean[] = [false];
  const decoded: boolean[] = [false];
  const passMarkup: boolean[] = [];
  const passDecoded: boolean[] = [];
  const isDecoder: boolean[] = [];
  let depth = 0;
  const cursor = root.walk();
  const enterChild = (): void => {
    inMarkup[depth] = passMarkup[depth - 1]!;
    decoded[depth] = passDecoded[depth - 1]! || (isDecoder[depth - 1]! && cursor.currentFieldName === 'arguments');
  };
  try {
    for (;;) {
      const type = cursor.nodeType;
      if (DECODER_REACH_ENDS.test(type)) decoded[depth] = false;
      let joins = type === 'template_string';
      let decoder = false;
      if (type === 'call_expression' || type === 'template_string' || type === 'binary_expression') {
        const node = cursor.currentNode;
        if (type === 'call_expression') {
          if (decoded[depth] && isEncoderCall(node)) uncovered.add(node.startPosition.row + 1);
          decoder = DECODERS.has(calleeName(node));
        }
        joins ||= isPlus(node);
        // The outermost expression that writes this markup: read once, from its start.
        if (joins && !inMarkup[depth]) readMarkup(node, new HtmlScanner(), uncovered);
      }
      passMarkup[depth] = joins || type === 'template_substitution' || (type === 'parenthesized_expression' && inMarkup[depth]!);
      passDecoded[depth] = decoded[depth]!;
      isDecoder[depth] = decoder;
      if (cursor.gotoFirstChild()) { depth++; enterChild(); continue; }
      for (;;) {
        if (cursor.gotoNextSibling()) { enterChild(); break; }
        if (!cursor.gotoParent()) return uncovered;
        depth--;
      }
    }
  } finally {
    cursor.delete();
  }
}

/**
 * The sanitizers without the `xss` cover of the HTML encoders on `rows`
 * (`jsHtmlEncoderUncoveredRows`).
 */
export function withJsHtmlEncoderContexts(sanitizers: readonly TaintSanitizer[], rows: ReadonlySet<number> | undefined): TaintSanitizer[] {
  if (!rows || rows.size === 0) return [...sanitizers];
  return sanitizers.flatMap((s) => {
    if (!rows.has(s.line) || !ENCODER_METHODS.has(methodName(s.method)) || !s.sanitizes.includes('xss')) return [s];
    const sanitizes = s.sanitizes.filter((t) => t !== 'xss');
    return sanitizes.length > 0 ? [{ ...s, sanitizes }] : [];
  });
}

function methodName(method: string): string {
  return method.replace(/\(\)$/, '').split('.').pop() ?? '';
}
