/**
 * JS/TS calls that share a name with a dangerous one:
 *
 *   Promise.resolve(response.body)     // not `dns.promises.resolve`
 *   _.find(clients, { token })         // a search in memory, not in a database
 *   html`<p>${question}</p>`           // lit escapes what it fills in
 *   box.append(...panel.children)      // moves nodes, parses no markup
 *   spawn(process.env.EDITOR || 'vi')  // the user's own editor
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs as unwrap, type JsBindings } from './js-bindings.js';

const LODASH_RE = /^lodash(?:-es)?$/;
const LIT_RE = /^(?:lit|lit-html|lit-element|@lit\/[\w-]+)(?:\/|$)/;
/** lit's own way to fill in markup, or a word that belongs to it. */
const LIT_RAW_RE = /\bunsafe/i;
/** Attributes that hold text only; not an address, a style, or a property a component may read as markup. */
const TEXT_ATTRIBUTE_RE = /^(?:[@?][\w:.-]+|\.(?:value|checked|selected|disabled)|(?:aria|data)-[\w-]+|class|id|title|alt|name|value|placeholder|label|for|role|part|slot|lang|dir|width|height|tabindex|autocomplete|min|max|step)$/i;
const TEXT_METHODS = new Set(['map', 'filter', 'slice', 'join', 'trim', 'toString', 'toFixed', 'toLowerCase', 'toUpperCase', 'toLocaleString', 'toLocaleDateString']);
const NODE_ADDERS = new Set(['append', 'prepend', 'before', 'after', 'replaceWith', 'replaceChildren']);
const FINDS_NODE_RE = /^(?:querySelector|getElementById|createElement|closest|cloneNode)$/;
const EDITOR_SETTING_RE = /^process\.env\.(?:EDITOR|VISUAL|PAGER)$/;
const EDITOR_RE = /^["'](?:\/usr\/bin\/)?(?:vim?|nvim|nano|pico|emacs|micro|less|more|code|notepad(?:\.exe)?)["']$/;
const SETS_EDITOR_RE = /process\.env(?:\.(?:EDITOR|VISUAL|PAGER)|\[[^\]]{0,60}\])?\s{0,3}(?:\|\||\?\?)?=(?!=)|assign\(\s{0,3}process\.env/;

const isFunction = (node: SyntaxNode | null): boolean => /^(?:arrow_function|function_expression|function)$/.test(node?.type ?? '');

class LookalikeCalls {
  private readonly source: string;

  constructor(private readonly names: JsBindings, root: SyntaxNode) { this.source = root.text; }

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

  /** Only the program comes from the setting; the options must be written in the call, so that `shell: true` is seen. */
  private startsEditor(args: SyntaxNode[]): boolean {
    const [program, list, options] = args;
    if (!program || !this.isEditor(program) || SETS_EDITOR_RE.test(this.source)) return false;
    // `vi -c …` and `vi +…` run a command of the editor.
    if (list && list.type !== 'array' && !options) return false;
    if (list?.type === 'array' && list.namedChildren.some((e) => /^["'`][-+]/.test(e?.text ?? ''))) return false;
    return !options || (args.length === 3 && options.type === 'object'
      && options.namedChildren.every((p) => p?.type === 'pair' && /^["']?(?:stdio|cwd|encoding|detached|windowsHide)["']?$/.test(p.childForFieldName('key')?.text ?? '')));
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
      return node?.type === 'call_expression' && FINDS_NODE_RE.test(calledName(node));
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
      case 'string': case 'number': case 'template_string': case 'null': case 'undefined': case 'true': case 'false': case 'this':
      case 'member_expression': case 'subscript_expression':
        return true;
      case 'binary_expression':
        return inside(node.childForFieldName('left')) && inside(node.childForFieldName('right'));
      case 'ternary_expression':
        return inside(node.childForFieldName('consequence')) && inside(node.childForFieldName('alternative'));
      case 'identifier': {
        const binding = this.names.of(node);
        if (!binding) return false;
        if (binding.kind === 'import') return LIT_RE.test(binding.module ?? '');
        if (binding.kind === 'value') return !binding.changes && (binding.part || inside(binding.init ?? null));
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
