/**
 * #1778: `url.QueryEscape` and `url.PathEscape` keep a value from leaving its
 * place in the path or the query of a URL. They leave letters, digits and dots,
 * which is all a host name needs, so where the host stands they are no
 * protection against `ssrf`: `http.Get("http://" + url.QueryEscape(id) + "/api")`.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';

/** The encoders, as they are called and as the taint matcher names them. */
export const GO_URL_ENCODER = /(?:^|\.)(?:QueryEscape|PathEscape)$/;
/** Calls that send a request to the URL they get, or make one for it. */
const REQUEST = /(?:^|\.)(?:Get|Head|Post|PostForm|NewRequest|NewRequestWithContext|Parse|ParseRequestURI|Dial|DialTimeout|DialContext)$/;
const FORMAT = /(?:^|\.)Sprintf$/;
/** Stands for a value in a text. */
const VALUE = '\0';

type Place = 'path' | 'host' | 'unknown';

/** The rows of the encoder calls whose result can be the host of a request. */
export function goHostEncoderRows(root: SyntaxNode, code: string): ReadonlySet<number> {
  const rows = new Set<number>();
  if (!/\b(?:Query|Path)Escape\s*\(/.test(code)) return rows;
  for (const call of root.descendantsOfType('call_expression')) {
    if (!call || !GO_URL_ENCODER.test(call.childForFieldName('function')?.text ?? '')) continue;
    const here = placeOf(call);
    // Written in the call that gets it, it has to stand in the path or the query.
    const open = here.place === 'host' || (here.place === 'unknown' && here.call !== undefined)
      || usesOf(call).some(use => placeOf(use).place === 'host');
    if (open) for (let row = call.startPosition.row; row <= call.endPosition.row; row++) rows.add(row + 1);
  }
  return rows;
}

/** Where `node` stands in the URL it is written into, and the function that gets the URL. */
function placeOf(node: SyntaxNode): { place: Place; call?: string } {
  let left = '';
  let n = node;
  for (let parent = n.parent; parent; n = parent, parent = n.parent) {
    if (parent.type === 'parenthesized_expression') continue;
    if (parent.type === 'binary_expression') {
      const first = parent.childForFieldName('left');
      if (first && first.id !== n.id) left = textOf(first) + left;
      continue;
    }
    const call = parent.type === 'argument_list' ? parent.parent : null;
    if (!call) break;
    const name = call.childForFieldName('function')?.text ?? '';
    if (!FORMAT.test(name)) return { place: placeAfter(left, REQUEST.test(name)), call: name };
    const args = parent.namedChildren.filter(a => a !== null && a.type !== 'comment');
    const index = args.findIndex(a => a!.id === n.id);
    const before = index > 0 ? textBeforeVerb(textOf(args[0]!), index) : undefined;
    if (before === undefined) return { place: 'unknown', call: name };
    left = before + left;
    parent = call;
  }
  return { place: placeAfter(left, false) };
}

function placeAfter(left: string, isRequest: boolean): Place {
  const authority = left.replace(/^(?:[\w+.-]+:|\0:)?\/\//, '');
  if (/[/?#&=]/.test(authority)) return 'path';
  if (left === '') return isRequest ? 'host' : 'unknown';
  // `base + v`: what `base` ends with is not seen here.
  return authority === left && left.includes(VALUE) ? 'unknown' : 'host';
}

/** The fixed text of an expression, with {@link VALUE} for everything else. */
function textOf(node: SyntaxNode): string {
  if (node.type === 'interpreted_string_literal' || node.type === 'raw_string_literal') return node.text.slice(1, -1);
  if (node.type === 'parenthesized_expression' && node.namedChild(0)) return textOf(node.namedChild(0)!);
  if (node.type === 'binary_expression') {
    return [node.childForFieldName('left'), node.childForFieldName('right')].map(side => (side ? textOf(side) : VALUE)).join('');
  }
  return VALUE;
}

/** What a format writes before its `index`-th value; undefined when it has none. */
function textBeforeVerb(format: string, index: number): string | undefined {
  let seen = 0;
  let text = '';
  let from = 0;
  for (const verb of format.matchAll(/%[-+# 0-9.]*[A-Za-z%]/g)) {
    text += format.slice(from, verb.index);
    from = verb.index + verb[0].length;
    if (verb[0].endsWith('%')) text += '%';
    else if (++seen === index) return text;
    else text += VALUE;
  }
  return undefined;
}

/** The places that read the local which `call` is assigned to (`v := url.QueryEscape(id)`). */
function usesOf(call: SyntaxNode): SyntaxNode[] {
  const list = call.parent?.type === 'expression_list' ? call.parent : call;
  const statement = list.parent;
  if (!statement || !/^(?:short_var_declaration|assignment_statement|var_spec)$/.test(statement.type)) return [];
  const targets = statement.type === 'var_spec' ? statement.childrenForFieldName('name') : statement.childForFieldName('left')?.namedChildren ?? [];
  const index = list === call ? 0 : list.namedChildren.findIndex(c => c?.id === call.id);
  const target = targets[index];
  if (target?.type !== 'identifier') return [];
  let scope: SyntaxNode = statement;
  while (scope.parent && !/^(?:function_declaration|method_declaration|func_literal)$/.test(scope.type)) scope = scope.parent;
  return scope.descendantsOfType('identifier')
    .filter((use): use is SyntaxNode => use !== null && use.text === target.text && use.startIndex >= statement.endIndex);
}
