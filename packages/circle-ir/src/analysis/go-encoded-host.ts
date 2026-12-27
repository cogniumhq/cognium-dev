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
const REQUEST = /^http\.(?:Get|Head|Post|PostForm|NewRequest|NewRequestWithContext)$/;
/** What reads a value of the incoming request, by the last part of its name. */
const REQUEST_READ = /\.(?:FormValue|PostFormValue|PathValue|Query|DefaultQuery|Param|QueryParam|Params|Get|Cookie|Cookies|Vars|URLParam)$/;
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
    // Written in the request itself, it has to stand in the path or the query.
    // Elsewhere it counts against it only where a host is written.
    const open = here.request ? here.place !== 'path' || readsRequest(here.request) : here.place === 'host' || usesOf(call).some(use => placeOf(use).place === 'host');
    if (open) for (let row = call.startPosition.row; row <= call.endPosition.row; row++) rows.add(row + 1);
  }
  return rows;
}

/** Where `node` stands in the text it is written into, and is that the address of a request? */
function placeOf(node: SyntaxNode): { place: Place; request?: SyntaxNode } {
  let left: string | undefined = '';
  let place: Place | undefined;
  let n = node;
  for (let parent = n.parent; parent && !/_statement$|_declaration$|_spec$|^block$|^func_literal$/.test(parent.type); n = parent, parent = n.parent) {
    if (parent.type === 'parenthesized_expression' || parent.type === 'argument_list' || parent.type === 'expression_list') continue;
    if (parent.type === 'binary_expression') {
      const first = parent.childForFieldName('left');
      if (left !== undefined && first && first.id !== n.id) left = textOf(first) + left;
      continue;
    }
    const name = parent.type === 'call_expression' && n.type === 'argument_list' ? parent.childForFieldName('function')?.text ?? '' : undefined;
    if (name !== undefined && REQUEST.test(name)) return { place: place ?? (left === undefined ? 'unknown' : placeAfter(left, true)), request: parent };
    if (name !== undefined && FORMAT.test(name) && left !== undefined) {
      const args = n.namedChildren.filter((a): a is SyntaxNode => a !== null && a.type !== 'comment');
      const before = textBeforeVerb(args, args.findIndex(a => a.startIndex <= node.startIndex && a.endIndex >= node.endIndex));
      left = before === undefined ? undefined : before + left;
      continue;
    }
    // Another function, a list, a structure: what it makes of the text is not seen here.
    if (left !== undefined && placeAfter(left, false) === 'host') place = 'host';
    left = undefined;
  }
  return { place: place ?? (left === undefined ? 'unknown' : placeAfter(left, false)) };
}

/** Does the call read the incoming request outside an encoder? The credit is for the row, so it would cover that, too. */
function readsRequest(call: SyntaxNode): boolean {
  const inner = call.descendantsOfType('call_expression').filter((c): c is SyntaxNode => c !== null && c.id !== call.id);
  const encoders = inner.filter(c => GO_URL_ENCODER.test(c.childForFieldName('function')?.text ?? ''));
  return inner.some(c => REQUEST_READ.test(c.childForFieldName('function')?.text ?? '')
    && !encoders.some(e => e.startIndex <= c.startIndex && c.endIndex <= e.endIndex));
}

/** @param whole Is the text the address itself, so that nothing before the value means that it starts it? */
function placeAfter(left: string, whole: boolean): Place {
  const authority = left.replace(/^(?:[\w+.-]+:|\0:?)?\/\//, '');
  if (/[/?#&=]/.test(authority)) return 'path';
  return authority !== left || (whole && left === '') ? 'host' : 'unknown';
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

/** What `Sprintf` writes before its argument `index`; undefined when that is not seen. */
function textBeforeVerb(args: readonly SyntaxNode[], index: number): string | undefined {
  const format = index > 0 ? textOf(args[0]!) : VALUE;
  // `%[1]s` and `%*d` do not take the arguments one after the other.
  if (format.includes(VALUE) || /%[-+# 0-9.]*[[*]/.test(format)) return undefined;
  let seen = 0;
  let text = '';
  let from = 0;
  for (const verb of format.matchAll(/%[-+# 0-9.]*[A-Za-z%]/g)) {
    text += format.slice(from, verb.index);
    from = verb.index + verb[0].length;
    if (verb[0].endsWith('%')) text += '%';
    else if (++seen === index) return text;
    else text += args[seen] ? textOf(args[seen]!) : VALUE;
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
