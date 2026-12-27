/**
 * Python: a name that a check in front of a file access keeps in its directory
 * (cognium-dev#1929):
 *
 *   if name not in os.listdir(DIR): abort(404)
 *   if name != os.path.basename(name): abort(400)
 *   return send_file(os.path.join(DIR, name))
 *
 * Such a name has no separator, but it is not a text that the program knows:
 * `name.replace('_', '/')` leaves the directory again, and `..` is its own base
 * name. So this is a proof: each step from the check to the access has to be
 * one that is read here, and anything else is no proof.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { pythonNameIsOnly } from './python-imported-name.js';

/** A check of a name: the comparison, and what it compares with. */
export interface NameCheck { at: SyntaxNode; name: string; kind: 'listed' | 'base name' }

const READS = /^(?:len|sorted|list|set|tuple|frozenset|enumerate|reversed)$/;
const COPIES = /^(?:sorted|list|set|tuple|frozenset)$/;
const JOINS = /^(?:(?:os\.path|posixpath)\.join|(?:pathlib\.)?(?:Path|PurePath|PosixPath|PurePosixPath))$/;
const SAME_FILE = /^(?:str|os\.fspath|os\.path\.(?:normpath|abspath|realpath))$/;
/** Opens one file; `..` at the end of the path is a directory, which it refuses. */
const OPENS_FILE = /^(?:(?:io|codecs|aiofiles)\.)?open$|^(?:flask\.)?send_file$|^(?:[\w.]+\.)?FileResponse$/;
const OPENS_ITSELF = /^(?:open|read_text|read_bytes|write_text|write_bytes)$/;
const FILE_KEYWORD = /^(?:file|filename|path|path_or_file)$/;
/** `.txt`, `_v2.txt`: text behind a name that leaves it a name, also when that is `..`. */
const SUFFIX = /^\.?[\w-]+(?:\.[\w-]+)*$/;
const MAX_STEPS = 20;

const children = (node: SyntaxNode): SyntaxNode[] => node.namedChildren.filter((c): c is SyntaxNode => c !== null && c.type !== 'comment');

function unwrap(node: SyntaxNode): SyntaxNode {
  let n = node;
  while (n.type === 'parenthesized_expression' && n.namedChild(0)) n = n.namedChild(0)!;
  return n;
}

const calleeOf = (call: SyntaxNode): string => (call.childForFieldName('function')?.text ?? '').replace(/\s+/g, '');
const argumentsOf = (call: SyntaxNode): SyntaxNode[] => { const list = call.childForFieldName('arguments'); return list ? children(list) : []; };
const isPlain = (args: readonly SyntaxNode[]): boolean => args.every(a => !/splat|keyword_argument|for_in_clause|generator/.test(a.type));
const contains = (outer: SyntaxNode, inner: SyntaxNode): boolean => outer.startIndex <= inner.startIndex && inner.endIndex <= outer.endIndex;

/** The text of a string without a value in it. */
function textOf(node: SyntaxNode): string | undefined {
  if (node.type !== 'string' || children(node).some(c => c.type === 'interpolation')) return undefined;
  return children(node).filter(c => c.type === 'string_content').map(c => c.text).join('');
}

function functionAround(node: SyntaxNode): SyntaxNode | undefined {
  for (let n = node.parent; n; n = n.parent) if (n.type === 'function_definition' || n.type === 'lambda') return n;
  return undefined;
}

/** What an identifier does: set the variable, read it, or neither (`x.name`, `f(name=1)`). */
function roleOf(id: SyntaxNode): 'set' | 'read' | undefined {
  const parent = id.parent;
  if (!parent) return 'read';
  if (parent.type === 'attribute' && parent.childForFieldName('attribute')?.id === id.id) return undefined;
  if (parent.type === 'keyword_argument' && parent.childForFieldName('name')?.id === id.id) return undefined;
  for (let n = id, up: SyntaxNode | null = parent; up; n = up, up = up.parent) {
    if (/^(?:pattern_list|tuple_pattern|list_pattern|list_splat_pattern|dictionary_splat_pattern|as_pattern_target|parenthesized_expression|expression_list|tuple|list)$/.test(up.type)) {
      if (up.type === 'as_pattern_target') return 'set';
      continue;
    }
    if (/^(?:assignment|augmented_assignment|for_statement|for_in_clause)$/.test(up.type)) return up.childForFieldName('left')?.id === n.id ? 'set' : 'read';
    if (/^(?:named_expression|default_parameter|typed_default_parameter)$/.test(up.type)) return up.childForFieldName('name')?.id === n.id ? 'set' : 'read';
    if (/^(?:function_definition|class_definition)$/.test(up.type)) return up.childForFieldName('name')?.id === n.id ? 'set' : 'read';
    return /^(?:parameters|lambda_parameters|typed_parameter|global_statement|nonlocal_statement|delete_statement|aliased_import|dotted_name|case_pattern)$/.test(up.type) ? 'set' : 'read';
  }
  return 'read';
}

export class PythonConfinedNames {
  private names: Map<string, Array<{ id: SyntaxNode; role: 'set' | 'read' }>> | undefined;
  private fileLines: string[] | undefined;
  private readonly lists = new Map<number, boolean>();
  private readonly within = new Map<string, ReadonlyArray<{ id: SyntaxNode; role: 'set' | 'read' }>>();

  constructor(private readonly root: SyntaxNode) {}

  /** What `a in b` or `a == b` says about a name when it holds. */
  checkIn(a: SyntaxNode, operator: string, b: SyntaxNode): NameCheck | undefined {
    const at = a.parent;
    if (!at || !this.isCondition(at)) return undefined;
    const [left, right] = [unwrap(a), unwrap(b)];
    if (/^(?:not)?in$/.test(operator)) {
      return left.type === 'identifier' && this.isListing(right) ? { at, name: left.text, kind: 'listed' } : undefined;
    }
    if (!/^[!=]=$/.test(operator)) return undefined;
    for (const [name, other] of [[left, right], [right, left]] as const) {
      if (name.type === 'identifier' && this.isBaseNameOf(other, name)) return { at, name: name.text, kind: 'base name' };
    }
    return undefined;
  }

  /**
   * Is the checked name, in `path`, an argument of `call` or its object, the
   * last part of a path that is read fully? Then the other parts of it.
   */
  provenIn(check: NameCheck, call: SyntaxNode, path: SyntaxNode, isObject: boolean): SyntaxNode[] | undefined {
    if (!this.runsAfter(check, call)) return undefined;
    if (check.kind === 'base name') {
      const callee = calleeOf(call);
      const keyword = path.type === 'keyword_argument' ? path.childForFieldName('name')?.text ?? '' : undefined;
      const opens = isObject ? OPENS_ITSELF.test(callee.split('.').pop()!)
        : this.isFunction(callee) && (keyword === undefined ? argumentsOf(call)[0]?.id === path.id : FILE_KEYWORD.test(keyword));
      if (!opens) return undefined;
    }
    const value = path.type === 'keyword_argument' ? path.childForFieldName('value') : path;
    const others: SyntaxNode[] = [];
    return value && this.isLast(value, check, others, 0) ? others : undefined;
  }

  /** Is there a `..` in the texts of the program that a path is made of, outside of `except`? */
  addsParent(path: SyntaxNode, except: (call: SyntaxNode) => boolean, seen = new Set<string>()): boolean {
    if (path.type === 'call' && except(path)) return false;
    if (path.type === 'string_content') return path.text.includes('..');
    if (path.type === 'identifier' && roleOf(path) === 'read' && !seen.has(path.text)) {
      seen.add(path.text);
      for (const { id, role } of this.usesAround(path)) {
        const set = role === 'set' ? id.parent : null;
        const value = /^(?:augmented_)?assignment$/.test(set?.type ?? '') ? set!.childForFieldName('right') : null;
        if (value && this.addsParent(value, except, seen)) return true;
      }
      return false;
    }
    return children(path).some(c => this.addsParent(c, except, seen));
  }

  // --- the names of the file ----------------------------------------------

  private usesIn(scope: SyntaxNode, name: string): ReadonlyArray<{ id: SyntaxNode; role: 'set' | 'read' }> {
    if (!this.names) {
      this.names = new Map();
      for (const id of this.root.descendantsOfType('identifier')) {
        const role = id ? roleOf(id) : undefined;
        if (!id || !role) continue;
        const known = this.names.get(id.text);
        if (known) known.push({ id, role }); else this.names.set(id.text, [{ id, role }]);
      }
    }
    const key = `${scope.id}:${name}`;
    let found = this.within.get(key);
    if (!found) this.within.set(key, (found = (this.names.get(name) ?? []).filter(u => contains(scope, u.id))));
    return found;
  }

  /** The uses of the variable that a name means at a place: in its function when that sets it, else in the file. */
  private usesAround(id: SyntaxNode): ReadonlyArray<{ id: SyntaxNode; role: 'set' | 'read' }> {
    const own = functionAround(id);
    const inside = own ? this.usesIn(own, id.text) : [];
    return inside.some(u => u.role === 'set') ? inside : this.usesIn(this.root, id.text);
  }

  /** The value of a name that is set once, in front of the place, by `name = value`. */
  private onlyValue(id: SyntaxNode): SyntaxNode | undefined {
    const [first, ...more] = this.usesAround(id).filter(u => u.role === 'set');
    const set = first?.id.parent;
    if (!set || more.length > 0 || set.type !== 'assignment' || set.childForFieldName('left')?.id !== first.id.id || set.endIndex > id.startIndex) return undefined;
    const own = functionAround(set);
    return !own || own.id === functionAround(id)?.id ? set.childForFieldName('right') ?? undefined : undefined;
  }

  /** Is the variable of the check still the same at `place`, an earlier or a later one? */
  private isSame(check: NameCheck, place: SyntaxNode): boolean {
    const own = functionAround(check.at);
    if (own?.id !== functionAround(place)?.id) return false;
    const first = Math.min(place.startIndex, check.at.startIndex);
    const uses = this.usesIn(own ?? this.root, check.name);
    // A variable of the code around the function: another function may set it in between.
    if (own && !uses.some(u => u.role === 'set')) return this.usesIn(this.root, check.name).filter(u => u.role === 'set').length === 1;
    return uses.every(({ id, role }) =>
      role === 'read' || (id.endIndex <= first && !/^(?:global|nonlocal|delete)_statement$/.test(id.parent?.type ?? '')));
  }

  private isFunction(callee: string): boolean { return OPENS_FILE.test(callee); }

  private isImported(callee: string, name: string, target: string): boolean {
    if (callee === target) return true;
    if (callee !== name) return false;
    this.fileLines ??= this.root.text.split('\n');
    return pythonNameIsOnly(this.fileLines, name, target);
  }

  // --- the check ------------------------------------------------------------

  /** Is the comparison the condition of an `if`, or one part of it? */
  private isCondition(at: SyntaxNode): boolean {
    let n = at;
    while (n.parent && /^(?:boolean_operator|not_operator|parenthesized_expression)$/.test(n.parent.type)) n = n.parent;
    return /^(?:if_statement|elif_clause)$/.test(n.parent?.type ?? '') && n.parent!.childForFieldName('condition')?.id === n.id;
  }

  /** `os.listdir(d)`, a copy of it, `[f for f in os.listdir(d) if …]`, or a name for one that nothing else gets hold of. */
  private isListing(node: SyntaxNode, steps = 0): boolean {
    const inner = unwrap(node);
    if (steps > MAX_STEPS) return false;
    if (inner.type === 'call') {
      const callee = calleeOf(inner);
      const args = argumentsOf(inner);
      if (this.isImported(callee, 'listdir', 'os.listdir')) return isPlain(args);
      return COPIES.test(callee) && args[0] !== undefined && !/splat|keyword|for_in|generator/.test(args[0].type) && this.isListing(args[0], steps + 1);
    }
    if (/^(?:list|set)_comprehension$/.test(inner.type)) {
      const [body, clause, ...more] = children(inner);
      const right = clause?.childForFieldName('right');
      return !!right && body?.type === 'identifier' && more.every(c => c.type === 'if_clause')
        && clause!.childForFieldName('left')?.text === body.text && this.isListing(right, steps + 1);
    }
    if (inner.type !== 'identifier') return false;
    const value = this.onlyValue(inner);
    if (!value) return false;
    let known = this.lists.get(value.id);
    if (known === undefined) {
      this.lists.set(value.id, false);
      known = this.isListing(value, steps + 1) && this.usesAround(inner).every(u => u.role === 'set' || this.onlyLooksAt(u.id));
      this.lists.set(value.id, known);
    }
    return known;
  }

  /** `x in files`, `len(files)`, `for f in files`: nothing gets hold of the list itself. */
  private onlyLooksAt(id: SyntaxNode): boolean {
    let n = id;
    while (n.parent?.type === 'parenthesized_expression') n = n.parent;
    const up = n.parent;
    if (!up) return false;
    if (up.type === 'comparison_operator') {
      const [, right] = children(up);
      return right?.id === n.id && children(up).length === 2 && /^(?:not\s*)?in$/.test(up.childrenForFieldName('operators').map(o => o?.text ?? '').join(' '));
    }
    if (/^(?:for_statement|for_in_clause)$/.test(up.type)) return up.childForFieldName('right')?.id === n.id;
    return up.type === 'argument_list' && up.parent?.type === 'call' && READS.test(calleeOf(up.parent));
  }

  /** `os.path.basename(name)`, or a name that is set to it once while `name` is the same. */
  private isBaseNameOf(node: SyntaxNode, name: SyntaxNode): boolean {
    const value = node.type === 'identifier' ? this.onlyValue(node) : node;
    const inner = value && unwrap(value);
    if (inner?.type !== 'call' || !this.isImported(calleeOf(inner), 'basename', 'os.path.basename')) return false;
    const args = argumentsOf(inner);
    const own = functionAround(name);
    return args.length === 1 && args[0]!.type === 'identifier' && args[0]!.text === name.text && functionAround(inner)?.id === own?.id
      && this.usesIn(own ?? this.root, name.text).every(u => u.role === 'read' || u.id.endIndex <= inner.startIndex);
  }

  // --- from the check to the access ----------------------------------------

  /**
   * Has the check let the value through when the call runs? The walk of the
   * function knows the branches; a loop can run no time or go on with the next
   * round, and a `try` or `with suppress(…)` goes on after an error.
   */
  private runsAfter(check: NameCheck, call: SyntaxNode): boolean {
    if (call.startIndex < check.at.endIndex || !this.isSame(check, call)) return false;
    let from = check.at;
    for (let up = from.parent; up && up.type !== 'function_definition'; from = up, up = up.parent) {
      if (/^(?:for|while|try|with)_statement$/.test(up.type) && !contains(from, call)) return false;
    }
    return true;
  }

  /** Is the name what the path ends with, as a part of its own? */
  private isLast(node: SyntaxNode, check: NameCheck, others: SyntaxNode[], steps: number): boolean {
    const e = unwrap(node);
    if (steps > MAX_STEPS) return false;
    const next = (n: SyntaxNode | null | undefined): boolean => !!n && this.isLast(n, check, others, steps + 1);
    switch (e.type) {
      case 'identifier': {
        if (e.text === check.name) return this.isSame(check, e);
        return next(this.onlyValue(e));
      }
      case 'call': {
        const callee = calleeOf(e);
        const args = argumentsOf(e);
        const object = e.childForFieldName('function')?.childForFieldName('object');
        if (!isPlain(args)) return false;
        if (SAME_FILE.test(callee)) return args.length === 1 && next(args[0]);
        const joins = /\.joinpath$/.test(callee) && object ? [object, ...args] : JOINS.test(callee) ? args : [];
        others.push(...joins.slice(0, -1));
        return next(joins[joins.length - 1]);
      }
      case 'binary_operator': {
        const left = e.childForFieldName('left');
        const right = e.childForFieldName('right');
        const operator = e.childForFieldName('operator')?.text;
        if (!left || !right) return false;
        const added = operator === '+' ? textOf(unwrap(right)) : undefined;
        if (added !== undefined) return SUFFIX.test(added) && next(left);
        // `"C:\\" + name`: `\` is no separator to `basename` everywhere.
        if (operator !== '/' && (operator !== '+' || /\\["']*$/.test(left.text))) return false;
        others.push(left);
        return next(right);
      }
      case 'string': {
        const parts = children(e).filter(c => c.type === 'string_content' || c.type === 'interpolation');
        const at = parts.map(p => p.type).lastIndexOf('interpolation');
        const after = parts.slice(at + 1).map(p => p.text).join('');
        if (at < 0 || (after !== '' && !SUFFIX.test(after)) || /\\$/.test(parts[at - 1]?.text ?? '')) return false;
        const value = children(parts[at]!);
        others.push(...parts.slice(0, at).filter(p => p.type === 'interpolation'));
        return value.length === 1 && next(value[0]);
      }
      default:
        return false;
    }
  }
}
