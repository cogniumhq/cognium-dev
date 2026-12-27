/**
 * JS/TS: which checks in front of a use make a request value harmless in a
 * query text (cognium-dev#1893):
 *
 *   if (!SORTS.includes(sort)) return res.status(400).end();
 *   if (isNaN(limit)) throw new Error('limit');
 *   switch (sort) { case 'name': case 'age': break; default: return next(); }
 *
 * After such a check the value is one of a fixed list, a number, or a text of
 * word characters. A check that is not listed here tells nothing.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { callArguments, calledName, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';

const FUNCTION = /^(?:arrow_function|function_expression|function|function_declaration|method_definition)$/;
const EXIT = /^(?:return|throw|continue|break)_statement$/;
/** Methods that leave the characters of a text that matter in a query. */
const SAME_TEXT = /^(?:trim|toLowerCase|toUpperCase|toString)$/;
/** What may stand between `[` and `]`: word characters and `-`, no range over other characters as in `A-z`. */
const WORDS = String.raw`(?:(?:[a-z]-[a-z]|[A-Z]-[A-Z]|\d-\d|\\[wd])-?|\w(?!-\w))+`;
/** `/^[\w-]+$/`: no quote, space or operator. */
const WORD_PATTERN = new RegExp(String.raw`^\/\^(?:\[-?${WORDS}-?\]|\\[wd])(?:[+*]|\{\d+(?:,\d*)?\})?\$\/i?$`);
/** `/[^\w-]/`: finds any other character. */
const OTHER_CHARACTER = new RegExp(String.raw`^\/(?:\[\^-?${WORDS}-?\]|\\[WD])\+?\/i?$`);
/** Methods with `true` or `false` as their result. */
const FLAG = /^(?:includes|has|hasOwn|test|some|every|isInteger|isSafeInteger|isFinite|isNaN)$/;
/** Tests of the `validator` package for a number or for letters and digits. */
const VALIDATOR = /^is(?:Int|Numeric|Float|Decimal|Alpha|Alphanumeric|Hexadecimal|UUID|MongoId|Boolean)$/;

const children = (node: SyntaxNode | null): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type !== 'comment');

export const isFunction = (node: SyntaxNode | null | undefined): node is SyntaxNode => !!node && FUNCTION.test(node.type);

/** The `return` statements of a function, without those of functions in it. */
export function returnsOf(fn: SyntaxNode): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  const collect = (node: SyntaxNode): void => {
    if (node.type === 'return_statement') out.push(node);
    else if (!FUNCTION.test(node.type)) children(node).forEach(collect);
  };
  children(fn.childForFieldName('body')).forEach(collect);
  return out;
}

/** The function that a called name stands for, where the file declares it and never sets it again. */
export function functionCalled(names: JsBindings, callee: SyntaxNode | null): SyntaxNode | undefined {
  const binding = callee?.type === 'identifier' ? names.of(callee) : undefined;
  const fn = binding?.kind === 'function' ? binding.declaration : unwrap(binding?.init);
  return binding && !binding.changes && !binding.part && isFunction(fn) ? fn : undefined;
}

/** The name a call goes through is that of a package: `validator.isInt(…)`, `isInt(…)`. */
function isFrom(names: JsBindings, node: SyntaxNode | null, name: RegExp): boolean {
  const binding = node?.type === 'identifier' ? names.of(node) : undefined;
  const module = binding?.kind === 'import' ? binding.module : /^require\(\s*["']([^"']+)["']\s*\)$/.exec(binding?.init?.text ?? '')?.[1];
  return !!binding && !binding.changes && name.test(module ?? '');
}

/** `assert(…)`, `assert.ok(…)` */
function isAssert(names: JsBindings, call: SyntaxNode): boolean {
  const callee = unwrap(call.childForFieldName('function'));
  const object = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
  if (!isFrom(names, object ?? callee, /^(?:node:)?assert(?:\/strict)?$/)) return false;
  const binding = object ? undefined : names.of(callee!);
  const own = object || binding?.part ? calledName(call) : binding?.exported ?? 'default';
  return /^(?:default|ok|strict)$/.test(own);
}

/** What a statement tests before the program goes on: a condition, the value of a `switch`, or the call of `assert` or of a function of the file. */
function testedBy(names: JsBindings, statement: SyntaxNode): SyntaxNode | null {
  if (statement.type === 'if_statement') return statement.childForFieldName('condition');
  if (statement.type === 'switch_statement') return statement.childForFieldName('value');
  const call = statement.type === 'expression_statement' ? unwrap(statement.namedChild(0)) : null;
  return call?.type === 'call_expression' && (isAssert(names, call) || functionCalled(names, unwrap(call.childForFieldName('function')))) ? call : null;
}

/** The statements of each block that may check a value, by the words in what they test. */
const checksOfFile = new WeakMap<JsBindings, Map<number, Map<string, SyntaxNode[]>>>();

function checksIn(names: JsBindings, block: SyntaxNode, word: string): readonly SyntaxNode[] {
  let ofFile = checksOfFile.get(names);
  if (!ofFile) checksOfFile.set(names, (ofFile = new Map()));
  let ofBlock = ofFile.get(block.id);
  if (!ofBlock) {
    ofFile.set(block.id, (ofBlock = new Map()));
    for (const statement of children(block)) {
      for (const w of new Set(testedBy(names, statement)?.text.match(/[\w$]+/g))) {
        const same = ofBlock.get(w);
        if (same) same.push(statement); else ofBlock.set(w, [statement]);
      }
    }
  }
  return ofBlock.get(word) ?? [];
}

export class JsTextChecks {
  /** The functions being read: one that calls itself tells nothing. */
  private readonly open = new Set<number>();

  /** Is a function being read? An answer about anything else may depend on it then. */
  get isOpen(): boolean { return this.open.size > 0; }

  /** `fixed`: is this expression a text of the program? `read`: may one more expression be read? */
  constructor(private readonly names: JsBindings, private readonly fixed: (node: SyntaxNode | null | undefined) => boolean, private readonly read: () => boolean) {}

  /** Is the value harmless wherever the program reaches this use? */
  isChecked(use: SyntaxNode, binding: JsBinding): boolean {
    return this.isHeld(use, use.text, from => binding.uses.every(u => this.isUnsetAfter(u, from, use, use.text)));
  }

  /** `filter(k => ALLOWED.has(k))`: does the function let only harmless values through? */
  letsThrough(fn: SyntaxNode): boolean {
    const name = this.parameters(fn)[0];
    const result = this.resultOf(fn);
    return !!name && !!result && this.tells(result, true, name.text);
  }

  /** Does a check of `text` hold at `node`, up to the function `within`? `keeps` is asked for the offset it holds from. */
  private isHeld(node: SyntaxNode, text: string, keeps: (from: number) => boolean, within?: SyntaxNode): boolean {
    for (let at = node, up = this.names.parent(at); up && at.id !== within?.id; at = up, up = this.names.parent(at)) {
      const from = this.checkedFrom(at, up, text);
      if (from !== undefined && keeps(from)) return true;
    }
    return false;
  }

  /** The offset from which a check of `text` holds for the part `at` of `up`. */
  private checkedFrom(at: SyntaxNode, up: SyntaxNode, text: string): number | undefined {
    const is = (field: string): boolean => up.childForFieldName(field)?.id === at.id;
    if (up.type === 'ternary_expression' || up.type === 'if_statement') {
      const condition = up.childForFieldName('condition');
      const holds = is('consequence') ? true : is('alternative') ? false : undefined;
      return condition && holds !== undefined && this.tells(condition, holds, text) ? condition.endIndex : undefined;
    }
    if (up.type === 'binary_expression' && is('right')) {
      const operator = up.childForFieldName('operator')?.text;
      const left = up.childForFieldName('left');
      return left && /^(?:&&|\|\|)$/.test(operator ?? '') && this.tells(left, operator === '&&', text) ? left.endIndex : undefined;
    }
    if (up.type === 'switch_body') return this.checkedByCase(at, up, text);
    if (!/^(?:statement_block|program|switch_case|switch_default)$/.test(up.type)) return undefined;
    for (const before of checksIn(this.names, up, text.match(/[\w$]+/g)?.pop() ?? '')) {
      if (before.startIndex >= at.startIndex) break;
      const from = this.checkedAfter(before, text);
      if (from !== undefined) return from;
    }
    return undefined;
  }

  /** `switch (sort) { case 'name': case 'age': … }`: the value is one of the cases down to this one. */
  private checkedByCase(at: SyntaxNode, body: SyntaxNode, text: string): number | undefined {
    const value = this.names.parent(body)?.childForFieldName('value');
    if (!value || !this.is(value, text)) return undefined;
    const cases = children(body).filter(c => c.startIndex <= at.startIndex);
    return cases.every(c => c.type === 'switch_case' && this.fixed(c.childForFieldName('value'))) ? value.endIndex : undefined;
  }

  /** The offset from which `text` is harmless because the program does not get past the statement otherwise. */
  private checkedAfter(statement: SyntaxNode, text: string): number | undefined {
    if (statement.type === 'if_statement') {
      const condition = statement.childForFieldName('condition');
      const otherwise = statement.childForFieldName('alternative')?.namedChild(0) ?? null;
      return (this.leaves(statement.childForFieldName('consequence'), text) && this.tells(condition, false, text))
        || (this.leaves(otherwise, text) && this.tells(condition, true, text)) ? condition!.endIndex : undefined;
    }
    if (statement.type === 'switch_statement') {
      const value = statement.childForFieldName('value');
      const cases = children(statement.childForFieldName('body'));
      return value && this.is(value, text) && cases.some(c => c.type === 'switch_default')
        && cases.every(c => (c.type === 'switch_default' ? this.defaultLeaves(c, text) : this.fixed(c.childForFieldName('value')))) ? value.endIndex : undefined;
    }
    const call = unwrap(statement.namedChild(0))!;
    return isAssert(this.names, call) ? (this.tells(callArguments(call)[0] ?? null, true, text) ? statement.endIndex : undefined)
      : this.throwsUnless(call, text) ? statement.endIndex : undefined;
  }

  /** `return …`, `{ …; continue; }`, or `sort = 'name';` for a value that is not in the list. */
  private leaves(node: SyntaxNode | null, text: string): boolean {
    const last = node?.type === 'statement_block' ? children(node).pop() : node;
    if (!last) return false;
    if (EXIT.test(last.type)) return true;
    const set = last.type === 'expression_statement' ? unwrap(last.namedChild(0)) : null;
    return set?.type === 'assignment_expression' && set.childForFieldName('left')?.text === text && this.fixed(set.childForFieldName('right'));
  }

  /** `default: return …`; a `break` only ends the `switch`. */
  private defaultLeaves(node: SyntaxNode, text: string): boolean {
    let body = children(node);
    if (body.length === 1 && body[0]!.type === 'statement_block') body = children(body[0]!);
    if (body[body.length - 1]?.type === 'break_statement') body.pop();
    const breaks = (n: SyntaxNode): boolean => n.type === 'break_statement' || (!FUNCTION.test(n.type) && children(n).some(breaks));
    return body.length > 0 && !body.some(breaks) && this.leaves(body[body.length - 1]!, text);
  }

  /** A use of the name between the check and `use` that does not give it another value. */
  private isUnsetAfter(other: SyntaxNode, from: number, use: SyntaxNode, text: string): boolean {
    if (other.startIndex < from) return true;
    let at = other;
    for (let up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      if (up.id === use.id || at.id === use.id) return true;
      if (/^(?:member|subscript)_expression$/.test(up.type) && up.childForFieldName('object')?.id === at.id) continue;
      if (up.type === 'update_expression') return true;
      if (/assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === at.id) {
        return !(text === at.text || text.startsWith(`${at.text}.`)) || this.fixed(up.childForFieldName('right'));
      }
      return !/^(?:\w*_pattern|for_in_statement)$/.test(up.type);
    }
    return true;
  }

  // --- conditions ---------------------------------------------------------

  /** Is `node` the value itself, or all its characters: `String(sort)`, `sort.trim()`? */
  private is(node: SyntaxNode | null | undefined, text: string): boolean {
    let at = unwrap(node);
    while (at && at.text !== text && at.type === 'call_expression') {
      const callee = unwrap(at.childForFieldName('function'));
      if (callee?.type === 'member_expression' && SAME_TEXT.test(calledName(at))) at = unwrap(callee.childForFieldName('object'));
      else if (this.isGlobal(callee, 'String')) at = unwrap(callArguments(at)[0]);
      else return false;
    }
    return at?.text === text;
  }

  /** The value as a number: `+limit`, `Number(limit)`; `parseInt(limit)` reads only the start of it. */
  private isNumberOf(node: SyntaxNode | null | undefined, text: string): boolean {
    const at = unwrap(node);
    if (at?.type === 'unary_expression') return at.childForFieldName('operator')?.text === '+' && this.is(at.childForFieldName('argument'), text);
    return at?.type === 'call_expression' && this.isGlobal(unwrap(at.childForFieldName('function')), 'Number') && this.is(callArguments(at)[0], text);
  }

  private isGlobal(node: SyntaxNode | null, name: string): boolean {
    return node?.type === 'identifier' && node.text === name && !this.names.of(node);
  }

  /** Is `text` harmless when the condition is `holds`? */
  private tells(condition: SyntaxNode | null, holds: boolean, text: string): boolean {
    const node = unwrap(condition);
    if (!node || !this.read()) return false;
    if (node.type === 'unary_expression') {
      const operator = node.childForFieldName('operator')?.text;
      const argument = unwrap(node.childForFieldName('argument'));
      if (operator === '!') return this.tells(argument, !holds, text);
      // `~LIST.indexOf(sort)` is 0 for a value that is not in the list.
      return operator === '~' && holds && argument?.type === 'call_expression' && calledName(argument) === 'indexOf' && this.lists(argument, text);
    }
    if (node.type === 'subscript_expression') return holds && this.is(node.childForFieldName('index'), text) && this.fixed(node.childForFieldName('object'));
    if (node.type === 'binary_expression') return this.comparisonTells(node, holds, text);
    return node.type === 'call_expression' && this.callTells(node, holds, text);
  }

  private comparisonTells(node: SyntaxNode, holds: boolean, text: string): boolean {
    const left = unwrap(node.childForFieldName('left'));
    const right = unwrap(node.childForFieldName('right'));
    const operator = node.childForFieldName('operator')?.text ?? '';
    if (operator === '&&' || operator === '||') {
      const [a, b] = [this.tells(left, holds, text), this.tells(right, holds, text)];
      return (operator === '&&') === holds ? a || b : a && b;
    }
    if (operator === 'in') return holds && this.is(left, text) && this.fixed(right);
    const same = /^={2,3}$/.test(operator) ? holds : /^!==?$/.test(operator) ? !holds : undefined;
    if (left?.type === 'call_expression' && calledName(left) === 'indexOf' && this.lists(left, text)) {
      const limit = right?.text.replace(/\s/g, '');
      return (limit === '-1' && (same === false || (operator === '>' && holds)))
        || (limit === '0' && ((operator === '>=' && holds) || (operator === '<' && !holds)));
    }
    if (same !== undefined && left?.type === 'call_expression' && right?.type === 'null') return /^(?:match|exec)$/.test(calledName(left)) && this.tells(left, !same, text);
    if (left?.type === 'call_expression' && /^(?:true|false)$/.test(right?.type ?? '')) {
      // What is not `false` is `true` only for a call that gives one of the two.
      return (same === true || (same === false && FLAG.test(calledName(left)))) && this.tells(left, (right!.type === 'true') === same, text);
    }
    if (!same) return false;
    const isPlainType = (type: SyntaxNode | null, name: SyntaxNode | null): boolean => type?.type === 'unary_expression' && type.childForFieldName('operator')?.text === 'typeof'
      && unwrap(type.childForFieldName('argument'))?.text === text && /^(['"])(?:number|bigint|boolean|undefined)\1$/.test(name?.text ?? '');
    return isPlainType(left, right) || isPlainType(right, left)
      || (operator.length === 3 && ((this.is(left, text) && this.fixed(right)) || (this.is(right, text) && this.fixed(left))));
  }

  private callTells(call: SyntaxNode, holds: boolean, text: string): boolean {
    const name = calledName(call);
    const callee = unwrap(call.childForFieldName('function'));
    const object = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    const args = callArguments(call);
    if (args.some(a => a.type === 'spread_element')) return false;
    if (!object) {
      if (this.isGlobal(callee, 'isNaN')) return !holds && (this.is(args[0], text) || this.isNumberOf(args[0], text));
      if (this.isGlobal(callee, 'isFinite')) return holds && (this.is(args[0], text) || this.isNumberOf(args[0], text));
    } else if (this.isGlobal(object, 'Number')) {
      // `Number.isNaN` does not make a number of a text: it is `false` for any.
      if (name === 'isNaN') return !holds && this.isNumberOf(args[0], text);
      return holds && /^is(?:Integer|SafeInteger|Finite)$/.test(name) && (this.is(args[0], text) || this.isNumberOf(args[0], text));
    }
    if (/^(?:test|exec|match)$/.test(name) && object) {
      const pattern = this.patternOf(name === 'match' ? args[0] : object);
      return this.is(name === 'match' ? object : args[0], text) && (holds ? WORD_PATTERN : OTHER_CHARACTER).test(pattern);
    }
    const fn = functionCalled(this.names, callee);
    if (fn) return this.functionTells(fn, args.findIndex(a => this.is(a, text)), holds);
    if (/^(?:some|find|every)$/.test(name)) return holds === (name !== 'every') && this.comparesEach(call, holds, text);
    if (!holds) return false;
    if (VALIDATOR.test(name) && isFrom(this.names, object ?? callee, /^validator(?:\/|$)/)) {
      // `{ ignore: ' ;' }` lets other characters through.
      return this.is(args[0], text) && args.slice(1).every(a => /^(?:string|number|object)$/.test(a.type) && !/\bignore\b|\.\.\./.test(a.text));
    }
    if (name === 'includes' && isFrom(this.names, object, /^(?:lodash(?:-es)?|underscore)$/)) return this.is(args[1], text) && this.isFixedList(args[0]);
    if (name === 'hasOwn' || (name === 'call' && /hasOwnProperty$/.test(object?.text ?? ''))) return this.is(args[1], text) && this.fixed(args[0]);
    return /^(?:includes|has|hasOwnProperty)$/.test(name) && this.lists(call, text);
  }

  /** The text of a pattern written in place or in a `const`. */
  private patternOf(node: SyntaxNode | null | undefined): string {
    const at = unwrap(node);
    const binding = at?.type === 'identifier' ? this.names.of(at) : undefined;
    const pattern = binding ? (binding.kind === 'value' && !binding.changes && !binding.part ? unwrap(binding.init) : null) : at;
    return pattern?.type === 'regex' ? pattern.text : '';
  }

  /** `LIST.some(s => s === sort)` is `true`, or `LIST.every(s => s !== sort)` is `false`: the function gave that for one of the list. */
  private comparesEach(call: SyntaxNode, holds: boolean, text: string): boolean {
    const fn = unwrap(callArguments(call)[0]);
    const list = unwrap(unwrap(call.childForFieldName('function'))?.childForFieldName('object'));
    if (!isFunction(fn) || this.isAsync(fn) || !this.fixed(list)) return false;
    const result = this.resultOf(fn);
    // A parameter with the name of the value hides it.
    return !!result && !this.parameters(fn).some(p => p?.text === /^[\w$]+/.exec(text)?.[0]) && this.tells(result, holds, text);
  }

  /** `LIST.includes(text)` */
  private lists(call: SyntaxNode, text: string): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    return callee?.type === 'member_expression' && this.is(callArguments(call)[0], text) && this.isFixedList(callee.childForFieldName('object'));
  }

  /** A text has `includes` too, so the list must not be one. */
  private isFixedList(node: SyntaxNode | null | undefined): boolean {
    const list = unwrap(node);
    const init = list?.type === 'identifier' ? unwrap(this.names.of(list)?.init) : list;
    return !!list && !(init && /^(?:string|template_string|binary_expression)$/.test(init.type)) && this.fixed(list);
  }

  // --- functions of the file and of packages --------------------------------

  private isAsync(fn: SyntaxNode): boolean { return fn.children.some(c => c?.type === 'async'); }

  /** The names of the parameters; undefined for a pattern. */
  private parameters(fn: SyntaxNode): Array<SyntaxNode | undefined> {
    const single = fn.childForFieldName('parameter');
    return (single ? [single] : children(fn.childForFieldName('parameters')))
      .map(p => p.childForFieldName('pattern') ?? p).map(p => (p.type === 'identifier' ? p : undefined));
  }

  /** The value of `x => value` or `x => { return value; }`. */
  private resultOf(fn: SyntaxNode): SyntaxNode | null {
    const body = fn.childForFieldName('body');
    if (body?.type !== 'statement_block') return body;
    const only = children(body);
    return only.length === 1 && only[0]!.type === 'return_statement' ? only[0]!.namedChild(0) : null;
  }

  /** Asks `about` for the parameter at `index` of a function that ends before its caller goes on, and keeps the parameter. */
  private inFunction(fn: SyntaxNode, index: number, about: (parameter: string) => boolean): boolean {
    const parameter = this.parameters(fn)[index];
    if (!parameter || this.isAsync(fn) || this.open.has(fn.id) || this.names.declaredAt(parameter)?.changes !== false) return false;
    this.open.add(fn.id);
    const told = about(parameter.text);
    this.open.delete(fn.id);
    return told;
  }

  /** `if (!isSort(sort)) return;`: does a result that is `holds` tell about the argument at `index`? */
  private functionTells(fn: SyntaxNode, index: number, holds: boolean): boolean {
    return this.inFunction(fn, index, name => {
      const result = this.resultOf(fn);
      if (result) return this.tells(result, holds, name);
      const returned = returnsOf(fn);
      // The end of the function gives `undefined`.
      if (!holds && children(fn.childForFieldName('body')).pop()?.type !== 'return_statement') return false;
      return returned.length > 0 && returned.every(r => {
        const value = unwrap(r.namedChild(0));
        if (!value || value.type === 'false' || value.type === 'true') {
          if ((value?.type === 'true') !== holds) return true;
        } else if (this.tells(value, holds, name)) return true;
        return this.isHeld(r, name, () => true, fn);
      });
    });
  }

  /** `checkSort(sort);` with `function checkSort(s) { if (!SORTS.includes(s)) throw …; }` */
  private throwsUnless(call: SyntaxNode, text: string): boolean {
    const fn = functionCalled(this.names, unwrap(call.childForFieldName('function')));
    const args = callArguments(call);
    if (!fn || args.some(a => a.type === 'spread_element') || returnsOf(fn).length > 0) return false;
    return this.inFunction(fn, args.findIndex(a => this.is(a, text)), name =>
      checksIn(this.names, fn.childForFieldName('body')!, name).some(s => this.checkedAfter(s, name) !== undefined));
  }
}
