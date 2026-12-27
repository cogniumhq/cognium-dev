/**
 * JS/TS: is a text built from the program's own texts only (cognium-dev#1893)?
 *
 *   'SELECT * FROM t ORDER BY ' + (req.query.d === 'desc' ? 'DESC' : 'ASC')
 *   `UPDATE t SET ${cols.map(c => c + ' = ?').join(', ')} WHERE id = ?`
 *
 * A request value may choose between such texts, be counted, or be one of a
 * list. A parameter is judged by what the calls in the file pass. Everything
 * that is not known to be fixed counts as not fixed.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { callArguments, calledName, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';

/** Expressions read for one text; past that it is not known to be fixed. */
const MAX_READS = 3000;
const FUNCTION = /^(?:arrow_function|function_expression|function|function_declaration|method_definition)$/;
const LITERAL = /^(?:string|number|true|false|null|undefined|regex)$/;
const PLAIN_FUNCTION = /^(?:Number|parseInt|parseFloat|Boolean|BigInt|isNaN|isFinite)$/;
/** Methods with a number or a flag as their result. */
const PLAIN_METHOD = /^(?:includes|has|indexOf|lastIndexOf|findIndex|test|some|every|startsWith|endsWith|localeCompare|push|unshift|charCodeAt|getTime|isArray|hasOwnProperty)$/;
/** Methods whose result is made of the receiver alone. */
const OWN_TEXT = /^(?:slice|substring|substr|trim|trimStart|trimEnd|toUpperCase|toLowerCase|toString|toFixed|split|reverse|sort|repeat|at|pop|shift|keys|values|entries|get|find|flat|filter|toISOString)$/;
/** … and of the arguments. */
const WITH_ARGUMENTS = /^(?:join|concat|replace|replaceAll|padStart|padEnd)$/;
const EACH = /^(?:map|flatMap|filter|forEach|find|some|every|findIndex)$/;
/** Methods that put their arguments into the receiver. */
const STORING = /^(?:push|unshift|splice|add|set|fill|append)$/;
/** Functions that put their other arguments into the first one. */
const FILLING = /^(?:assign|assignIn|merge|mergeWith|extend|defaults|defaultsDeep|set|defineProperty|defineProperties)$/;
/** What a module of the program or a framework hands out of the request. */
const REQUEST = /(?:^|\.|[a-z_])(?:req|request|ctx|context|event|query|body|params?|headers?|cookies?|session|search|searchParams|formData|url)(?=$|[.([A-Z_])/i;
const EXIT = /^(?:return|throw|continue|break)_statement$/;
/** `/^[\w-]+$/`: no quote, space or operator. */
const WORD_PATTERN = /^\/\^(?:\[(?:\\[wd]|[\w-])+\]|\\[wd])(?:[+*]|\{\d+(?:,\d*)?\})\$\/i?$/;

const children = (node: SyntaxNode | null): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type !== 'comment');
const isFunction = (node: SyntaxNode | null | undefined): node is SyntaxNode => !!node && FUNCTION.test(node.type);

class FixedText {
  private reads = 0;
  /** The names being read: `sql = sql + '…'` asks for `sql` again. */
  private readonly open = new Set<JsBinding>();

  constructor(private readonly names: JsBindings) {}

  fixed(expression: SyntaxNode | null | undefined): boolean {
    const node = unwrap(expression);
    if (!node || ++this.reads > MAX_READS) return false;
    if (LITERAL.test(node.type)) return true;
    switch (node.type) {
      case 'identifier':
      case 'shorthand_property_identifier':
        return this.name(node);
      case 'template_string':
        return children(node).every(c => c.type !== 'template_substitution' || this.fixed(c.namedChild(0)));
      case 'binary_expression': {
        const operator = node.childForFieldName('operator')?.text ?? '';
        // A falsy left side of `&&` is `''`, `0`, `null` and the like.
        if (operator === '&&') return this.fixed(node.childForFieldName('right'));
        return !/^(?:\+|\|\||\?\?)$/.test(operator)
          || (this.fixed(node.childForFieldName('left')) && this.fixed(node.childForFieldName('right')));
      }
      case 'ternary_expression':
        return this.fixed(node.childForFieldName('consequence')) && this.fixed(node.childForFieldName('alternative'));
      case 'unary_expression':
      case 'update_expression':
        return true;
      case 'array':
        return children(node).every(c => this.fixed(c.type === 'spread_element' ? c.namedChild(0) : c));
      case 'object':
        return children(node).every(c => (c.type === 'spread_element' ? this.fixed(c.namedChild(0))
          : c.type === 'pair' ? this.fixed(c.childForFieldName('value')) : c.type === 'shorthand_property_identifier' && this.fixed(c)));
      case 'member_expression':
      case 'subscript_expression':
        return this.member(node);
      case 'call_expression':
        return this.call(node);
      case 'new_expression': {
        const name = calledName(node);
        return name === 'Date' || (/^(?:Set|Map|Array)$/.test(name) && callArguments(node).every(a => this.fixed(a)));
      }
      default:
        return false;
    }
  }

  // --- names --------------------------------------------------------------

  private name(node: SyntaxNode): boolean {
    const binding = this.names.of(node);
    if (!binding) return /^(?:undefined|NaN|Infinity)$/.test(node.text);
    if (binding.kind === 'import' || this.isChecked(node, binding)) return true;
    if (binding.kind !== 'value' && binding.kind !== 'param') return false;
    if (this.open.has(binding)) return true;
    this.open.add(binding);
    const fixed = (binding.kind === 'param' ? this.parameter(node.text, binding) : this.declared(binding)) && this.keepsFixed(binding);
    this.open.delete(binding);
    return fixed;
  }

  private declared(binding: JsBinding): boolean {
    // `for (const c of cols)`
    if (binding.owner) return this.fixed(binding.owner.childForFieldName('right'));
    return binding.init ? this.fixed(binding.init) : !binding.part;
  }

  /** Is everything that the file later puts into the name fixed as well? */
  private keepsFixed(binding: JsBinding): boolean {
    let writes = 0;
    const init = unwrap(binding.init);
    const startsEmpty = !!init && (/^(?:array|object)$/.test(init.type) ? children(init).length === 0
      : init.type === 'new_expression' && callArguments(init).length === 0);
    for (const use of binding.uses) {
      const up = this.names.parent(use);
      if (!up) return false;
      if (up.type === 'update_expression') { writes++; continue; }
      if (/assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === use.id) {
        writes++;
        if (!this.fixed(up.childForFieldName('right'))) return false;
        continue;
      }
      if (/^(?:member|subscript)_expression$/.test(up.type) && up.childForFieldName('object')?.id === use.id) {
        if (!this.keepsMemberFixed(up)) return false;
        continue;
      }
      // `Object.assign(COLUMNS, req.query)`
      const call = up.type === 'arguments' ? this.names.parent(up) : null;
      if (call && FILLING.test(calledName(call)) && callArguments(call)[0]?.id === use.id) {
        if (!callArguments(call).slice(1).every(a => this.fixed(a))) return false;
        continue;
      }
      // A list that is filled later, given to something else that may fill it.
      if (startsEmpty && /^(?:arguments|variable_declarator|pair|return_statement|assignment_expression|array)$/.test(up.type)) return false;
    }
    return !binding.changes || writes > 0;
  }

  /** `where.push('a = ?')`, `T.a = 'x'` */
  private keepsMemberFixed(member: SyntaxNode): boolean {
    const up = this.names.parent(member);
    if (up && /assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === member.id) return this.fixed(up.childForFieldName('right'));
    if (up?.type !== 'call_expression' || up.childForFieldName('function')?.id !== member.id) return true;
    return !STORING.test(calledName(up)) || callArguments(up).every(a => this.fixed(a.type === 'spread_element' ? a.namedChild(0) : a));
  }

  // --- parameters ---------------------------------------------------------

  private parameter(name: string, binding: JsBinding): boolean {
    const fn = binding.owner;
    if (!isFunction(fn)) return false;
    const single = fn.childForFieldName('parameter');
    const params = single ? [single] : children(fn.childForFieldName('parameters'));
    for (const [index, param] of params.entries()) {
      const pattern = param.childForFieldName('pattern') ?? param;
      const left = pattern.type === 'assignment_pattern' ? pattern.childForFieldName('left') : pattern;
      if (left?.type !== 'identifier' || left.text !== name) continue;
      const preset = pattern.type === 'assignment_pattern' ? pattern.childForFieldName('right') : param.childForFieldName('value');
      return (!preset || this.fixed(preset)) && this.given(fn, index);
    }
    return false;
  }

  /** Is the argument at `index` fixed in every call of the function? */
  private given(fn: SyntaxNode, index: number): boolean {
    const up = this.names.parent(fn);
    if (up?.type === 'arguments') return this.givenByMethod(fn, this.names.parent(up), index);
    const calls = this.callsOf(fn, up);
    return !!calls && calls.length > 0 && calls.every(call => {
      const args = callArguments(call);
      if (args.slice(0, index + 1).some(a => a.type === 'spread_element')) return false;
      return !args[index] || this.fixed(args[index]);
    });
  }

  /** `cols.map((c, i) => …)`, `parts.reduce((all, p) => …, '')` */
  private givenByMethod(fn: SyntaxNode, call: SyntaxNode | undefined, index: number): boolean {
    const callee = unwrap(call?.childForFieldName('function'));
    if (!call || callee?.type !== 'member_expression') return false;
    const args = callArguments(call);
    const name = calledName(call);
    if (name === 'from' && callee.childForFieldName('object')?.text === 'Array') return args[1]?.id === fn.id && (index === 1 || (index === 0 && this.fixed(args[0])));
    if (args[0]?.id !== fn.id) return false;
    if (name === 'reduce') return index === 0 ? !!args[1] && this.fixed(args[1]) && this.returnsFixed(fn) : index === 2 || this.fixed(callee.childForFieldName('object'));
    return EACH.test(name) && (index === 0 ? this.fixed(callee.childForFieldName('object')) : index === 1 && name !== 'forEach');
  }

  /** Every call of a function; undefined when something else can call it: it is exported or passed on. */
  private callsOf(fn: SyntaxNode, up: SyntaxNode | undefined): SyntaxNode[] | undefined {
    if (fn.type === 'method_definition') {
      const name = fn.childForFieldName('name')?.text;
      const owner = up && this.names.parent(up);
      const className = owner?.type === 'class_declaration' ? owner.childForFieldName('name') : null;
      const made = className && this.names.declaredAt(className);
      if (!name || !made || this.isExported(owner!) || !made.uses.every(u => this.names.parent(u)?.type === 'new_expression')) return undefined;
      return [...this.names.callsNamed(name)];
    }
    const nameNode = fn.type === 'function_declaration' ? fn.childForFieldName('name')
      : up?.type === 'variable_declarator' ? up.childForFieldName('name') : null;
    const binding = nameNode?.type === 'identifier' ? this.names.declaredAt(nameNode) : undefined;
    if (!binding || binding.changes || this.isExported(fn.type === 'function_declaration' ? fn : this.names.parent(up!)!)) return undefined;
    const calls = binding.uses.map(use => this.names.parent(use));
    return calls.every((c, i): c is SyntaxNode => c?.type === 'call_expression' && c.childForFieldName('function')?.id === binding.uses[i]!.id) ? calls : undefined;
  }

  private isExported(declaration: SyntaxNode): boolean {
    return this.names.parent(declaration)?.type === 'export_statement';
  }

  // --- members and calls --------------------------------------------------

  private member(node: SyntaxNode): boolean {
    const property = node.childForFieldName('property')?.text;
    if (property === 'length' || property === 'size' || /^process\.env\.\w+$/.test(node.text)) return true;
    let object = unwrap(node.childForFieldName('object'));
    const path: string[] = [property ?? ''];
    const own = object;
    while (object && /^(?:member|subscript)_expression$/.test(object.type)) {
      path.push(object.childForFieldName('property')?.text ?? '');
      object = unwrap(object.childForFieldName('object'));
    }
    const root = object?.type === 'identifier' ? this.names.of(object) : undefined;
    const isModule = root?.kind === 'import' || /^require\(/.test(unwrap(root?.init)?.text ?? '');
    if (!(isModule && REQUEST.test(`${object!.text}.${path.join('.')}`)) && this.fixed(own)) return true;
    return !!root && !root.changes && !/[([]/.test(node.text) && this.isChecked(node, root);
  }

  private call(node: SyntaxNode): boolean {
    const name = calledName(node);
    const callee = unwrap(node.childForFieldName('function'));
    const args = callArguments(node);
    const givenFixed = (): boolean => args.every(a => this.fixed(a.type === 'spread_element' ? a.namedChild(0) : a));
    if (callee?.type === 'identifier') {
      const binding = this.names.of(callee);
      if (!binding) return PLAIN_FUNCTION.test(name) || (name === 'require' && args[0]?.type === 'string') || (/^(?:String|Array)$/.test(name) && givenFixed());
      const fn = binding.kind === 'function' ? this.functionNamed(binding, callee) : unwrap(binding.init);
      if (isFunction(fn)) return !binding.changes && this.returnsFixed(fn);
      return !REQUEST.test(name) && givenFixed() && (binding.kind === 'import' || (!binding.changes && this.fixed(binding.init)));
    }
    if (callee?.type !== 'member_expression') return false;
    const object = unwrap(callee.childForFieldName('object'));
    const isGlobal = object?.type === 'identifier' && !this.names.of(object);
    const fn = unwrap(args[0]);
    if (isGlobal && /^(?:Math|Number)$/.test(object.text)) return true;
    if (isGlobal && object.text === 'Array' && name === 'from') return isFunction(unwrap(args[1])) ? this.returnsFixed(unwrap(args[1])!) : givenFixed();
    if (isGlobal && /^(?:Object|Array|JSON|Date)$/.test(object.text)) return PLAIN_METHOD.test(name) || givenFixed();
    if (PLAIN_METHOD.test(name)) return true;
    if (/^(?:map|flatMap)$/.test(name) && isFunction(fn)) return this.returnsFixed(fn);
    if (name === 'map' && fn?.type === 'identifier' && /^(?:Number|parseInt|parseFloat|Boolean)$/.test(fn.text)) return true;
    if (name === 'reduce' && isFunction(fn)) return !!args[1] && this.fixed(args[1]) && this.returnsFixed(fn);
    // `Array(n).fill('?')` has nothing of `n`.
    if (name === 'fill') return givenFixed() && (/^(?:new )?Array\(/.test(object?.text ?? '') || this.fixed(object));
    if (name === 'filter' && isFunction(fn) && this.keepsListed(fn)) return true;
    if (!this.fixed(object)) return false;
    return OWN_TEXT.test(name) || givenFixed() || (WITH_ARGUMENTS.test(name) && givenFixed());
  }

  private functionNamed(binding: JsBinding, use: SyntaxNode): SyntaxNode | null {
    return children(binding.scope).map(c => (c.type === 'export_statement' ? c.childForFieldName('declaration') ?? c : c))
      .find(c => c.type === 'function_declaration' && c.childForFieldName('name')?.text === use.text) ?? null;
  }

  /** Is every value that the function returns fixed? */
  private returnsFixed(fn: SyntaxNode): boolean {
    const body = fn.childForFieldName('body');
    if (!body) return false;
    if (body.type !== 'statement_block') return this.fixed(body);
    const returned: SyntaxNode[] = [];
    const collect = (node: SyntaxNode): void => {
      if (node.type === 'return_statement') returned.push(node);
      else if (!FUNCTION.test(node.type)) children(node).forEach(collect);
    };
    collect(body);
    return returned.every(r => !r.namedChild(0) || this.fixed(r.namedChild(0)));
  }

  /** `filter(k => ALLOWED.has(k))` */
  private keepsListed(fn: SyntaxNode): boolean {
    const param = fn.childForFieldName('parameter') ?? children(fn.childForFieldName('parameters'))[0];
    const name = param?.childForFieldName('pattern') ?? param;
    const body = fn.childForFieldName('body');
    const result = body?.type === 'statement_block'
      ? (children(body).length === 1 && children(body)[0]!.type === 'return_statement' ? children(body)[0]!.namedChild(0) : null) : body;
    return name?.type === 'identifier' && !!result && this.tells(result, true, name.text);
  }

  // --- checks -------------------------------------------------------------

  /** Is the value one of a fixed list wherever the program reaches this use? */
  private isChecked(use: SyntaxNode, binding: JsBinding): boolean {
    const text = use.text;
    for (let at = use, up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      const from = this.checkedFrom(at, up, text);
      if (from !== undefined && binding.uses.every(u => this.isUnsetAfter(u, from, use, text))) return true;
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
    if (up.type !== 'statement_block' && up.type !== 'program') return undefined;
    for (const before of children(up)) {
      if (before.startIndex >= at.startIndex) break;
      if (before.type !== 'if_statement' || !this.tells(before.childForFieldName('condition'), false, text)) continue;
      if (this.leaves(before.childForFieldName('consequence'), text)) return before.endIndex;
    }
    return undefined;
  }

  /** `return …`, `{ …; continue; }`, or `sort = 'name';` for a value that is not in the list. */
  private leaves(node: SyntaxNode | null, text: string): boolean {
    const last = node?.type === 'statement_block' ? children(node).pop() : node;
    if (!last) return false;
    if (EXIT.test(last.type)) return true;
    const set = last.type === 'expression_statement' ? unwrap(last.namedChild(0)) : null;
    return set?.type === 'assignment_expression' && set.childForFieldName('left')?.text === text && this.fixed(set.childForFieldName('right'));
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

  /** Is `text` one of a fixed list when the condition is `holds`? */
  private tells(condition: SyntaxNode | null, holds: boolean, text: string): boolean {
    const node = unwrap(condition);
    if (!node || ++this.reads > MAX_READS) return false;
    const is = (n: SyntaxNode | null | undefined): boolean => unwrap(n)?.text === text;
    if (node.type === 'unary_expression') return node.childForFieldName('operator')?.text === '!' && this.tells(node.childForFieldName('argument'), !holds, text);
    if (node.type === 'subscript_expression') return holds && is(node.childForFieldName('index')) && this.fixed(node.childForFieldName('object'));
    if (node.type === 'binary_expression') {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      const operator = node.childForFieldName('operator')?.text ?? '';
      if (operator === '&&' || operator === '||') {
        const [a, b] = [this.tells(left, holds, text), this.tells(right, holds, text)];
        return (operator === '&&') === holds ? a || b : a && b;
      }
      if (operator === 'in') return holds && is(left) && this.fixed(right);
      const same = /^={2,3}$/.test(operator) ? holds : /^!==?$/.test(operator) ? !holds : undefined;
      const place = unwrap(left);
      if (place?.type === 'call_expression' && calledName(place) === 'indexOf' && this.lists(place, text)) {
        const limit = right?.text.replace(/\s/g, '');
        return (limit === '-1' && (same === false || (operator === '>' && holds)))
          || (limit === '0' && ((operator === '>=' && holds) || (operator === '<' && !holds)));
      }
      return same === true && operator.length === 3 && ((is(left) && this.fixed(right)) || (is(right) && this.fixed(left)));
    }
    if (node.type !== 'call_expression' || !holds) return false;
    const name = calledName(node);
    const callee = unwrap(node.childForFieldName('function'));
    const object = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    const args = callArguments(node);
    if (name === 'test') return !!object && object.type === 'regex' && WORD_PATTERN.test(object.text) && is(args[0]);
    if (name === 'hasOwn' || (name === 'call' && /hasOwnProperty$/.test(object?.text ?? ''))) return is(args[1]) && this.fixed(args[0]);
    return /^(?:includes|has|hasOwnProperty)$/.test(name) && this.lists(node, text);
  }

  /** `LIST.includes(text)`; a text has `includes` too, so the list must not be one. */
  private lists(call: SyntaxNode, text: string): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    const list = callee?.type === 'member_expression' ? unwrap(callee.childForFieldName('object')) : null;
    if (!list || unwrap(callArguments(call)[0])?.text !== text) return false;
    const init = list.type === 'identifier' ? unwrap(this.names.of(list)?.init) : list;
    if (init && /^(?:string|template_string|binary_expression)$/.test(init.type)) return false;
    return this.fixed(list);
  }
}

/** Does every call of `method` on a row (from 0) pass a fixed text, or nothing, at `index`? */
export type JsFixedArgument = (method: string, row: number, index: number) => boolean;

export function jsFixedArguments(names: () => JsBindings): JsFixedArgument {
  return (method, row, index) => {
    const calls = names().callsOnRow(row).filter(c => calledName(c) === method);
    return calls.length > 0 && calls.every(c => {
      const args = callArguments(c);
      return !args.slice(0, index + 1).some(a => a.type === 'spread_element') && (!args[index] || isFixedJsText(names(), args[index]));
    });
  };
}

/** Is the text of an expression fixed by the program? */
export function isFixedJsText(names: JsBindings, expression: SyntaxNode | null | undefined): boolean {
  return new FixedText(names).fixed(expression);
}
