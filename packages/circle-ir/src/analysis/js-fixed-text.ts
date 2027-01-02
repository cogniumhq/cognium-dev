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
import { functionCalled, isFunction, JsTextChecks, returnsOf } from './js-text-checks.js';

/** Expressions read for one text; past that it is not known to be fixed. */
const MAX_READS = 3000;
const LITERAL = /^(?:string|number|true|false|null|undefined|regex)$/;
const PLAIN_FUNCTION = /^(?:Number|parseInt|parseFloat|Boolean|BigInt|isNaN|isFinite)$/;
/** Methods with a number or a flag as their result. */
const PLAIN_METHOD = /^(?:includes|has|indexOf|lastIndexOf|findIndex|test|some|every|startsWith|endsWith|localeCompare|push|unshift|charCodeAt|getTime|isArray|hasOwnProperty)$/;
/** Methods whose result is made of the receiver alone. */
const OWN_TEXT = /^(?:slice|substring|substr|trim|trimStart|trimEnd|toUpperCase|toLowerCase|toString|toFixed|split|reverse|sort|repeat|at|pop|shift|keys|values|entries|get|find|flat|filter|toISOString)$/;
const EACH = /^(?:map|flatMap|filter|forEach|find|some|every|findIndex)$/;
/** Methods that put their arguments into the receiver. */
const STORING = /^(?:push|unshift|splice|add|set|fill|append)$/;
/** Functions that put their other arguments into the first one. */
const FILLING = /^(?:assign|assignIn|merge|mergeWith|extend|defaults|defaultsDeep|set|defineProperty|defineProperties)$/;
/** What a module of the program or a framework hands out of the request. */
const REQUEST = /(?:^|\.|[a-z_])(?:req|request|ctx|context|event|query|body|params?|headers?|cookies?|session|search|searchParams|formData|url)(?=$|[.([A-Z_])/i;

const children = (node: SyntaxNode | null): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type !== 'comment');

/** Functions of Node's own modules that make a path, an address or a random name out of nothing but their arguments. */
const MAKES_NAME: readonly [RegExp, RegExp][] = [
  [/^(?:node:)?path(?:\/(?:posix|win32))?$/, /^(?:join|resolve|normalize|dirname|basename|extname|relative|format|parse)$/],
  [/^(?:node:)?url$/, /^(?:fileURLToPath|pathToFileURL)$/],
  [/^(?:node:)?os$/, /^(?:tmpdir|homedir)$/],
  [/^(?:node:)?crypto$/, /^(?:randomUUID|randomBytes|randomInt)$/],
  [/^(?:node:)?fs(?:\/promises)?$/, /^(?:mkdtemp|mkdtempSync)$/],
];
/** The entries of a folder: one name each, never a way out of the folder. */
const LISTS_FOLDER = /^(?:readdir|readdirSync)$/;
/** What the running program knows of itself. */
const OWN_PLACE = /^(?:__dirname|__filename|process\.(?:execPath|platform|arch|pid)|import\.meta\.(?:url|dirname|filename))$/;

/**
 * `text`: no request value is in it; a checked one may be, and what a module of the program or the environment gives may be.
 * `path`, `command`: every part is written in this file, or made of such parts by Node's own modules.
 * `query`: as `command`, and no list or table of it is handed to something that may change it.
 * `page`: every part is a text written in this file; what another module gives, and a name or function read again while it is being read, are none.
 */
type Asked = 'text' | 'path' | 'command' | 'query' | 'page';

/** The names of which it is known whether every value they are given is fixed. */
const answersFor: Readonly<Record<Asked, WeakMap<JsBinding, boolean>>> = { text: new WeakMap(), path: new WeakMap(), command: new WeakMap(), query: new WeakMap(), page: new WeakMap() };

class FixedText {
  private reads = 0;
  /** The names being read: `sql = sql + '…'` asks for `sql` again. */
  private readonly open = new Set<JsBinding>();
  /** The functions whose returns are being read. */
  private openFunctions: ReadonlySet<number> = new Set();

  private readonly checks: JsTextChecks;
  /** Its own answers when the parts are listed: a name that was read before would add none. */
  private readonly answers = new WeakMap<JsBinding, boolean>();

  constructor(private readonly names: JsBindings, private readonly asked: Asked = 'text', private readonly parts?: string[]) {
    this.checks = new JsTextChecks(names, node => this.fixed(node), () => ++this.reads <= MAX_READS);
  }

  fixed(expression: SyntaxNode | null | undefined): boolean {
    const node = unwrap(expression);
    if (!node || ++this.reads > MAX_READS) return false;
    if (this.parts) {
      if (node.type === 'string') this.parts.push(node.text.slice(1, -1));
      else if (node.type === 'template_string') this.parts.push(...node.text.slice(1, -1).split(/\$\{[^}]*\}/));
      else if (/^(?:__dirname|__filename|import\.meta\.(?:url|dirname|filename))$/.test(node.text)) this.parts.push('__dirname');
    }
    if (LITERAL.test(node.type)) return this.asked !== 'page' || node.type !== 'number';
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
        if (this.asked === 'page' && !/^(?:\+|\|\||\?\?)$/.test(operator)) return false;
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
        return name === 'Date' || ((/^(?:Set|Map|Array)$/.test(name) || (this.asked !== 'text' && name === 'URL')) && callArguments(node).every(a => this.fixed(a)));
      }
      default:
        return false;
    }
  }

  // --- names --------------------------------------------------------------

  private name(node: SyntaxNode): boolean {
    const binding = this.names.of(node);
    if (!binding) return /^(?:undefined|NaN|Infinity)$/.test(node.text) || (this.asked !== 'text' && OWN_PLACE.test(node.text));
    if (binding.kind === 'import' && this.asked === 'page') return false;
    if (binding.kind === 'import') return this.asked === 'text' || (!REQUEST.test(node.text) && this.keepsFixed(binding));
    if (this.asked === 'text' && this.checks.isChecked(node, binding)) return true;
    if (binding.declaration?.type === 'enum_declaration') return !binding.changes;
    if (binding.kind !== 'value' && binding.kind !== 'param') return false;
    const answers = this.parts ? this.answers : answersFor[this.asked];
    const known = answers.get(binding);
    if (known !== undefined) return known;
    if (this.open.has(binding)) return this.asked !== 'page';
    // An answer found while another name is being read holds only together with that one.
    const alone = this.open.size === 0 && this.openFunctions.size === 0 && !this.checks.isOpen;
    this.open.add(binding);
    const fixed = (binding.kind === 'param' ? this.parameter(node.text, binding) : this.declared(binding)) && this.keepsFixed(binding);
    this.open.delete(binding);
    if (alone && this.reads <= MAX_READS) answers.set(binding, fixed);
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
        if (!this.keepsMemberFixed(up) || (this.asked === 'query' && this.givesItselfOut(up))) return false;
        continue;
      }
      // `Object.assign(COLUMNS, req.query)`
      const call = up.type === 'arguments' ? this.names.parent(up) : null;
      if (call && FILLING.test(calledName(call)) && callArguments(call)[0]?.id === use.id) {
        if (!callArguments(call).slice(1).every(a => this.fixed(a))) return false;
        continue;
      }
      if (this.asked === 'query' && this.isHandedOut(use, up, init)) return false;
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

  /** Is a list or table itself given to another name, a function or a caller: `const more = COLS`, `addTo(COLS, x)`? */
  private isHandedOut(use: SyntaxNode, up: SyntaxNode, init: SyntaxNode | null): boolean {
    if (!init || /^(?:string|template_string|number|ternary_expression|binary_expression)$/.test(init.type)) return false;
    if (/^(?:variable_declarator|pair|object|return_statement|assignment_expression|array|ternary_expression)$/.test(up.type)) return up.childForFieldName('left')?.id !== use.id;
    const call = up.type === 'arguments' ? this.names.parent(up) : null;
    if (!call) return false;
    const object = unwrap(unwrap(call.childForFieldName('function'))?.childForFieldName('object') ?? null);
    const isGlobal = object?.type === 'identifier' && !this.names.of(object) && /^(?:Object|JSON|Array|console)$/.test(object.text);
    return !isGlobal && !/^(?:concat|includes|Set|Map|String)$/.test(calledName(call));
  }

  /** `COLS.sort()` is the list itself, and `COLS.forEach((c, i, all) => …)` hands it to the callback. */
  private givesItselfOut(member: SyntaxNode): boolean {
    const call = this.names.parent(member);
    if (call?.type !== 'call_expression' || call.childForFieldName('function')?.id !== member.id) return false;
    const name = calledName(call);
    const callback = unwrap(callArguments(call)[0]);
    if (isFunction(callback) && children(callback.childForFieldName('parameters')).length > (/^reduce/.test(name) ? 3 : 2)) return true;
    if (!/^(?:sort|reverse|fill)$/.test(name)) return false;
    const next = this.names.parent(call);
    return next?.type === 'member_expression' ? STORING.test(next.childForFieldName('property')?.text ?? '') : next?.type !== 'expression_statement';
  }

  // --- parameters ---------------------------------------------------------

  private parameter(name: string, binding: JsBinding): boolean {
    const fn = binding.owner;
    if (!isFunction(fn)) return false;
    if (this.asked === 'query' && this.mayGetOthers(fn)) return false;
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

  /**
   * Can a parameter get a value that no call in sight gives: through
   * `arguments`, from a callback that calls itself by name, or from calls
   * outside the block that a function is declared in?
   */
  private mayGetOthers(fn: SyntaxNode): boolean {
    if (/\barguments\b/.test(fn.childForFieldName('body')?.text ?? '')) return true;
    if (fn.type !== 'function_declaration') return isFunction(fn) && fn.type !== 'method_definition' && fn.childForFieldName('name') !== null;
    const block = this.names.parent(fn);
    return block?.type === 'statement_block' && !isFunction(this.names.parent(block) ?? null);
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

  /** `TEXTS[code]` with `const TEXTS = { a: 'not found' }`: texts alone, and the file does nothing with the table but read from it. */
  private isReadFromTable(node: SyntaxNode): boolean {
    const object = unwrap(node.childForFieldName('object'));
    const binding = object?.type === 'identifier' ? this.names.of(object) : undefined;
    let table = unwrap(binding?.init);
    const declaration = binding?.init && this.names.parent(this.names.parent(binding.init) ?? binding.init);
    if (!binding || !table || binding.kind !== 'value' || binding.part || binding.owner || binding.changes || !/^const\b/.test(declaration?.text ?? '')) return false;
    if (table.type === 'call_expression' && table.childForFieldName('function')?.text === 'Object.freeze') table = unwrap(callArguments(table)[0]);
    if (!table || !/^(?:object|array)$/.test(table.type)) return false;
    const isText = (n: SyntaxNode | null): boolean => unwrap(n)?.type === 'string' || (unwrap(n)?.type === 'template_string' && this.fixed(n));
    if (!children(table).every(c => isText(c.type === 'pair' ? c.childForFieldName('value') : c))) return false;
    return binding.uses.every(use => {
      const read = this.names.parent(use);
      if (!read || !/^(?:member|subscript)_expression$/.test(read.type) || read.childForFieldName('object')?.id !== use.id) return false;
      const up = this.names.parent(read);
      return !!up && !/^(?:update|unary)_expression$|_pattern$|^for_in/.test(up.type)
        && !(/assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === read.id)
        && !(up.type === 'call_expression' && up.childForFieldName('function')?.id === read.id);
    });
  }

  private member(node: SyntaxNode): boolean {
    if (this.asked === 'page') return this.isReadFromTable(node);
    const property = node.childForFieldName('property')?.text;
    if (this.asked !== 'text') {
      return OWN_PLACE.test(node.text)
        || (!(property && REQUEST.test(property)) && this.fixed(node.childForFieldName('object')));
    }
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
    return !!root && !root.changes && !/[([]/.test(node.text) && this.checks.isChecked(node, root);
  }

  private call(node: SyntaxNode): boolean {
    const name = calledName(node);
    const callee = unwrap(node.childForFieldName('function'));
    const args = callArguments(node);
    const givenFixed = (): boolean => args.every(a => this.fixed(a.type === 'spread_element' ? a.namedChild(0) : a));
    if (this.asked !== 'text' && callee) {
      const [module, called] = this.moduleCall(callee);
      if (module !== undefined) {
        return givenFixed() && (MAKES_NAME.some(([m, f]) => m.test(module) && f.test(called))
          || (this.asked === 'path' && LISTS_FOLDER.test(called) && /^(?:node:)?fs(?:\/promises)?$/.test(module)));
      }
      if (callee.text === 'process.cwd') return true;
    }
    if (callee?.type === 'identifier') {
      const binding = this.names.of(callee);
      if (!binding) return PLAIN_FUNCTION.test(name) || (name === 'require' && this.asked !== 'page' && args[0]?.type === 'string') || (/^(?:String|Array)$/.test(name) && givenFixed());
      const fn = functionCalled(this.names, callee);
      if (fn) return this.returnsFixed(fn);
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
    if (name === 'map' && fn?.type === 'identifier' && !this.names.of(fn) && /^(?:Number|parseInt|parseFloat|Boolean)$/.test(fn.text)) return true;
    if (name === 'reduce' && isFunction(fn)) return !!args[1] && this.fixed(args[1]) && this.returnsFixed(fn);
    // `Array(n).fill('?')` has nothing of `n`.
    if (name === 'fill') return givenFixed() && (/^(?:new )?Array\(/.test(object?.text ?? '') || this.fixed(object));
    if (name === 'filter' && isFunction(fn) && this.checks.letsThrough(fn)) return true;
    if (!this.fixed(object)) return false;
    return OWN_TEXT.test(name) || givenFixed();
  }

  /** The module and the function of `join(…)`, `path.join(…)`, `fs.promises.readdir(…)`; no module for a call of anything else. */
  private moduleCall(callee: SyntaxNode): [string | undefined, string] {
    let root: SyntaxNode | null = callee;
    while (root?.type === 'member_expression') root = unwrap(root.childForFieldName('object'));
    const inline = /^require\(\s*["']([^"']+)["']\s*\)$/.exec(root?.text ?? '')?.[1];
    const binding = root?.type === 'identifier' ? this.names.of(root) : undefined;
    const module = inline ?? (binding?.changes ? undefined
      : binding?.kind === 'import' ? binding.module : /^require\(\s*["']([^"']+)["']\s*\)(?:\.\w+)?$/.exec(unwrap(binding?.init)?.text ?? '')?.[1]);
    const called = callee.type === 'member_expression' ? callee.childForFieldName('property')?.text : binding?.exported ?? callee.text;
    return [module, called ?? ''];
  }

  /** Is every value that the function returns fixed? */
  private returnsFixed(fn: SyntaxNode): boolean {
    const body = fn.childForFieldName('body');
    if (!body) return false;
    // A function that calls itself gives what its other returns give.
    if (this.openFunctions.has(fn.id)) return this.asked !== 'page';
    const outside = this.openFunctions;
    this.openFunctions = new Set([...outside, fn.id]);
    const fixed = body.type !== 'statement_block' ? this.fixed(body)
      : returnsOf(fn).every(r => !r.namedChild(0) || this.fixed(r.namedChild(0)));
    this.openFunctions = outside;
    return fixed;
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

/**
 * Is a path (or a command) written in this file: from literals, the place of
 * the program and what Node's `path` makes of them? A parameter counts when
 * every call of its function is in the file and gives such a value, and so
 * does a name another module offers. What is read from a file or the
 * environment, or a function of another module gives, is not.
 */
export function isOwnJsText(names: JsBindings, expression: SyntaxNode | null | undefined, asked: 'path' | 'command' | 'query' | 'page'): boolean {
  return new FixedText(names, asked).fixed(expression);
}

/** The texts and places that a path of the program is made of, all of them over all calls; undefined for any other path. */
export function ownPathParts(names: JsBindings, expression: SyntaxNode | null | undefined): string[] | undefined {
  const parts: string[] = [];
  return new FixedText(names, 'path', parts).fixed(expression) ? parts : undefined;
}
