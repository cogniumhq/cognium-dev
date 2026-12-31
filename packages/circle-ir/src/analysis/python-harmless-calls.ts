/**
 * Python calls that a sink rule matches by name, although what is written at
 * the call makes the danger impossible:
 *
 *   redirect(f"/items/{item.id}")            # the host is this site, whatever the id
 *   redirect("{}?{}".format(reverse("items"), query))
 *   redirect(get_object_or_404(Item, pk=pk)) # Django asks the record for its address
 *   Image.open(request.FILES["photo"])       # an uploaded file, no path
 *   open(os.path.join(tmp, "in.bin"), "wb").write(data)  # what is written is no part of the path
 *   get_template("a.html").render({…})       # Django escapes what it fills in
 *   cache.delete_many([f"item-{pk}"])        # keys of Django's cache, no query
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { pythonNameIsOnly } from './python-imported-name.js';
import { pythonLiteralText } from './python-fixed-path.js';

/** Is every call of `method` on a line harmless as far as a sink of `type` goes? */
export type HarmlessCall = (type: string, method: string, line: number) => boolean;

const MAX_DEPTH = 8;
/**
 * The start of an address that settles the host: `/items`, not `//host`, `/\host`
 * or `/` and a tab, which a browser drops; `?…` and `#…`; a scheme and a host
 * that is closed.
 */
const ON_SITE_RE = /^(?:\/(?=[\w.~?#@:-])|[?#]|https?:\/\/[\w.-]+(?::\d+)?[/?#])/;
/** The argument that is the target. */
const TARGET_KEYWORD_RE = /^(?:url|to|location|redirect_to)$/;
/** A constant: `BASE_URL`, `settings.SITE_URL`, `config.APP_URL`. */
const CONSTANT_RE = /^(?:[a-z_]+\.)?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const DJANGO_BUILDERS: Readonly<Record<string, readonly string[]>> = {
  reverse: ['django.urls.reverse', 'django.core.urlresolvers.reverse'],
  reverse_lazy: ['django.urls.reverse_lazy', 'django.core.urlresolvers.reverse_lazy'],
  url_for: ['flask.url_for', 'quart.url_for'],
};
/** What reads one record of a store; the caller chooses which, not what stands in it. */
const LOADS_BY_MANAGER_RE = /(?:\bobjects\b|\bquery\b|_set\b)[\s\S]*\.(?:get|first|last|latest|earliest|get_or_404|first_or_404|one|one_or_none|one_or_404|scalar_one|scalar_one_or_none)$/;
/** A column that may hold the address of another site, as a link shortener has it. */
const FOREIGN_FIELD_RE = /url|uri|link|href|target|dest|site|page|next|redirect|return|callback|location|address|domain|host/i;

const kids = (node: SyntaxNode | null | undefined): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type !== 'comment');

function unwrap(node: SyntaxNode | null | undefined): SyntaxNode | null {
  let at = node ?? null;
  while (at?.type === 'parenthesized_expression' && kids(at).length === 1) at = kids(at)[0]!;
  return at;
}

const calleeOf = (call: SyntaxNode): SyntaxNode | null => call.childForFieldName('function');
const nameOf = (call: SyntaxNode): string => {
  const callee = calleeOf(call);
  return (callee?.type === 'attribute' ? callee.childForFieldName('attribute')?.text : callee?.text) ?? '';
};
const argumentsOf = (call: SyntaxNode): SyntaxNode[] => kids(call.childForFieldName('arguments'));

/** Does this name stand where it is given a value, or is it a parameter? */
function isGivenValue(id: SyntaxNode): boolean {
  const up = id.parent;
  if (!up) return false;
  if (/^(?:assignment|augmented_assignment|for_statement|for_in_clause)$/.test(up.type)) return up.childForFieldName('left')?.id === id.id;
  if (/^(?:named_expression|default_parameter|typed_default_parameter)$/.test(up.type)) return up.childForFieldName('name')?.id === id.id;
  return /^(?:parameters|typed_parameter|lambda_parameters|pattern_list|tuple_pattern|list_pattern|as_pattern_target|global_statement|nonlocal_statement|list_splat_pattern|dictionary_splat_pattern)$/.test(up.type);
}

class HarmlessCalls {
  private readonly lines: string[];
  private readonly calls = new Map<number, SyntaxNode[]>();
  /** The names a function gives a value, by the id of its node. */
  private readonly given = new Map<number, ReadonlySet<string>>();
  /** The names that the top of the file reads from outside. */
  private outside?: ReadonlySet<string>;

  constructor(private readonly root: SyntaxNode, code: string, private readonly rebound: readonly string[]) {
    this.lines = code.split('\n');
    for (const call of root.descendantsOfType('call')) {
      if (!call) continue;
      const row = call.startPosition.row + 1;
      const list = this.calls.get(row);
      if (list) list.push(call);
      else this.calls.set(row, [call]);
    }
  }

  is(type: string, method: string, line: number): boolean {
    // A chain over several rows has the row of its first part, or of its last name.
    const found = (this.calls.get(line) ?? []).filter(call => nameOf(call) === method);
    return found.length > 0 && found.every(call => this.callIs(type, method, call));
  }

  private callIs(type: string, method: string, call: SyntaxNode): boolean {
    switch (type) {
      case 'open_redirect': {
        const target = this.target(call);
        return !!target && (this.onSite(target, 0) || (method === 'redirect' && this.isRecord(target)));
      }
      case 'path_traversal': {
        const [first, ...others] = argumentsOf(call);
        if (this.takesOwnPaths(method, call)) return true;
        // An archive names the files that are taken out of it.
        if (/archive|tar|zip|rar|7z/i.test(calleeOf(call)?.text ?? '')) return false;
        // `store(request.files["a"], folder + name)`: another argument may be the path.
        if (others.some(a => pythonLiteralText(a.childForFieldName('value') ?? a) === null && !/^(?:true|false|none|integer)$/.test((a.childForFieldName('value') ?? a).type))) return false;
        return !!first && first.type !== 'keyword_argument' && !/^(?:list_splat|dictionary_splat)$/.test(first.type) && this.isFileObject(first, 0);
      }
      case 'xss':
        return method === 'render' && this.isDjangoTemplate(calleeOf(call)?.childForFieldName('object') ?? null, 0);
      case 'nosql_injection':
        if (/^(?:delete|get|set)_many$/.test(method)) return this.isDjangoCache(calleeOf(call)?.childForFieldName('object') ?? null);
        return method === 'aggregate' && this.isAggregate(call);
      default:
        return false;
    }
  }

  // --- redirects ----------------------------------------------------------

  private target(call: SyntaxNode): SyntaxNode | undefined {
    const args = argumentsOf(call);
    if (args.some(a => /splat/.test(a.type))) return undefined;
    const named = args.find(a => a.type === 'keyword_argument' && TARGET_KEYWORD_RE.test(a.childForFieldName('name')?.text ?? ''));
    if (named) return named.childForFieldName('value') ?? undefined;
    // `send_header("Location", x)`: the address is the value of the header.
    const at = args[0] && /^(?:location|refresh)$/i.test(pythonLiteralText(args[0]) ?? '') && args.length > 1 ? 1 : 0;
    return args[at]?.type === 'keyword_argument' ? undefined : args[at];
  }

  /** Does the address lead to this site, or to a host that is written here, whatever is filled in? */
  private onSite(value: SyntaxNode, depth: number): boolean {
    const node = unwrap(value);
    if (!node || depth > MAX_DEPTH) return false;
    switch (node.type) {
      case 'string':
      case 'concatenated_string': {
        const whole = pythonLiteralText(node);
        // `redirect("items:list")` names a route.
        if (whole !== null) return whole !== '' && !/^\/[/\\\s]/.test(whole);
        const parts = (node.type === 'string' ? [node] : kids(node)).flatMap(s => kids(s).filter(p => p.type === 'string_content' || p.type === 'interpolation'));
        const first = parts[0];
        if (first?.type === 'string_content') return ON_SITE_RE.test(first.text);
        return !!first && this.settlesHost(kids(first)[0], parts[1]?.type === 'string_content' ? parts[1].text : '');
      }
      case 'binary_operator': {
        const operator = node.childForFieldName('operator')?.text;
        const left = unwrap(node.childForFieldName('left'));
        const right = unwrap(node.childForFieldName('right'));
        if (!left || !right) return false;
        if (operator === '%') return this.filled(pythonLiteralText(left), '%', right.type === 'tuple' ? kids(right)[0] : right);
        if (operator !== '+') return false;
        return this.startsOnSite(left, depth + 1) || this.settlesHost(left, this.firstText(right));
      }
      case 'conditional_expression': {
        const [yes, , no] = kids(node);
        return !!yes && !!no && this.onSite(yes, depth + 1) && this.onSite(no, depth + 1);
      }
      case 'boolean_operator':
        return ['left', 'right'].every(f => this.onSite(node.childForFieldName(f)!, depth + 1));
      case 'identifier': {
        const values = this.valuesOf(node);
        return !!values && values.every(v => this.onSite(v, depth + 1));
      }
      case 'call': {
        if (this.isBuilder(node)) return true;
        const callee = calleeOf(node);
        const name = nameOf(node);
        // Django's own convention for the address of a record.
        if (name === 'get_absolute_url' && callee?.type === 'attribute') return true;
        const text = callee?.type === 'attribute' ? unwrap(callee.childForFieldName('object')) : null;
        return name === 'format' && !!text && this.filled(pythonLiteralText(text), '{', argumentsOf(node)[0]);
      }
      default:
        return false;
    }
  }

  /** As the left side of `+`, a text has to settle the host by itself: `"/" + name` may be `//host`. */
  private startsOnSite(value: SyntaxNode, depth: number): boolean {
    const left = unwrap(value);
    if (!left || depth > MAX_DEPTH) return false;
    const whole = pythonLiteralText(left);
    if (whole !== null) return ON_SITE_RE.test(whole);
    const all = (nodes: ReadonlyArray<SyntaxNode | null | undefined>): boolean => nodes.every(n => !!n && this.startsOnSite(n, depth + 1));
    if (left.type === 'identifier') return all(this.valuesOf(left) ?? [null]);
    if (left.type === 'conditional_expression') return all([kids(left)[0], kids(left)[2]]);
    // The address of a route may be `/`, so what follows it counts.
    if (left.type === 'boolean_operator' || (left.type === 'call' && nameOf(left) !== 'format')) return false;
    return this.onSite(left, depth + 1);
  }

  /** `"/a/%s" % x`, `"{}?{}".format(reverse("a"), q)` */
  private filled(text: string | null, mark: '%' | '{', first: SyntaxNode | undefined): boolean {
    if (text === null) return false;
    const at = text.indexOf(mark);
    if (at > 0) return ON_SITE_RE.test(text.slice(0, at));
    if (at < 0) return ON_SITE_RE.test(text);
    const hole = (mark === '%' ? /^%s/ : /^\{(?::s)?\}/).exec(text);
    return !!hole && !!first && this.settlesHost(first, text.slice(hole[0].length));
  }

  private firstText(node: SyntaxNode): string {
    const whole = pythonLiteralText(node);
    if (whole !== null) return whole;
    const at = node.type === 'string' ? kids(node).find(c => c.type !== 'string_start') : undefined;
    if (at?.type === 'string_content') return at.text;
    const left = node.type === 'binary_operator' ? unwrap(node.childForFieldName('left')) : null;
    return left ? this.firstText(left) : '';
  }

  /** The address of a route and a query, or an address of the program and a path. */
  private settlesHost(value: SyntaxNode | undefined | null, next: string): boolean {
    const node = unwrap(value);
    if (!node) return false;
    if (node.type === 'call' && this.isBuilder(node)) return /^[?#]/.test(next);
    const values = node.type === 'identifier' && /^[?#]/.test(next) ? this.valuesOf(node) : undefined;
    if (values) return values.every(v => unwrap(v)?.type === 'call' && this.isBuilder(unwrap(v)!));
    return this.isConstant(node) && /^(?:\/(?=[\w.~?#@:-])|[?#])/.test(next);
  }

  /** `reverse("items")` with a written name. Flask can put a value into the host of a route, so its calls count in a file without one. */
  private isBuilder(call: SyntaxNode): boolean {
    const name = calleeOf(call)?.text ?? '';
    const from = Object.prototype.hasOwnProperty.call(DJANGO_BUILDERS, name) ? DJANGO_BUILDERS[name]! : undefined;
    const first = argumentsOf(call)[0];
    if (!from || !first || pythonLiteralText(first) === null) return false;
    if (name === 'url_for' && this.lines.some(l => /\b(?:subdomain|host)\s*=|_external/.test(l))) return false;
    return this.comesFrom(name, from);
  }

  private comesFrom(name: string, targets: readonly string[]): boolean {
    // `from app.util import *` may bring another function of that name.
    return !this.rebound.includes(name) && targets.some(target => pythonNameIsOnly(this.lines, name, target));
  }

  /**
   * A name in capitals that nothing around it gives a value: `PATH` in
   * `PATH = request.args["f"]; open(PATH)` is a local like any other.
   */
  private isConstant(node: SyntaxNode): boolean {
    if (!CONSTANT_RE.test(node.text)) return false;
    if (node.type !== 'identifier') {
      // `self.PATH = name` in another method.
      const set = new RegExp(`(?<![\\w.])${node.text.replace('.', '\\.')}\\s{0,20}(?::[^=]{1,80})?=(?!=)`);
      return !this.lines.some(l => set.test(l));
    }
    let top = node;
    for (let at: SyntaxNode | null = node.parent; at; at = at.parent) {
      if (/^(?:function_definition|lambda)$/.test(at.type) && this.namesGiven(at).has(node.text)) return false;
      top = at;
    }
    // At the top of the file, only what is read from outside is no constant.
    this.outside ??= new Set(kids(top)
      .filter(s => /\b(?:argv|input|stdin|request)\b/.test(s.text.split('\n', 1)[0] ?? ''))
      .map(s => /^(\w+)\s{0,20}(?::[^=]{1,80})?=(?!=)/.exec(s.text)?.[1] ?? ''));
    return !this.outside.has(node.text);
  }

  /** The names that a function gives a value, or takes as parameters. */
  private namesGiven(scope: SyntaxNode): ReadonlySet<string> {
    const known = this.given.get(scope.id);
    if (known) return known;
    const names = new Set<string>();
    for (const id of scope.descendantsOfType('identifier')) {
      if (id && isGivenValue(id)) names.add(id.text);
    }
    this.given.set(scope.id, names);
    return names;
  }

  /** The values a name is given in its function; undefined when one of them is not a plain assignment. */
  private valuesOf(id: SyntaxNode): SyntaxNode[] | undefined {
    let scope: SyntaxNode | null = id.parent;
    while (scope && scope.type !== 'function_definition') scope = scope.parent;
    if (!scope) return undefined;
    const values: SyntaxNode[] = [];
    for (const other of scope.descendantsOfType('identifier')) {
      if (!other || other.text !== id.text) continue;
      const up = other.parent;
      if (!up) continue;
      if (up.type === 'attribute' && up.childForFieldName('attribute')?.id === other.id) continue;
      if (up.type === 'keyword_argument' && up.childForFieldName('name')?.id === other.id) continue;
      if (up.type === 'assignment' && up.childForFieldName('left')?.id === other.id) {
        const value = up.childForFieldName('right');
        if (!value) continue;
        if (value.type === 'assignment') return undefined;
        values.push(value);
        continue;
      }
      // `url += "&a=" + b` adds to the end.
      if (up.type === 'augmented_assignment' && up.childForFieldName('left')?.id === other.id) {
        const added = unwrap(up.childForFieldName('right'));
        if (up.childForFieldName('operator')?.text === '+=' && added && /^[?#&]/.test(this.firstText(added))) continue;
        return undefined;
      }
      if (/^(?:parameters|default_parameter|typed_parameter|typed_default_parameter|lambda_parameters|pattern_list|tuple_pattern|list_pattern|as_pattern_target|named_expression|global_statement|nonlocal_statement|for_statement|for_in_clause)$/.test(up.type)
        && !(up.type === 'for_statement' && up.childForFieldName('right')?.id === other.id)
        && !(up.type === 'for_in_clause' && up.childForFieldName('right')?.id === other.id)
        && !(up.type === 'named_expression' && up.childForFieldName('value')?.id === other.id)
        && !(/default_parameter$/.test(up.type) && up.childForFieldName('value')?.id === other.id)) return undefined;
    }
    return values.length > 0 ? values : undefined;
  }

  /**
   * `redirect(item)` and `redirect(item.local_path)` with a record that was
   * looked up: the caller chose which one, and the program made its address.
   * Not a column that may hold an address of another site, a record this
   * function writes to, or one a form fills from the request.
   */
  private isRecord(target: SyntaxNode): boolean {
    if (!this.comesFrom('redirect', ['django.shortcuts.redirect', 'flask.redirect'])) return false;
    let node = unwrap(target);
    if (node?.type === 'call') return this.loadsRecord(node);
    while (node?.type === 'attribute') {
      if (FOREIGN_FIELD_RE.test(node.childForFieldName('attribute')?.text ?? '')) return false;
      node = unwrap(node.childForFieldName('object'));
    }
    if (node?.type !== 'identifier') return false;
    const values = this.valuesOf(node);
    if (!values || !values.every(v => this.loadsRecord(unwrap(v)))) return false;
    let scope: SyntaxNode | null = node.parent;
    while (scope && scope.type !== 'function_definition') scope = scope.parent;
    const name = node.text;
    return !scope || (!new RegExp(`(?<![\\w.])${name}(?:\\.\\w+){1,4}\\s*(?:[-+*/%|&]|//)?=(?!=)|\\binstance\\s*=\\s*${name}\\b|\\b(?:setattr|update|populate|populate_obj)\\s*\\([^()\\n]*(?<![\\w.])${name}\\b|(?<![\\w.])${name}\\.(?:update|populate|from_dict|assign)\\s*\\(`).test(scope.text));
  }

  private loadsRecord(node: SyntaxNode | null): boolean {
    if (node?.type !== 'call') return false;
    const callee = calleeOf(node);
    if (callee?.type === 'identifier') return callee.text === 'get_object_or_404' && this.comesFrom('get_object_or_404', ['django.shortcuts.get_object_or_404']);
    return callee?.type === 'attribute' && LOADS_BY_MANAGER_RE.test(callee.text);
  }

  // --- paths ----------------------------------------------------------------

  /** Is every path that is given to the call one the program makes itself? */
  private takesOwnPaths(method: string, call: SyntaxNode): boolean {
    const args = argumentsOf(call);
    if (args.length === 0 || args.some(a => /splat/.test(a.type))) return false;
    const callee = calleeOf(call)?.text ?? '';
    const paths = /^(?:shutil\.(?:copy|copy2|copyfile|move)|os\.(?:rename|replace|link|symlink))$/.test(callee) ? args.slice(0, 2)
      : /^(?:open|io\.open|codecs\.open|gzip\.open|Image\.open|shutil\.rmtree|os\.(?:open|remove|unlink|rmdir|listdir|makedirs|mkdir|scandir|stat|chmod))$/.test(callee) ? args.slice(0, 1) : [];
    // `open = fetch` or a parameter of that name is another function.
    if (paths.length === 0 || (method === 'open' && callee === 'open' && this.lines.some(l => /\bimport\b[^#]*\bopen\b|\bdef\s+open\b|^\s*open\s*=/.test(l)))) return false;
    return paths.every(p => p.type !== 'keyword_argument' && this.isOwnPath(p, 0));
  }

  /**
   * A path of written parts, a temporary place of the program, a number or a
   * random name. A directory may come from a constant or the settings.
   */
  private isOwnPath(value: SyntaxNode | null | undefined, depth: number): boolean {
    const node = unwrap(value);
    if (!node || depth > MAX_DEPTH) return false;
    const own = (n: SyntaxNode | null | undefined): boolean => this.isOwnPath(n, depth + 1);
    switch (node.type) {
      case 'integer':
        return true;
      case 'string':
        return kids(node).every(p => p.type !== 'interpolation' || own(kids(p)[0]));
      case 'concatenated_string':
        return kids(node).every(own);
      case 'binary_operator': {
        const operator = node.childForFieldName('operator')?.text ?? '';
        return /^[/+]$/.test(operator) && own(node.childForFieldName('left')) && own(node.childForFieldName('right'));
      }
      case 'identifier': {
        if (this.isConstant(node)) return true;
        const values = this.valuesOf(node) ?? this.givenByWith(node);
        return !!values && values.every(own);
      }
      case 'subscript': {
        const of = node.childForFieldName('value');
        const key = node.childForFieldName('subscript')?.text;
        // `os.path.splitext(name)[1]` is what follows the last dot of the last part: no slash is in it.
        if (of?.type === 'call' && calleeOf(of)?.text === 'os.path.splitext') return key === '1' || own(argumentsOf(of)[0]);
        if (of?.type === 'call' && calleeOf(of)?.text === 'tempfile.mkstemp') return key === '1' && this.isTemporary(of, depth);
        return /^(?:current_app|app)\.config$/.test(of?.text ?? '');
      }
      case 'attribute': {
        const name = node.childForFieldName('attribute')?.text ?? '';
        if (this.isConstant(node)) return true;
        if (name === 'hex' || name === 'int') return this.isRandom(unwrap(node.childForFieldName('object')));
        if (name === 'parent') return own(node.childForFieldName('object'));
        // `Path(name).suffix`, and the name of a temporary file.
        if (name === 'suffix') return /^(?:pathlib\.)?(?:Pure)?(?:Posix)?Path\(/.test(node.text);
        return name === 'name' && own(node.childForFieldName('object'));
      }
      case 'call':
        return this.isOwnPathCall(node, depth);
      default:
        return false;
    }
  }

  private isOwnPathCall(call: SyntaxNode, depth: number): boolean {
    const callee = calleeOf(call);
    const name = callee?.text ?? '';
    const args = argumentsOf(call);
    const own = (n: SyntaxNode | null | undefined): boolean => this.isOwnPath(n, depth + 1);
    if (/^(?:int|float|len|time\.time|time\.time_ns|os\.getpid|os\.getcwd|tempfile\.gettempdir|(?:pathlib\.)?Path\.(?:cwd|home)|random\.randint|secrets\.token_(?:hex|urlsafe))$/.test(name)) return true;
    if (this.isRandom(call) || this.isTemporary(call, depth)) return true;
    if (/^(?:str|os\.fspath|os\.path\.(?:join|abspath|realpath|normpath|dirname)|(?:pathlib\.)?(?:Pure)?(?:Posix)?Path)$/.test(name)) return args.every(own);
    if (callee?.type !== 'attribute' || !own(callee.childForFieldName('object'))) return false;
    return /^(?:resolve|absolute|as_posix|expanduser)$/.test(nameOf(call)) || (/^(?:joinpath|with_suffix|with_name)$/.test(nameOf(call)) && args.every(own));
  }

  /** `uuid.uuid4()`, `uuid4()` */
  private isRandom(node: SyntaxNode | null): boolean {
    const name = node?.type === 'call' ? calleeOf(node)?.text ?? '' : '';
    return /^uuid\.uuid[14]$/.test(name) || (/^uuid[14]$/.test(name) && this.comesFrom(name, [`uuid.${name}`]));
  }

  /** A temporary file or folder whose place and ending are the program's too: `suffix=` may hold a slash. */
  private isTemporary(call: SyntaxNode, depth: number): boolean {
    const name = calleeOf(call)?.text ?? '';
    const member = /^(?:tempfile\.)?(mkdtemp|mktemp|mkstemp|TemporaryDirectory|NamedTemporaryFile)$/.exec(name)?.[1];
    if (!member || (name === member && !this.comesFrom(member, [`tempfile.${member}`]))) return false;
    return argumentsOf(call).every(a => {
      if (a.type !== 'keyword_argument') return this.isOwnPath(a, depth + 1);
      const key = a.childForFieldName('name')?.text ?? '';
      return !/^(?:suffix|prefix|dir)$/.test(key) || a.childForFieldName('value')?.type === 'none' || this.isOwnPath(a.childForFieldName('value'), depth + 1);
    });
  }

  /** `with tempfile.TemporaryDirectory() as d`, `fd, path = tempfile.mkstemp()`: where a name is bound that way and no other. */
  private givenByWith(id: SyntaxNode): SyntaxNode[] | undefined {
    let scope: SyntaxNode | null = id.parent;
    while (scope && scope.type !== 'function_definition') scope = scope.parent;
    const values: SyntaxNode[] = [];
    for (const other of scope?.descendantsOfType('identifier') ?? []) {
      if (!other || other.text !== id.text) continue;
      const up = other.parent;
      if (up?.type === 'as_pattern_target') {
        const made = up.parent ? kids(up.parent)[0] : undefined;
        if (made?.type !== 'call' || !/(?:TemporaryDirectory|NamedTemporaryFile)$/.test(calleeOf(made)?.text ?? '')) return undefined;
        values.push(made);
      } else if (up?.type === 'pattern_list' && up.parent?.type === 'assignment' && up.parent.childForFieldName('left')?.id === up.id) {
        const made = up.parent.childForFieldName('right');
        if (made?.type !== 'call' || !/mkstemp$/.test(calleeOf(made)?.text ?? '') || kids(up)[1]?.id !== other.id) return undefined;
        values.push(made);
      } else if (up && /^(?:assignment|augmented_assignment|for_statement|for_in_clause)$/.test(up.type) && up.childForFieldName('left')?.id === other.id) return undefined;
      else if (up && /^(?:parameters|default_parameter|typed_parameter|typed_default_parameter|lambda_parameters|tuple_pattern|list_pattern|named_expression|global_statement|nonlocal_statement)$/.test(up.type)) return undefined;
    }
    return values.length > 0 ? values : undefined;
  }

  // --- files, templates, caches ---------------------------------------------

  /** An uploaded file or a buffer in memory: an open file, which names nothing on the disk. */
  private isFileObject(value: SyntaxNode, depth: number): boolean {
    const node = unwrap(value);
    if (!node || depth > 3) return false;
    if (node.type === 'identifier') {
      const values = this.valuesOf(node);
      return !!values && values.every(v => this.isFileObject(v, depth + 1));
    }
    if (node.type === 'attribute' && node.childForFieldName('attribute')?.text === 'file' && this.isUploadFile(node.childForFieldName('object'))) return true;
    if (node.type === 'attribute') return /^(?:stream|file)$/.test(node.childForFieldName('attribute')?.text ?? '') && this.isFileObject(node.childForFieldName('object')!, depth + 1);
    if (node.type === 'subscript') return /^(?:\w+\.)*request\.(?:files|FILES)$|^(?:self\.)?form\.files$/.test(node.childForFieldName('value')?.text ?? '');
    if (node.type !== 'call') return false;
    const callee = calleeOf(node)?.text ?? '';
    return /^(?:\w+\.)*request\.(?:files|FILES)\.get$/.test(callee)
      || (callee === 'BytesIO' && this.comesFrom('BytesIO', ['io.BytesIO'])) || callee === 'io.BytesIO';
  }

  /** The parameter `photo: UploadFile` of FastAPI. */
  private isUploadFile(node: SyntaxNode | null): boolean {
    let scope: SyntaxNode | null = node;
    while (scope && scope.type !== 'function_definition') scope = scope.parent;
    return node?.type === 'identifier' && kids(scope?.childForFieldName('parameters')).some(p => /^typed_(?:default_)?parameter$/.test(p.type)
      && (p.childForFieldName('name') ?? kids(p)[0])?.text === node.text && /\bUploadFile\b/.test(p.childForFieldName('type')?.text ?? ''));
  }

  /** `get_template(name)` of Django, whose engine escapes unless the project turns that off for all templates. */
  private isDjangoTemplate(value: SyntaxNode | null, depth: number): boolean {
    const node = unwrap(value);
    if (!node || depth > 2) return false;
    if (node.type === 'identifier') {
      const values = this.valuesOf(node);
      return !!values && values.every(v => this.isDjangoTemplate(v, depth + 1));
    }
    if (node.type !== 'call') return false;
    const callee = calleeOf(node)?.text ?? '';
    const isLoaded = /^(?:get|select)_template$/.test(callee) ? this.comesFrom(callee, [`django.template.loader.${callee}`])
      : /^loader\.(?:get|select)_template$/.test(callee) && this.comesFrom('loader', ['django.template.loader']);
    return isLoaded && !/\.jinja2?["']/.test(node.text);
  }

  private isDjangoCache(owner: SyntaxNode | null): boolean {
    if (!owner) return false;
    const of = owner.type === 'subscript' ? owner.childForFieldName('value')?.text ?? '' : owner.text;
    const bound = this.lines.map(l => /^\s*from\s+django\.core\.cache\s+import\s+(\S.*)$/.exec(l)?.[1]).filter((l): l is string => !!l).join(',');
    const member = bound.split(/[,()]/).map(p => p.trim().replace(/\s{1,9}/g, ' ').split(' as ')).find(([name, as]) => (as ?? name) === of)?.[0];
    return !!member && /^caches?$/.test(member) && this.comesFrom(of, [`django.core.cache.${member}`]);
  }

  /** `items.aggregate(Max("order"))`: each argument is a function of Django's ORM. */
  private isAggregate(call: SyntaxNode): boolean {
    const args = argumentsOf(call).map(a => (a.type === 'keyword_argument' ? a.childForFieldName('value') : a));
    return args.length > 0 && args.every(a => {
      const name = a?.type === 'call' ? calleeOf(a)?.text ?? '' : '';
      if (/^models\.(?:Max|Min|Sum|Avg|Count|StdDev|Variance)$/.test(name)) return this.comesFrom('models', ['django.db.models']);
      return /^(?:Max|Min|Sum|Avg|Count|StdDev|Variance)$/.test(name) && this.comesFrom(name, [`django.db.models.${name}`]);
    });
  }
}

/** Is every call of `method` on a line one that cannot do what a sink of `type` stands for? */
export function pythonHarmlessCalls(root: SyntaxNode, code: string, rebound: readonly string[] = []): HarmlessCall {
  let calls: HarmlessCalls | undefined;
  return (type, method, line) => (calls ??= new HarmlessCalls(root, code, rebound)).is(type, method, line);
}
