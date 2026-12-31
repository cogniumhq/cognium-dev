/**
 * JS/TS values a handler refuses unless they are on a list or have a fixed
 * form:
 *
 *   if (!files.includes(`${pkg}/${name}`)) return res.status(404).end();
 *   if (!NAME_RE.test(name)) { … throw …; }
 *
 * Below such a check, in the same block, the value is one the program knows.
 * So it is inside a block entered only for fixed values:
 *
 *   if (key === 'from' || key === 'until') { … }
 *
 * Read from the syntax tree, and the other way round from a taint rule: a value
 * counts as known only when every part of it is of a kind listed here.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import { calledName, callArguments, unwrapJs as unwrap, type JsBinding, type JsBindings } from './js-bindings.js';

/** Hold what a client sent, whatever the file calls their owner. */
const REQUEST_NAME_RE = /^(?:req|request|ctx|context|event|params|param|query|body|headers?|cookies?|searchParams|location|process|argv|axios|got)$/i;
const REQUEST_CALL_RE = /param|query|body|header|cookie|request|getStore|prompt|argv|input|formData|readFile|fetch/i;
/** Make other text out of checked text. */
const DECODES_RE = /decode|decrypt|unescape|unzip|inflate|atob|^from|parse/i;
/** Globals that only compute, called or as the owner of a method. */
const PURE_GLOBALS = new Set(['String', 'Number', 'Boolean', 'Object', 'Array', 'Math', 'Date', 'JSON', 'encodeURIComponent', 'encodeURI', 'parseInt']);
const FIXED_GLOBALS = new Set(['__dirname', '__filename', 'undefined', 'NaN', 'Infinity']);
const COLLECTIONS = new Set(['Set', 'Map', 'Array']);
/** Methods that put something into a list, a set, a map or an object. */
const FILLS_RE = /^(?:add|set|push|unshift|splice|fill|append|prepend|insert|assign|merge|register|put|save|store|update|upsert|enqueue|copyWithin|defineProp)/;
/** Calls whose answer is text, in which `includes` looks for a part. */
const TEXT_METHODS = new Set(['join', 'toString', 'stringify', 'readFile', 'readFileSync', 'trim', 'concat', 'toLowerCase', 'toUpperCase', 'replace', 'replaceAll', 'slice', 'substring', 'resolve', 'normalize', 'basename', 'dirname', 'relative', 'get', 'find', 'at', 'pop', 'shift']);
/** Methods whose answer is a number, a yes or no, or text; they hand out nothing that can be filled. */
const TELLS = new Set(['has', 'includes', 'indexOf', 'lastIndexOf', 'join', 'keys', 'toString', 'delete', 'clear', 'startsWith', 'endsWith', 'test']);
/** Methods that answer with an entry, or with the list itself. */
const HANDS_OUT = new Set(['get', 'at', 'find', 'pop', 'shift', 'sort', 'reverse']);
/** Methods that hand every entry on. */
const HANDS_ALL_OUT = new Set(['values', 'entries', 'forEach', 'map', 'filter', 'some', 'every', 'reduce', 'findIndex', 'slice', 'concat', 'flat', 'flatMap']);
/** Methods that leave text without a `.` in it as plain as it was; `replace` can put a `.` in. */
const CUTS = new Set(['slice', 'substring', 'substr', 'at', 'charAt']);
const SAME_TEXT = new Set(['toString', 'toLowerCase', 'toUpperCase', 'trim']);
/** Programs that read or write what they are given and run none of it. */
const PLAIN_PROGRAMS = new Set([
  'ls', 'cat', 'head', 'tail', 'stat', 'file', 'du', 'df', 'wc', 'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'touch', 'echo', 'printf', 'grep',
  'ping', 'dig', 'host', 'nslookup', 'whois', 'convert', 'identify', 'ffmpeg', 'ffprobe', 'pdftotext', 'zip', 'unzip', 'gzip', 'gunzip',
]);
/** Shells: `-c` runs the next word as a script, and a first plain word is a script file to run. */
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'csh', 'tcsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);
/** Programs that run the program named after their own options. */
const WRAPPERS = new Set(['env', 'sudo', 'doas', 'nohup', 'nice', 'ionice', 'timeout', 'time', 'xargs', 'exec', 'command', 'stdbuf', 'setsid', 'chroot', 'npx', 'bunx', 'parallel', 'eval', 'source', '.']);
/** Stands for a held value in the text of a command (`programTakesHeld`). */
const HELD = '\u0000';
const LEAVES = new Set(['return_statement', 'throw_statement', 'continue_statement', 'break_statement']);
const BLOCKS = new Set(['program', 'statement_block', 'switch_case', 'switch_default']);

/**
 * A regular expression whose whole match is made of letters, digits, `_`, `-`,
 * `.` and `:`: no path separator, no space, no shell character.
 */
export function matchesPlainWordsOnly(literal: string): boolean {
  const m = /^\/\^(.*)\$\/([a-z]*)$/.exec(literal.trim());
  if (!m || /[mv]/.test(m[2])) return false;
  const p = m[1];
  let i = 0;
  const sequence = (inGroup: boolean): boolean => {
    while (i < p.length) {
      if (p[i] === ')') return inGroup;
      if (p[i] === '|') { if (!inGroup) return false; i++; continue; }
      if (p[i] === '(') {
        i += p.startsWith('(?:', i) ? 3 : 1;
        if (p[i] === '?' || !sequence(true) || p[i] !== ')') return false;
        i++;
      } else {
        const one = /^(?:[\w:-]|\\[wd.-]|\[(?:a-z|a-f|A-Z|A-F|0-9|\\[wd.-](?!-[^\]])|[\w.:](?!-[^\]])|-(?=\])|(?<=\[)-)+\])/.exec(p.slice(i));
        if (!one) return false;
        i += one[0].length;
      }
      i += /^(?:[*+?]|\{\d+(?:,\d*)?\})?\??/.exec(p.slice(i))![0].length;
    }
    return !inGroup;
  };
  // `..` alone is the folder above.
  return sequence(false) && !new RegExp(`^${p}$`, m[2].replace(/[gy]/g, '')).test('..');
}

/**
 * What a name was checked by. A `list` written out in the file fixes the value.
 * One the program `found` (the files of a folder, another module's store) holds
 * names somebody else may have chosen: a path stays inside, a page does not. A
 * `pattern` fixes the letters only, and a `dotted` one lets `.` through too.
 */
type Check = 'list' | 'found' | 'pattern' | 'dotted';
const STRENGTH: Record<Check, number> = { list: 3, found: 2, pattern: 1, dotted: 0 };
type Checked = Map<JsBinding, Check>;
const NONE: Checked = new Map();

/** What a declared name holds, for `useIsHarmless`. */
interface Content {
  /** Made in this file, or handed to it by a call: it can be filled under another name too. */
  made: boolean;
  /** The answer of a call. */
  answer: boolean;
  /** Its entries are texts or numbers, which cannot be filled. */
  flat: boolean;
  init: SyntaxNode | null;
}

const propertyOf = (member: SyntaxNode | null): string => (member?.type === 'member_expression' ? member.childForFieldName('property')?.text ?? '' : '');

class CheckedValues {
  /** Did the arguments last read rest on another module, which may hold what somebody stored? */
  private imports = false;
  private readonly kept = new Map<JsBinding, boolean>();
  /** Names a pattern that lets a leading `-` through checked somewhere: they can be an option. */
  private readonly dashed = new Set<JsBinding>();

  constructor(private readonly names: JsBindings) {}

  /** Is every argument of the call built from checked values and from what the program sets itself? */
  accepts(row: number, column: number | undefined, method: string, sinkType: string): boolean {
    const found = this.names.callsOnRow(row).filter((c) => (column === undefined || c.startPosition.column === column) && calledName(c) === method);
    if (found.length !== 1) return false;
    const args = callArguments(found[0]).filter((a) => !/^(?:arrow_function|function_expression|function)$/.test(a.type));
    const checked = this.checkedAt(found[0]);
    const used = new Set<JsBinding>();
    this.imports = false;
    return checked.size > 0 && args.length > 0 && args.every((a) => this.known(a, checked, used)) && used.size > 0
      && !(sinkType === 'xss' && (this.imports || [...used].some((name) => checked.get(name) === 'found')))
      && !(sinkType === 'command_injection' && this.onlyByPattern(used, checked) && this.patternValueMayRun(args, method, used, checked));
  }

  /**
   * The named form (`const re = …; if (!re.test(n))`, #1894 review): a value
   * only a pattern checked is cleared, as on main, when one of the plain
   * programs runs as a single command (`runsPlainProgram`). Beyond that it is
   * cleared only as an argument of one simple command whose program is known
   * not to run its arguments (`runsListedProgram`), and only by a pattern that
   * keeps a leading `-` out. Anything else keeps the sink, as on main.
   */
  private patternValueMayRun(args: SyntaxNode[], method: string, used: ReadonlySet<JsBinding>, checked: Checked): boolean {
    if (this.runsPlainProgram(args, method)) return false;
    const byPattern = [...used].filter((name) => /^(?:pattern|dotted)$/.test(checked.get(name) ?? ''));
    if (byPattern.some((name) => this.dashed.has(name))) return true;
    const held = new Set(byPattern);
    return !this.runsListedProgram(args, method, (node) => {
      const binding = node.type === 'identifier' ? this.names.of(node) : undefined;
      return !!binding && held.has(binding);
    });
  }

  /**
   * Is the command one simple command (`simpleListedCommand`) whose program is
   * on the list, with every held value (`isHeld`) an argument of it? The
   * words of a `spawn` / `execFile` list are read as one text with it, and a
   * held value as the shell keeps the sink.
   */
  private runsListedProgram([command, ...rest]: SyntaxNode[], method: string, isHeld: (node: SyntaxNode) => boolean): boolean {
    if (!command) return false;
    const words = [this.heldText(command, isHeld)];
    let options: SyntaxNode | undefined;
    if (/^exec(?:Sync)?$/.test(method)) {
      if (rest.length > 1 || rest.some((a) => this.constantValue(a)?.type === 'array')) return false;
      options = rest[0];
    } else {
      let list: SyntaxNode | undefined;
      for (const argument of rest) {
        const value = this.constantValue(argument);
        if (value?.type === 'array' && !list && !options) list = value;
        else if (!options) options = argument;
        else return false;
      }
      for (const item of list?.namedChildren ?? []) {
        if (!item || item.type === 'comment') continue;
        if (item.type === 'spread_element') return false;
        words.push(this.heldText(item, isHeld));
      }
    }
    if (options && this.shellOption(options, isHeld) === 'held') return false;
    return simpleListedCommand(words.join(' '));
  }

  /**
   * Can the one call of `method` at this row and column run one of the `held`
   * names, or a member of one, as a program (`programTakesHeld`)? True when
   * the call is not found, so the caller keeps the sink.
   */
  takesAsProgram(row: number, column: number | undefined, method: string, held: ReadonlySet<string>): boolean {
    const found = this.names.callsOnRow(row).filter((c) => (column === undefined || c.startPosition.column === column) && calledName(c) === method);
    if (found.length !== 1) return true;
    const args = callArguments(found[0]).filter((a) => !/^(?:arrow_function|function_expression|function)$/.test(a.type));
    return this.programTakesHeld(args, method, (node) => {
      let root: SyntaxNode | null = node;
      while (root?.type === 'member_expression') root = unwrap(root.childForFieldName('object'));
      // A local the guard rules count as clean because it holds a literal (`const SH = false`) is no held value.
      return root?.type === 'identifier' && held.has(root.text)
        && !/^(?:string|number|true|false|null|undefined)$/.test(this.constantValue(root)?.type ?? '');
    });
  }

  /**
   * cognium-dev#1848: can the command call run a held value (`isHeld`) as a
   * program? A held value is a word of safe characters; it is the program when
   * it is the whole first word (`wordsTakeHeld`), the program after `env`,
   * `sudo` and the like, the script of `sh -c`, or the first word after `;`,
   * `|`, `&`, `$(` or a backtick where a shell reads the command. `exec` always uses a
   * shell; `spawn` and `execFile` use one when `shell` is set, and when the
   * options cannot be read both readings are tried.
   */
  private programTakesHeld([command, ...rest]: SyntaxNode[], method: string, isHeld: (node: SyntaxNode) => boolean): boolean {
    if (!command) return true;
    const program = this.heldText(command, isHeld);
    if (/^exec(?:Sync)?$/.test(method)) {
      const options = rest.find((a) => a.type !== 'array');
      return shellTakesHeld(program) || (!!options && this.shellOption(options, isHeld) === 'held');
    }
    let list: SyntaxNode | undefined;
    let options: SyntaxNode | undefined;
    for (const argument of rest) {
      const value = this.constantValue(argument);
      if (value?.type === 'array' && !list && !options) list = value;
      else if (!options) options = argument;
    }
    if (rest.length > 0 && !list && !options) return true;
    const words = list ? list.namedChildren.filter((c) => !!c && c.type !== 'comment').map((c) => c!.type === 'spread_element' ? '?' : this.heldText(c, isHeld)) : [];
    if (list?.namedChildren.some((c) => c?.type === 'spread_element' && this.heldText(c.namedChild(0), isHeld).includes(HELD))) return true;
    const shell = options ? this.shellOption(options, isHeld) : 'no';
    if (shell === 'held') return true;
    const plain = wordsTakeHeld([program, ...words], false);
    if (shell === 'no') return plain;
    const viaShell = shellTakesHeld([program, ...words].join(' '));
    return shell === 'yes' ? viaShell : plain || viaShell;
  }

  /** Does `{ shell: … }` start a shell: no, yes, unknown, or with a held value as the shell? */
  private shellOption(options: SyntaxNode, isHeld: (node: SyntaxNode) => boolean): 'no' | 'yes' | 'unknown' | 'held' {
    const object = this.constantValue(options);
    if (object?.type !== 'object') return 'unknown';
    let found: 'no' | 'yes' | 'unknown' | 'held' = 'no';
    for (const part of object.namedChildren) {
      if (!part || part.type === 'comment') continue;
      if (part.type === 'spread_element') { if (found === 'no') found = 'unknown'; continue; }
      if (part.type !== 'pair') continue;
      const key = part.childForFieldName('key');
      if (key?.type === 'computed_property_name') { if (found === 'no') found = 'unknown'; continue; }
      if (key?.text.replace(/["']/g, '') !== 'shell') continue;
      const value = part.childForFieldName('value');
      const text = value ? this.heldText(value, isHeld) : '?';
      if (text.includes(HELD)) return 'held';
      const fixed = this.constantValue(value);
      if (fixed?.type === 'false' || (fixed?.type === 'string' && fixed.text.length === 2) || fixed?.type === 'undefined') found = 'no';
      else if (fixed?.type === 'true' || fixed?.type === 'string' || fixed?.type === 'template_string') found = 'yes';
      else found = 'unknown';
    }
    return found;
  }

  /** The expression, or what a name declared once from it holds. */
  private constantValue(expression: SyntaxNode | null | undefined, depth = 0): SyntaxNode | null {
    const node = unwrap(expression ?? null);
    if (!node || depth > 8 || node.type !== 'identifier') return node;
    const binding = this.names.of(node);
    return binding?.kind === 'value' && !binding.part && !binding.changes && binding.init ? this.constantValue(binding.init, depth + 1) : node;
  }

  /** The literal text of an expression, with `HELD` for a held value and `?` for anything else that is not literal. */
  private heldText(expression: SyntaxNode | null, isHeld: (node: SyntaxNode) => boolean, depth = 0): string {
    const node = unwrap(expression);
    if (!node || depth > 12) return '?';
    if ((node.type === 'identifier' || node.type === 'member_expression') && isHeld(node)) return HELD;
    if (node.type === 'string') return unescapeJs(node.text.slice(1, -1));
    if (node.type === 'template_string') {
      let text = '';
      let from = node.startIndex + 1;
      for (const part of node.namedChildren) {
        if (part?.type !== 'template_substitution') continue;
        text += unescapeJs(node.text.slice(from - node.startIndex, part.startIndex - node.startIndex)) + this.heldText(part.namedChild(0), isHeld, depth + 1);
        from = part.endIndex;
      }
      return text + unescapeJs(node.text.slice(from - node.startIndex, -1));
    }
    if (node.type === 'binary_expression' && node.childForFieldName('operator')?.text === '+') {
      return this.heldText(node.childForFieldName('left'), isHeld, depth + 1) + this.heldText(node.childForFieldName('right'), isHeld, depth + 1);
    }
    if (node.type === 'call_expression') {
      // `String(n)`, `n.trim()`, `n.toLowerCase()`: still the held value.
      const callee = unwrap(node.childForFieldName('function'));
      const inner = callee?.text === 'String' ? callArguments(node)[0]
        : /^(?:trim|toLowerCase|toUpperCase|toString)$/.test(propertyOf(callee)) ? callee?.childForFieldName('object') ?? null : null;
      return inner ? this.heldText(inner, isHeld, depth + 1) : '?';
    }
    const binding = node.type === 'identifier' ? this.names.of(node) : undefined;
    return binding?.kind === 'value' && !binding.part && !binding.changes && binding.init ? this.heldText(binding.init, isHeld, depth + 1) : '?';
  }

  /**
   * A pattern lets the name of any program through, so `exec(name)`,
   * `exec("env " + name)` and `spawn("sh", ["-c", name])` leave the sender the
   * choice. Only one of the programs listed, started as a single command, does
   * not run what it is given; with `{ shell: true }` the list can hold a
   * second command, so options have to be written out. `exec` always uses a
   * shell, so there naming one (`{ shell: "/bin/bash" }`) changes nothing.
   */
  private runsPlainProgram([command, ...rest]: SyntaxNode[], method: string): boolean {
    const text = this.fixedText(command);
    const option = (p: SyntaxNode | null): boolean => p?.type === 'pair' && (!/shell|\[/.test(p.childForFieldName('key')?.text ?? '')
      || (/^exec(?:Sync)?$/.test(method) && /^["'](?:\/usr)?\/bin\/(?:ba|da|z)?sh["']$/.test(p.childForFieldName('value')?.text ?? '')));
    if (!rest.every((a) => a.type === 'array' || (a.type === 'object' && a.namedChildren.every(option)))) return false;
    const program = /^\s*(?:\/(?:usr\/)?(?:local\/)?bin\/)?([\w-]+)(?=\s|$)/.exec(text)?.[1] ?? '';
    return PLAIN_PROGRAMS.has(program) && !/[;&|`$()<>\n\r\\]/.test(text);
  }

  /** The literal text of an expression, with `?` for whatever is not literal. */
  private fixedText(expression: SyntaxNode | null, depth = 0): string {
    const node = unwrap(expression);
    if (!node || depth > 12) return '?';
    if (node.type === 'string') return node.text.slice(1, -1);
    if (node.type === 'template_string') {
      let text = '';
      let from = node.startIndex + 1;
      for (const part of node.namedChildren) {
        if (part?.type !== 'template_substitution') continue;
        text += node.text.slice(from - node.startIndex, part.startIndex - node.startIndex) + this.fixedText(part.namedChild(0), depth + 1);
        from = part.endIndex;
      }
      return text + node.text.slice(from - node.startIndex, -1);
    }
    if (node.type === 'binary_expression' && node.childForFieldName('operator')?.text === '+') {
      return this.fixedText(node.childForFieldName('left'), depth + 1) + this.fixedText(node.childForFieldName('right'), depth + 1);
    }
    const binding = node.type === 'identifier' ? this.names.of(node) : undefined;
    return binding?.kind === 'value' && !binding.part && !binding.changes && binding.init ? this.fixedText(binding.init, depth + 1) : '?';
  }

  private onlyByPattern(used: ReadonlySet<JsBinding>, checked: Checked): boolean {
    return [...used].some((name) => /^(?:pattern|dotted)$/.test(checked.get(name) ?? ''));
  }

  /** The names that have passed a check wherever control reaches `node`. */
  private checkedAt(node: SyntaxNode): Checked {
    const checked: Checked = new Map();
    for (let at = node, up = this.names.parent(at); up; at = up, up = this.names.parent(at)) {
      // A declared function can be called from above the check.
      if (/^(?:generator_)?function_declaration$/.test(at.type)) break;
      if (up.type === 'if_statement' && up.childForFieldName('consequence')?.id === at.id) this.equals(up, checked);
      if (!BLOCKS.has(up.type)) continue;
      for (const row of up.namedChildren) {
        if (!row || row.startIndex >= at.startIndex) break;
        if (row.type === 'if_statement') this.refusals(row, checked);
      }
    }
    return checked;
  }

  /** `if (!list.includes(name) || …) return …;`: adds what the rows below it can rely on. */
  private refusals(branch: SyntaxNode, checked: Checked): void {
    const body = branch.childForFieldName('consequence');
    if (!body || !(LEAVES.has(body.type) || (body.type === 'statement_block' && body.namedChildren.some((r) => !!r && LEAVES.has(r.type))))) return;
    const parts = [unwrap(branch.childForFieldName('condition'))];
    while (parts.length > 0) {
      const part = parts.pop();
      if (part?.type === 'binary_expression' && part.childForFieldName('operator')?.text === '||') {
        parts.push(unwrap(part.childForFieldName('left')), unwrap(part.childForFieldName('right')));
      } else if (part?.type === 'unary_expression' && part.childForFieldName('operator')?.text === '!') {
        const call = part.childForFieldName('argument');
        const inner = call?.type === 'parenthesized_expression' ? call.namedChild(0) : call;
        if (inner?.type === 'call_expression') this.passes(inner, checked);
      }
    }
  }

  /** `if (key === 'a' || key === 'b')`: adds the name compared with fixed text and nothing else. */
  private equals(branch: SyntaxNode, checked: Checked): void {
    const parts = [unwrap(branch.childForFieldName('condition'))];
    const names = new Set<JsBinding | undefined>();
    while (parts.length > 0) {
      const part = parts.pop();
      const operator = part?.type === 'binary_expression' ? part.childForFieldName('operator')?.text : '';
      const left = part?.childForFieldName('left') ?? null;
      const right = part?.childForFieldName('right') ?? null;
      if (operator === '||') parts.push(unwrap(left), unwrap(right));
      else names.add((operator === '===' || operator === '==') && left?.type === 'identifier' && right?.type === 'string' ? this.names.of(left) : undefined);
    }
    const [name] = names;
    if (names.size === 1 && name && !name.changes && (name.kind === 'value' || name.kind === 'param')) checked.set(name, 'list');
  }

  private passes(call: SyntaxNode, checked: Checked): void {
    const callee = call.childForFieldName('function');
    const owner = unwrap(callee?.type === 'member_expression' ? callee.childForFieldName('object') : null);
    const method = propertyOf(callee);
    const [argument, second] = callArguments(call);
    if (!owner || !argument || second) return; // `_.includes(name, ".pdf")` looks into the name
    let by: Check = 'list';
    let dashed = false;
    let names: SyntaxNode[] = [];
    if (argument.type === 'identifier') names = [argument];
    else if (method !== 'test' && argument.type === 'template_string') {
      const parts = argument.namedChildren.filter((p) => p?.type === 'template_substitution').map((p) => p!.namedChild(0));
      const text = argument.text.replace(/\$\{\s*[\w$]+\s*\}/g, '').slice(1, -1);
      if (parts.every((p) => p?.type === 'identifier') && /^[\w./:-]*$/.test(text)) names = parts as SyntaxNode[];
    }
    if (method === 'test') {
      const binding = owner.type === 'identifier' ? this.names.of(owner) : undefined;
      const pattern = binding ? (binding.kind === 'value' && !binding.part && !binding.changes ? unwrap(binding.init) : null) : owner;
      if (pattern?.type !== 'regex' || !matchesPlainWordsOnly(pattern.text) || (binding && !this.keepsItsContent(binding))) return;
      by = pattern.text.includes('.') ? 'dotted' : 'pattern';
      if (admitsLeadingDash(pattern.text)) dashed = true;
    } else if (method === 'includes' ? this.isText(owner) || !this.known(owner, NONE, new Set()) : method !== 'has' || !this.known(owner, NONE, new Set())) return;
    else if (!this.isWrittenOut(owner)) by = 'found';
    for (const name of names) {
      const binding = this.names.of(name);
      if (!binding || binding.changes || (binding.kind !== 'value' && binding.kind !== 'param')) continue;
      const before = checked.get(binding);
      if (!before || STRENGTH[by] > STRENGTH[before]) checked.set(binding, by);
      if (dashed) this.dashed.add(binding);
    }
  }

  /** Is every entry of this list, set or object a text or a number in the file, and is none added later? */
  private isWrittenOut(expression: SyntaxNode | null, depth = 0): boolean {
    const node = unwrap(expression);
    if (!node || depth > 8) return false;
    const all = (nodes: readonly (SyntaxNode | null)[]): boolean => nodes.every((n) => n?.type === 'comment' || this.isWrittenOut(n, depth + 1));
    switch (node.type) {
      case 'string': case 'number':
        return true;
      case 'template_string':
        return node.namedChildren.every((c) => c?.type !== 'template_substitution');
      case 'array': case 'object': case 'spread_element':
        return all(node.namedChildren);
      case 'pair':
        return this.isWrittenOut(node.childForFieldName('value'), depth + 1);
      case 'member_expression':
        return this.isWrittenOut(node.childForFieldName('object'), depth + 1);
      case 'new_expression':
        return COLLECTIONS.has(calledName(node)) && all(callArguments(node));
      case 'call_expression':
        return /^Object\.(?:keys|values|freeze)$/.test(node.childForFieldName('function')?.text ?? '') && all(callArguments(node));
      case 'identifier': {
        const binding = this.names.of(node);
        return binding?.kind === 'value' && !binding.part && !binding.changes && !!binding.init
          && binding.uses.every((use) => !this.fills(use)) && this.isWrittenOut(binding.init, depth + 1);
      }
      default:
        return false;
    }
  }

  /** `names.push(…)`, `names[0] = …`, `store.names.add(…)`, `Object.assign(names, …)` */
  private fills(use: SyntaxNode): boolean {
    let at = use;
    let up = this.names.parent(at);
    while (up && /^(?:member|subscript)_expression$/.test(up.type) && up.childForFieldName('object')?.id === at.id) {
      at = up;
      up = this.names.parent(at);
    }
    if (up?.type === 'call_expression') return FILLS_RE.test(propertyOf(at));
    if (up?.type === 'arguments') {
      const call = this.names.parent(up);
      return !!call && FILLS_RE.test(calledName(call));
    }
    return /assignment_expression$/.test(up?.type ?? '') && up?.childForFieldName('left')?.id === at.id;
  }

  /** Is it certain, or likely, that the expression is a text and no list? */
  private isText(node: SyntaxNode | null, depth = 0): boolean {
    if (!node || depth > 8) return true;
    if (/^(?:string|template_string|binary_expression|ternary_expression)$/.test(node.type)) return true;
    if (node.type === 'call_expression') {
      const callee = unwrap(node.childForFieldName('function'));
      return callee?.text === 'String' || TEXT_METHODS.has(propertyOf(callee));
    }
    if (node.type === 'member_expression') {
      const owner = unwrap(node.childForFieldName('object'));
      const object = owner?.type === 'identifier' ? this.names.of(owner) : undefined;
      if (object?.kind === 'import' || owner?.type === 'member_expression') return this.isText(owner, depth + 1);
      const init = object && !object.part ? unwrap(object.init) : null;
      if (init?.type === 'call_expression') return false;
      const pair = init?.type === 'object' ? init.namedChildren.find((c) => c?.type === 'pair' && c.childForFieldName('key')?.text === propertyOf(node)) : null;
      return this.isText(unwrap(pair?.childForFieldName('value')), depth + 1);
    }
    if (node.type !== 'identifier') return node.type === 'subscript_expression';
    const binding = this.names.of(node);
    if (binding?.kind !== 'value') return false;
    const init = unwrap(binding.init);
    return binding.part ? init?.type !== 'call_expression' && init?.type !== 'identifier' : this.isText(init, depth + 1);
  }

  /** `used` collects the checked names an accepted expression rests on. */
  private known(expression: SyntaxNode | null, checked: Checked, used: Set<JsBinding>, depth = 0): boolean {
    const node = unwrap(expression);
    if (!node || depth > 12) return false;
    const inside = (n: SyntaxNode | null): boolean => this.known(n, checked, used, depth + 1);
    const all = (nodes: readonly (SyntaxNode | null)[]): boolean => nodes.every((n) => n?.type === 'comment' || inside(n));
    switch (node.type) {
      case 'string': case 'number': case 'true': case 'false': case 'null': case 'undefined': case 'meta_property':
        return true;
      case 'template_string':
        return node.namedChildren.every((c) => c?.type !== 'template_substitution' || inside(c.namedChild(0)));
      case 'identifier': case 'shorthand_property_identifier':
        return this.nameIsKnown(node, checked, used, depth);
      case 'member_expression':
        return !REQUEST_NAME_RE.test(propertyOf(node)) && inside(node.childForFieldName('object'));
      case 'subscript_expression':
        return this.staysPlain(node.childForFieldName('object'), 'at', checked, depth)
          && inside(node.childForFieldName('object')) && inside(node.childForFieldName('index'));
      case 'binary_expression':
        return inside(node.childForFieldName('left')) && inside(node.childForFieldName('right'));
      case 'unary_expression':
        return node.childForFieldName('operator')?.text === 'typeof';
      case 'ternary_expression':
        return inside(node.childForFieldName('consequence')) && inside(node.childForFieldName('alternative'));
      case 'spread_element': case 'array': case 'object':
        return all(node.namedChildren);
      case 'pair': {
        const key = node.childForFieldName('key');
        return (key?.type !== 'computed_property_name' || inside(key.namedChild(0))) && inside(node.childForFieldName('value'));
      }
      case 'new_expression': {
        const made = node.childForFieldName('constructor');
        return !!made && COLLECTIONS.has(made.text) && !this.names.of(made) && all(callArguments(node));
      }
      case 'call_expression':
        return this.answerIsKnown(node, inside) && all(callArguments(node)) && this.keepsPlain(node, checked, depth);
      default:
        return false;
    }
  }

  /** `path.join(…)`, `String(…)`, an imported function: the answer depends on nothing but what is handed over. */
  private answerIsKnown(call: SyntaxNode, inside: (n: SyntaxNode | null) => boolean): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    if (callee?.text === 'require') this.imports = true;
    if (callee?.type === 'identifier') {
      const binding = this.names.of(callee);
      if (REQUEST_CALL_RE.test(callee.text) || (DECODES_RE.test(callee.text) && callee.text !== 'parseInt')) return false;
      return binding ? binding.kind === 'import' : PURE_GLOBALS.has(callee.text) || callee.text === 'require';
    }
    if (callee?.type !== 'member_expression') return false;
    const owner = unwrap(callee.childForFieldName('object'));
    if (callee.text === 'process.cwd') return true;
    if (DECODES_RE.test(propertyOf(callee)) || REQUEST_CALL_RE.test(propertyOf(callee))) return false;
    return owner?.type === 'identifier' && !this.names.of(owner) && PURE_GLOBALS.has(owner.text) ? true : inside(owner);
  }

  /**
   * Text checked by a pattern only is plain as long as it stays as it is:
   * `name.split("-").join("/")` and `LZ.decompress(name)` can give any path.
   */
  private keepsPlain(call: SyntaxNode, checked: Checked, depth: number): boolean {
    const callee = unwrap(call.childForFieldName('function'));
    const method = propertyOf(callee);
    if (callee?.type === 'member_expression' && !this.staysPlain(callee.childForFieldName('object'), method, checked, depth)) return false;
    if (/^(?:String|(?:path\.)?(?:join|resolve|basename|normalize))$/.test(callee?.text ?? '')) return true;
    return callArguments(call).every((a) => this.staysPlain(a, '', checked, depth));
  }

  /** Is the text still plain after `method`, or not of a pattern-checked name at all? */
  private staysPlain(text: SyntaxNode | null, method: string, checked: Checked, depth: number): boolean {
    const used = new Set<JsBinding>();
    this.known(text, checked, used, depth + 1);
    if (SAME_TEXT.has(method) || !this.onlyByPattern(used, checked)) return true;
    return CUTS.has(method) && ![...used].some((name) => checked.get(name) === 'dotted');
  }

  private nameIsKnown(name: SyntaxNode, checked: Checked, used: Set<JsBinding>, depth: number): boolean {
    const binding = this.names.of(name);
    if (!binding) return FIXED_GLOBALS.has(name.text);
    if (checked.has(binding)) { used.add(binding); return true; }
    if (binding.changes || REQUEST_NAME_RE.test(name.text)) return false;
    if (binding.kind === 'import') { this.imports = true; return this.keepsItsContent(binding); }
    return binding.kind === 'value' && !!binding.init && this.known(binding.init, checked, used, depth + 1) && this.keepsItsContent(binding);
  }

  /**
   * Does the file put nothing unknown into what the name holds:
   * `uploads.add(req.body.id)`, `store[k] = v`? What the file made itself must
   * not be reachable under another name either.
   */
  private keepsItsContent(binding: JsBinding): boolean {
    let keeps = this.kept.get(binding);
    if (keeps === undefined) {
      this.kept.set(binding, true); // `names.push(...names)`
      const init = binding.kind === 'value' ? unwrap(binding.init) : null;
      const answer = init?.type === 'call_expression';
      const content = { init, answer, made: !!init && this.canBeFilled(init), flat: answer || this.isFlat(init) };
      keeps = !(init && this.filledElsewhere(init)) && binding.uses.every((use) => this.useIsHarmless(use, content));
      this.kept.set(binding, keeps);
    }
    return keeps;
  }

  /** `export const seen = new Set()`: nothing is in it until another file puts it there. */
  private filledElsewhere(init: SyntaxNode): boolean {
    const empty = init.type === 'new_expression' ? callArguments(init).length === 0 : /^(?:array|object)$/.test(init.type) && init.namedChildCount === 0;
    if (!empty) return false;
    const row = this.names.parent(init);
    return this.names.parent((row && this.names.parent(row)) ?? init)?.type === 'export_statement';
  }

  /** A list, a set, an object made in this file; not a text, a number or a module. */
  private canBeFilled(init: SyntaxNode): boolean {
    if (/^(?:string|template_string|number|binary_expression|true|false|regex)$/.test(init.type)) return false;
    if (init.type !== 'call_expression') return true;
    const callee = unwrap(init.childForFieldName('function'));
    return callee?.text !== 'require' && callee?.text !== 'String' && !TEXT_METHODS.has(propertyOf(callee));
  }

  /** `["a", "b"]`, `{ a: "x", b: "y" }`, `new Set(["a"])`, `new Set()`: no lists or objects in it. */
  private isFlat(init: SyntaxNode | null): boolean {
    if (init?.type === 'new_expression') return init.childForFieldName('constructor')?.text === 'Set' && callArguments(init).every((a) => this.isFlat(a));
    const plain = (e: SyntaxNode | null | undefined): boolean => /^(?:string|number|template_string|comment)$/.test(e?.type ?? '');
    if (init?.type === 'object') return init.namedChildCount > 0 && init.namedChildren.every((e) => plain(e) || (e?.type === 'pair' && plain(e.childForFieldName('value'))));
    return init?.type === 'array' && init.namedChildren.every(plain);
  }

  /**
   * Can nothing unknown get into the content through this use of its name?
   * For what the file made itself only the uses listed here count as harmless.
   */
  private useIsHarmless(use: SyntaxNode, content: Content): boolean {
    const fixed = (n: SyntaxNode | null): boolean => this.known(n, NONE, new Set());
    const { made } = content;
    let at = use;
    let up = this.names.parent(at);
    let indexFixed = true;
    // `store.names[k]`: up to the whole of it.
    for (;; at = up, up = this.names.parent(at)) {
      if (!up) return true;
      if (/^(?:parenthesized|non_null|as|satisfies|await)_expression$/.test(up.type)) continue;
      if (up.type !== 'member_expression' && up.type !== 'subscript_expression') break;
      if (up.childForFieldName('object')?.id !== at.id) return true; // `other[name]`
      if (up.type === 'subscript_expression') indexFixed &&= fixed(up.childForFieldName('index'));
    }
    if (up.type === 'call_expression' && up.childForFieldName('function')?.id === at.id) return at.id === use.id || this.callIsHarmless(up, at, content);
    if (/assignment_expression$/.test(up.type) && up.childForFieldName('left')?.id === at.id) {
      if (at.id === use.id) return true;
      if (!indexFixed || !fixed(up.childForFieldName('right'))) return false;
      return !made || this.names.parent(up)?.type === 'expression_statement' || this.useIsHarmless(up, content); // `(store.names ||= []).push(…)`
    }
    if (/_pattern$|^update_expression$/.test(up.type)) return false;
    if (up.type === 'for_in_statement') return up.childForFieldName('left')?.id !== at.id && (!made || content.flat);
    if (up.type === 'arguments') {
      const call = this.names.parent(up);
      const callee = call && unwrap(call.childForFieldName(call.type === 'new_expression' ? 'constructor' : 'function'));
      // `Object.assign(names, …)`, `push.apply(names, …)`, `forEach(seen.add, seen)`
      if (/^(?:assign|definePropert(?:y|ies)|setPrototypeOf|apply|call|set)$/.test(propertyOf(callee ?? null))) return false;
      if (FILLS_RE.test(propertyOf(at))) return false;
      if (!made || this.isPlainPart(at, use, content)) return true;
      if (callee?.text === 'Object.freeze') return this.useIsHarmless(call!, content);
      return !!callee && this.onlyReads(callee, content.flat && at.id === use.id);
    }
    if (!made || this.isPlainPart(at, use, content)) return true;
    // `Config.values.color = theme.color`: one part of a call's answer, copied into something else.
    if (content.answer && at.id !== use.id && up.type === 'assignment_expression' && up.childForFieldName('left')?.type === 'member_expression') return true;
    if (up.type === 'binary_expression') return !/^(?:\|\||&&|\?\?)$/.test(up.childForFieldName('operator')?.text ?? '') || this.useIsHarmless(up, content);
    if (up.type === 'ternary_expression') return up.childForFieldName('condition')?.id === at.id || this.useIsHarmless(up, content);
    if (up.type === 'spread_element') return content.flat && at.id === use.id;
    return /^(?:expression_statement|template_substitution|if_statement|while_statement|unary_expression|type_query)$/.test(up.type);
  }

  /** `names.push("a")`, `names.join()`: a call of a method of the content, or of a part of it. */
  private callIsHarmless(call: SyntaxNode, callee: SyntaxNode, content: Content): boolean {
    const method = propertyOf(callee);
    if (/^(?:call|apply|bind)$/.test(method)) return false;
    const chained = this.names.parent(call)?.type !== 'expression_statement';
    if (!method || FILLS_RE.test(method)) { // `names["push"](x)`
      return callArguments(call).every((a) => this.known(a, NONE, new Set())) && (!chained || this.useIsHarmless(call, content)); // `seen.add("a").add(x)`
    }
    if (!content.made || TELLS.has(method)) return true;
    if (method === 'sort' || method === 'reverse') return this.useIsHarmless(call, content);
    if (HANDS_OUT.has(method)) return content.flat || this.useIsHarmless(call, content);
    // A method of a call's answer computes, as that of an imported module does.
    return HANDS_ALL_OUT.has(method) ? content.flat : content.answer;
  }

  /** `names.length`, `cfg.dir` of `{ dir: "a" }`: a text or a number, which cannot be filled. */
  private isPlainPart(at: SyntaxNode, use: SyntaxNode, content: Content): boolean {
    if (/^(?:length|size)$/.test(propertyOf(at))) return true;
    if (at.id === use.id || content.answer) return false;
    if (content.flat) return true;
    const pair = content.init?.type === 'object' && this.names.parent(use)?.id === at.id
      ? content.init.namedChildren.find((c) => c?.type === 'pair' && c.childForFieldName('key')?.text === propertyOf(at)) : null;
    return /^(?:string|number|template_string|true|false)$/.test(pair?.childForFieldName('value')?.type ?? '');
  }

  /** `Object.keys(list)`, `path.join(dir, …)` do not change what they are given; copies of it hold the same entries. */
  private onlyReads(callee: SyntaxNode, flat: boolean): boolean {
    if (callee.type === 'identifier') return !this.names.of(callee) && (COLLECTIONS.has(callee.text) ? flat : PURE_GLOBALS.has(callee.text) && callee.text !== 'Object');
    const owner = unwrap(callee.childForFieldName('object'));
    if (owner?.type !== 'identifier') return false;
    if (/^(?:path|fs|console)$/.test(owner.text)) return true;
    return !this.names.of(owner) && PURE_GLOBALS.has(owner.text) && (flat || /^(?:keys|isArray|stringify|is|hasOwn)$/.test(propertyOf(callee)));
  }
}

/**
 * Returns a test for a call, by the row and column it starts at (from 0) and
 * its name: are all its arguments built only from checked values and from
 * values the program sets itself? A command must also run no program that only
 * a pattern checked, and a page show no name from a list the program found.
 * `names` gives the declarations of the file.
 */
export function jsCheckedValues(names: () => JsBindings): (row: number, column: number | undefined, method: string, sinkType: string) => boolean {
  let values: CheckedValues | undefined;
  return (row, column, method, sinkType) => (values ??= new CheckedValues(names())).accepts(row, column, method, sinkType);
}

/**
 * Returns a test for a command call, by the row and column it starts at (from
 * 0) and its name: can it run one of the given names, which only a pattern
 * checked, as a program? A word of safe characters is harmless as an argument
 * and dangerous only there (cognium-dev#1848).
 */
export function jsCommandTakesAsProgram(names: () => JsBindings): (row: number, column: number | undefined, method: string, held: ReadonlySet<string>) => boolean {
  let values: CheckedValues | undefined;
  return (row, column, method, held) => (values ??= new CheckedValues(names())).takesAsProgram(row, column, method, held);
}

/**
 * Does the pattern match some text that starts with `-`? A pattern anchored
 * with `^` is read by its first atom (`[\w-]{36}`), and by the next one while
 * the first may match nothing; anything else is tried on samples.
 */
function admitsLeadingDash(literal: string): boolean {
  const m = /^\/(.*)\/([a-z]*)$/s.exec(literal.trim());
  if (!m) return true;
  const flags = m[2].replace(/[gy]/g, '');
  const matches = (source: string, text: string): boolean => {
    try {
      return new RegExp(source, flags).test(text);
    } catch {
      return true;
    }
  };
  const first = firstAtoms(m[1]);
  if (first) return first.some((atom) => matches(`^(?:${atom})$`, '-'));
  return ['-a', '-1', '-_', '--a', '-x1', '-ab', '-aaaa', '-1111', `-${'a'.repeat(11)}`, `-${'a'.repeat(35)}`].some((t) => matches(m[1], t));
}

/**
 * The atoms a pattern anchored with `^` can start with: the first, and the
 * next while the ones before may match nothing (`?`, `*`, `{0,…}`). Undefined
 * when the pattern is not anchored, has an alternative, or starts with a group
 * or an escape that is not one character class.
 */
function firstAtoms(source: string): string[] | undefined {
  if (!source.startsWith('^')) return undefined;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\\') i++;
    else if (source[i] === '[') inClass = true;
    else if (source[i] === ']') inClass = false;
    else if (source[i] === '|' && !inClass) return undefined;
  }
  const atoms: string[] = [];
  let i = 1;
  while (i < source.length) {
    const c = source[i]!;
    let end: number;
    if (c === '[') {
      end = i + 1;
      if (source[end] === '^') end++;
      if (source[end] === ']') end++;
      while (end < source.length && source[end] !== ']') end += source[end] === '\\' ? 2 : 1;
      if (end >= source.length) return undefined;
      end++;
    } else if (c === '\\') {
      if (!/[dDwWsS\-.\\/_]/.test(source[i + 1] ?? '')) return undefined;
      end = i + 2;
    } else if ('()|^$?*+{}'.includes(c)) {
      return undefined;
    } else {
      end = i + 1;
    }
    atoms.push(source.slice(i, end));
    const quantifier = /^(?:[?*+]|\{(\d+)(?:,\d*)?\})/.exec(source.slice(end));
    const optional = !!quantifier && (quantifier[0] === '?' || quantifier[0] === '*' || quantifier[1] === '0');
    if (!optional) return atoms;
    i = end + quantifier[0].length;
    if (source[i] === '?') i++;
  }
  return atoms;
}

/** JS escapes in the text of a string literal, as the program receives it; `\0` is no held value. */
const JS_ESCAPES: Readonly<Record<string, string>> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '?' };

function unescapeJs(raw: string): string {
  return raw.replace(/\\(\r\n|[^])/g, (_, c: string) => (c === '\n' || c === '\r' || c === '\r\n' ? '' : JS_ESCAPES[c] ?? c));
}

/**
 * The commands a shell reads in `text`. A command starts at the beginning, or
 * after `;`, `&`, `|`, a newline, `(` or `)`; inside `$(…)` or backticks
 * another one starts, and the command around it goes on after it with the
 * output of the substitution as fixed text (`echo "$(date) ` + value + `"`).
 * Inside single quotes nothing starts one; inside double quotes only `$(`
 * and a backtick do. Arithmetic (`$((n + 1))`) runs no command, unless it
 * holds a substitution itself.
 */
function shellCommands(text: string): string[] {
  const commands: string[] = [];
  /** For each open `$(` or backtick: its closer, the quote to go back to, and the command around it so far. */
  const open: Array<{ closer: string; quote: string; outer: string }> = [];
  let quote = '';
  let current = '';
  const cut = (): void => {
    commands.push(current);
    current = '';
  };
  const close = (): void => {
    commands.push(current);
    const outer = open.pop()!;
    quote = outer.quote;
    current = `${outer.outer}_`;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote === "'") {
      if (c === "'") quote = '';
      current += c;
    } else if (c === '\\') {
      current += c + (text[i + 1] ?? '');
      i++;
    } else if (c === '$' && text[i + 1] === '(' && arithmeticEnd(text, i) > 0) {
      current += '0';
      i = arithmeticEnd(text, i) - 1;
    } else if (c === '$' && text[i + 1] === '(') {
      open.push({ closer: ')', quote, outer: current });
      current = '';
      quote = '';
      i++;
    } else if (c === '`' && open.at(-1)?.closer === '`' && quote === '') {
      close();
    } else if (c === '`') {
      open.push({ closer: '`', quote, outer: current });
      current = '';
      quote = '';
    } else if (c === ')' && quote === '' && open.at(-1)?.closer === ')') {
      close();
    } else if (c === "'" && quote === '') {
      quote = "'";
      current += c;
    } else if (c === '"') {
      quote = quote === '"' ? '' : '"';
      current += c;
    } else if (quote === '' && ';&|\n\r()'.includes(c)) {
      cut();
    } else {
      current += c;
    }
  }
  cut();
  // A substitution left open: the commands around it are still read.
  while (open.length > 0) commands.push(open.pop()!.outer);
  return commands;
}

/** The end of the `$((…))` at `at`, after its `))`; -1 when it is no closed arithmetic or holds a substitution. */
function arithmeticEnd(text: string, at: number): number {
  if (text[at + 2] !== '(') return -1;
  let depth = 0;
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i]!;
    if (c === '$' || c === '`' || c === '\\' || c === "'" || c === '"') {
      if (c === '$' && text[i + 1] !== '(') continue;
      return -1;
    }
    if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return text[i - 1] === ')' && i > at + 3 ? i + 1 : -1;
  }
  return -1;
}

/** Does a shell reading `text` take a held value (`HELD`) as a program, in any of its commands? */
function shellTakesHeld(text: string, depth = 0): boolean {
  if (!text.includes(HELD)) return false;
  if (depth > 4) return true;
  return shellCommands(text).some((command) => wordsTakeHeld(command.trim().split(/\s+/).filter(Boolean), true, depth));
}

/** Words a shell reads before the program of a command: each runs the command after it. */
const SHELL_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', 'coproc']);
/** Options of a wrapper or a program known to take no value; any other option may take the next word. */
const NO_VALUE = new Map<string, readonly string[]>([
  ['sudo', ['-E', '-H', '-n', '-i', '-s', '-b', '-k', '-K', '-S', '-P', '-A', '-l', '-v', '--preserve-env', '--login', '--shell', '--non-interactive']],
  ['doas', ['-n', '-s', '-L']],
  ['env', ['-i', '-0', '-v', '--ignore-environment', '--null']],
  ['timeout', ['-v', '--verbose', '--foreground', '--preserve-status']],
  ['xargs', ['-0', '-r', '-t', '-p', '-x', '-o', '--null', '--no-run-if-empty', '--verbose', '--interactive']],
  ['time', ['-p', '-v', '-q', '-a', '--portability', '--verbose', '--quiet', '--append']],
  ['setsid', ['-f', '-w', '-c', '--fork', '--wait', '--ctty']],
  ['npx', ['-y', '-q', '--yes', '--no', '--quiet', '--no-install']],
  ['bunx', ['--bun']],
  ['exec', ['-c', '-l']],
  ['command', ['-p', '-v', '-V']],
  ['watch', ['-d', '-t', '-b', '-e', '-g', '-c', '-x', '-p', '-r', '-w', '--differences', '--no-title', '--beep', '--errexit', '--chgexit', '--color', '--exec', '--precise', '--no-wrap']],
  ['docker', ['-i', '-t', '-it', '-ti', '-d', '--rm', '--interactive', '--tty', '--detach', '--privileged', '--init']],
  ['kubectl', ['-i', '-t', '-it', '-ti', '-q', '--stdin', '--tty', '--quiet']],
]);
/** Options of `ssh` that take the next word as their value. */
const SSH_VALUE = /^-[1-9A-Za-z]*[BbcDEeFIiJLlmOopQRSWw]$/;
/** Programs that run code given in an option (`node -e`, `python3 -c`); a script file they run is the project's own. */
const INTERPRETERS = /^(?:node(?:js)?|python[\d.]*|pypy3?|perl|ruby|php|lua|deno|bun|osascript)$/;
const CODE_OPTIONS = /^(?:-[ecpr]|--eval|--print|--command)$/;
/** Wrappers whose own operands come before the program: `chroot DIR`, `timeout DURATION`. */
const WRAPPER_ARGUMENTS = new Map<string, number>([['chroot', 1], ['timeout', 1]]);
/** Container commands that run a command after the container, image or pod they name. */
const RUNS_IN_CONTAINER = new Map<string, readonly string[]>([
  ['docker', ['exec', 'run', 'create']], ['podman', ['exec', 'run', 'create']], ['nerdctl', ['exec', 'run', 'create']],
  ['kubectl', ['exec', 'run', 'debug']], ['oc', ['exec', 'run', 'debug', 'rsh']],
]);
/** Directories whose programs a held value after them can name: `/usr/bin/` + value is still any program. */
const PROGRAM_DIRS = /^(?:\/usr)?(?:\/local)?\/s?bin\/$/;

/**
 * Where the options of `program` that start at `from` end: the index of its
 * first word that is no option and no option's value. A held value (`HELD`)
 * in an option word (`--user=` + value) or as an option's value with a word
 * after it (`sudo -u ` + value + ` ls`) is that value, not the program.
 * Unless the option is known to take none (`NO_VALUE`), the word after it is
 * skipped as its value; a held value there as the last word may be the
 * program, so its index is returned. Wrappers also skip variables (`env FOO=`
 * + value).
 */
function skipOptions(words: string[], from: number, program: string, wrapper: boolean): number {
  const noValue = NO_VALUE.get(program);
  let i = from;
  while (i < words.length) {
    const word = words[i]!;
    if (word === '--') return i + 1;
    if (wrapper && /^\w+=/.test(word)) {
      i++;
      continue;
    }
    if (!word.startsWith('-') || word === '-') return i;
    i++;
    // `-n1`, `-P4`: the value is in the option word.
    if (word.includes('=') || /^-\d+$/.test(word) || /^-[A-Za-z]\d/.test(word) || noValue?.includes(word) || i >= words.length) continue;
    if (words[i]!.includes(HELD) && i === words.length - 1) return i;
    if (!words[i]!.startsWith('-')) i++;
  }
  return i;
}

/** A word as a program name: no quotes, no directory, lower case. */
function programName(word: string): string {
  return word.replace(/["']/g, '').replace(/^.*[\\/]/, '').toLowerCase();
}

/**
 * Is a word with a held value in it a program the value names? Only when the
 * value is the whole word, or comes after a directory of programs
 * (`/usr/bin/` + value). `./` + value or `scripts/` + value + `.sh` only picks
 * among the project's own files.
 */
function namesProgram(word: string): boolean {
  const text = word.replace(/["']/g, '');
  const at = text.indexOf(HELD);
  return text.endsWith(HELD) && (at === 0 || PROGRAM_DIRS.test(text.slice(0, at)));
}

/**
 * The words of one command, program first: is a held value the program, after
 * any keyword (`then`, `{`, `!`) or variable (`A=1`), after `env`, `sudo -u
 * app` and the like once they have all their operands, the script of `sh -c`
 * or the code of `node -e`, or a command that `find -exec`, `ssh host`,
 * `watch` or `docker exec <name>` runs?
 */
function wordsTakeHeld(words: string[], underShell: boolean, depth = 0): boolean {
  let i = 0;
  // `NODE_ENV=` + value: the value of a variable, not a program.
  if (underShell) while (i < words.length && (SHELL_KEYWORDS.has(words[i]!) || /^\w+=/.test(words[i]!))) i++;
  while (i < words.length) {
    const word = words[i]!;
    if (word.includes(HELD)) return namesProgram(word);
    const name = programName(word);
    if (SHELLS.has(name)) {
      // `-c`, `-lc`, `-ec`, or `/c` for cmd. A script file (`bash run.sh`) is the project's own.
      const runsScript = (w: string): boolean => /^\/c$/i.test(w) || (/^-[a-z]+$/i.test(w) && /c/i.test(w));
      const flag = words.findIndex((w, j) => j > i && runsScript(w.replace(/["']/g, '')));
      if (flag < 0) return false;
      const script = words.slice(flag + 1).join(' ').trim().replace(/^(["'])(.*)\1$/s, '$2');
      return shellTakesHeld(script, depth + 1);
    }
    if (WRAPPERS.has(name)) {
      const program = skipOptions(words, i + 1, name, true);
      // `command -v` + value only looks the name up.
      if (name === 'command' && words.slice(i + 1, program).some((w) => /^-[pvV]*[vV]/.test(w))) return false;
      i = program;
      // `chroot ` + value + ` ls`: an operand of the wrapper, not the program.
      i += Math.min(WRAPPER_ARGUMENTS.get(name) ?? 0, Math.max(words.length - i - 1, 0));
      continue;
    }
    const rest = words.slice(i + 1);
    if (name === 'find') return rest.some((w, j) => /^-(?:exec|execdir|ok|okdir)$/.test(w) && wordsTakeHeld(rest.slice(j + 1), false, depth));
    if (name === 'ssh') {
      // `ssh [options] host command…`: a held host is an argument; what follows runs in a shell.
      let j = 0;
      while (j < rest.length && rest[j]!.startsWith('-')) {
        const option = rest[j++]!;
        if (option === '--') break;
        if (!SSH_VALUE.test(option)) continue;
        // `-o ProxyCommand=…` and `-F file` can name a command; a port or a user cannot.
        if (/[oF]$/.test(option) && (rest[j] ?? '').includes(HELD)) return true;
        j++;
      }
      return shellTakesHeld(rest.slice(j + 1).join(' '), depth + 1);
    }
    if (name === 'watch') {
      return shellTakesHeld(rest.slice(skipOptions(rest, 0, name, false)).join(' '), depth + 1);
    }
    if (INTERPRETERS.test(name)) return rest.some((w, j) => j > 0 && w.includes(HELD) && CODE_OPTIONS.test(rest[j - 1]!));
    const container = RUNS_IN_CONTAINER.get(name);
    if (container) {
      // `docker exec [options] name command…`: the name picks a container; the command after it runs.
      const sub = rest.findIndex((w) => !w.startsWith('-'));
      if (!container.includes(rest[sub] ?? '')) return false;
      const j = skipOptions(rest, sub + 1, name, false);
      const command = rest.slice(j + 1);
      return wordsTakeHeld(command[0] === '--' ? command.slice(1) : command, false, depth);
    }
    return false;
  }
  return false;
}

/** Programs with a subcommand that runs none of its arguments: only these subcommands. */
const LISTED_SUBCOMMANDS = new Map<string, readonly string[]>([
  ['git', ['log', 'show', 'status', 'diff', 'blame', 'ls-files', 'rev-parse', 'cat-file']],
  ['npm', ['view', 'info', 'show']],
  ['docker', ['logs', 'inspect', 'ps']],
  ['systemctl', ['status', 'is-active', 'is-enabled', 'show']],
  ['kubectl', ['get', 'logs', 'describe']],
]);

/**
 * One simple command (no separator, grouping, keyword, redirection, escape,
 * newline or value that is not literal) whose program is a plain program or
 * one of the listed subcommands, with each held value (`HELD`) after them, not
 * an option and not the value of one: `--x=` + value, or the word after an
 * option (`--output ` + value, `-H ` + value) unless that is `--`.
 */
function simpleListedCommand(text: string): boolean {
  if (/[;&|`$(){}<>!#*?~[\]\\\n\r]/.test(text)) return false;
  const words = text.trim().split(/\s+/);
  const program = (words[0] ?? '').replace(/["']/g, '').replace(/^(?:\/usr)?(?:\/local)?\/bin\//, '');
  if (program.includes(HELD)) return false;
  const subcommands = PLAIN_PROGRAMS.has(program) ? null : LISTED_SUBCOMMANDS.get(program);
  if (subcommands === undefined) return false;
  if (subcommands && !subcommands.includes(words[1] ?? '')) return false;
  const from = subcommands ? 2 : 1;
  return words.every((word, i) => !word.includes(HELD)
    || (i >= from && !/^["']?-/.test(word) && !word.slice(0, word.indexOf(HELD)).includes('=') && (words[i - 1] === '--' || !/^["']?-/.test(words[i - 1]!))));
}
