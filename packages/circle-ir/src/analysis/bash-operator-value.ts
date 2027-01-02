/**
 * Bash: is a value made only of what the person who runs the script controls?
 *
 * The same question `operator-value.ts` answers for the other languages: the
 * script's own arguments, its environment and constants. Whoever runs a script
 * controls all three, so a finding built from them alone is rated `medium` at
 * most (`operator-input:only`, #1995).
 *
 * Every place that gives a variable a value has to be known. A command
 * substitution, `read`, a sourced file, a nameref or a variable a remote party
 * fills (`QUERY_STRING`, `GITHUB_HEAD_REF`) is a "no". So is the script's own
 * argument in a CGI program, where the web server passes the request in it.
 *
 * {@link BashOperatorValues.isTheirs} asks for less: that nobody but the person
 * who runs the script, or the owner of the machine, can choose the value. It
 * also takes the answer to `read -p`, which shows a prompt only on a terminal,
 * and what a command tells about the machine (`timedatectl`, `cat /etc/TZ`).
 */
import type { CallInfo, CircleIR, TaintSink } from '../types/index.js';
import { OPERATOR_INPUT_TAG, TOOL_ARGUMENTS_TAG } from './tool-arguments.js';

type BashIR = Pick<CircleIR, 'types' | 'calls'>;

/** Variables a remote party can fill: a CGI request, an RPC bridge, a contributor's branch or title in a CI job. */
const REMOTE_VARIABLE = new RegExp(`^(?:${[
  'USER_INPUT', 'QUERY_STRING\\w*', 'REQUEST_\\w+', 'HTTPS?_\\w+', 'REMOTE_\\w+', 'REDIRECT_\\w+', 'CONTENT_(?:TYPE|LENGTH)',
  'PATH_(?:INFO|TRANSLATED)', 'SCRIPT_\\w+', 'SERVER_NAME', 'DOCUMENT_URI', 'SSH_(?:ORIGINAL_COMMAND|CLIENT|CONNECTION)',
  'RPC_\\w+', 'XMLRPC\\w*', 'JSONRPC\\w*', 'CMD_\\w+', 'EXEC_\\w+', 'EVAL_\\w+', 'SHELL_\\w+',
  'GITHUB_(?:HEAD_REF|BASE_REF|REF|REF_NAME|ACTOR|TRIGGERING_ACTOR|EVENT\\w*)', 'INPUT_\\w+',
  'CI_(?:COMMIT|MERGE_REQUEST|EXTERNAL_PULL_REQUEST)_\\w+', 'CHANGE_\\w+', 'PR_\\w+', 'ISSUE_\\w+', 'HEAD', 'GIT_PUSH_OPTION\\w*',
  '\\w*(?:BRANCH|TITLE|COMMENT|MESSAGE|BODY|PULL_REQUEST|PAYLOAD|WEBHOOK|AUTHOR|COMMITTER|SUBJECT|TAG_NAME)\\w*', '\\w*_(?:TAG|REF)',
].join('|')})$`, 'i');
const CGI_RE = /\b(?:QUERY_STRING|REQUEST_METHOD|GATEWAY_INTERFACE|PATH_INFO)\b|\bContent-[Tt]ype:/;

/** Set by the shell or the login, also in a script that reads other files. */
const SHELL_VARIABLES: ReadonlySet<string> = new Set([
  'HOME', 'PWD', 'OLDPWD', 'USER', 'UID', 'EUID', 'TMPDIR', 'HOSTNAME', 'BASH_SOURCE', 'LINENO', 'RANDOM', 'SECONDS', 'FUNCNAME',
]);

/** Commands whose output holds nothing but their arguments and the state of the machine. */
const PURE_COMMANDS: ReadonlySet<string> = new Set([
  'cd', 'pwd', 'dirname', 'basename', 'realpath', 'readlink', 'echo', 'printf', 'tr', 'date', 'uname', 'whoami', 'id', 'mktemp', 'hostname', 'nproc',
]);

/** Commands that tell about the machine, and filters for what they print. */
const MACHINE_COMMANDS: ReadonlySet<string> = new Set([
  ...PURE_COMMANDS, 'timedatectl', 'hostnamectl', 'localectl', 'locale', 'lsb_release', 'getconf', 'getent', 'command', 'which', 'type', 'arch', 'dpkg-architecture',
  'groups', 'lscpu', 'lsblk', 'df', 'du', 'free', 'stat', 'seq', 'uuidgen', 'ip', 'ifconfig', 'true',
]);
const FILTERS: ReadonlySet<string> = new Set(['cat', 'grep', 'egrep', 'sed', 'awk', 'cut', 'head', 'tail', 'sort', 'uniq', 'wc', 'rev']);

/** Does `$(…)` tell about the machine? A filter at its start has to read a file of the system. */
function tellsAboutMachine(inner: string): boolean {
  if (/[<>`]/.test(inner)) return false;
  return inner.split(/&&|\|\||;|\n/).every(list => list.split('|').every((part, i) => {
    const name = /^\s*(?:[A-Za-z_]\w*=\S*\s+){0,5}([\w.-]*)/.exec(part)?.[1] ?? '';
    return MACHINE_COMMANDS.has(name) || (FILTERS.has(name) && (i > 0 || /\s\/(?:etc|proc|sys)\//.test(part)));
  }));
}

/** What a text is made of: names to follow, whether something in it is unknown, and whether something only the machine tells is. */
interface Parts { names: string[]; unknown: boolean; machine: boolean }

const ALL_ARGUMENTS = '@';
const inFunction = (fn: string | null | undefined, name: string): string => `${fn ?? ''}\u0000${name}`;

/** How the names of the script's own arguments start. */
const OF_THE_SCRIPT = inFunction(null, '');

/** What `$handler "$data"` hands over: any function of the file may get it. */
const DISPATCHED = inFunction(null, 'dispatched');

/** The end of the group opened at `i` (`open` at `text[i]`), quotes honoured; `text.length` when it never closes. */
function groupEnd(text: string, i: number, open: string, close: string): number {
  let depth = 0;
  let quoted = false;
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '"') quoted = !quoted;
    else if (c === "'" && !quoted) {
      const end = text.indexOf("'", i + 1);
      if (end < 0) return text.length;
      i = end;
    } else if (c === open) depth++;
    else if (c === close && --depth === 0) return i;
  }
  return text.length;
}

/** The end of the word that starts at `i`: the first blank or operator outside quotes and groups. */
function wordEnd(text: string, i: number): number {
  let quoted = false;
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '"') quoted = !quoted;
    else if (c === "'" && !quoted) {
      const end = text.indexOf("'", i + 1);
      if (end < 0) return text.length;
      i = end;
    } else if (c === '$' && text[i + 1] === '(') i = groupEnd(text, i + 1, '(', ')');
    else if (c === '$' && text[i + 1] === '{') i = groupEnd(text, i + 1, '{', '}');
    else if (!quoted && /[\s;&|)<>]/.test(c!)) return i;
  }
  return i;
}

function addName(name: string, fn: string | null | undefined, out: Parts): void {
  if (/^[1-9]\d*$/.test(name)) out.names.push(inFunction(fn, name));
  else if (name === '@' || name === '*') out.names.push(inFunction(fn, ALL_ARGUMENTS));
  else if (name === '_') out.unknown = true;
  // `$0`, `$#`, `$?` and the like are the shell's own.
  else if (/^[A-Za-z_]/.test(name)) out.names.push(name);
}

/** The names a word or a list of words reads, seen from inside function `fn`. */
function partsOf(text: string, fn: string | null | undefined, out: Parts = { names: [], unknown: false, machine: false }): Parts {
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '"') quoted = !quoted;
    else if (c === "'" && !quoted) {
      const end = text.indexOf("'", i + 1);
      if (end < 0) {
        out.unknown = true;
        break;
      }
      i = end;
    } else if (c === '`' || ((c === '<' || c === '>') && text[i + 1] === '(')) out.unknown = true;
    // Names of files that lie there: somebody else may have put them there.
    else if (!quoted && (c === '*' || c === '?')) out.unknown = true;
    else if (c === '$' && text[i + 1] === '(') {
      const end = groupEnd(text, i + 1, '(', ')');
      const inner = text.slice(i + 2, end);
      // `$(( … ))` is a number.
      if (!(inner.startsWith('(') && inner.endsWith(')'))) {
        const commands = inner.split(/&&|\|\|?|;|\n/).map(s => s.trim());
        const quiet = inner.replace(/2>\s*(?:\/dev\/null|&1)/g, '');
        if (/[<>`]/.test(quiet) || !commands.every(s => PURE_COMMANDS.has(/^\w*/.exec(s)![0]))) {
          if (tellsAboutMachine(quiet)) out.machine = true;
          else out.unknown = true;
        }
        partsOf(inner, fn, out);
      }
      i = end;
    } else if (c === '$' && text[i + 1] === '{') {
      const end = groupEnd(text, i + 1, '{', '}');
      const inner = text.slice(i + 2, end);
      const m = /^([#!]?)(\w+|[@*#?$!-])/.exec(inner);
      if (!m || m[1] === '!') out.unknown = true;
      else {
        if (m[1] === '') addName(m[2]!, fn, out);
        // `${name:-$other}`; a pattern (`${name#*/}`) is no file name here.
        const rest = inner.slice(m[0].length);
        if (/[$`]/.test(rest)) partsOf(rest.replace(/[*?'"]/g, ''), fn, out);
      }
      i = end;
    } else if (c === '$') {
      const m = /^(?:\d|[A-Za-z_]\w*|[@*#?$!-])/.exec(text.slice(i + 1, i + 200));
      if (!m) continue;
      addName(m[0], fn, out);
      i += m[0].length;
    }
  }
  return out;
}

/** The name whose value `text` is, with nothing added: `$1`, `"$x"`, `"${x}"`. */
function copiedName(text: string, fn: string | null | undefined): string | undefined {
  const m = /^"?\$(?:\{(\w+)\}|([1-9]|[A-Za-z_]\w*))"?$/.exec(text.trim());
  const name = m?.[1] ?? m?.[2];
  return name !== undefined && /^[1-9]/.test(name) ? inFunction(fn, name) : name;
}

const ASSIGNMENT_RE = /(?<![\w$.\-/{])([A-Za-z_]\w*)(?:\[[^\]\n]{0,80}\])?\+?=(?!=)/g;
const FOR_RE = /\bfor[ \t]+([A-Za-z_]\w*)(?:[ \t]+in\b([^;\n]*))?/g;

export class BashOperatorValues {
  /** What each name is given, over the whole file. */
  private readonly madeOf = new Map<string, Set<string>>();
  /** Names with a value that is not the operator's; `local` are typed at a prompt, or told by the machine. */
  private readonly foreign = new Set<string>();
  private readonly local = new Set<string>();
  private readonly written = new Set<string>();
  /** Names given another one's value as it is: `x="$1"`. */
  private readonly copyOf = new Map<string, Set<string>>();
  private readonly functions = new Map<string, { from: number; to: number; renumbers: boolean }>();
  /** Any variable may have been written in a way that is not seen. */
  private unknownWrites = false;
  private readonly readsOtherFiles: boolean;
  private readonly cgi: boolean;

  constructor(private readonly ir: BashIR, private readonly code: string) {
    this.cgi = CGI_RE.test(code);
    this.readsOtherFiles = ir.calls.some(c => c.method_name === 'source' || c.method_name === '.' || c.method_name === 'eval');
    const lines = code.split('\n');
    for (const m of ir.types.flatMap(t => t.methods)) {
      const body = lines.slice(m.start_line - 1, m.end_line).join('\n');
      this.functions.set(m.name, { from: m.start_line, to: m.end_line, renumbers: /\bshift\b|\bset\s+--/.test(body) });
    }
    this.collectAssignments(lines);
    for (const call of ir.calls) this.collectCall(call);
    this.finish();
  }

  /** Made of the script's arguments, its environment and constants, and of nothing else. */
  isOperators(text: string, fn: string | null | undefined): boolean {
    return this.known(text, fn, false);
  }

  /** Chosen by the person who runs the script or by the owner of the machine. */
  isTheirs(text: string, fn: string | null | undefined): boolean {
    return this.known(text, fn, true);
  }

  /** Is `text` one argument of the script as it came, also under another name (`x="$1"`)? */
  isWholeArgument(text: string, fn: string | null | undefined): boolean {
    const seen = new Set([copiedName(text, fn)]);
    for (const n of seen) {
      if (n === undefined) continue;
      if (n.startsWith(OF_THE_SCRIPT) && /^[1-9]\d*$/.test(n.slice(OF_THE_SCRIPT.length))) return true;
      for (const from of this.copyOf.get(n) ?? []) seen.add(from);
    }
    return false;
  }

  /** Is `text` made of `name`, also over other names? In a loop the next round reads what this one wrote. */
  readsName(text: string, fn: string | null | undefined, name: string): boolean {
    const seen = new Set(partsOf(text, fn).names);
    for (const n of seen) {
      if (n === name) return true;
      for (const from of this.madeOf.get(n) ?? []) seen.add(from);
    }
    return false;
  }

  private known(text: string, fn: string | null | undefined, theirs: boolean): boolean {
    if (this.unknownWrites) return false;
    const parts = partsOf(text, fn);
    return !parts.unknown && (theirs || !parts.machine) && parts.names.every(n => {
      this.define(n);
      return !this.foreign.has(n) && (theirs || !this.local.has(n));
    });
  }

  private give(name: string, text: string, fn: string | null | undefined): void {
    const parts = partsOf(text, fn);
    if (parts.unknown) this.foreign.add(name);
    if (parts.machine) this.local.add(name);
    this.make(name, parts.names);
    const copied = copiedName(text, fn);
    if (copied === undefined) return;
    const from = this.copyOf.get(name);
    if (from) from.add(copied);
    else this.copyOf.set(name, new Set([copied]));
  }

  private make(name: string, from: readonly string[]): void {
    this.written.add(name);
    let to = this.madeOf.get(name);
    if (!to) this.madeOf.set(name, to = new Set());
    for (const n of from) to.add(n);
  }

  private foreignWrite(name: string): void {
    this.written.add(name);
    this.foreign.add(name);
  }

  private collectAssignments(lines: string[]): void {
    const code = this.code;
    if (/\b(?:declare|local|typeset)[ \t]+-\w*n/.test(code)) this.unknownWrites = true;
    for (const m of code.matchAll(/\$\{([A-Za-z_]\w*):?=/g)) this.foreignWrite(m[1]!);
    // The function each row lies in, the inner one last.
    const owner: (string | null)[] = new Array<string | null>(lines.length + 1).fill(null);
    for (const [name, f] of this.functions) for (let l = f.from; l <= f.to && l <= lines.length; l++) owner[l] = name;
    let offset = 0;
    lines.forEach((line, index) => {
      const fn = owner[index + 1];
      if (!line.trimStart().startsWith('#')) {
        for (const m of line.matchAll(ASSIGNMENT_RE)) {
          const start = offset + m.index + m[0].length;
          // `x=(a b c)` takes words until the bracket closes.
          const end = code[start] === '(' ? groupEnd(code, start, '(', ')') : wordEnd(code.slice(start, start + MAX_VALUE), 0) + start;
          if (end - start >= MAX_VALUE) this.foreignWrite(m[1]!);
          else this.give(m[1]!, code.slice(start, end), fn);
        }
        for (const m of line.matchAll(FOR_RE)) this.give(m[1]!, m[2] ?? '"$@"', fn);
        for (const m of line.matchAll(/\bselect[ \t]+([A-Za-z_]\w*)/g)) this.foreignWrite(m[1]!);
      }
      offset += line.length + 1;
    });
  }

  private collectCall(call: CallInfo): void {
    const fn = call.in_method;
    const words = call.arguments.map(a => a.expression.trim());
    const target = this.functions.get(call.method_name);
    if (target) {
      words.forEach((w, i) => {
        this.give(inFunction(call.method_name, ALL_ARGUMENTS), w, fn);
        if (!/\$\{?[@*]/.test(w)) this.give(inFunction(call.method_name, String(i + 1)), w, fn);
      });
      // An argument after `"$@"` can have any number.
      if (target.renumbers || words.some(w => /\$\{?[@*]/.test(w))) {
        for (let n = 1; n <= 9; n++) this.give(inFunction(call.method_name, String(n)), '"$@"', call.method_name);
      }
      return;
    }
    switch (call.method_name) {
      case 'read': {
        let prompt = false;
        let otherInput = false;
        const names: string[] = [];
        for (let i = 0; i < words.length; i++) {
          const w = words[i]!;
          if (/^\w+=/.test(w)) continue;
          if (/^-/.test(w)) {
            if (/^-[a-zA-Z]*p/.test(w)) prompt = true;
            if (/^-[a-zA-Z]*u/.test(w)) otherInput = true;
            if (/^-[a-zA-Z]*[antNpidu]$/.test(w)) {
              if (w.endsWith('a')) names.push(words[i + 1] ?? '');
              i++;
            }
          } else names.push(w);
        }
        if (names.length === 0) names.push('REPLY');
        const row = this.rowOf(call.location.line);
        // An answer from a file or another command is not typed.
        const typed = prompt && !otherInput && !this.cgi && !/<|\|\s*(?:while\b.*)?read\b/.test(row.replace(/<\s*\/dev\/tty/, ''));
        for (const n of names) {
          if (!/^[A-Za-z_]\w*$/.test(n)) return this.dynamicWrite();
          this.written.add(n);
          (typed ? this.local : this.foreign).add(n);
        }
        return;
      }
      case 'getopts':
        this.give('OPTARG', '"$@"', fn);
        if (/^\w+$/.test(words[1] ?? '')) this.give(words[1]!, '"$@"', fn);
        else this.dynamicWrite();
        return;
      case 'printf': {
        const v = words.indexOf('-v');
        if (v < 0) return;
        if (/^\w+$/.test(words[v + 1] ?? '')) this.give(words[v + 1]!, words.slice(v + 2).join(' '), fn);
        else this.dynamicWrite();
        return;
      }
      case 'mapfile':
      case 'readarray':
      case 'coproc':
        for (const w of words) if (/^[A-Za-z_]\w*$/.test(w)) this.foreignWrite(w);
        this.foreignWrite('MAPFILE');
        return;
      case 'set':
        if (words.some(w => w.includes('$') || w.includes('`'))) this.give(inFunction(fn, ALL_ARGUMENTS), words.join(' '), fn);
        return;
      default:
        // `$handler "$data"` may call any function of the file.
        if (call.method_name.includes('$') && !/^["']?\$\{?0\}?["']?$/.test(call.method_name)) {
          this.give(DISPATCHED, words.join(' '), fn);
        }
    }
  }

  private dynamicWrite(): void {
    this.unknownWrites = true;
  }

  private rows: string[] | undefined;
  private rowOf(line: number): string {
    this.rows ??= this.code.split('\n');
    return this.rows[line - 1] ?? '';
  }

  /** A name without a value in the file: the script's own argument, the environment, or not known. */
  private define(name: string): void {
    const at = name.indexOf('\u0000');
    if (at >= 0) {
      const fn = name.slice(0, at);
      if (fn === '') {
        if (this.cgi) this.foreign.add(name);
      } else if (!this.written.has(name) && !this.written.has(inFunction(fn, ALL_ARGUMENTS))) this.foreign.add(name);
      return;
    }
    if (REMOTE_VARIABLE.test(name) && !this.written.has(name)) this.foreign.add(name);
    else if (!this.written.has(name) && !SHELL_VARIABLES.has(name) && (this.readsOtherFiles || !/^[A-Z_][A-Z0-9_]*$/.test(name))) this.foreign.add(name);
  }

  /** Carry "not the operator's" from each name to the names made of it. */
  private finish(): void {
    if (this.written.has(DISPATCHED)) {
      for (const name of this.functions.keys()) {
        for (const n of [ALL_ARGUMENTS, '1', '2', '3', '4', '5', '6', '7', '8', '9']) this.make(inFunction(name, n), [DISPATCHED]);
      }
    }
    // `set -- …` at the top gives every argument of the script a new value.
    const top = inFunction(null, ALL_ARGUMENTS);
    if (this.written.has(top)) for (let n = 1; n <= 9; n++) this.give(inFunction(null, String(n)), '"$@"', null);
    const readBy = new Map<string, string[]>();
    for (const [name, from] of this.madeOf) {
      for (const n of from) {
        this.define(n);
        const by = readBy.get(n);
        if (by) by.push(name);
        else readBy.set(n, [name]);
      }
    }
    for (const marked of [this.foreign, this.local]) {
      const queue = [...marked];
      for (let n; (n = queue.pop()) !== undefined;) {
        for (const by of readBy.get(n) ?? []) {
          if (!marked.has(by)) {
            marked.add(by);
            queue.push(by);
          }
        }
      }
    }
  }
}

const known = new WeakMap<CallInfo[], BashOperatorValues>();

/** The values of a file, collected once. */
export function bashOperatorValues(ir: BashIR, code: string): BashOperatorValues {
  let values = known.get(ir.calls);
  if (!values) known.set(ir.calls, values = new BashOperatorValues(ir, code));
  return values;
}

/** A longer value is taken as not known. */
const MAX_VALUE = 4000;

/** Tag the sinks whose whole command is made of operator input; their flows and findings are rated `medium` at most. */
export function tagBashOperatorSinks(ir: BashIR, sinks: TaintSink[], code: string): void {
  if (sinks.length === 0) return;
  const values = bashOperatorValues(ir, code);
  const byKey = new Map<string, TaintSink[]>();
  for (const s of sinks) {
    const key = `${s.line}:${s.type}`;
    const at = byKey.get(key);
    if (at) at.push(s);
    else byKey.set(key, [s]);
  }
  const callsAt = new Map<number, CallInfo[]>();
  for (const c of ir.calls) {
    const at = callsAt.get(c.location.line);
    if (at) at.push(c);
    else callsAt.set(c.location.line, [c]);
  }
  for (const at of byKey.values()) {
    const operators = at.every(s => {
      const calls = (callsAt.get(s.line) ?? []).filter(c => c.method_name === s.method);
      return calls.length > 0 && calls.every(c =>
        c.arguments.every(a => values.isOperators(a.expression, c.in_method)) && values.isOperators(c.method_name, c.in_method));
    });
    if (operators) for (const s of at) s.tags = [...new Set([...(s.tags ?? []), TOOL_ARGUMENTS_TAG, OPERATOR_INPUT_TAG])];
  }
}
