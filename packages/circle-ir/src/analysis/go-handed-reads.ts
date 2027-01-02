/**
 * Go: a request value read directly in the call of a function of the same file
 * (`start(r.FormValue("c"))`, #2118). The argument has no name, so the
 * analysis between the functions of a file, which looks at named arguments,
 * does not follow it. Here the parameter that takes the value becomes a source
 * of its own while flows are searched, and the flows found from it are then
 * written as starting at the read.
 *
 * The same goes for a value that has a name in the calling function and is
 * handed on by that name, inside a longer text (`run("ls " + n)`), or through
 * a second function (#2141).
 */
import type { CallInfo, CircleIR, MethodInfo, TaintFlowInfo, TaintSource, TypeInfo } from '../types/index.js';
import { goDeclarationsOf, goMethodReceiver, goNamedType, goTokens } from '../resolution/go-receivers.js';

/** A parameter that is given a request value. */
interface HandedRead {
  /** The parameter, as a source. */
  parameter: TaintSource;
  /** The read the value comes from. */
  read: TaintSource;
  /** The calls that hand it on, the first one with the read in it. */
  calls: { name: string; line: number }[];
}

/** How many functions a value is followed through. */
const MAX_CALLS = 4;

/** Parameters of these types hold no text. */
const NO_TEXT = /^(?:u?int\d*|uintptr|float\d+|complex\d+|bool|byte|rune|error|time\.\w+|context\.Context|uuid\.UUID)$/;

/** What a value may pass through on its way into an argument and stay itself. */
const KEEPS_TEXT = /^(?:string|append|strings\.(?:Trim\w*|To(?:Lower|Upper|Title|ValidUTF8)|Title|Replace(?:All)?|Repeat|Join|Split\w*|Fields\w*|NewReader|Clone)|bytes\.New(?:Reader|Buffer|BufferString)|fmt\.Sprint(?:f|ln)?|path\.Join|filepath\.Join|url\.(?:Query|Path)Unescape|html\.UnescapeString|io\.(?:ReadAll|NopCloser|LimitReader))$/;

/** What a name was made of that no longer holds the value. */
const NOTHING: ReadonlySet<string> = new Set();

/** The tokens of an argument, also of one that is written over several lines. */
const argumentTokens = (expression: string | null | undefined): string[] => goTokens((expression ?? '').replace(/\n/g, ' '));

const isName = (token: string | undefined): token is string => token !== undefined && /^[A-Za-z_]\w*$/.test(token);

/** `strings . TrimSpace` ending at `i`, as `strings.TrimSpace`. */
function calleeAt(tokens: readonly string[], i: number): string {
  let text = tokens[i] ?? '';
  for (let k = i - 1; tokens[k] === '.' && isName(tokens[k - 1]); k -= 2) text = `${tokens[k - 1]}.${text}`;
  return text;
}

/** Does the bracket at `open` keep the text put in it: a known call, a group, `[]byte(…)`, `[]string{…}`? */
function bracketKeepsText(tokens: readonly string[], open: number): boolean {
  const before = tokens[open - 1];
  const element = tokens[open - 2] === ']' && /^(?:string|byte|any)$/.test(before ?? '');
  if (tokens[open] === '{') return element;
  if (tokens[open] !== '(') return false;
  return element || !isName(before) || KEEPS_TEXT.test(calleeAt(tokens, open - 1));
}

/** Does the expression hand on, as text, what stands at a token that `starts` accepts? */
function handsOn(tokens: readonly string[], starts: (i: number) => boolean): boolean {
  const open: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t === '(' || t === '[' || t === '{') open.push(i);
    else if (t === ')' || t === ']' || t === '}') open.pop();
    else if (starts(i) && open.every(o => bracketKeepsText(tokens, o))) return true;
  }
  return false;
}

/** The name of the call a source stands for: `FormValue` of `Request.FormValue() in Run`. */
function readName(source: TaintSource): string | undefined {
  const end = source.location.indexOf('() in ');
  return end < 0 ? undefined : source.location.slice(source.location.lastIndexOf('.', end) + 1, end);
}

/** Is the token at `i` the value named `name`, and not a field, a call or a key of that name? */
const readsName = (tokens: readonly string[], i: number, name: string): boolean =>
  tokens[i] === name && tokens[i - 1] !== '.' && tokens[i + 1] !== '(' && tokens[i + 1] !== ':';

interface GoFunction { method: MethodInfo; type: TypeInfo }

/** The parameters of a file's functions that are given one of its `sources` in the call itself. */
export class GoHandedReads {
  /** Those parameters, as sources. */
  readonly parameters: TaintSource[];
  private readonly lines: string[];
  private readonly functions: GoFunction[];
  private readonly functionsNamed = new Map<string, GoFunction[]>();
  private readonly found = new Map<string, HandedRead>();
  private callsByLine: Map<number, CallInfo[]> | undefined;
  private linesByName: Map<string, number[]> | undefined;
  private readonly testsByFunction = new Map<number, { line: number; head: string }[]>();

  constructor(private readonly ir: CircleIR, code: string, private readonly sources: readonly TaintSource[]) {
    this.lines = code.split('\n');
    this.functions = ir.types.flatMap(type => type.methods.map(method => ({ method, type })));
    for (const f of this.functions) {
      const same = this.functionsNamed.get(f.method.name);
      if (same) same.push(f); else this.functionsNamed.set(f.method.name, [f]);
    }
    this.collect();
    this.parameters = [...this.found.values()].map(h => h.parameter)
      .filter(p => !sources.some(s => s.line === p.line && s.variable === p.variable));
  }

  /** Write the flows that start at one of `parameters` as starting at the read it is given. */
  startAtReads(flows: readonly TaintFlowInfo[]): TaintFlowInfo[] {
    const seen = new Set<string>();
    const out: TaintFlowInfo[] = [];
    for (const flow of flows) {
      const from = this.handedAt(flow);
      const written = from ? fromRead(flow, from) : flow;
      const key = `${written.source_line}|${written.sink_line}|${written.sink_type}`;
      if (from && (seen.has(key) || this.testedBefore(from.parameter.variable!, flow.sink_line))) continue;
      seen.add(key);
      out.push(written);
    }
    return out;
  }

  private handedAt(flow: TaintFlowInfo): HandedRead | undefined {
    const here = this.parameters.filter(p => p.line === flow.source_line);
    const from = here.find(p => p.variable === flow.path[0]?.variable)
      ?? (this.sources.some(s => s.line === flow.source_line) ? undefined : here[0]);
    return from && this.found.get(`${from.line}:${from.variable}`);
  }

  private collect(): void {
    const byName = new Map<string, TaintSource[]>();
    for (const source of this.sources) {
      const name = source.type === 'interprocedural_param' ? undefined : readName(source);
      if (name) byName.set(name, [...(byName.get(name) ?? []), source]);
    }
    // A parameter keeps the first value found for it: one of the request, if any.
    this.followReads(byName, s => s.type.startsWith('http_'));
    for (const source of this.sources) if (source.type.startsWith('http_')) this.followLocal(source);
    this.followReads(byName, s => !s.type.startsWith('http_'));
  }

  /** Follow a value of the request that is kept in a local, and the texts made of it, into the calls below. */
  private followLocal(read: TaintSource): void {
    const caller = this.functionAt(read.line)?.method;
    if (!caller || !isName(read.variable) || caller.parameters.some(p => p.name === read.variable)) return;
    // Each name that holds the value, with the names it was made of; none when it was given another value.
    const held = new Map<string, ReadonlySet<string>>([[read.variable, new Set([read.variable])]]);
    // Only the lines that name one of them can change anything.
    for (let line = this.nextNaming(held.keys(), read.line); line <= caller.end_line; line = this.nextNaming(held.keys(), line)) {
      for (const call of this.callsAt(line)) this.followNames(call, read, held);
      this.readAssignment(line, held, this.indentOf(line) > this.indentOf(read.line));
    }
  }

  /** The first line after `line` that has one of `names`, in itself or in a call that starts there. */
  private nextNaming(names: Iterable<string>, line: number): number {
    if (!this.linesByName) {
      const byName = this.linesByName = new Map<string, number[]>();
      for (let l = 1; l <= this.lines.length; l++) {
        const tokens = new Set(goTokens(this.lines[l - 1]!));
        for (const call of this.callsAt(l)) for (const arg of call.arguments) for (const t of argumentTokens(arg.expression)) tokens.add(t);
        for (const token of tokens) {
          const all = isName(token) ? byName.get(token) : undefined;
          if (all) all.push(l); else if (isName(token)) byName.set(token, [l]);
        }
      }
    }
    let next = Infinity;
    for (const name of names) {
      const all = this.linesByName.get(name) ?? [];
      let low = 0;
      for (let high = all.length; low < high;) {
        const middle = (low + high) >> 1;
        if (all[middle]! > line) high = middle; else low = middle + 1;
      }
      next = Math.min(next, all[low] ?? Infinity);
    }
    return next;
  }

  private followNames(call: CallInfo, read: TaintSource, held: ReadonlyMap<string, ReadonlySet<string>>): void {
    const callee = this.calleeOf(call);
    if (!callee) return;
    const line = call.location.line;
    call.arguments.forEach((arg, position) => {
      const tokens = argumentTokens(arg.expression);
      for (const [name, origins] of held) {
        if (origins.size === 0 || !handsOn(tokens, i => readsName(tokens, i, name)) || [...origins].some(o => this.testedBefore(o, line))) continue;
        this.follow(callee, position, read, [{ name: callee.method.name, line }]);
        return;
      }
    });
  }

  private indentOf(line: number): number {
    return /^\s*/.exec(this.lines[line - 1] ?? '')![0].length;
  }

  /**
   * What the assignment on `line`, if there is one, changes about the names
   * that hold the value. `mayBeSkipped`: it stands further in than the read,
   * as in `if n == "" { n = "x" }`, so a name that held the value still may.
   */
  private readAssignment(line: number, held: Map<string, ReadonlySet<string>>, mayBeSkipped: boolean): void {
    const tokens = goTokens((this.lines[line - 1] ?? '').replace(/\+=/, ' = + '));
    const at = tokens.findIndex(t => t === '=' || t === ':=');
    const target = tokens[at - 1];
    if (at < 1 || !isName(target) || tokens[at - 2] === '.') {
      // `fill(&n)`, `n, err = other()`.
      for (const name of [...held.keys()]) if (tokens.some((t, i) => t === name && (tokens[i - 1] === '&' || (i < at && tokens[i - 1] !== '.')))) held.set(name, NOTHING);
      return;
    }
    const value = tokens.slice(at + 1);
    const origins = new Set<string>();
    for (const [name, from] of held) if (handsOn(value, i => readsName(value, i, name))) for (const o of from) origins.add(o);
    const isOne = tokens[at - 2] !== ',';
    if (!mayBeSkipped) for (const name of tokens.slice(0, isOne ? at - 1 : at)) held.set(name, NOTHING);
    if (origins.size > 0 && isOne) held.set(target, origins.add(target));
    else if (!mayBeSkipped && value[0] !== '+') held.set(target, NOTHING);
  }

  private callsAt(line: number): readonly CallInfo[] {
    if (!this.callsByLine) {
      this.callsByLine = new Map();
      for (const call of this.ir.calls) {
        const row = this.callsByLine.get(call.location.line);
        if (row) row.push(call); else this.callsByLine.set(call.location.line, [call]);
      }
    }
    return this.callsByLine.get(line) ?? [];
  }

  private followReads(byName: ReadonlyMap<string, TaintSource[]>, wanted: (s: TaintSource) => boolean): void {
    if (byName.size === 0) return;
    for (const call of this.ir.calls) {
      const callee = this.calleeOf(call);
      if (!callee) continue;
      call.arguments.forEach((arg, position) => {
        const tokens = argumentTokens(arg.expression);
        for (const [name, reads] of byName) {
          const read = tokens.includes(name) ? this.readIn(call, reads.filter(wanted)) : undefined;
          if (!read || !handsOn(tokens, i => tokens[i] === name && tokens[i + 1] === '(')) continue;
          if (this.testedBefore(arg.expression ?? '', call.location.line)) continue;
          this.follow(callee, position, read, [{ name: callee.method.name, line: call.location.line }]);
        }
      });
    }
  }

  /** The read of `reads` that stands in `call`: on its line, or on a further line of its arguments. */
  private readIn(call: CallInfo, reads: readonly TaintSource[]): TaintSource | undefined {
    const first = call.location.line;
    const last = first + call.arguments.reduce((n, a) => n + 1 + (a.expression ?? '').split('\n').length, 0);
    const near = reads.filter(s => s.line >= first && s.line <= last);
    return near.reduce<TaintSource | undefined>((a, b) => (a === undefined || b.line < a.line ? b : a), undefined);
  }

  /** The function or method of this file that `call` runs. */
  private calleeOf(call: CallInfo): GoFunction | undefined {
    const named = this.functionsNamed.get(call.method_name);
    if (!named) return undefined;
    const isFree = (f: GoFunction): boolean => goMethodReceiver(this.lines[f.method.start_line - 1] ?? '') === undefined;
    if (!call.receiver) return named.find(isFree);
    const type = named.some(f => f.type.name === call.receiver) ? call.receiver : this.typeOfName(call);
    return type ? named.find(f => f.type.name === type && !isFree(f)) : undefined;
  }

  /** The type of the local or parameter a method is called on. */
  private typeOfName(call: CallInfo): string | undefined {
    const caller = this.functionAt(call.location.line)?.method;
    const receiver = call.receiver!;
    if (!caller || !isName(receiver)) return undefined;
    for (let line = call.location.line; line > caller.start_line; line--) {
      const bound = goDeclarationsOf(this.lines[line - 1] ?? '', receiver);
      if (bound.length === 0) continue;
      const last = bound[bound.length - 1]!;
      return last.kind === 'type' ? goNamedType(last.text)?.name : undefined;
    }
    return goNamedType(caller.parameters.find(p => p.name === receiver)?.type)?.name;
  }

  private functionAt(line: number): GoFunction | undefined {
    return this.functions.find(f => f.method.start_line <= line && line <= f.method.end_line);
  }

  /**
   * Is `value` tested in the function above `line`, other than for being empty
   * or for its length? `if !valid(r.FormValue("c")) { return }` may well
   * refuse the bad ones.
   */
  private testedBefore(value: string, line: number): boolean {
    const first = this.functionAt(line)?.method.start_line ?? line;
    const text = value.replace(/\s+/g, '');
    for (const { line: l, head } of this.testsFrom(first)) {
      if (l >= line) break;
      for (let at = head.indexOf(text); at >= 0; at = head.indexOf(text, at + 1)) {
        const before = head.slice(0, at);
        const after = head.slice(at + text.length);
        if (/[\w.]$/.test(before) || /^\w/.test(after)) continue;
        if (!/^[!=]=""/.test(after) && !before.endsWith('len(')) return true;
      }
    }
    return false;
  }

  /** The conditions written from `first`, the start of a function, to its end. */
  private testsFrom(first: number): readonly { line: number; head: string }[] {
    let tests = this.testsByFunction.get(first);
    if (!tests) {
      tests = [];
      const last = this.functionAt(first)?.method.end_line ?? first;
      for (let line = first; line <= last; line++) {
        const test = /(?:^|\W)(?:if|switch)\s(.*)/.exec(this.lines[line - 1] ?? '');
        if (test) tests.push({ line, head: test[1]!.replace(/\s+/g, '') });
      }
      this.testsByFunction.set(first, tests);
    }
    return tests;
  }

  private follow(callee: GoFunction, position: number, read: TaintSource, calls: HandedRead['calls']): void {
    const param = callee.method.parameters[position];
    if (!param || !isName(param.name) || param.name === '_' || NO_TEXT.test(param.type ?? '')) return;
    const line = param.line ?? callee.method.start_line;
    const key = `${line}:${param.name}`;
    if (this.found.has(key)) return;
    this.found.set(key, {
      parameter: {
        type: read.type, location: `Go parameter ${param.name} in ${callee.method.name}`, severity: read.severity,
        line, confidence: read.confidence, variable: param.name, in_method: callee.method.name,
      },
      read, calls,
    });
    if (calls.length >= MAX_CALLS) return;
    for (const call of this.ir.calls) {
      if (call.location.line <= callee.method.start_line || call.location.line > callee.method.end_line) continue;
      const next = this.calleeOf(call);
      if (!next || this.writtenBefore(callee.method, param.name, call.location.line)) continue;
      call.arguments.forEach((arg, i) => {
        const tokens = argumentTokens(arg.expression);
        if (!handsOn(tokens, k => readsName(tokens, k, param.name))) return;
        if (this.testedBefore(param.name, call.location.line)) return;
        this.follow(next, i, read, [...calls, { name: next.method.name, line: call.location.line }]);
      });
    }
  }

  /** Is the parameter given another value between the start of `method` and `line`? */
  private writtenBefore(method: MethodInfo, name: string, line: number): boolean {
    for (let l = method.start_line + 1; l < line; l++) {
      const tokens = goTokens(this.lines[l - 1] ?? '');
      const assigns = tokens.findIndex(t => t === '=' || t === ':=');
      if (tokens.some((t, i) => t === name && tokens[i - 1] !== '.' && (i < assigns || tokens[i - 1] === '&'))) return true;
    }
    return false;
  }
}

function fromRead(flow: TaintFlowInfo, { read, calls }: HandedRead): TaintFlowInfo {
  return {
    ...flow,
    source_line: read.line,
    source_type: read.type,
    path: [
      { variable: read.location, line: read.line, type: 'source' },
      ...calls.map(c => ({ variable: `call to ${c.name}()`, line: c.line, type: 'use' as const })),
      ...flow.path.slice(1),
    ],
    confidence: flow.confidence * 0.85,
  };
}
