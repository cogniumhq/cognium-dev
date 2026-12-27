/**
 * Python: `send_from_directory(ROOT, name)` hands out any file when `ROOT` is
 * the root of the disk or of the program (#1919). Flask keeps `name`
 * below the directory, so it only counts there.
 *
 *   ROOT = "/"
 *   FILES = ROOT
 *
 * A name is followed through the assignments of the file: an alias, a class
 * attribute, `app.config[…]`. One that comes from another module is not known,
 * and does not count.
 */

import type { CallInfo, TaintSink } from '../types/index.js';
import { balancedEnd, expressionAt } from './passes/_source-text.js';
import { pythonCodeOnly } from './python-imported-name.js';
import { pythonBlocks, type PythonBlock } from './python-name-values.js';

/** `"/"`, `"."`, `os.sep`, `os.getcwd()`, `app.root_path`, and what `os.path.dirname(__file__)` rests on. */
const WHOLE = /^(?:[rRuU]?(["'])(?:[A-Za-z]:)?[\\/.]*\1|os\.(?:sep|curdir|pardir)|(?:os\.getcwd|(?:pathlib\.)?Path\.cwd)\(\)|(?:\w+\.)+root_path|__file__)$/;
const SAME = /^(?:(.*)\.(?:parent|resolve\(\)|absolute\(\))|(?:str|(?:pathlib\.)?(?:Pure)?(?:Posix)?Path|os\.fspath|os\.path\.(?:abspath|realpath|normpath|dirname))\((.*)\)|\((.*)\))$/s;
/** `app.config["FILES"]`, `current_app.config.get("FILES")` */
const CONFIG = /^(?:\w+\.)*config(?:\[\s*(["'])(\w+)\1\s*\]|\.get\(\s*(["'])(\w+)\3\s*(?:,.*)?\))$/s;

/** Is this the root of the disk or of the program, which holds more than files to hand out? */
export function isWholeDirectory(expr: string): boolean {
  return WHOLE.test(withoutSteps(expr));
}

/** `Path(ROOT).resolve()` names the same directory as `ROOT`, or one above it. */
function withoutSteps(expr: string): string {
  let e = expr.trim();
  for (let m; (m = SAME.exec(e));) e = (m[1] ?? m[2] ?? m[3])!.trim();
  return e;
}

/** Names followed for one directory. */
const MAX_STEPS = 20;

/** A value that is given to a name, and whether it is given on every way through its block. */
interface Given { at: number; line: number; always: boolean }

class Directories {
  private readonly code: string;
  private readonly blank: string;
  private readonly starts: number[] = [0];
  private readonly functions: PythonBlock[];
  private readonly classes: PythonBlock[];
  private steps = 0;

  constructor(source: string) {
    this.code = pythonCodeOnly(source, 'keep');
    this.blank = pythonCodeOnly(source);
    for (let i = this.blank.indexOf('\n'); i >= 0; i = this.blank.indexOf('\n', i + 1)) this.starts.push(i + 1);
    this.functions = pythonBlocks(this.blank, 'def');
    this.classes = pythonBlocks(this.blank, 'class');
  }

  offset(line: number, column: number): number {
    return (this.starts[line - 1] ?? 0) + column;
  }

  /** Is `expression`, read at the offset `at`, the root of the disk or of the program? */
  isWhole(expression: string, at: number): boolean {
    this.steps = 0;
    return this.whole(expression, at);
  }

  private whole(expression: string, at: number): boolean {
    if (++this.steps > MAX_STEPS) return false;
    const e = withoutSteps(expression);
    if (WHOLE.test(e)) return true;
    return this.valuesOf(e, at).some(v => this.whole(expressionAt(this.code, v.at), v.at));
  }

  private valuesOf(e: string, at: number): Given[] {
    const line = this.lineOf(at);
    if (/^[A-Za-z_]\w*$/.test(e)) return this.ofName(e, at, line);
    const config = CONFIG.exec(e);
    if (config) return this.ofConfig((config[2] ?? config[4])!);
    const attribute = /^((?:\w+\.)*(\w+))\.(\w+)$/.exec(e);
    return attribute ? this.ofAttribute(attribute[1]!, attribute[3]!, line) : [];
  }

  /** The values that the name can have here: those of the function around it, else those of the module. */
  private ofName(name: string, at: number, line: number): Given[] {
    const given = this.assigned(name);
    const isGlobal = new RegExp(`\\bglobal[ \\t][^\\n]*\\b${name}\\b`);
    for (const f of this.around(this.functions, line)) {
      const own = given.filter(v => this.around(this.functions, v.line)[0] === f);
      if (own.length > 0 && !isGlobal.test(this.textOf(f))) return this.last(own, at);
      // `def files(root="/"):`
      const param = new RegExp(`[(,][ \\t\\n]*${name}[ \\t]*(?=[:=,)])(?::[^=,()]*)?(=?)`).exec(f.head);
      if (param) {
        const value = f.at + param.index + param[0].length;
        return param[1] ? [{ at: value, line: this.lineOf(value), always: false }] : [];
      }
    }
    const outside = given.filter(v => {
      const f = this.around(this.functions, v.line)[0];
      return f ? isGlobal.test(this.textOf(f)) : this.around(this.classes, v.line).length === 0;
    });
    const inFunction = this.around(this.functions, line).length > 0;
    return this.last(outside, inFunction ? Infinity : at);
  }

  /** `self.root`, `Config.ROOT`, `settings.ROOT` */
  private ofAttribute(object: string, name: string, line: number): Given[] {
    const own = /^(?:self|cls)$/.test(object);
    const owner = own ? this.around(this.classes, line)[0] : this.classes.find(c => c.name === object);
    const isIn = (b: PythonBlock, v: Given): boolean => b.from <= v.line && v.line <= b.to;
    const set = this.assigned(own ? '(?:self|cls)\\.' + name : `${object.replace(/\./g, '\\.')}\\.${name}`)
      .filter(v => !own || (owner !== undefined && isIn(owner, v)));
    return owner ? [...set, ...this.ofClass(owner, name)] : set;
  }

  private ofClass(owner: PythonBlock, name: string): Given[] {
    return this.assigned(name).filter(v => this.around(this.classes, v.line)[0] === owner
      && !this.around(this.functions, v.line).some(f => f.from > owner.from));
  }

  /** `app.config["FILES"] = …`, `app.config.update(FILES=…)`, `FILES = …` of a class or module for `from_object`. */
  private ofConfig(key: string): Given[] {
    const out: Given[] = [];
    const add = (at: number): void => { out.push({ at, line: this.lineOf(at), always: false }); };
    const inCode = (m: RegExpMatchArray): boolean => this.blank[m.index!] === this.code[m.index!];
    for (const m of this.code.matchAll(new RegExp(`config\\[[ \\t]*(["'])${key}\\1[ \\t]*\\][ \\t]*=(?!=)|config\\.setdefault\\([ \\t]*(["'])${key}\\2[ \\t]*,`, 'g'))) {
      if (inCode(m)) add(m.index + m[0].length);
    }
    for (const m of this.code.matchAll(/config\.(?:update|from_mapping)\(/g)) {
      if (!inCode(m)) continue;
      const from = m.index + m[0].length - 1;
      const given = this.code.slice(from, balancedEnd(this.code, from));
      for (const k of given.matchAll(new RegExp(`[({,\\s](?:${key}[ \\t]*=(?!=)|(["'])${key}\\1[ \\t]*:)`, 'g'))) add(from + k.index + k[0].length);
    }
    if (/\bfrom_object\b/.test(this.blank)) {
      out.push(...this.assigned(key).filter(v => this.around(this.functions, v.line).length === 0));
    }
    return out;
  }

  /** The values of `name = …` and `name: T = …` in a statement; `name` is a pattern. */
  private assigned(name: string): Given[] {
    return [...this.blank.matchAll(new RegExp(`(^[ \\t]*|[;:][ \\t]*)(?:[A-Za-z_][\\w.]*[ \\t]*=[ \\t]*)*${name}[ \\t]*(?::[^=\\n]*)?=(?!=)(?:[ \\t]*[A-Za-z_][\\w.]*[ \\t]*=(?!=))*`, 'gm'))].map(m => {
      const at = m.index + m[0].length;
      const line = this.lineOf(m.index);
      const indent = m[0].length - m[0].trimStart().length;
      const block = [...this.around(this.functions, line), ...this.around(this.classes, line)].sort((a, b) => b.from - a.from)[0];
      const first = block ? this.firstIndent(block) : 0;
      return { at, line, always: /^\s*$/.test(m[1]!) && indent === first };
    });
  }

  /** Without the values that a later one replaces before `at`. */
  private last(given: Given[], at: number): Given[] {
    const before = given.filter(v => v.at < at);
    const seen = before.length > 0 ? before : given;
    const from = seen.map(v => v.always).lastIndexOf(true);
    return from > 0 ? seen.slice(from) : seen;
  }

  private firstIndent(block: PythonBlock): number {
    for (let at = this.blank.indexOf(':', block.at + block.head.length); at >= 0;) {
      at = this.blank.indexOf('\n', at);
      if (at < 0) return 0;
      const text = /^[ \t]*(?=[^\s])/.exec(this.blank.slice(at + 1, at + 201));
      if (text) return text[0].length;
      at++;
    }
    return 0;
  }

  /** The blocks around a line, the innermost first. */
  private around(blocks: readonly PythonBlock[], line: number): PythonBlock[] {
    return blocks.filter(b => b.from <= line && line <= b.to).reverse();
  }

  private textOf(block: PythonBlock): string {
    return this.blank.slice(this.starts[block.from - 1], this.starts[block.to] ?? this.blank.length);
  }

  private lineOf(at: number): number {
    let low = 0;
    let high = this.starts.length;
    while (high - low > 1) {
      const middle = (low + high) >> 1;
      if (this.starts[middle]! <= at) low = middle; else high = middle;
    }
    return low + 1;
  }
}

/**
 * The sinks of `send_from_directory(…)` with every argument dangerous where a
 * name for the directory leads to the root of the disk or of the program.
 */
export function pythonWholeDirectorySinks(sinks: TaintSink[], calls: readonly CallInfo[], code: string): TaintSink[] {
  let directories: Directories | undefined;
  return sinks.map(sink => {
    if (sink.type !== 'path_traversal' || sink.method !== 'send_from_directory') return sink;
    const call = calls.find(c => c.location.line === sink.line && c.method_name === sink.method
      && (sink.callColumn === undefined || c.location.column === sink.callColumn));
    if (!call || sink.argPositions?.length === call.arguments.length) return sink;
    const directory = call.arguments.find(a => /^directory\s*=(?!=)/.test(a.expression)) ?? call.arguments[0];
    const given = directory?.expression.replace(/^directory\s*=\s*/, '') ?? '';
    directories ??= new Directories(code);
    return directories.isWhole(given, directories.offset(sink.line, call.location.column ?? 0))
      ? { ...sink, argPositions: call.arguments.map(a => a.position) } : sink;
  });
}
