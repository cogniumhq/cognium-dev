/**
 * Python: the functions of a file, where each of them is used, and the blocks
 * and statements around a line. Lines count from 1.
 */

import { balancedEnd } from './passes/_source-text.js';
import { pythonBlocks, type PythonBlock } from './python-name-values.js';

/** A place that names a function of the file. */
export interface Use {
  line: number;
  /** The arguments when it is called there. */
  arguments?: string[];
  /** The function it is a decorator of, or a dependency in the parameters of. */
  decorates?: PythonBlock;
}

/** Decorators that hand a function to a framework, which calls it: routes, hooks, commands, tasks. */
const ENTRY = /@\s*[\w.]*\b(?:\w*route|get|post|put|patch|delete|head|options|websocket|view\w*|api_view|action|expose|page|endpoint|\w*handler|command|group|cli|\w*task|job|cron|schedule\w*|on|on_\w+|event|listen\w*|receiver|subscribe\w*|consumer|callback|before_\w+|after_\w+|teardown_\w+|middleware|require\w*|login_required|\w+_required|csrf_exempt|permission\w*)\b/;
/** Methods that half of all objects have: `request.args.get` is not the `get` of a view. */
const COMMON_METHOD = /^(?:get|post|put|patch|delete|head|options|pop|read|write|open|close|run|start|stop|send|add|update|append|insert|remove|clear|copy|items|keys|values|index|count|find|join|split|strip|replace|format|encode|decode|execute|commit|save|filter|all|first|load|loads|dump|dumps|parse|match|search|sub|test)$/;

export const indentOf = (line: string): number => line.length - line.trimStart().length;

/** The parts of a list, split at the commas outside of brackets. */
function partsOf(text: string): string[] {
  const parts: string[] = [];
  let from = 0;
  for (let i = 0; i <= text.length; i++) {
    const c = text[i];
    if (c === '(' || c === '[' || c === '{') i = Math.max(i, balancedEnd(text, i) - 1);
    else if (c === ',' || i === text.length) { parts.push(text.slice(from, i).trim()); from = i + 1; }
  }
  return parts.filter(p => p !== '');
}

export class PythonCheckUses {
  /** The innermost function around each line. */
  readonly around: Array<PythonBlock | undefined> = [];
  readonly byDef = new Map<PythonBlock, Use[]>();
  readonly byLine = new Map<number, PythonBlock[]>();
  private readonly rows: string[];
  private readonly defs: PythonBlock[];
  private readonly classes: PythonBlock[];
  private readonly inClass: Array<PythonBlock | undefined> = [];
  /** The first and last line of the statement on each line. */
  private readonly statements: Array<[number, number]> = [];
  private readonly headers: Array<number | undefined> = [];
  private readonly ends: number[] = [];
  private readonly outer = new Map<PythonBlock, PythonBlock>();

  /** @param blank The code with comments and strings blanked. */
  constructor(private readonly blank: string) {
    this.rows = blank.split('\n');
    this.defs = pythonBlocks(blank, 'def');
    this.classes = pythonBlocks(blank, 'class');
    for (const def of this.defs) for (let l = def.from; l <= def.to; l++) this.around[l] = def;
    for (const c of this.classes) for (let l = c.from; l <= c.to; l++) this.inClass[l] = c;
    this.readOuter();
    this.readStatements();
    this.readBlocks();
    this.readUses();
  }

  usesOf(def: PythonBlock): readonly Use[] { return this.byDef.get(def) ?? []; }

  statementAt(line: number): [number, number] { return this.statements[line] ?? [line, line]; }

  statementText(line: number): string {
    const [first, last] = this.statementAt(line);
    return this.rows.slice(first - 1, last).join(' ');
  }

  /** The names that a statement sets: `a`, `self.b`; undefined when it is no assignment. */
  assigned(text: string): string[] | undefined {
    const m = /^\s*([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)\s*(?::[^=]*)?(?:[-+*/|&%]|\/\/)?=(?!=)/.exec(text);
    return m ? m[1]!.split(',').map(t => t.trim().split('.').pop()!) : undefined;
  }

  /** The line of the statement whose block a line is in. */
  headerOf(line: number): number | undefined { return this.headers[this.statementAt(line)[0]]; }

  /** The last line of the block of a header. */
  blockTo(header: number): number { return this.ends[this.statementAt(header)[0]] ?? header; }

  classAround(line: number): PythonBlock | undefined { return this.inClass[line]; }

  /** The class that a function is a method of. */
  classOf(def: PythonBlock): PythonBlock | undefined {
    const own = this.inClass[def.from];
    const outer = this.outerOf(def);
    return own && (!outer || outer.from < own.from) ? own : undefined;
  }

  withSubclasses(own: PythonBlock): PythonBlock[] {
    const out = [own];
    for (const base of out) {
      const named = new RegExp(`[(,.\\s]${base.name}\\s*[,)]`);
      for (const c of this.classes) if (!out.includes(c) && named.test(c.head)) out.push(c);
    }
    return out;
  }

  parametersOf(def: PythonBlock): string[] {
    const names = partsOf(def.head.slice(def.head.indexOf('(') + 1, -1)).map(p => /^\*{0,2}([A-Za-z_]\w*)/.exec(p)?.[1] ?? '').filter(p => p !== '');
    return this.classOf(def) && /^(?:self|cls|mcs)$/.test(names[0] ?? '') ? names.slice(1) : names;
  }

  decoratorsOf(def: PythonBlock): string {
    const out: string[] = [];
    for (let line = def.from - 1; line > 0; line = this.statementAt(line)[0] - 1) {
      const text = this.statementText(line);
      if (text.trim() === '') continue;
      if (!/^\s*@/.test(text)) break;
      out.push(text);
    }
    return out.join('\n');
  }

  /** Does a framework call it, so that its callers in the file are not all there are? */
  isEntry(def: PythonBlock): boolean { return ENTRY.test(this.decoratorsOf(def)); }

  private outerOf(def: PythonBlock): PythonBlock | undefined { return this.outer.get(def); }

  /** The functions around each function; they come in the order of the file. */
  private readOuter(): void {
    const open: PythonBlock[] = [];
    for (const def of this.defs) {
      while (open.length > 0 && open[open.length - 1]!.to < def.from) open.pop();
      if (open.length > 0) this.outer.set(def, open[open.length - 1]!);
      open.push(def);
    }
  }

  private readStatements(): void {
    let depth = 0;
    let first = 1;
    this.rows.forEach((text, i) => {
      for (const c of text) {
        if (c === '(' || c === '[' || c === '{') depth++;
        else if ((c === ')' || c === ']' || c === '}') && depth > 0) depth--;
      }
      if (depth > 0 || /\\\r?$/.test(text)) return;
      const statement: [number, number] = [first, i + 1];
      for (let l = first; l <= i + 1; l++) this.statements[l] = statement;
      first = i + 2;
    });
  }

  private readBlocks(): void {
    const open: Array<{ line: number; indent: number }> = [];
    let last = 0;
    for (let line = 1; line <= this.rows.length; line = this.statementAt(line)[1] + 1) {
      const text = this.rows[line - 1]!;
      if (text.trim() === '') continue;
      const indent = indentOf(text);
      while (open.length > 0 && open[open.length - 1]!.indent >= indent) this.ends[open.pop()!.line] = last;
      this.headers[line] = open[open.length - 1]?.line;
      open.push({ line, indent });
      last = this.statementAt(line)[1];
    }
    for (const { line } of open) this.ends[line] = last;
  }

  private readUses(): void {
    const byName = new Map<string, PythonBlock[]>();
    const put = (name: string, def: PythonBlock): void => { const at = byName.get(name); if (at) at.push(def); else byName.set(name, [def]); };
    for (const def of this.defs) {
      const own = this.classOf(def);
      if (own && def.name === '__init__') put(own.name, def); else put(def.name, def);
    }
    const starts: number[] = [];
    let start = 0;
    for (const text of this.rows) { starts.push(start); start += text.length + 1; }
    let row = 0;
    for (const m of this.blank.matchAll(/[A-Za-z_]\w*/g)) {
      const candidates = byName.get(m[0]);
      if (!candidates) continue;
      while (row + 1 < starts.length && starts[row + 1]! <= m.index) row++;
      const line = row + 1;
      const before = this.blank.slice(starts[row], m.index);
      const after = /^\s*(\S?.?)/.exec(this.blank.slice(m.index + m[0].length, m.index + m[0].length + 80))![1]!;
      // Its definition, a keyword or an assignment, a member of it.
      if (/\b(?:def|class)\s+$/.test(before) || /^=(?!=)/.test(after) || after.startsWith('.')) continue;
      const def = this.meant(m[0], candidates, line, before);
      if (!def) continue;
      const open = m.index + m[0].length + this.blank.slice(m.index + m[0].length).search(/\S/);
      const use: Use = { line, decorates: this.decoratedAt(line, m.index) };
      if (after.startsWith('(')) use.arguments = partsOf(this.blank.slice(open + 1, balancedEnd(this.blank, open) - 1));
      const uses = this.byDef.get(def);
      if (uses) uses.push(use); else this.byDef.set(def, [use]);
      const here = this.byLine.get(line);
      if (here) here.push(def); else this.byLine.set(line, [def]);
    }
  }

  /** Which of the functions of one name is meant at a place. */
  private meant(name: string, candidates: readonly PythonBlock[], line: number, before: string): PythonBlock | undefined {
    if (/\.\s*$/.test(before)) {
      const methods = candidates.filter(c => this.classOf(c));
      const object = before.match(/\w+/g)?.pop();
      const own = /^(?:self|cls|super)$/.test(object ?? '') ? this.inClass[line] : this.classes.find(c => c.name === object);
      const direct = own && methods.find(c => this.classOf(c) === own);
      return direct ?? (methods.length === 1 && (own || !COMMON_METHOD.test(name)) ? methods[0] : undefined);
    }
    const caller = this.around[line];
    const functions = candidates.filter(c => !this.classOf(c) || c.name === '__init__');
    // A function of the caller, or the only one outside.
    const near = functions.filter(c => { const o = this.outerOf(c); return !o || (line >= o.from && line <= o.to); })
      .sort((a, b) => (this.outerOf(b)?.from ?? 0) - (this.outerOf(a)?.from ?? 0));
    const inside = near.filter(c => this.outerOf(c));
    if (inside.length > 0) return inside[0];
    if (near.length !== 1 || (caller && caller !== near[0] && this.parametersOf(caller).includes(name))) return undefined;
    return near[0];
  }

  private decoratedAt(line: number, at: number): PythonBlock | undefined {
    if (/^\s*@/.test(this.statementText(line))) return this.defs.find(d => d.from > line);
    const own = this.around[line];
    return own && at > own.at + 4 + own.name.length && at < own.at + own.head.length ? own : undefined;
  }
}
