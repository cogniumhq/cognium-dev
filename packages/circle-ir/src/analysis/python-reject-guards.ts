/**
 * Python: the lines for which a guard that rejects a value counts:
 *
 *   if name not in ALLOWED:
 *       abort(404)
 *   return open(os.path.join(ROOT, name)).read()   # from here …
 *
 * … to the end of the function that the guard is in, and where that function
 * is used as a check: `check(name)`, `name = checked(raw)`, `@checked`,
 * `@app.before_request`, `dispatch_request`. A guard outside any function
 * counts to the end of the file.
 */

import { pythonCodeOnly } from './python-imported-name.js';
import type { PythonBlock } from './python-name-values.js';
import { PythonCheckUses, indentOf, type Use } from './python-check-uses.js';

/** The rejecting block is looked for in so many lines below the `if`. */
const MAX_BLOCK = 25;
const LEAVES = /\b(return|raise|abort\s*\(|sys\.exit\s*\()/;
const STOPS = /\b(raise|abort\s*\(|sys\.exit\s*\()/;
/** Objects that stand for the request or the program, not for one value. */
const NOT_A_VALUE = /^(?:request|req|self|cls|flask|session|g)$/;
/** Methods that run before the other methods of their class. */
const BEFORE_METHODS = /^(?:dispatch|dispatch_request|prepare|initial|setup|__init__|__post_init__)$/;
/** A function that runs before each request. */
const HOOK = /\b(?:before_(?:app_)?request|before_(?:app_)?first_request|middleware|url_value_preprocessor|pre_request)\b/;
const HOOK_METHOD = /^(?:process_request|process_view|before_request)$/;
/** Calls that make a function a view, a job or a handler: it is no check for others. */
const REGISTERS = /\b(?:add_\w*(?:url_rule|route|handler|command|job|view|task)|path|re_path|url|Route|as_view|connect|subscribe|Thread|Process|Timer|submit|run|register\w*)\s*\(/;

export interface GuardedLines { name: string; lines: number[] }

/** A guard, or a call that is one: the row it is on, the names it tells about. */
interface Check { def: PythonBlock; row: number; names: string[]; stops: boolean }

const range = (from: number, to: number): number[] => Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => from + i);
const wordsIn = (text: string): string[] => text.match(/[A-Za-z_]\w*/g) ?? [];

export class PythonRejectGuards {
  readonly lines: readonly string[];
  private known: PythonCheckUses | undefined;

  constructor(readonly code: string) { this.lines = code.split('\n'); }

  /**
   * Each guard in which `testedIn` finds a value, given the text of a line,
   * and the lines (from 1) that only run when it does not reject. With
   * `helpers`, also the lines that rely on the guarded function as a check,
   * each time under the name the value has there, and those of the functions
   * further below that are called from lines below such guards only.
   */
  linesBelow(testedIn: (text: string) => string | undefined, helpers = true): GuardedLines[] {
    const found: Array<GuardedLines & { row: number }> = [];
    this.lines.forEach((text, row) => {
      const name = testedIn(text);
      const end = name === undefined ? undefined : this.blockEnd(row);
      if (name === undefined || end === undefined) return;
      const def = this.uses().around[row + 1];
      found.push({ name, row, lines: range(end + 2, def?.to ?? this.lines.length) });
      if (!def || !helpers) return;
      const stops = this.lines.slice(row + 1, end + 1).some(l => STOPS.test(l));
      for (const more of this.reliedOn({ def, row, names: wordsIn(name), stops }, name)) found.push({ ...more, row });
    });
    if (helpers && found.length > 0) this.addFunctionsBelow(found);
    return found;
  }

  private uses(): PythonCheckUses {
    return (this.known ??= new PythonCheckUses(pythonCodeOnly(this.code)));
  }

  // --- a function below that only guarded lines call ------------------------

  private addFunctionsBelow(found: Array<GuardedLines & { row: number }>): void {
    const uses = this.uses();
    const all = new Set<number>();
    for (const { lines } of found) for (const line of lines) all.add(line);
    // One function may call the next, so this goes on until none is added.
    const guarded = new Set<PythonBlock>();
    const waiting = new Map([...uses.byDef].filter(([def]) => !uses.isEntry(def)));
    for (let size = -1; size !== guarded.size;) {
      size = guarded.size;
      for (const [def, at] of waiting) {
        // Its calls of itself do not count.
        const outside = at.filter(u => u.line < def.from || u.line > def.to);
        if (outside.length === 0) { waiting.delete(def); continue; }
        if (!outside.every(u => all.has(u.line))) continue;
        waiting.delete(def);
        guarded.add(def);
        for (const line of range(def.from, def.to)) all.add(line);
      }
    }
    if (guarded.size === 0) return;
    for (const { row, lines } of found) {
      const have = new Set(lines);
      const added = new Set<PythonBlock>();
      for (let i = 0; i < lines.length; i++) {
        for (const def of uses.byLine.get(lines[i]!) ?? []) {
          if (!guarded.has(def) || added.has(def) || def.from <= row + 1) continue;
          added.add(def);
          for (const line of range(def.from, def.to)) if (!have.has(line)) { have.add(line); lines.push(line); }
        }
      }
      if (added.size > 0) lines.sort((a, b) => a - b);
    }
  }

  // --- the guarded function as a check ------------------------------------

  /** The lines that only run after the function of the guard has let the value through. */
  private reliedOn(guard: Check, name: string): GuardedLines[] {
    const uses = this.uses();
    const out: GuardedLines[] = [];
    const seen = new Set<string>();
    const queue: Check[] = [guard];
    for (let check = queue.pop(); check; check = queue.pop()) {
      const { def, stops } = check;
      const names = this.madeOf(def, check.row, check.names);
      const key = `${def.from}:${[...names].sort().join()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const parameters = uses.parametersOf(def);
      const covered = parameters.map((p, i) => ({ name: p, i })).filter(p => names.has(p.name));
      /** The value is read there once more: all lines count, for the name it has in the guard. */
      const whole = (from: number, to: number): void => { out.push({ name, lines: range(from, to) }); };
      const wholeFunction = (f: PythonBlock): void => {
        whole(f.from, f.to);
        // `wrapper(name)` stands in front of `view(path)`.
        const own = uses.parametersOf(f);
        for (const { i } of covered) if (own[i] && own[i] !== name) out.push({ name: own[i]!, lines: range(f.from, f.to) });
      };

      if (HOOK.test(uses.decoratorsOf(def)) || (uses.classOf(def) && HOOK_METHOD.test(def.name))) whole(1, this.lines.length);
      const own = uses.classOf(def);
      if (own && BEFORE_METHODS.test(def.name)) {
        const kept = def.name.startsWith('__') ? this.keptIn(def, names) : [];
        for (const c of uses.withSubclasses(own)) {
          whole(c.from, c.to);
          for (const k of kept) if (k !== name) out.push({ name: k, lines: range(c.from, c.to) });
        }
      }

      for (const use of uses.usesOf(def)) {
        if (use.line >= def.from && use.line <= def.to) continue;
        const text = uses.statementText(use.line);
        const caller = uses.around[use.line];
        if (use.decorates) { wholeFunction(use.decorates); continue; }
        if (use.arguments === undefined) {
          const outer = caller && def.from > caller.from && def.to <= caller.to && /^\s*return\b/.test(text) ? caller : undefined;
          if (outer) {
            // `return wrapper`: what the function around it decorates.
            for (const f of this.decoratedBy(outer)) wholeFunction(f);
          } else if (HOOK.test(text)) whole(1, this.lines.length);
          else if (!REGISTERS.test(text)) {
            const around = caller ? undefined : uses.classAround(use.line);
            if (around) whole(around.from, around.to);
            else whole(use.line, caller?.to ?? this.lines.length);
          }
          continue;
        }
        this.afterCall(use, check, names, covered, whole, out, queue, stops);
      }
    }
    return out;
  }

  private afterCall(
    use: Use, check: Check, names: ReadonlySet<string>, covered: ReadonlyArray<{ name: string; i: number }>,
    whole: (from: number, to: number) => void, out: GuardedLines[], queue: Check[], stops: boolean,
  ): void {
    const uses = this.uses();
    const caller = uses.around[use.line];
    const [first, last] = uses.statementAt(use.line);
    const text = uses.statementText(use.line);
    const isAlone = !/^\s*(?:return|if|elif|while|assert|for|with)\b/.test(text) && !uses.assigned(text);
    // `is_plain(name)` answers with False, and nobody asks for the answer.
    if (!stops && isAlone && !/[)\]]\s*(?:or|and)\b|\bif\b/.test(text)) return;
    const from = last + 1;
    let to = caller?.to ?? this.lines.length;
    const branch = !stops && /^\s*(?:if|elif)\b/.test(text);
    if (branch) {
      const end = this.blockEnd(first - 1);
      const inside = uses.blockTo(first);
      // `if ok(n): …` with nothing that leaves counts for its block.
      if (end === undefined) { if (/\bnot\b/.test(text)) return; to = inside; }
    } else to = Math.min(to, this.regionTo(first, to));

    const returned = this.givesBack(check.def, names);
    const given = new Set<string>();
    for (const { name: parameter, i } of covered) {
      const text = use.arguments![i] !== undefined && !/^\w+\s*=(?!=)/.test(use.arguments![i]!) ? use.arguments![i]
        : use.arguments!.find(a => new RegExp(`^${parameter}\\s*=(?!=)`).test(a))?.replace(/^\w+\s*=/, '');
      for (const word of this.valuesIn(text ?? '')) given.add(word);
    }
    if (caller && given.size > 0) {
      queue.push({ def: caller, row: first - 1, names: [...given], stops: stops || (branch && this.lines.slice(first, (this.blockEnd(first - 1) ?? first) + 1).some(l => STOPS.test(l))) });
    }
    const about = new Set(caller ? this.madeOf(caller, first - 1, [...given]) : given);
    const target = uses.assigned(text);
    if (returned || covered.length === 0) for (const t of target ?? []) about.add(t);
    // What the call itself gives, `return redirect(safe(url))`, is checked, too.
    const here = returned || (isAlone && stops) ? range(first, last) : [];
    // A check without an argument, or of a request read written in the call.
    if (covered.length === 0 || (about.size === 0 && !returned)) { whole(here[0] ?? from, to); return; }
    const lines = [...here, ...this.linesWith(from, to, about)];
    for (const name of about.size > 0 ? about : ['']) out.push({ name, lines: [...lines] });
  }

  /** The functions that `def` decorates, also as `@def(…)` when it returns the decorator. */
  private decoratedBy(def: PythonBlock, depth = 0): PythonBlock[] {
    const uses = this.uses();
    return uses.usesOf(def).flatMap(use => {
      if (use.decorates) return [use.decorates];
      const outer = uses.around[use.line];
      return depth < 3 && outer && outer !== def && def.from > outer.from && def.to <= outer.to && /^\s*return\b/.test(uses.statementText(use.line))
        ? this.decoratedBy(outer, depth + 1) : [];
    });
  }

  // --- the values of a function -------------------------------------------

  /** The names in an expression that hold a value: not a function, a member or the request. */
  private valuesIn(text: string): string[] {
    return [...text.matchAll(/(?<![\w.])[A-Za-z_]\w*(?!\w|\s*\()/g)].map(m => m[0]).filter(w => !NOT_A_VALUE.test(w));
  }

  /** `names`, and those they are made of on the rows of `def` above `row`: `u` for `p` after `p = urlparse(u)`. */
  private madeOf(def: PythonBlock, row: number, names: readonly string[]): ReadonlySet<string> {
    const uses = this.uses();
    const out = new Set(names.filter(n => !NOT_A_VALUE.test(n)));
    for (let line = row; line > def.from; line = uses.statementAt(line)[0] - 1) {
      const text = uses.statementText(line);
      if (!uses.assigned(text)?.some(t => out.has(t))) continue;
      const value = text.slice(text.indexOf('=') + 1);
      if (/\b(?:request|req)\b/.test(value)) continue;
      for (const word of this.valuesIn(value)) out.add(word);
    }
    return out;
  }

  /** Does the function return the value: `return url`? */
  private givesBack(def: PythonBlock, names: ReadonlySet<string>): boolean {
    const held = new Set(names);
    return this.linesWith(def.from + 1, def.to, held, held).some(l => /^\s*(?:return|yield)\b/.test(this.lines[l - 1]!));
  }

  /** The attributes that a constructor puts the values into. */
  private keptIn(def: PythonBlock, names: ReadonlySet<string>): string[] {
    return this.lines.slice(def.from, def.to).flatMap(l => {
      const m = /^\s*self\.(\w+)\s*(?::[^=]+)?=(?!=)(.*)$/.exec(l);
      return m && wordsIn(m[2]!).some(w => names.has(w)) ? [m[1]!] : [];
    });
  }

  /** The lines of the statements that read one of the names, or a value made of one. */
  private linesWith(from: number, to: number, names: ReadonlySet<string>, held = new Set(names)): number[] {
    const uses = this.uses();
    const out: number[] = [];
    for (let line = from; line <= to; line++) {
      const [first, last] = uses.statementAt(line);
      const raw = this.lines.slice(first - 1, last).join('\n');
      const target = uses.assigned(uses.statementText(line));
      const value = target && !/[-+*/|&%]=/.test(raw) ? raw.slice(raw.indexOf('=') + 1) : raw;
      const reads = wordsIn(value).some(w => held.has(w));
      for (const t of target ?? []) if (reads) held.add(t); else held.delete(t);
      if (reads) {
        for (const m of raw.matchAll(/\bas\s+(\w+)|\b(\w+)\.(?:append|add|extend|insert|update)\s*\(/g)) held.add((m[1] ?? m[2])!);
        // `for host in hosts`
        for (const loop of raw.split(/\bfor\b/).slice(1)) for (const w of wordsIn(loop.split(/\bin\b/, 1)[0]!)) held.add(w);
        for (let l = line; l <= Math.min(last, to); l++) out.push(l);
      }
      line = Math.max(line, last);
    }
    return out;
  }

  /** The last line that runs only after the statement on `line`: of its block, and past a `try` that does not go on after an error. */
  private regionTo(line: number, to: number): number {
    const uses = this.uses();
    let at = line;
    for (;;) {
      const header = uses.headerOf(at);
      const def = uses.around[line];
      if (header === undefined || (def && header <= def.from)) return to;
      const text = this.lines[header - 1]!;
      if (/^\s*(?:async\s+)?with\b/.test(text) || (/^\s*try\s*:/.test(text) && this.handlersLeave(header))) { at = header; continue; }
      return Math.min(to, uses.blockTo(header));
    }
  }

  private handlersLeave(tryLine: number): boolean {
    const uses = this.uses();
    const indent = indentOf(this.lines[tryLine - 1]!);
    for (let line = uses.blockTo(tryLine) + 1; line <= this.lines.length; line = uses.blockTo(line) + 1) {
      const text = this.lines[line - 1]!;
      if (indentOf(text) !== indent || !/^\s*(?:except|else|finally)\b/.test(text)) return true;
      if (/^\s*except\b/.test(text) && !this.lines.slice(line - 1, uses.blockTo(line)).some(l => LEAVES.test(l))) return false;
    }
    return true;
  }

  /** The last row of the block below the `if` on `row`; undefined when the program goes on after it. */
  private blockEnd(row: number): number | undefined {
    const indent = indentOf(this.lines[row]!);
    let leaves = false;
    for (let j = row + 1; j <= row + MAX_BLOCK && j < this.lines.length; j++) {
      const line = this.lines[j]!;
      if (line.trim() === '') continue;
      if (indentOf(line) <= indent) return leaves ? j - 1 : undefined;
      if (LEAVES.test(line)) leaves = true;
    }
    return leaves ? Math.min(this.lines.length - 1, row + MAX_BLOCK) : undefined;
  }
}
