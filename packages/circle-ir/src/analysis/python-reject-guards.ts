/**
 * Python: the lines for which a guard that rejects a value counts:
 *
 *   if name not in ALLOWED:
 *       abort(404)
 *   return open(os.path.join(ROOT, name)).read()   # from here …
 *
 * … to the end of the function that the guard is in. A guard outside any
 * function counts to the end of the file.
 */

import { pythonCodeOnly } from './python-imported-name.js';
import { pythonBlocks, type PythonBlock } from './python-name-values.js';

/** The rejecting block is looked for in so many lines below the `if`. */
const MAX_BLOCK = 25;
const LEAVES = /\b(return|raise|abort\s*\(|sys\.exit\s*\()/;

const range = (from: number, to: number): number[] => Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => from + i);
const indentOf = (line: string): number => line.length - line.trimStart().length;

export class PythonRejectGuards {
  readonly lines: readonly string[];
  private blocks: { around: Array<PythonBlock | undefined>; called: Map<number, PythonBlock[]>; callers: Map<PythonBlock, number[]> } | undefined;

  constructor(readonly code: string) { this.lines = code.split('\n'); }

  /**
   * Each guard in which `testedIn` finds a name, given the text of a line, and
   * the lines (from 1) that only run when it does not reject. With `helpers`,
   * also those of the functions further below that are called from lines below
   * such guards only.
   */
  linesBelow(testedIn: (text: string) => string | undefined, helpers = true): Array<{ name: string; lines: number[] }> {
    const found: Array<{ name: string; row: number; lines: number[] }> = [];
    const all = new Set<number>();
    this.lines.forEach((text, row) => {
      const name = testedIn(text);
      const start = name === undefined ? undefined : this.blockEnd(row);
      if (name === undefined || start === undefined) return;
      const lines = range(start + 2, this.functions().around[row + 1]?.to ?? this.lines.length);
      found.push({ name, row, lines });
      for (const line of lines) all.add(line);
    });
    if (!helpers || found.length === 0) return found;
    const { around, called, callers } = this.functions();
    // One helper may call the next, so this goes on until none is added.
    const guarded = new Set<PythonBlock>();
    for (let size = -1; size !== guarded.size;) {
      size = guarded.size;
      for (const [def, lines] of callers) {
        // Its calls of itself do not count.
        const outside = lines.filter(l => l < def.from || l > def.to);
        if (guarded.has(def) || outside.length === 0 || !outside.every(l => all.has(l))) continue;
        guarded.add(def);
        for (const line of range(def.from, def.to)) all.add(line);
      }
    }
    for (const { row, lines } of guarded.size > 0 ? found : []) {
      const own = around[row + 1];
      if (!own) continue;
      const added = new Set<PythonBlock>();
      for (let i = 0; i < lines.length; i++) {
        for (const def of called.get(lines[i]!) ?? []) {
          if (!guarded.has(def) || added.has(def) || def.from <= own.to) continue;
          added.add(def);
          for (const line of range(def.from, def.to)) lines.push(line);
        }
      }
      if (added.size > 0) lines.sort((a, b) => a - b);
    }
    return found;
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

  /** The functions of the file, the innermost one around each line, and where each is called. */
  private functions(): NonNullable<PythonRejectGuards['blocks']> {
    if (this.blocks) return this.blocks;
    const blank = pythonCodeOnly(this.code);
    const rows = blank.split('\n');
    const defs = pythonBlocks(blank, 'def');
    const around: Array<PythonBlock | undefined> = [];
    const byName = new Map<string, PythonBlock | undefined>();
    for (const def of defs) {
      for (let l = def.from; l <= def.to; l++) around[l] = def;
      // Of two functions with one name it is not known which one a call means.
      byName.set(def.name, byName.has(def.name) || isDecorated(rows, def.from) ? undefined : def);
    }
    const called = new Map<number, PythonBlock[]>();
    const callers = new Map<PythonBlock, number[]>();
    rows.forEach((text, i) => {
      for (const [word] of text.matchAll(/\w+/g)) {
        const def = byName.get(word);
        if (!def || def.from === i + 1) continue;
        const here = called.get(i + 1);
        if (here) here.push(def); else called.set(i + 1, [def]);
        const lines = callers.get(def);
        if (lines) lines.push(i + 1); else callers.set(def, [i + 1]);
      }
    });
    return (this.blocks = { around, called, callers });
  }
}

/** `@app.get("/x")` above a `def`: a framework calls it. */
function isDecorated(rows: readonly string[], line: number): boolean {
  const indent = indentOf(rows[line - 1]!);
  for (let i = line - 2; i >= 0; i--) {
    const text = rows[i]!;
    if (text.trim() === '' || indentOf(text) > indent || /^\s*[)\]}]/.test(text)) continue;
    return /^\s*@/.test(text);
  }
  return false;
}
