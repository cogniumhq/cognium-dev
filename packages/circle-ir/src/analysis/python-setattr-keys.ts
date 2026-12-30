/**
 * Python: may the caller pick the attribute that `setattr(obj, key, value)` sets?
 *
 * `for key, value in request.json.items(): setattr(user, key, value)` lets the
 * caller set `is_admin`. The program picks when the key is looked up in a list
 * (`if key in FIELDS`), when the loop runs over names of its own
 * (`for key in FIELDS`), and when a declared model gives the keys
 * (`payload.dict()`, `form.cleaned_data`). A name that is a parameter is left to
 * the callers: `set_flag(topic, "locked")`. `hasattr(user, key)` is no such
 * check: every column passes it.
 */

import { pythonTupleLoopTargets } from './python-loop-targets.js';

/** Data whose keys a schema, a form or a serializer declares. */
const DECLARED_KEYS = /\.(?:dict|model_dump|validated_data|cleaned_data|validated|to_dict|asdict)\b|\basdict\s*\(|[Ss]chema\w*(?:\([^()]*\))?\s*\.\s*load\s*\(|\bparse_args\s*\(/;

const indentOf = (line: string): number => /^\s*/.exec(line)![0].length;

/** Whether the `setattr` call on 1-based `line` gets its name from a list or a model of the program. */
export function setsDeclaredAttribute(lines: readonly string[], line: number): boolean {
  const key = /\bsetattr\s*\([^,()]+,\s*([A-Za-z_]\w*)\s*,/.exec(lines[line - 1] ?? '')?.[1];
  if (!key) return false;
  const inList = new RegExp(`(?<![\\w.])${key}\\s+in\\b`);
  const notInList = new RegExp(`\\bif\\b.*(?<![\\w.])${key}\\s+not\\s+in\\b`);
  const singleLoop = new RegExp(`^\\s*for\\s+${key}\\s+in\\s+(.+?)\\s*:`);
  if (inList.test(lines[line - 1]!.split('setattr')[0]!)) return true;

  const assigned = new RegExp(`^\\s*${key}\\s*(?::[^=]+)?=(?!=)`);
  let indent = indentOf(lines[line - 1]!);
  for (let i = line - 2; i >= 0; i--) {
    const text = lines[i]!;
    if (text.trim() === '' || text.trimStart().startsWith('#')) continue;
    const own = indentOf(text);
    // A refusal above in the same block, or around it: `if key not in FIELDS: continue`.
    if (own <= indent && notInList.test(text) && /\b(?:continue|return|raise|abort|break)\b/.test(`${text} ${lines[i + 1] ?? ''}`)) return true;
    if (own <= indent && assigned.test(text)) return false;
    if (own >= indent) continue;
    indent = own;
    const loop = singleLoop.exec(text)?.[1] ?? pythonTupleLoopTargets(text).find(t => t.name === key)?.from;
    if (loop !== undefined) return hasDeclaredKeys(lines, i, loop);
    if (/^\s*(?:el)?if\b/.test(text) && inList.test(text)) return true;
    // A parameter: what it may be is decided by the callers, not by a request body.
    if (/^\s*(?:async\s+)?def\b/.test(text)) return new RegExp(`(?<![\\w.])${key}\\s*[,:=)]`).test(text);
  }
  return false;
}

/** Whether what the loop on row `row` runs over has keys the program declares. */
function hasDeclaredKeys(lines: readonly string[], row: number, iterable: string): boolean {
  if (DECLARED_KEYS.test(iterable)) return true;
  // A constant by its name, or names written out: `for key in FIELDS`, `for key in ("name", "city")`.
  if (/^(?:[A-Z][A-Z0-9_]*|(?:\w+\.)+[A-Z][A-Z0-9_]*|[[({]\s*["'][^]*)$/.test(iterable)) return true;
  const base = /^[A-Za-z_]\w*/.exec(iterable)?.[0];
  if (!base) return false;
  const assigned = new RegExp(`^\\s*${base}\\s*(?::[^=]+)?=(?!=)\\s*(.*)$`);
  for (let i = row - 1; i >= 0; i--) {
    const value = assigned.exec(lines[i]!)?.[1];
    if (value !== undefined) return DECLARED_KEYS.test(value) || /^[[({]\s*["'][^:]*$/.test(value);
    if (/^\s*(?:async\s+)?def\b/.test(lines[i]!)) return false;
  }
  return false;
}
