/**
 * JS/TS: which function a file exports as the module itself or as `default`.
 */

import { maskLiterals } from './passes/prototype-pollution-pass.js';

/** The start of `module.exports = …`, `exports = module.exports = …`, `export = …` or `export default …`. */
const DEFAULT_EXPORT =
  /^\s*(?:(?:exports\s*=\s*)?module\.exports\s*=(?!=)\s*(?:exports\s*=(?!=)\s*)?|export\s*=\s*|export\s+default\s+)/;

/** Rows after the export that are read for its value: a formatter puts each parameter on its own row. */
const VALUE_ROWS = 10;

/**
 * The name the IR gives the function a JS/TS file exports as a whole: that of
 * `= track`, `= function track (…)` and the first argument of `= wrap(track)`,
 * `default` for a function without a name. Null for anything else.
 */
export function defaultExportName(source: ReadonlyArray<string>): string | null {
  if (!source.some(l => DEFAULT_EXPORT.test(l))) return null;
  const lines = maskLiterals(source.join('\n')).split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    const start = DEFAULT_EXPORT.exec(lines[i]!);
    if (!start) continue;
    const value = [lines[i]!.slice(start[0].length), ...lines.slice(i + 1, i + 1 + VALUE_ROWS)].join(' ').trim();
    const fn = /^(?:async\s+)?function\s*\*?\s*([\w$]*)/.exec(value);
    if (fn) return fn[1] || 'default';
    if (/^(?:async\s*)?(?:\([^()]*\)[^=;]*|[\w$]+\s*)=>/.test(value)) return 'default';
    return /^(?:[\w$.]+\(\s*)?([A-Za-z_$][\w$]*)\s*(?:[;,)]|$|\s)/.exec(value)?.[1] ?? null;
  }
  return null;
}
