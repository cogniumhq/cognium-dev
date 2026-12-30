/**
 * Python: the names a `for` line binds to values of what it runs over.
 *
 * `for key, value in data.items():` binds both to the caller's data when `data`
 * is the caller's, because the caller names the keys as well. In
 * `for i, row in enumerate(rows):` only `row` is, `i` is a count. A `zip(…)` is
 * matched up by position. For any other call the halves are not known, and no
 * name is given.
 */

const LOOP = /^(?:async\s+)?for\s([^:=]+?)\sin\s(.+)$/;
const NAME = /^[\p{L}_][\p{L}\p{N}_]*$/u;

/** Each name, with the text of the part it is taken from; empty for a single name, which has its own rule. */
export function pythonTupleLoopTargets(line: string): Array<{ name: string; from: string }> {
  if (!line.includes(',') || !/^\s*(?:async\s+)?for\b/.test(line)) return [];
  const comment = line.lastIndexOf('#');
  const text = (comment >= 0 && line.slice(0, comment).trimEnd().endsWith(':') ? line.slice(0, comment) : line).trim();
  const loop = text.endsWith(':') ? LOOP.exec(text.slice(0, -1)) : null;
  return loop ? bind(loop[1]!, loop[2]!.trim()) : [];
}

function bind(target: string, iterable: string): Array<{ name: string; from: string }> {
  const names = splitTop(unwrap(target));
  if (names.length < 2) return NAME.test(target.trim()) ? [{ name: target.trim(), from: iterable }] : [];
  const call = /^(enumerate|zip)\s*\(([^]*)\)$/.exec(iterable.trim());
  if (call?.[1] === 'enumerate') return bind(names.slice(1).join(','), splitTop(call[2]!)[0] ?? '');
  if (call?.[1] === 'zip') {
    const parts = splitTop(call[2]!);
    return parts.length === names.length ? names.flatMap((n, i) => bind(n, parts[i]!)) : [];
  }
  const pairs = /\.items\(\s*\)$/.test(iterable.trim());
  if (!pairs && !/^[\w.[\]"']+$/.test(iterable.trim())) return [];
  return names.filter(n => NAME.test(n)).map(name => ({ name, from: iterable }));
}

const unwrap = (text: string): string => /^\s*\(([^]*)\)\s*$/.exec(text)?.[1] ?? text;

/** The parts between the commas outside of brackets. */
function splitTop(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '(' || c === '[') depth++;
    else if (c === ')' || c === ']') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(from, i).trim());
      from = i + 1;
    }
  }
  const last = text.slice(from).trim();
  return last ? [...parts, last] : parts;
}
