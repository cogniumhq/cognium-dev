/**
 * C#: is the argument of `new StreamReader(…)` / `new StreamWriter(…)` an open
 * stream, or a path?
 *
 * Both classes have a `(string path)` constructor, which is a path_traversal
 * sink, and a `(Stream)` one, which takes no path at all (cognium-dev#502). The
 * stream is often in a local, a parameter or a field, so a plain name is read
 * from its declaration (cognium-dev#2130).
 *
 * Positive evidence only: an argument not known to be a stream stays a path.
 */
import type { CallInfo } from '../types/index.js';

const NAME_RE = /^(?:this\s*\.\s*)?([A-Za-z_]\w*)$/;

/** Method names that return an open stream: `OpenRead`, `GetStreamAsync`, `OpenReadStream`, … */
const STREAM_METHOD_RE = /^(?:Open(?:Read|Write)?(?:Async)?|\w*Stream(?:Async)?)$/;

/** How many lines a declaration's value is followed over. */
const MAX_VALUE_LINES = 8;

/**
 * Is the argument at `position` recognisably a stream, and not a filesystem path?
 * Used by `SinkPattern.safe_if_stream_arg_at`.
 */
export function argIsStreamExpression(
  call: CallInfo,
  position: number,
  sourceLines?: readonly string[],
): boolean {
  const expr = (call.arguments.find((a) => a.position === position)?.expression ?? '').trim();
  if (!expr) return false;
  if (isStreamValue(expr)) return true;
  const name = NAME_RE.exec(expr)?.[1];
  const declared = name && sourceLines ? declaredAsStream(name, call.location.line, sourceLines) : undefined;
  if (declared !== undefined) return declared;
  // A name with no declaration in the file, whose own words say stream.
  return /^[A-Za-z_][\w.]*$/.test(expr) && /[sS]tream\d*$/.test(expr);
}

/** `new MemoryStream(…)`, `tcp.GetStream()`, `await http.GetStreamAsync(…)`, `Request.Body`, `x.BaseStream`. */
function isStreamValue(text: string): boolean {
  const expr = text
    .replace(/^await\s+/, '')
    .replace(/\.ConfigureAwait\((?:true|false)\)$/, '')
    .trimEnd();
  if (/^new\s+[A-Za-z_][\w.]*Stream\s*\(/.test(expr)) return true;
  if (/\.\s*(?:Body|BaseStream)$/.test(expr)) return true;
  const method = lastCalledMethod(expr);
  return method !== undefined && STREAM_METHOD_RE.test(method);
}

/** The method of the call an expression ends with: `OpenRead` for `File.OpenRead(Path.Join(a, b))`. */
function lastCalledMethod(expr: string): string | undefined {
  if (!expr.endsWith(')')) return undefined;
  let depth = 0;
  for (let i = expr.length - 1; i >= 0; i--) {
    if (expr[i] === ')') depth++;
    else if (expr[i] === '(' && --depth === 0) {
      return /\.\s*([A-Za-z_]\w*)\s*$/.exec(expr.slice(Math.max(0, i - 80), i))?.[1];
    }
  }
  return undefined;
}

/**
 * What the declaration of `name` says: a type that ends in `Stream`, or for
 * `var` a value that is a stream. The nearest declaration at or above the call
 * counts, else the first below it (a field at the end of the class).
 * `undefined` when there is none, or when it is a `var` whose value is not known.
 */
function declaredAsStream(name: string, line: number, sourceLines: readonly string[]): boolean | undefined {
  // `Type name` before `=`, `;`, `,`, `)`, `{` (a property) or `in` (`foreach`).
  const decl = new RegExp(`(?:^|[\\s(,])([A-Za-z_][\\w.]*)(?:<[\\w.,<> ]{0,80}>)?\\??\\s+${name}\\s*(?:(=)(?![=>])|[;,){]|=>|in\\b|$)`);
  const read = (index: number): boolean | undefined | null => {
    const text = sourceLines[index];
    if (!text.includes(name)) return null;
    const m = decl.exec(text);
    if (!m || NOT_A_TYPE.has(m[1])) return null;
    if (m[1] !== 'var') return m[1].endsWith('Stream');
    return m[2] ? isStreamValue(valueAt(sourceLines, index, m.index + m[0].length)) || undefined : undefined;
  };
  for (let i = Math.min(line, sourceLines.length) - 1; i >= 0; i--) {
    const found = read(i);
    if (found !== null) return found;
  }
  for (let i = line; i < sourceLines.length; i++) {
    const found = read(i);
    if (found !== null) return found;
  }
  return undefined;
}

/** Words that stand before a name without being its type. */
const NOT_A_TYPE: ReadonlySet<string> = new Set([
  'return', 'await', 'new', 'in', 'out', 'ref', 'is', 'as', 'not', 'and', 'or', 'throw', 'yield', 'case', 'else', 'when', 'params', 'this',
]);

/** The value that starts at `column`: up to the `;`, or the `)` that closes a `using (…)`. */
function valueAt(sourceLines: readonly string[], index: number, column: number): string {
  let depth = 0;
  let out = '';
  for (let i = index; i < Math.min(index + MAX_VALUE_LINES, sourceLines.length); i++) {
    const text = sourceLines[i];
    for (let j = i === index ? column : 0; j < text.length; j++) {
      const c = text[j];
      if (c === ';') return out.trim();
      if (c === '(') depth++;
      else if (c === ')' && --depth < 0) return out.trim();
      out += c;
    }
    out += ' ';
  }
  return out.trim();
}
