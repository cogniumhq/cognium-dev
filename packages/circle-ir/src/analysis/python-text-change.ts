/**
 * What a Python call or slice can bring back into a text that was checked for a
 * path (#1904): after `if '..' in n or n.startswith('/'): abort(400)` the text
 * has no `..` and is no absolute path, but `n.strip()` can start with a `/`
 * again, and `n.replace('_', '.')` can hold `..`.
 */

/**
 * How far a result can be from the checked text; each number includes the ones
 * before it.
 */
export type TextChange = 0 | 1 | 2 | 3 | 4;
/** Nothing that matters to a path: `n.lower()`. */
export const SAME = 0;
/** The text without its end, which starts as before: `n.rstrip()`, `n[:9]`. */
export const SHORTER = 1;
/** Any piece of the text, which can start with a `/` from the middle: `n.strip()`. */
export const PIECE = 2;
/** New separators: `n.replace('\\', '/')`. */
export const SEPARATORS = 3;
/** Any text, with `..` too. */
export const ANY = 4;

export interface TextStep {
  change: TextChange;
  /** The result cannot start with a `/`, whatever the text was: `n.lstrip('/')`. */
  relative?: boolean;
  /** The result is a list of texts. */
  list?: boolean;
}

const same: TextStep = { change: SAME };
const any: TextStep = { change: ANY };

/** Methods of a text, a `Path` or a dict whose result has no new dot or separator. */
const KEEPING_METHOD = /^(?:lower|upper|casefold|title|capitalize|swapcase|encode|copy|resolve|absolute|as_posix|with_suffix|with_name|with_stem|joinpath|relative_to|get|getlist|items|values|keys)$/;
/** Functions that do the same for their arguments. */
const KEEPING_FUNCTION = /^(?:str|Path|PurePath|PosixPath|PurePosixPath|fspath|normpath|normcase|abspath|realpath|dirname|splitext|commonpath|safe_join|with_suffix|with_name|with_stem|quote|quote_plus|copy|deepcopy|list|tuple|set|expanduser)$/;

/** The text of a literal as Python reads it; `undefined` when it is not simple. */
function plain(text: string | undefined): string | undefined {
  if (text === undefined) return undefined;
  const read = text.replaceAll('\\\\', '\0');
  return read.includes('\\') ? undefined : read.replaceAll('\0', '\\');
}

/** `n.replace(old, by)` */
function replaced(old: string | undefined, by: string | undefined): TextStep {
  if (old === undefined || by === undefined || old === '') return any;
  // Of `n.replace('//', '/')` nothing is new.
  if (by === '/' && /^\/+$/.test(old)) return same;
  if (by.includes('.')) return any;
  if (/[\\/]/.test(by)) return { change: SEPARATORS };
  if (by !== '') return same;
  // `..` is not in a checked text, unless the check took it for a name (`a..b`).
  if (old.includes('..')) return { change: SHORTER };
  // Without the `_` of `._.` two dots are left; without its dots nothing is.
  return old === '.' ? { change: PIECE } : any;
}

/** `re.sub(pattern, by, n)` */
function substituted(pattern: string | undefined, by: string | undefined): TextStep {
  if (pattern === undefined || by === undefined || /[.\\]/.test(by)) return any;
  if (by.includes('/')) return by === '/' && /^\/+\+?$/.test(pattern) ? same : { change: SEPARATORS };
  if (by !== '') return same;
  if (/^(?:\^|\\A)(?:\/|\[\\*\/\\*\])[+*]$/.test(pattern)) return { change: PIECE, relative: true };
  return /^(?:\/|\\s)[+*]?\$$/.test(pattern) ? { change: SHORTER } : any;
}

/** What a method of the text itself does to it. */
export function textMethodStep(name: string, args: readonly (string | undefined)[]): TextStep {
  const given = plain(args[0]);
  switch (name) {
    case 'replace': return replaced(given, plain(args[1]));
    case 'rstrip':
    case 'removesuffix': return { change: SHORTER };
    case 'strip':
    case 'lstrip': return { change: PIECE, relative: given?.includes('/') };
    case 'split': return { change: PIECE, relative: given === '/' && args.length === 1, list: true };
    case 'rsplit': return given === '/' ? { change: SHORTER, relative: args.length === 1, list: true } : { change: PIECE, list: true };
    case 'splitlines':
    case 'partition':
    case 'rpartition': return { change: PIECE, list: true };
    case 'removeprefix': return { change: PIECE };
    default: return KEEPING_METHOD.test(name) ? same : any;
  }
}

/** What a function does to a text that it is given; `callee` is written with its receiver. */
export function textFunctionStep(callee: string, args: readonly (string | undefined)[], position: number): TextStep {
  const name = callee.split('.').pop()!;
  if (callee === 're.sub') return position === 2 ? substituted(args[0], args[1]) : any;
  if (callee === 're.split') return position === 1 ? { change: PIECE, list: true } : any;
  if (name === 'join' && /(?:^|\.)path\.join$/.test(callee)) return same;
  if (name === 'joinpath' || callee === 'os.path.split') return same;
  if (name === 'basename') return { change: SAME, relative: true };
  return KEEPING_FUNCTION.test(name) ? same : any;
}

/** `n[1:]`, `n[:9]`, `n[::-1]`, `n[0]`, `form['n']` */
export function subscriptStep(index: string): TextStep {
  if (/^\w*["']/.test(index)) return same;
  const [from, to, step] = index.split(':').map(p => p.trim());
  if (to === undefined) return { change: PIECE };
  if (step !== undefined && step !== '' && step !== '1') return any;
  return { change: from === '' || from === '0' ? SHORTER : PIECE };
}

/** `'%s%s'`, `'{}.{}'`: two values beside each other can make a `..` together. */
export const VALUES_SIDE_BY_SIDE = /%s\.*%s|\}\.*\{/;
