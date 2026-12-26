/** What a name stands for in a Python file, read from its imports. */

/** The source with comments and, unless `strings` is `keep`, the text of all strings blanked; offsets kept. */
export function pythonCodeOnly(source: string, strings: 'blank' | 'keep' = 'blank'): string {
  const out: string[] = [];
  let from = 0;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    let end = -1;
    if (ch === '#') {
      end = source.indexOf('\n', i);
      if (end < 0) end = source.length;
    } else if (ch === '"' || ch === "'") {
      const triple = source.startsWith(ch.repeat(3), i);
      end = i + (triple ? 3 : 1);
      while (end < source.length && !(triple ? source.startsWith(ch.repeat(3), end) : source[end] === ch || source[end] === '\n')) {
        end += source[end] === '\\' ? 2 : 1;
      }
      end = Math.min(source.length, end + (triple ? 3 : source[end] === ch ? 1 : 0));
    }
    if (end < 0) continue;
    if (ch !== '#' && strings === 'keep') { i = end - 1; continue; }
    out.push(source.slice(from, i), source.slice(i, end).replace(/[^\n]/g, ' '));
    from = end;
    i = end - 1;
  }
  out.push(source.slice(from));
  return out.join('');
}

/** Matches `from m import …` statements: the module, then the list. */
export const FROM_IMPORT_RE = /^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|(?:[^\n\\]|\\\n)*)/gm;
const IMPORT_RE = /^[ \t]*import[ \t]+([^\n]*)/gm;

/** The code of a file, and what was asked about its names already. */
const filesRead = new WeakMap<readonly string[], { code: string; answers: Map<string, boolean> }>();

/**
 * Does `name` mean `target` (`django.shortcuts.render`) wherever the file uses
 * it? An import has to bind it to that, and nothing else in the file may bind
 * the same name: no other import, function, class, parameter or assignment.
 */
export function pythonNameIsOnly(lines: readonly string[], name: string, target: string): boolean {
  let file = filesRead.get(lines);
  if (!file) filesRead.set(lines, (file = { code: pythonCodeOnly(lines.join('\n')), answers: new Map() }));
  const question = `${name} ${target}`;
  let answer = file.answers.get(question);
  if (answer === undefined) file.answers.set(question, (answer = nameIsOnly(file.code, name, target)));
  return answer;
}

function nameIsOnly(code: string, name: string, target: string): boolean {
  let bound = false;
  const binds = (what: string): boolean => {
    if (what === target) bound = true;
    return what === target;
  };
  for (const m of code.matchAll(FROM_IMPORT_RE)) {
    for (const part of m[2].replace(/[()\\]/g, ' ').split(/[,;]/)) {
      const [member, as, alias] = part.trim().split(/\s+/);
      if (member === '*') { if (`${m[1]}.${name}` === target) bound = true; continue; }
      if ((as === 'as' ? alias : member) === name && !binds(`${m[1]}.${member}`)) return false;
    }
  }
  for (const m of code.matchAll(IMPORT_RE)) {
    for (const part of m[1].split(/[,;]/)) {
      const [module, as, alias] = part.trim().split(/\s+/);
      if (as === 'as' ? alias === name && !binds(module) : module?.split('.')[0] === name) return false;
    }
  }
  if (!bound) return false;
  const rest = code.replace(FROM_IMPORT_RE, '').replace(IMPORT_RE, '');
  if (new RegExp(`\\b(?:def|class|as|global|nonlocal)[ \\t]+${name}\\b`, 'm').test(rest)) return false;
  if (pythonForLoopBinds(rest, name)) return false;
  if (pythonDefOrLambdaBindsParameter(rest, name)) return false;
  if (pythonAssignmentBinds(rest, name)) return false;
  if (new RegExp(`(?<![\\w.])${name}[ \\t]*:=`, 'm').test(rest)) return false;
  return true;
}

function pythonForLoopBinds(code: string, name: string): boolean {
  return new RegExp(`\\bfor\\b[^\\n]*\\b${name}\\b`).test(code);
}

/** Split a line on `=` only at parenthesis/bracket depth zero (not `==`, kwargs, or defaults). */
function pythonSplitTopLevelAssign(line: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (depth === 0 && ch === '=') {
      const prev = line[i - 1];
      const next = line[i + 1];
      if (prev === '=' || prev === '!' || prev === '<' || prev === '>' || next === '=') continue;
      parts.push(line.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(line.slice(start));
  return parts;
}

/** `name = v`, `x = name = v`, or a typed `name: T = v` on one statement line. */
function pythonAssignmentBinds(code: string, name: string): boolean {
  for (const line of code.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = pythonSplitTopLevelAssign(trimmed);
    if (parts.length < 2) continue;
    for (let i = 0; i < parts.length - 1; i++) {
      const lhs = parts[i]!.trim();
      if (pythonAssignmentTargetName(lhs) === name) return true;
    }
  }
  return false;
}

function pythonAssignmentTargetName(lhs: string): string | null {
  const head = lhs.trim();
  if (!head || head.startsWith('(')) return null;
  const beforeAnnot = head.split(/[:=]/)[0].trim();
  const tokens = beforeAnnot.split(/\s+/);
  return tokens[tokens.length - 1] || null;
}

function pythonBalancedSlice(code: string, openIndex: number, openCh: string, closeCh: string): string | null {
  if (code[openIndex] !== openCh) return null;
  let depth = 0;
  for (let i = openIndex; i < code.length; i++) {
    const ch = code[i];
    if (ch === openCh) depth++;
    else if (ch === closeCh) {
      depth--;
      if (depth === 0) return code.slice(openIndex + 1, i);
    }
  }
  return null;
}

/** Parameter named `name` in a def or lambda, including typed signatures and nested parens in defaults. */
function pythonDefOrLambdaBindsParameter(code: string, name: string): boolean {
  for (const m of code.matchAll(/\bdef\s+\w+\s*\(/g)) {
    const openIdx = m.index! + m[0].length - 1;
    const params = pythonBalancedSlice(code, openIdx, '(', ')');
    if (params !== null && pythonParamListContains(params, name)) return true;
  }
  for (const m of code.matchAll(/\blambda[ \t]+/g)) {
    let i = m.index! + m[0].length;
    const start = i;
    let depth = 0;
    for (; i < code.length; i++) {
      const ch = code[i];
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') depth--;
      else if (ch === ':' && depth === 0) {
        if (pythonParamListContains(code.slice(start, i), name)) return true;
        break;
      }
    }
  }
  return false;
}

function pythonParamListContains(params: string, name: string): boolean {
  let depth = 0;
  let start = 0;
  for (let i = 0; i <= params.length; i++) {
    const ch = params[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if ((ch === ',' || i === params.length) && depth === 0) {
      const part = params.slice(start, i).trim();
      if (part && pythonSingleParamName(part) === name) return true;
      start = i + 1;
    }
  }
  return false;
}

function pythonSingleParamName(part: string): string | null {
  const trimmed = part.trim();
  if (!trimmed || trimmed === '/' || trimmed === '*') return null;
  if (trimmed.startsWith('**')) return trimmed.slice(2).split(/[:=]/)[0].trim().split(/\s+/)[0] || null;
  if (trimmed.startsWith('*')) return trimmed.slice(1).split(/[:=]/)[0].trim().split(/\s+/)[0] || null;
  const head = trimmed.split(/[:=]/)[0].trim();
  const tokens = head.split(/\s+/);
  return tokens[tokens.length - 1] || null;
}

function pythonParamListNames(params: string): string[] {
  const names: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i <= params.length; i++) {
    const ch = params[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if ((ch === ',' || i === params.length) && depth === 0) {
      const part = params.slice(start, i).trim();
      const one = part ? pythonSingleParamName(part) : null;
      if (one) names.push(one);
      start = i + 1;
    }
  }
  return names;
}

/**
 * Parameter names on the innermost `def` / `async def` whose body contains `line1`
 * (1-based line in `source`). Undefined when no enclosing `def` is found.
 */
export function pythonEnclosingDefParameterNames(source: string, line1: number): ReadonlySet<string> | undefined {
  const lines = source.split('\n');
  const at = line1 - 1;
  if (at < 0 || at >= lines.length) return undefined;
  let defIdx = -1;
  for (let i = at; i >= 0; i--) {
    if (/^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[i] ?? '')) {
      defIdx = i;
      break;
    }
  }
  if (defIdx < 0) return undefined;
  let chunk = '';
  for (let i = defIdx; i < lines.length; i++) {
    chunk += (i > defIdx ? '\n' : '') + lines[i];
    const open = chunk.indexOf('(');
    if (open < 0) continue;
    const close = pythonBalancedSlice(chunk, open, '(', ')');
    if (close === null) continue;
    return new Set(pythonParamListNames(close));
  }
  return undefined;
}
