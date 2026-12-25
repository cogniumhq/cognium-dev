/** What a name stands for in a Python file, read from its imports. */

/** The source with comments and the text of all strings blanked, offsets kept. */
function pythonCodeOnly(source: string): string {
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
    out.push(source.slice(from, i), source.slice(i, end).replace(/[^\n]/g, ' '));
    from = end;
    i = end - 1;
  }
  out.push(source.slice(from));
  return out.join('');
}

const FROM_IMPORT_RE = /^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|(?:[^\n\\]|\\\n)*)/gm;
const IMPORT_RE = /^[ \t]*import[ \t]+([^\n]*)/gm;

const codeOf = new WeakMap<readonly string[], string>();

/**
 * Does `name` mean `target` (`django.shortcuts.render`) wherever the file uses
 * it? An import has to bind it to that, and nothing else in the file may bind
 * the same name: no other import, function, class, parameter or assignment.
 */
export function pythonNameIsOnly(lines: readonly string[], name: string, target: string): boolean {
  let code = codeOf.get(lines);
  if (code === undefined) codeOf.set(lines, (code = pythonCodeOnly(lines.join('\n'))));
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
  return !new RegExp(
    `\\b(?:def|class|as|global|nonlocal)[ \\t]+${name}\\b|\\b(?:def[ \\t]+\\w+[ \\t]*\\(|lambda\\b|for\\b)[^():\\n]*\\b${name}\\b|^[ \\t]*(?:[\\w, \\t(]*,[ \\t]*)?${name}[ \\t]*(?:[,:][^\\n=()]*)?=(?!=)|(?<![\\w.])${name}[ \\t]*:=`, 'm',
  ).test(rest);
}
