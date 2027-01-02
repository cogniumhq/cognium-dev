/**
 * Java: can a parameter of a method reach a call inside it?
 *
 * A tainted argument is handed to `load(connection, table)`, and `load` runs
 * `connection.prepareStatement(sql)` on a text of its own: the two have
 * nothing in common. The names the call reads are followed backwards through
 * the statements that give them a value. Everything a statement mentions
 * counts as read by it, so the answer "no" is certain and "yes" is not.
 */
import type { CallInfo, TypeInfo } from '../types/index.js';

interface MethodRange {
  parameters: ReadonlyArray<{ name: string; position: number }>;
  startLine: number;
  endLine: number;
}

/** Strings, text blocks and comments blanked out, line breaks kept. */
function codeOnly(text: string): string {
  return text.replace(/"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\/\/[^\n]*|\/\*[\s\S]*?\*\//g,
    m => m.replace(/[^\n]/g, ' '));
}

/** `SQL`, `Sql`: a name with a capital that is neither called nor the owner of what follows. */
const NAME_IN_CAPITALS_RE = /(?<![\w$.])[A-Z_$][\w$]{0,80}(?![\w$]|\s{0,20}[.(<])/;

const KEYWORDS: ReadonlySet<string> = new Set([
  'new', 'return', 'if', 'else', 'for', 'while', 'try', 'catch', 'final', 'var', 'null', 'true', 'false', 'throw', 'instanceof',
  'switch', 'case', 'default', 'int', 'long', 'boolean', 'double', 'float', 'short', 'byte', 'char', 'yield', 'do', 'finally',
]);

/** The values a piece of code reads: names that are no call, type, member or keyword. */
function namesIn(code: string): string[] {
  const names: string[] = [];
  for (const m of code.matchAll(/(?<![\w.])([a-z_$][\w$]*)(?!\w|\s*\()/g)) if (!KEYWORDS.has(m[1])) names.push(m[1]);
  return names;
}

/** `"date"`, `"a" + "b"`, `12`, `null`, `true`: an argument that is written out, and so carries no value from elsewhere. */
function isWrittenOut(argument: { expression?: string; variable?: string | null }): boolean {
  const text = (argument.expression ?? '').trim();
  if (!text || argument.variable) return false;
  return !/[\p{L}_$]/u.test(codeOnly(text).replace(/\b(?:true|false|null|0[xX][\da-fA-F_]+[lL]?|\d[\d_.]*[lLfFdD]?)\b/g, ' '));
}

/**
 * The positions of the parameters a call may hand a value to, or null when its
 * arguments are all written out. A call that cannot be told from another one on
 * its line gives every position.
 */
export function javaParametersHandedAValue(calls: readonly CallInfo[], callLine: number, method: MethodRange & { name: string }): number[] | null {
  const every = method.parameters.map(p => p.position);
  const at = calls.filter(c => c.location.line === callLine && c.method_name === method.name);
  if (at.length !== 1 || at[0].arguments.length === 0) return every;
  const last = method.parameters.length - 1;
  // `run(String... words)`: the last parameter takes the rest of the arguments.
  const handed = new Set(at[0].arguments.filter(a => !isWrittenOut(a)).map(a => Math.min(a.position, last)));
  return handed.size === 0 ? null : every.filter(p => handed.has(p));
}

/** Can what the call on `callLine` hands to `method` reach the sink in it? `run("date", n)` hands nothing to the first parameter. */
export type JavaParamReach = (method: MethodRange & { name: string }, callLine: number, sink: { line: number; method?: string; argPositions?: number[] }) => boolean;

export function makeJavaParamReach(code: string, types: readonly TypeInfo[], calls: readonly CallInfo[]): JavaParamReach {
  const lines = codeOnly(code).split('\n');
  const own = new Set(types.flatMap(t => t.methods.map(m => m.name)));
  const fields = new Set(types.flatMap(t => (t.fields ?? []).filter(f => !(f.modifiers.includes('static') && f.modifiers.includes('final'))).map(f => f.name)));
  const statements = new Map<number, Array<{ text: string; names: string[]; opens: boolean }>>();
  const cache = new Map<string, boolean>();

  /** Does the code call a method of this file, or read a field? What those hold is not followed. */
  const leavesMethod = (text: string, names: readonly string[], local: ReadonlySet<string>): boolean => {
    if (/\bthis\b|\bsuper\b/.test(text)) return true;
    if (names.some(n => fields.has(n) && !local.has(n))) return true;
    for (const m of text.matchAll(/(?<![\w.])([a-z_]\w*)\s*\(/g)) if (own.has(m[1])) return true;
    return false;
  };

  const reaches = (method: MethodRange, taintedArgs: readonly number[], sink: { line: number; method?: string; argPositions?: number[] }): boolean => {
    const tainted = method.parameters.filter(p => taintedArgs.length === 0 || taintedArgs.includes(p.position)).map(p => p.name);
    if (tainted.length === 0 || tainted.length > 0 && !sink.method) return true;
    const at = calls.filter(c => c.location.line === sink.line && (c.method_name === sink.method || c.method_name.endsWith(`.${sink.method}`)));
    if (at.length !== 1 || at[0].arguments.length === 0 || !sink.argPositions?.length) return true;
    const read = codeOnly(at[0].arguments.filter(a => sink.argPositions!.includes(a.position)).map(a => a.expression ?? a.variable ?? '').join(' , '));
    if (!read.trim()) return !at[0].arguments.every(a => /^"[^"]*"$/.test((a.expression ?? '').trim()));

    let parts = statements.get(method.startLine);
    if (!parts) {
      parts = lines.slice(method.startLine - 1, method.endLine).join('\n').split(/([;{}])/).flatMap((text, i, all) => (i % 2 ? [] : [{ text, names: namesIn(text), opens: all[i + 1] === '{' }]));
      statements.set(method.startLine, parts);
    }
    const local = new Set(method.parameters.map(p => p.name));
    for (const p of parts) for (const m of p.text.matchAll(/(?:\bvar|[\w>\]])\s+([a-z_]\w*)\s*(?:=(?!=)|:|$)/g)) local.add(m[1]);

    const first = namesIn(read);
    // `exec(SQL)` and `exec(q.text)`: what a name in capitals or a field of an object holds is not followed.
    if (NAME_IN_CAPITALS_RE.test(read) || first.some(n => new RegExp(`(?<![\\w.])${n.replace(/\$/g, '\\$&')}\\s*\\.\\s*\\w+(?!\\w|\\s*\\()`).test(read))) return true;
    if (leavesMethod(read, first, local)) return true;
    const sinkCall = `${at[0].method_name}(${(at[0].arguments[0].expression ?? '').trim()}`;
    const wanted = new Set(first);
    const used = new Set<number>();
    for (const name of wanted) {
      if (tainted.includes(name)) return true;
      const gives = new RegExp(`(?<![\\w.])${name.replace(/\$/g, '\\$&')}\\s*(?:\\[[^=;]*\\]\\s*)?(?:(?:[-+*/%|&^]|<<|>>>?)?=(?!=)|:(?!:)|->|,[^;]*->|\\)\\s*->|\\.\\s*\\w+\\s*\\(|$)|\\w>?\\s+${name.replace(/\$/g, '\\$&')}\\s*(?:\\)|&&|\\|\\||,)|[(,]\\s*${name.replace(/\$/g, '\\$&')}\\s*[,)]`);
      const assigned = new RegExp(`(?<![\\w.])${name.replace(/\$/g, '\\$&')}\\s*=(?!=)`);
      for (const [i, part] of parts.entries()) {
        // The sink reads the name; it gives it nothing.
        if (part.text.includes(sinkCall) && !assigned.test(part.text)) continue;
        // The head of the method gives a parameter no value.
        if (i === 0 || used.has(i) || !part.names.includes(name) || !gives.test(part.text)) continue;
        used.add(i);
        // `cmd = { "sh", name }`, `map(x -> { return … })`: the value goes on behind the brace.
        if (part.opens && !/^\s*(?:if|for|while|else|try|catch|synchronized|do)\b/.test(part.text)) return true;
        if (leavesMethod(part.text, part.names, local)) return true;
        for (const n of part.names) wanted.add(n);
      }
    }
    return false;
  };

  return (method, callLine, sink) => {
    const taintedArgs = javaParametersHandedAValue(calls, callLine, method);
    if (taintedArgs === null) return false;
    const key = `${method.startLine}:${taintedArgs.join(',')}:${sink.line}:${sink.method ?? ''}`;
    let answer = cache.get(key);
    if (answer === undefined) cache.set(key, answer = reaches(method, taintedArgs, sink));
    return answer;
  };
}
