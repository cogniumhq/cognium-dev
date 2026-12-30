/**
 * Java: a path checked by a helper of the project before it is used.
 *
 *     static void checkInside(Path root, Path p) {
 *       if (p.normalize().startsWith(root)) return;
 *       throw new AccessDeniedException("…");
 *     }
 *     Path target = root.resolve(entry.getName());
 *     checkInside(root, target);
 *     Files.copy(in, target);
 *
 * The inline form (`if (!p.startsWith(root)) throw`) is credited elsewhere.
 * Here the check is a call, so the helper is read first: only a method that
 * normalizes its second value, compares it with the first by
 * `Path.startsWith` and throws otherwise counts, whatever its name. Helpers in
 * the same file are used by the per-file analysis, helpers in another file by
 * the project scan.
 */
import type { CircleIR, TypeInfo } from '../types/index.js';
import { javaLocalDeclaration, javaMethodAt } from './java-sink-evidence.js';

export interface JavaPathCheckHelper {
  className: string;
  packageName: string;
  method: string;
  /** Argument positions of the directory and of the checked path. */
  base: number;
  path: number;
}

const PATH_TYPE_RE = /^(?:java\.nio\.file\.)?Path$/;
const NORMALIZED = String.raw`(?:\s*\.\s*(?:toAbsolutePath|normalize|toRealPath)\s*\(\s*\))`;

/** Comments out, string contents blanked, rows kept. */
function plainCode(text: string): string {
  return text
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/\/\/[^\n]*/g, '')
    .replace(/\/\*(?:[^*]|\*(?!\/))*\*\//g, c => c.replace(/[^\n]/g, ''));
}

/** The methods of a file that reject a path outside a directory. */
export function javaPathCheckHelpers(
  lines: readonly string[], types: readonly TypeInfo[], packageName: string | null | undefined,
): JavaPathCheckHelper[] {
  const out: JavaPathCheckHelper[] = [];
  for (const type of types) {
    for (const m of type.methods) {
      if (m.parameters.length !== 2) continue;
      if (!m.parameters.every(p => PATH_TYPE_RE.test(p.type ?? ''))) continue;
      const text = plainCode(lines.slice(m.start_line - 1, m.end_line).join('\n'));
      if (!text.includes('startsWith')) continue;
      const open = text.indexOf('{');
      if (open < 0) continue;
      const body = text.slice(open + 1);
      for (const [base, path] of [[0, 1], [1, 0]]) {
        const p = m.parameters[path].name, b = m.parameters[base].name;
        const test = String.raw`${p}${NORMALIZED}*\s*\.\s*(?:normalize|toRealPath)\s*\(\s*\)\s*\.\s*startsWith\s*\(\s*${b}${NORMALIZED}*\s*\)`;
        const passes = new RegExp(String.raw`\bif\s*\(\s*${test}\s*\)\s*\{?\s*return\s*;\s*\}?\s*throw\s+new\b[^;]*;\s*\}\s*$`);
        const rejects = new RegExp(String.raw`\bif\s*\(\s*!\s*${test}\s*\)\s*\{?\s*throw\s+new\b`);
        const hit = passes.exec(body) ?? rejects.exec(body);
        if (!hit) continue;
        // Nothing before the test may leave the method, skip the test or change the values.
        const before = body.slice(0, hit.index);
        if (/\b(?:return|try|if|else|for|while|do|switch|catch)\b|->/.test(before)) break;
        if (new RegExp(String.raw`(?<![\w.])(?:${p}|${b})\s*=(?!=)`).test(before)) break;
        // An overload must hand over to this one.
        const overloads = type.methods.filter(o => o !== m && o.name === m.name && o.parameters.length === 2);
        const handsOver = new RegExp(String.raw`(?<![\w.])${m.name}\s*\(`);
        if (!overloads.every(o => {
          const t = plainCode(lines.slice(o.start_line - 1, o.end_line).join('\n'));
          return handsOver.test(t.slice(t.indexOf('{') + 1));
        })) break;
        out.push({ className: type.name, packageName: packageName ?? '', method: m.name, base, path });
        break;
      }
    }
  }
  return out;
}

const NORMALIZING = ['.toAbsolutePath()', '.normalize()', '.toRealPath()'];

/** Text of a base that names the same directory: `root.normalize()` is `root`. */
function baseName(expr: string): string {
  let name = expr.replace(/\s+/g, '');
  for (let tail = NORMALIZING.find(t => name.endsWith(t)); tail; tail = NORMALIZING.find(t => name.endsWith(t))) {
    name = name.slice(0, -tail.length);
  }
  return name;
}

const PATH_BUILDER_RE = /\.\s*resolve(?:Sibling)?\s*\(|\bPaths?\s*\.\s*(?:get|of)\s*\(|\bnew\s+(?:java\.io\.)?File\s*\(/;
const TWO_PATHS_RE = /\bFiles\s*\.\s*(?:copy|move|createLink|createSymbolicLink)\s*\(/;
/** The first argument of `Files.copy(a, b)` and the like on this line; undefined without such a call. */
function firstOfTwoPaths(text: string): string | undefined {
  const call = TWO_PATHS_RE.exec(text);
  if (!call) return undefined;
  const from = call.index + call[0].length;
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') depth--;
    if (depth < 0 || (depth === 0 && text[i] === ',')) return text.slice(from, i).trim();
  }
  return text.slice(from).trim();
}

const MAX_LINES_TO_DECLARATION = 60;

/**
 * Lines on which a path is proven to lie inside its directory: the statement
 * that builds it, and its uses after the check in the same block. A line that
 * builds or names another path is left out.
 */
export function javaPathCheckedLines(
  code: string,
  types: readonly TypeInfo[],
  isHelper: (qualifier: string | undefined, method: string) => JavaPathCheckHelper | undefined,
): Set<number> {
  const covered = new Set<number>();
  const lines = plainCode(code).split('\n');
  const callRe = /^\s*(?:((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(\s*([A-Za-z_][\w.]*(?:\s*\.\s*\w+\s*\(\s*\))*)\s*,\s*([A-Za-z_][\w.]*(?:\s*\.\s*\w+\s*\(\s*\))*)\s*\)\s*;/;
  for (let i = 0; i < lines.length; i++) {
    const call = callRe.exec(lines[i]);
    if (!call) continue;
    // `if (strict)` on the line before, without braces, runs the check only sometimes.
    let last = i - 1;
    while (last >= 0 && lines[last].trim() === '') last--;
    if (last < 0 || !/[;{}]\s*$/.test(lines[last])) continue;
    const helper = isHelper(call[1], call[2]);
    if (!helper) continue;
    const method = javaMethodAt(types, i + 1);
    if (!method) continue;
    const args = [call[3], call[4]];
    const base = baseName(args[helper.base]);
    const name = baseName(args[helper.path]);
    if (!/^[A-Za-z_]\w*$/.test(name)) continue;
    const mention = new RegExp(`(?<![\\w.])${name}(?!\\w)`);
    const assigned = new RegExp(`(?<![\\w.])${name}\\s*=(?!=)`);

    // The declaration: `name = base.resolve(…)`, with no use before the check.
    let decl = -1;
    let used = false;
    for (let l = i - 1; l >= method.start_line - 1 && l >= i - MAX_LINES_TO_DECLARATION; l--) {
      if (assigned.test(lines[l])) { decl = l; break; }
      if (mention.test(lines[l])) { used = true; break; }
    }
    if (decl < 0 || used) continue;
    // Set, not declared: the path is known outside the block too, where the check may not have run.
    if (!new RegExp(`^\\s*(?:final\\s+)?(?:(?:java\\.nio\\.file\\.)?Path|var)\\s+${name}\\s*=(?!=)`).test(lines[decl])) continue;
    let end = decl;
    while (end < i && !lines[end].includes(';')) end++;
    if (end >= i) continue;
    // The check runs whenever the path is built only in the same block: not in
    // an `if`, a loop, a `try` or a lambda that opens in between.
    const between = lines.slice(end, i).join('\n');
    if (between.slice(between.indexOf(';') + 1).includes('{')) continue;
    const statement = lines.slice(decl, end + 1).join('\n');
    const value = statement.slice(statement.search(assigned)).replace(/^\w+\s*=\s*/, '');
    const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!new RegExp(`^${escaped}\\s*\\.\\s*resolve\\s*\\(`).test(value)) continue;
    for (let l = decl; l <= end; l++) covered.add(l + 1);

    let depth = 0;
    for (let l = i + 1; l < method.end_line; l++) {
      const text = lines[l];
      if (assigned.test(text)) break;
      if (depth === 0 && /^\s*\}/.test(text)) break;
      if (mention.test(text) && !PATH_BUILDER_RE.test(text)) {
        const first = firstOfTwoPaths(text);
        if (first === undefined || first === name || isStream(lines, types, first, l + 1)) covered.add(l + 1);
      }
      for (const c of text) {
        if (c === '{') depth++;
        else if (c === '}' && --depth < 0) break;
      }
      if (depth < 0) break;
    }
  }
  return covered;
}

function isStream(lines: readonly string[], types: readonly TypeInfo[], expr: string, line: number): boolean {
  const type = javaLocalDeclaration({ sourceLines: lines, types }, expr, line)?.type ?? '';
  return /InputStream$/.test(type);
}

/**
 * Lines that only hand paths to a helper of the same class
 * (`checkInside(Paths.get(a), Paths.get(b));`): building a `Path` opens
 * nothing, and the helper keeps nothing.
 */
export function javaPathCheckCallLines(code: string, helpers: readonly JavaPathCheckHelper[]): Set<number> {
  const out = new Set<number>();
  const names = new Set(helpers.map(h => h.method));
  if (names.size === 0) return out;
  const argument = String.raw`(?:[A-Za-z_]\w*|Paths?\s*\.\s*(?:get|of)\s*\(\s*[A-Za-z_]\w*\s*\))`;
  const re = new RegExp(String.raw`^\s*([A-Za-z_]\w*)\s*\(\s*${argument}\s*,\s*${argument}\s*\)\s*;\s*$`);
  plainCode(code).split('\n').forEach((l, i) => {
    const m = re.exec(l);
    if (m && names.has(m[1])) out.add(i + 1);
  });
  return out;
}

/** The covered lines of one file for the helpers it declares itself. */
export function javaOwnPathCheckLines(code: string, types: readonly TypeInfo[], packageName?: string | null): Set<number> {
  if (!code.includes('startsWith')) return new Set();
  const helpers = javaPathCheckHelpers(code.split('\n'), types, packageName);
  if (helpers.length === 0) return new Set();
  const covered = javaPathCheckedLines(code, types, (q, m) =>
    helpers.find(h => h.method === m && (q === undefined || q === 'this' || q === h.className)));
  for (const l of javaPathCheckCallLines(code, helpers)) covered.add(l);
  return covered;
}

/**
 * Project scan: drop the path_traversal sinks and flows on lines a helper of
 * another file covers. The helper's class must be the one the file imports,
 * imports statically from, or shares a package with.
 */
export function dropPathsCheckedByProjectHelpers(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, string[]>,
): void {
  const java = fileAnalyses.filter(f => f.analysis.meta.language === 'java');
  const byMethod = new Map<string, JavaPathCheckHelper[]>();
  for (const { file, analysis } of java) {
    const lines = sourceLinesByFile.get(file);
    if (!lines || !lines.some(l => l.includes('.startsWith('))) continue;
    for (const h of javaPathCheckHelpers(lines, analysis.types, analysis.meta.package ?? analysis.types[0]?.package)) {
      byMethod.set(h.method, [...(byMethod.get(h.method) ?? []), h]);
    }
  }
  if (byMethod.size === 0) return;
  for (const { file, analysis } of java) {
    const { taint } = analysis;
    if (!taint.sinks.some(s => s.type === 'path_traversal')) continue;
    if (!analysis.calls.some(c => byMethod.has(c.method_name))) continue;
    const lines = sourceLinesByFile.get(file);
    if (!lines) continue;
    const pkg = analysis.meta.package ?? analysis.types[0]?.package ?? '';
    const ownMethods = new Set(analysis.types.flatMap(t => t.methods.map(m => m.name)));
    const covered = javaPathCheckedLines(lines.join('\n'), analysis.types, (qualifier, method) => {
      const found = (byMethod.get(method) ?? []).filter(h => {
        const cls = h.packageName ? `${h.packageName}.${h.className}` : h.className;
        if (qualifier === undefined) {
          return !ownMethods.has(method)
            && analysis.imports.some(i => i.from_package === cls && (i.imported_name === method || i.is_wildcard));
        }
        if (qualifier === cls) return true;
        if (qualifier !== h.className) return false;
        const imported = analysis.imports.find(i => !i.is_wildcard && i.imported_name === h.className);
        return imported ? imported.from_package === h.packageName : pkg === h.packageName;
      });
      return found.length === 1 ? found[0] : undefined;
    });
    if (covered.size === 0) continue;
    // In place: the project graph holds the same arrays.
    for (let i = taint.sinks.length - 1; i >= 0; i--) {
      if (taint.sinks[i].type === 'path_traversal' && covered.has(taint.sinks[i].line)) taint.sinks.splice(i, 1);
    }
    const flows = taint.flows ?? [];
    for (let i = flows.length - 1; i >= 0; i--) {
      if (flows[i].sink_type === 'path_traversal' && covered.has(flows[i].sink_line)) flows.splice(i, 1);
    }
  }
}
