/**
 * Java same-file helper returns for `generateFindings` — cognium-dev#387.
 *
 * `generateFindings` pairs a source with a sink whenever the DFG has a
 * def-use chain between them. For Java that chain runs straight through a
 * call: `String bar = doSomething(request, param);` chains `param` into `bar`
 * whatever `doSomething` returns. The taint layer resolves such helpers per
 * method (constant propagation's return analysis) and refuses the flow when
 * the helper cannot hand its parameter back; the scan path did not consult
 * that verdict, so it kept the pairing.
 *
 * This module finds the DFG defs whose whole value is the return of a
 * same-file helper the taint layer resolved as clean for a sink type, so the
 * caller can ask whether EVERY chain from the source to the sink passes
 * through one of them. It is deliberately narrow: anything it cannot resolve
 * (a call on a library or cross-file receiver, an overridable method, an
 * overload without a verdict, a call that is only part of the assigned
 * expression) is not a helper def, and the pairing stays.
 */

import type { DFG, DFGChain, DFGDef, DFGUse, MethodReturnSummary, SinkType, TypeInfo } from '../types/index.js';

/** Def ids whose value is a clean helper return, per sink type. */
export type HelperReturnDefs = (sinkType: SinkType) => ReadonlySet<number>;

/**
 * The text of the statement that starts on `line` (1-based), up to its `;`,
 * or up to the `{` / `}` of a block header (`if (..) {`), so a compound
 * statement does not swallow its body.
 */
function statementAt(lines: readonly string[], line: number): string {
  let text = '';
  let depth = 0;
  for (let i = line - 1; i < lines.length && i < line + 15; i++) {
    const l = lines[i] ?? '';
    for (let j = 0; j < l.length; j++) {
      const ch = l[j];
      if (ch === '"' || ch === '\'') {
        for (j++; j < l.length && l[j] !== ch; j++) if (l[j] === '\\') j++;
        continue;
      }
      if (ch === '/' && l[j + 1] === '/') break;
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if ((ch === ';' || ch === '{' || ch === '}') && depth === 0) return text + l.slice(0, j);
    }
    text += l + ' ';
  }
  return '';
}

/** Index just past the `)` matching the `(` at `open`, or -1. Skips string and char literals. */
function matchParen(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"' || ch === '\'') {
      for (i++; i < s.length && s[i] !== ch; i++) if (s[i] === '\\') i++;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return i + 1;
  }
  return -1;
}

const IDENT = /^[A-Za-z_$][\w$]*/;

/**
 * The assigned expression of `variable` in `stmt`: after the first `=` that
 * follows the variable name and is not part of `==`, `<=`, `>=`, `!=`.
 */
function assignedExpression(stmt: string, variable: string): string | null {
  const at = stmt.search(new RegExp(`(^|[^\\w$.])${variable.replace(/\$/g, '\\$')}\\s*=[^=]`));
  if (at < 0) return null;
  const eq = stmt.indexOf('=', at);
  return stmt.slice(eq + 1).trim();
}

/** Strip a leading `(Type)` cast; `(String) x` -> `x`. */
function stripCast(expr: string): string {
  const m = /^\(\s*[\w$.]+(?:\s*<[\w$.,\s<>?]*>)?(?:\s*\[\s*\])*\s*\)\s*/.exec(expr);
  return m ? expr.slice(m[0].length) : expr;
}

interface HelperCall {
  /** `none` = `foo(..)`, `this` = `this.foo(..)`, `new` = `new T().foo(..)`, `type` = `T.foo(..)`. */
  receiver: 'none' | 'this' | 'new' | 'type';
  typeName?: string;
  method: string;
}

/** Parse an expression that is exactly one call to a same-file candidate, or null. */
function parseWholeCall(expr: string): HelperCall | null {
  let rest = stripCast(expr.trim());
  while (rest.startsWith('(') && matchParen(rest, 0) === rest.length) rest = rest.slice(1, -1).trim();
  let receiver: HelperCall['receiver'] = 'none';
  let typeName: string | undefined;
  if (rest.startsWith('new ')) {
    const m = /^new\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\.\s*/.exec(rest);
    if (!m) return null;
    receiver = 'new';
    typeName = m[1];
    rest = rest.slice(m[0].length);
  } else if (rest.startsWith('this.')) {
    receiver = 'this';
    rest = rest.slice(5).trimStart();
  } else {
    const m = /^([A-Z][\w$]*)\s*\.\s*/.exec(rest);
    if (m) {
      receiver = 'type';
      typeName = m[1];
      rest = rest.slice(m[0].length);
    }
  }
  const name = IDENT.exec(rest);
  if (!name) return null;
  const open = rest.indexOf('(', name[0].length);
  if (open < 0 || rest.slice(name[0].length, open).trim() !== '') return null;
  const close = matchParen(rest, open);
  if (close !== rest.length) return null;
  return { receiver, typeName, method: name[0] };
}

/** Text of a type's declaration header (from its start line to the `{`). */
function typeHeader(lines: readonly string[], t: TypeInfo): string {
  let text = '';
  for (let i = t.start_line - 1; i < lines.length && i < t.start_line + 5; i++) {
    const l = lines[i] ?? '';
    const brace = l.indexOf('{');
    if (brace >= 0) return text + l.slice(0, brace);
    text += l + ' ';
  }
  return text;
}

/**
 * Build the helper-return def index, or `null` when there is nothing to gate
 * (no summaries, no candidate call). Java only; the caller checks the
 * language.
 */
export function buildHelperReturnDefs(
  summaries: readonly MethodReturnSummary[],
  types: readonly TypeInfo[],
  dfg: DFG,
  sourceCode: string,
): HelperReturnDefs | null {
  if (summaries.length === 0) return null;
  const lines = sourceCode.split('\n');

  // A name is resolved only when EVERY declaration of it in the file has a
  // verdict and cannot be overridden from another file: an overload or an
  // override with no verdict may be the one a call reaches.
  const verdictAt = new Map<string, MethodReturnSummary['returns']>();
  for (const s of summaries) verdictAt.set(`${s.method}@${s.line}`, s.returns);
  const declsByName = new Map<string, Array<{ returns: MethodReturnSummary['returns'] | undefined; sealed: boolean }>>();
  const sealedType = new Map<TypeInfo, boolean>();
  for (const t of types) {
    const header = typeHeader(lines, t);
    sealedType.set(t, t.kind === 'enum' || t.is_record === true || /\b(?:private|final)\b/.test(header));
  }
  for (const t of types) {
    for (const m of t.methods ?? []) {
      const sealed =
        sealedType.get(t) === true ||
        (m.modifiers ?? []).some(mod => mod === 'private' || mod === 'static' || mod === 'final');
      const arr = declsByName.get(m.name) ?? [];
      arr.push({ returns: verdictAt.get(`${m.name}@${m.start_line}`), sealed });
      declsByName.set(m.name, arr);
    }
  }
  const nameCleanFor = (name: string, sinkType: SinkType): boolean => {
    const decls = declsByName.get(name);
    if (!decls || decls.length === 0) return false;
    return decls.every(d =>
      d.sealed &&
      (d.returns === 'constant' ||
        d.returns === 'param_independent' ||
        (d.returns === 'html_encoded' && sinkType === 'xss')),
    );
  };

  // Which type a call resolves against.
  const typeDeclares = (t: TypeInfo, name: string): boolean => (t.methods ?? []).some(m => m.name === name);
  const innermostTypeAt = (line: number): TypeInfo | undefined => {
    let best: TypeInfo | undefined;
    for (const t of types) {
      if (line < t.start_line || line > t.end_line) continue;
      if (!best || t.start_line >= best.start_line) best = t;
    }
    return best;
  };
  const typesNamed = (name: string): TypeInfo[] => types.filter(t => t.name === name || t.name.endsWith(`.${name}`) || t.name.endsWith(`$${name}`));

  const candidates: Array<{ defId: number; method: string }> = [];
  for (const d of dfg.defs) {
    if (d.kind !== 'local') continue;
    const expr = assignedExpression(statementAt(lines, d.line), d.variable);
    if (!expr) continue;
    const call = parseWholeCall(expr);
    if (!call) continue;
    if (call.receiver === 'none' || call.receiver === 'this') {
      // Unqualified: the innermost enclosing class must declare it, or the
      // call may reach an inherited method from another file.
      const t = innermostTypeAt(d.line);
      if (!t || !typeDeclares(t, call.method)) continue;
    } else {
      const named = typesNamed(call.typeName ?? '');
      if (named.length !== 1 || !typeDeclares(named[0], call.method)) continue;
    }
    candidates.push({ defId: d.id, method: call.method });
  }
  if (candidates.length === 0) return null;

  const cache = new Map<SinkType, ReadonlySet<number>>();
  return (sinkType: SinkType) => {
    let set = cache.get(sinkType);
    if (!set) {
      set = new Set(candidates.filter(c => nameCleanFor(c.method, sinkType)).map(c => c.defId));
      cache.set(sinkType, set);
    }
    return set;
  };
}

/** The identifier that ends `text` (trailing whitespace ignored), or null. */
function trailingIdentifier(text: string): string | null {
  const t = text.trimEnd();
  let i = t.length;
  while (i > 0 && /[\w$]/.test(t[i - 1])) i--;
  const id = t.slice(i);
  return /^[A-Za-z_$]/.test(id) ? id : null;
}

const CONTROL_KEYWORDS = new Set(['if', 'while', 'for', 'switch', 'synchronized', 'catch', 'return', 'assert']);

/**
 * True when `variable` is, somewhere in `stmt`, an argument of a call
 * (`list.add(v)`, `helper(v)`) or the right-hand side of an assignment
 * (`this.f = v`, `arr[0] = v`): the value goes somewhere. A read in a
 * condition (`if (v != null)`) or as a call receiver (`v.length()`) does not.
 */
function passedOrStored(stmt: string, variable: string): boolean {
  const word = new RegExp(`(^|[^\\w$.])${variable.replace(/\$/g, '\\$')}(?![\\w$])`, 'g');
  for (let m = word.exec(stmt); m; m = word.exec(stmt)) {
    const at = m.index + m[1].length;
    // Innermost unclosed `(` before the occurrence.
    let depth = 0;
    let open = -1;
    for (let i = at - 1; i >= 0; i--) {
      const ch = stmt[i];
      if (ch === ')') depth++;
      else if (ch === '(') {
        if (depth === 0) { open = i; break; }
        depth--;
      }
    }
    if (open >= 0) {
      const callee = trailingIdentifier(stmt.slice(0, open));
      if (callee && !CONTROL_KEYWORDS.has(callee)) return true;
      continue;
    }
    // Top level: right of an assignment `=` (not `==`, `!=`, `<=`, `>=`).
    if (/(^|[^=!<>])=(?!=)/.test(stmt.slice(0, at))) return true;
  }
  return false;
}

/**
 * True when the source's value can leave the def-use chains other than into a
 * blocked helper: some use of a value reachable from `sourceDefIds` (without
 * passing a blocked def) sits on a line that does not hand it to another
 * def by a chain — `list.add(param);`, `this.f = param;`, `sb.append(param);`
 * — or hands it to a def while also passing it into a different object
 * (`String s = sb.append(param).toString();`). Those are object- or
 * field-carried values the chains do not show, so the pairing must stay.
 */
export function valueEscapesChains(
  sourceDefIds: readonly number[],
  blocked: ReadonlySet<number>,
  dfg: DFG,
  sourceCode: string,
): boolean {
  const lines = sourceCode.split('\n');
  const chainsFrom = new Map<number, DFGChain[]>();
  for (const c of dfg.chains ?? []) {
    const arr = chainsFrom.get(c.from_def) ?? [];
    arr.push(c);
    chainsFrom.set(c.from_def, arr);
  }
  const defById = new Map<number, DFGDef>(dfg.defs.map(d => [d.id, d]));
  const reach = new Set<number>();
  const stack = sourceDefIds.filter(id => !blocked.has(id));
  while (stack.length > 0) {
    const id = stack.pop()!;
    if (reach.has(id)) continue;
    reach.add(id);
    for (const c of chainsFrom.get(id) ?? []) if (!blocked.has(c.to_def)) stack.push(c.to_def);
  }
  const blockedLines = new Set<number>();
  for (const id of blocked) {
    const d = defById.get(id);
    if (d) blockedLines.add(d.line);
  }
  const localNames = new Set(dfg.defs.filter(d => d.kind !== 'field').map(d => d.variable));
  const usesOf = (u: DFGUse): boolean => u.def_id !== null && u.def_id !== undefined && reach.has(u.def_id);
  for (const u of dfg.uses) {
    if (!usesOf(u)) continue;
    if (blockedLines.has(u.line)) continue;
    // Handed on by a chain to a def on the same line?
    const next = (chainsFrom.get(u.def_id!) ?? []).map(c => defById.get(c.to_def)).filter(
      (d): d is DFGDef => !!d && d.line === u.line,
    );
    if (next.length === 0) {
      if (passedOrStored(statementAt(lines, u.line) || (lines[u.line - 1] ?? ''), u.variable)) return true;
      continue;
    }
    // ...and not also passed into some other local object on that line.
    const stmt = statementAt(lines, u.line) || (lines[u.line - 1] ?? '');
    const defined = new Set(next.map(d => d.variable));
    const receiver = /\b([A-Za-z_$][\w$]*)\s*\.\s*[A-Za-z_$][\w$]*\s*\(/g;
    for (let m = receiver.exec(stmt); m; m = receiver.exec(stmt)) {
      const r = m[1];
      if (r === u.variable || defined.has(r) || !localNames.has(r)) continue;
      return true;
    }
  }
  return false;
}
