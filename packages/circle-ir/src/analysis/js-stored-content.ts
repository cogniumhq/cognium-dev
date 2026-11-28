/**
 * JS/TS: content that reaches a server from its own database or from a
 * remote service, rather than from the request.
 *
 * Database reads. A row a query reads back holds text that another request
 * may have written:
 *
 *   const row = await db.get('SELECT * FROM t WHERE id = ?', req.query.id);
 *   const { rows } = await pool.query('SELECT name FROM t');      // pg
 *   const [rows] = await conn.execute('SELECT name FROM t');      // mysql2
 *   const row = db.prepare('SELECT * FROM t WHERE id = ?').get(id); // better-sqlite3
 *   const row = await knex('t').where({ id }).first();
 *   db.get('SELECT …', [id], (err, row) => …);                    // sqlite3 callback
 *
 * The bound names are `db_input` sources. A flow from one is kept only into
 * an XSS sink of an HTML response (stored XSS, CWE-79): the value is built
 * into a string with markup tags, or the function sets an HTML content type.
 * A query that selects only aggregates (`SELECT COUNT(*) AS n`) reads
 * numbers and is no source.
 *
 * Remote API responses. The text a chat-completion or messages API call
 * returns is written by a third party:
 *
 *   const r = await client.chat.completions.create({ … });
 *   const text = r.choices[0].message.content;
 *
 * (also `r.choices[0].text`, `r.output_text`, `r.content[0].text`). The name
 * bound to that text is a `network_input` source, kept only into SQL,
 * command, path and HTML sinks.
 *
 * Flows from both kinds are reported with a lower confidence than request
 * input.
 */

import type { CircleIR, DFGDef, MethodInfo, SinkType, TaintFlowInfo, TaintPath, TaintSink, TaintSource, TypeInfo } from '../types/index.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { closing, functionSpans, lineOf, lineStarts } from './js-source-text.js';

/** Confidence ceiling for a flow from stored or remote content. */
const STORED_CONTENT_CONFIDENCE = 0.6;

const IDENT = String.raw`[A-Za-z_$][\w$]*`;

/** Methods that run a query and return its rows when called with SQL text. */
const SQL_READ_METHODS = new Set(['get', 'all', 'each', 'query', 'execute', 'first', 'one', 'oneOrNone', 'any', 'many', 'manyOrNone']);
/** better-sqlite3 / sqlite3 statement readers after `.prepare(sql)`. */
const STATEMENT_READ_METHODS = new Set(['get', 'all', 'iterate']);
/**
 * The select list of a `SELECT … FROM` statement's text (after an optional
 * `(` and `WITH …` prefix), or undefined when the text is not one.
 */
function selectList(sql: string): string | undefined {
  let t = sql.trimStart();
  if (t.startsWith('(')) t = t.slice(1).trimStart();
  const lower = t.toLowerCase();
  const at = lower.startsWith('with') && /\s/.test(lower[4] ?? '') ? lower.search(/\bselect\s/) : lower.startsWith('select') ? 0 : -1;
  if (at < 0 || !/\s/.test(lower[at + 6] ?? '')) return undefined;
  const from = lower.slice(at + 6).search(/\sfrom\s/);
  return from < 0 ? undefined : t.slice(at + 7, at + 6 + from);
}

/** A SELECT … FROM (or WITH … SELECT … FROM) statement's text. */
function isSelectText(sql: string): boolean {
  return selectList(sql) !== undefined;
}

/** Aggregates of numbers only: one per select-list item. */
const AGGREGATE_ITEM = /^(?:count|sum|avg|total)\s*\([^()]*\)(?:\s+(?:as\s+)?[\w"`]+)?$/i;

/** Only aggregates in the select list: `SELECT COUNT(*) AS n, SUM(x) total FROM …`. */
function isAggregateOnly(sql: string): boolean {
  let list = selectList(sql)?.trim();
  if (!list) return false;
  if (/^distinct\s/i.test(list)) list = list.slice(8).trim();
  return list.split(',').every(item => AGGREGATE_ITEM.test(item.trim()));
}

/** Sink types a remote API response is followed into. */
const REMOTE_RESPONSE_SINKS: ReadonlySet<SinkType> = new Set<SinkType>(['sql_injection', 'command_injection', 'path_traversal', 'xss']);

/** `X.chat.completions.create(` and the other response-producing SDK calls. */
const REMOTE_API_CALL = /(?:\.chat\.completions|\.completions|\.responses|\.messages)\s*\.\s*create\s*\(/;

/** DOM sinks: their content is HTML whatever the response type. */
const DOM_HTML_SINKS = new Set(['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'write', 'writeln']);

const LOCATION_DB = 'database read';
const LOCATION_REMOTE = 'remote API response';

interface Found {
  /** The bound name; '' for a read used inline on its line. */
  name: string;
  line: number;
  detail: string;
}

/** The names a declaration target binds: `x`, `{ rows }`, `{ rows: r }`, `[rows]`, `[[row]]`. */
function boundNames(target: string): string[] {
  const t = target.trim();
  if (new RegExp(`^${IDENT}$`).test(t)) return [t];
  if (!t.startsWith('{') && !t.startsWith('[')) return [];
  const out: string[] = [];
  const inner = t.slice(1, -1);
  let depth = 0;
  let start = 0;
  const parts: string[] = [];
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === '{' || c === '[') depth++;
    else if (c === '}' || c === ']') depth--;
    else if (c === ',' && depth === 0) { parts.push(inner.slice(start, i)); start = i + 1; }
  }
  parts.push(inner.slice(start));
  for (const raw of parts) {
    let p = raw.trim().replace(/^\.\.\./, '');
    if (!p) continue;
    if (t.startsWith('{')) {
      const colon = p.indexOf(':');
      if (colon >= 0) p = p.slice(colon + 1).trim();
    }
    const eq = p.indexOf('=');
    if (eq >= 0) p = p.slice(0, eq).trim();
    out.push(...boundNames(p));
  }
  return out;
}

/** The SQL text of a call's first argument: a literal, or a same-function `const` bound to one. */
function sqlTextOf(firstArg: string, code: string, before: number): string | undefined {
  const a = firstArg.trim();
  const lit = /^(['"`])([\s\S]*)\1$/.exec(a);
  if (lit) return lit[2];
  if (!new RegExp(`^${IDENT}$`).test(a)) return undefined;
  const decl = new RegExp(`(?<![\\w$.])(?:const|let|var)\\s+${a.replace(/\$/g, '\\$')}\\s*(?::[^=]+)?=\\s*(['"\`])([\\s\\S]*?)\\1\\s*[;\\n]`, 'g');
  let text: string | undefined;
  for (const m of code.slice(0, before).matchAll(decl)) text = m[2];
  return text;
}

/** Top-level arguments of the call whose `(` is at `open` (literal text kept from `code`). */
function callArgs(code: string, masked: string, open: number, close: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const c = masked[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) { args.push(code.slice(start, i)); start = i + 1; }
  }
  if (code.slice(start, close).trim() !== '') args.push(code.slice(start, close));
  return args;
}

/** The parameter list of a function expression `text` starts with (`(err, row) => …`, `function (err, row) {…}`). */
function callbackParams(text: string): string | undefined {
  let t = text;
  if (t.startsWith('async')) t = t.slice(5).trimStart();
  if (t.startsWith('function')) {
    t = t.slice(8).trimStart();
    let k = 0;
    while (k < t.length && /[\w$]/.test(t[k]!)) k++;
    t = t.slice(k).trimStart();
  }
  if (!t.startsWith('(')) return undefined;
  const close = t.indexOf(')');
  const inner = close < 0 ? '' : t.slice(1, close);
  return close < 0 || inner.includes('(') ? undefined : inner;
}

/**
 * Does the right-hand side at `at` (after `=`) read rows from a database?
 * Returns a short description of the read, or undefined.
 */
function databaseRead(code: string, masked: string, at: number, knexBound: boolean): string | undefined {
  const segs = readChain(masked, at);
  if (segs.length === 0) return undefined;
  const text = (upTo: number): string => segs.slice(0, upTo + 1).map(x => x.name + (x.open >= 0 ? '(…)' : '')).join('.');
  const selects = (s: ChainSegment): boolean => {
    const sql = sqlTextOf(callArgs(code, masked, s.open, s.close)[0] ?? '', code, at);
    return sql !== undefined && isSelectText(sql) && !isAggregateOnly(sql);
  };
  // A method of a receiver (`db.get(…)`, `db().all(…)`, `this.pool.query(…)`).
  for (let k = 1; k < segs.length; k++) {
    const seg = segs[k]!;
    if (seg.open < 0) continue;
    // `db.prepare('SELECT …').get(…)`
    if (seg.name === 'prepare') {
      const next = segs[k + 1];
      return next && next.open >= 0 && STATEMENT_READ_METHODS.has(next.name) && selects(seg) ? text(k + 1) : undefined;
    }
    // `db.get('SELECT …', …)`, `pool.query('SELECT …')`, `conn.execute(sql)`.
    // (`first()` without SQL text is a knex chain, decided below.)
    if (SQL_READ_METHODS.has(seg.name) && selects(seg)) return text(k);
  }
  // knex: `knex('t').where(…).first()` / `db('t').select('name')`.
  const head = segs[0]!;
  if (knexBound && head.open >= 0 && /^\s*['"`][\w.]+['"`]\s*$/.test(callArgs(code, masked, head.open, head.close)[0] ?? '')) {
    const calls = segs.slice(1).filter(x => x.open >= 0).map(x => x.name);
    if (calls.some(n => KNEX_READS.has(n)) && !calls.some(n => KNEX_WRITES.has(n))) {
      return `${head.name}(…)${calls.includes('first') ? '.first()' : ''}`;
    }
  }
  return undefined;
}

const KNEX_READS = new Set(['first', 'select', 'where', 'pluck']);
const KNEX_WRITES = new Set(['insert', 'update', 'del', 'delete', 'count', 'sum', 'avg', 'increment', 'decrement']);

/** One link of a member / call chain; `open` / `close` are the call's parentheses, -1 when not called. */
interface ChainSegment {
  name: string;
  open: number;
  close: number;
}

/**
 * The member / call chain starting at `at` in literal-masked text, after an
 * optional `await`: `await db().prepare(sql).get(id)` → `db()`, `prepare(…)`,
 * `get(…)`.
 */
function readChain(masked: string, at: number): ChainSegment[] {
  let i = at;
  const skipSpace = (): void => { while (i < masked.length && /\s/.test(masked[i]!)) i++; };
  const ident = (): string | undefined => {
    const from = i;
    while (i < masked.length && /[\w$]/.test(masked[i]!)) i++;
    const id = masked.slice(from, i);
    return id !== '' && !/^\d/.test(id) ? id : undefined;
  };
  skipSpace();
  if (masked.startsWith('await', i) && /\s/.test(masked[i + 5] ?? '')) { i += 5; skipSpace(); }
  const segs: ChainSegment[] = [];
  const first = ident();
  if (!first) return segs;
  segs.push({ name: first, open: -1, close: -1 });
  for (;;) {
    const save = i;
    skipSpace();
    const last = segs[segs.length - 1]!;
    if (masked[i] === '(' && last.open < 0) {
      const end = closing(masked, i);
      if (end < 0) { i = save; break; }
      last.open = i;
      last.close = end;
      i = end + 1;
      continue;
    }
    if (masked[i] === '?' && masked[i + 1] === '.') i += 2;
    else if (masked[i] === '.') i += 1;
    else { i = save; break; }
    skipSpace();
    const id = ident();
    if (!id) { i = save; break; }
    segs.push({ name: id, open: -1, close: -1 });
  }
  return segs;
}

/** Does the file import knex (ES or CommonJS)? Its default binding builds queries. */
function importsKnex(code: string): boolean {
  return /(?:from\s+|require\s*\(\s*)['"]knex['"]/.test(code);
}

/**
 * Names bound to rows a database query reads back, with their lines. See the
 * module comment for the shapes.
 */
export function findJsDatabaseReadSources(code: string, language: string, types: readonly TypeInfo[]): TaintSource[] {
  if (language !== 'javascript' && language !== 'typescript') return [];
  if (!/\bselect\s/i.test(code) && !importsKnex(code)) return [];
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  const knex = importsKnex(code);
  const found: Found[] = [];

  // `const <target> = <read>` and `<name> = <read>`.
  const declRe = new RegExp(String.raw`(?<![\w$.])(?:(?:const|let|var)\s+(${IDENT}|\{[^{}=]*\}|\[[^\[\]=]*(?:\[[^\[\]=]*\][^\[\]=]*)?\])|(${IDENT}))\s*(?::[^=;]+?)?=(?![=>])`, 'g');
  for (const m of masked.matchAll(declRe)) {
    const at = m.index! + m[0].length;
    const target = m[1] ?? m[2]!;
    const read = databaseRead(code, masked, at, knex);
    if (!read) continue;
    const line = lineOf(starts, m.index!);
    for (const name of boundNames(target)) found.push({ name, line, detail: read });
  }

  // sqlite3 / mysql callbacks: `db.get('SELECT …', [id], (err, row) => …)`, also on `db().get(…)`.
  for (const m of masked.matchAll(/\.\s*(get|all|each|query|execute)\s*\(/g)) {
    const method = m[1]!;
    const open = m.index! + m[0].length - 1;
    const close = closing(masked, open);
    if (close < 0) continue;
    const args = callArgs(code, masked, open, close);
    const sql = sqlTextOf(args[0] ?? '', code, m.index!);
    if (sql === undefined || !isSelectText(sql) || isAggregateOnly(sql)) continue;
    const last = (args[args.length - 1] ?? '').trim();
    const params = callbackParams(last);
    const rawSecond = params?.split(',')[1];
    const cut = rawSecond === undefined ? -1 : rawSecond.search(/[:=]/);
    const second = (cut >= 0 ? rawSecond!.slice(0, cut) : rawSecond)?.trim();
    if (!second || !new RegExp(`^${IDENT}$`).test(second)) continue;
    const lastAt = code.lastIndexOf(last, close);
    found.push({ name: second, line: lineOf(starts, lastAt >= 0 ? lastAt : m.index!), detail: `${method}(…) callback` });
  }

  return toSources(found, types, 'db_input', LOCATION_DB);
}

/** A read of a remote API response's text, and the line of the call that returned the response. */
interface RemoteRead extends Found {
  /** The line of `const <response> = await X.create(…)`; undefined when the binding is not above the read. */
  callLine?: number;
  /** The name the response is bound to. */
  response: string;
}

/**
 * Reads of the text a remote chat-completion or messages API call returns:
 * the names bound to it (or '' for a read used inline on its line), with
 * their lines and the line of the call that returned the response.
 */
function remoteResponseReads(code: string): RemoteRead[] {
  if (!REMOTE_API_CALL.test(code)) return [];
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  // Names bound to a response: `const r = await client.chat.completions.create(…)`.
  const bindings: Array<{ name: string; line: number }> = [];
  const respRe = new RegExp(String.raw`(?<![\w$.])(?:const|let|var)\s+(${IDENT})\s*(?::[^=;]+?)?=\s*(?:await\s+)?${IDENT}(?:\s*\.\s*${IDENT})*?(?:\.chat\.completions|\.completions|\.responses|\.messages)\s*\.\s*create\s*\(`, 'g');
  for (const m of masked.matchAll(respRe)) bindings.push({ name: m[1]!, line: lineOf(starts, m.index!) });
  if (bindings.length === 0) return [];
  const names = [...new Set(bindings.map(b => b.name))].map(n => n.replace(/\$/g, '\\$')).join('|');
  const opt = String.raw`\s*(?:\?\.|\.)\s*`;
  const index = String.raw`\s*(?:\?\.)?\s*\[\s*\d+\s*\]`;
  const text = new RegExp(String.raw`(?<![\w$.])(${names})(?:${opt}choices${index}${opt}(?:message${opt}content|text)|${opt}output_text|${opt}content${index}${opt}text)(?![\w$])`);
  /** The nearest binding of `response` above the read on `line`. */
  const callLineOf = (response: string, line: number): number | undefined => {
    let best: number | undefined;
    for (const b of bindings) if (b.name === response && b.line < line && (best === undefined || b.line > best)) best = b.line;
    return best;
  };
  const found: RemoteRead[] = [];
  const add = (name: string, line: number, detail: string, response: string): void => {
    const callLine = callLineOf(response, line);
    found.push({ name, line, detail, response, ...(callLine !== undefined ? { callLine } : {}) });
  };
  const declRe = new RegExp(String.raw`(?<![\w$.])(?:(?:const|let|var)\s+)?(${IDENT})\s*(?::[^=;]+?)?=(?![=>])`, 'g');
  for (const m of masked.matchAll(declRe)) {
    const at = m.index! + m[0].length;
    const end = code.indexOf('\n', at);
    let rhs = code.slice(at, end < 0 ? code.length : end);
    // A statement continued on the next lines (`+` / template / open bracket).
    let k = end;
    while (k > 0 && /[+(`,[{]\s*$/.test(rhs) && k < code.length) {
      const next = code.indexOf('\n', k + 1);
      rhs += '\n' + code.slice(k + 1, next < 0 ? code.length : next);
      k = next < 0 ? code.length : next;
    }
    const read = text.exec(rhs);
    if (!read) continue;
    add(m[1]!, lineOf(starts, m.index!), rhs.trim().slice(0, 60), read[1]!);
  }
  // Read inline, as a call argument (`exec('echo ' + out.output_text)`): a
  // source on that line only.
  const lines = code.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const read = text.exec(line);
    if (!read || found.some(f => f.line === i + 1)) continue;
    add('', i + 1, line.trim().slice(0, 60), read[1]!);
  }
  return found;
}

/**
 * Names bound to the text a remote chat-completion or messages API call
 * returns, with their lines.
 */
export function findJsRemoteResponseSources(code: string, language: string, types: readonly TypeInfo[]): TaintSource[] {
  if (language !== 'javascript' && language !== 'typescript') return [];
  return toSources(remoteResponseReads(code), types, 'network_input', LOCATION_REMOTE);
}

/**
 * For each line that reads a remote API response's text below the call that
 * returned the response: that call's line, and the name the read binds
 * ('' inline). A finding from the read names the call as its source and the
 * read as a step.
 */
function remoteResponseCallLines(code: string): Map<number, { callLine: number; name: string }> {
  const out = new Map<number, { callLine: number; name: string }>();
  for (const r of remoteResponseReads(code)) {
    if (r.callLine !== undefined && !out.has(r.line)) out.set(r.line, { callLine: r.callLine, name: r.name });
  }
  return out;
}

/** The step a finding from a remote API response lists for the read of its text. */
function responseReadNote(name: string): string {
  return name ? `\`${name}\` holds the response text` : 'The response text is read';
}

/** One string literal, or a template literal without `${…}`: its text. */
function singleLiteralText(text: string): string | undefined {
  const t = text.trim();
  if (/^'(?:[^'\\\n]|\\.)*'$/.test(t) || /^"(?:[^"\\\n]|\\.)*"$/.test(t)) return t.slice(1, -1);
  if (/^`(?:[^`\\$]|\\.|\$(?!\{))*`$/.test(t)) return t.slice(1, -1);
  return undefined;
}

/** The SQL text of a first argument that is one literal, or a `const` bound to one before `before`. */
function fixedSqlText(firstArg: string, code: string, before: number): string | undefined {
  const a = firstArg.trim();
  const lit = singleLiteralText(a);
  if (lit !== undefined) return lit;
  if (!new RegExp(`^${IDENT}$`).test(a)) return undefined;
  const decl = new RegExp(String.raw`(?<![\w$.])const\s+${a.replace(/\$/g, '\\$')}\s*(?::[^=;]+)?=\s*('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|\`(?:[^\`\\$]|\\.|\$(?!\{))*\`)\s*;?\s*$`, 'gm');
  let text: string | undefined;
  for (const m of code.slice(0, before).matchAll(decl)) text = m[1]!.slice(1, -1);
  return text;
}

/**
 * DFG def ids of locals bound to the rows of a parameterised SELECT:
 *
 *   const row = await conn().get(`SELECT * FROM t WHERE id = ?`, req.query.id);
 *   const n = db.prepare('SELECT COUNT(*) AS n FROM t WHERE o = ?').get(owner);
 *
 * The SQL text is one literal (or a `const` bound to one) with no `${…}`, so
 * a request value reaches the query only as a bound parameter: the rows are
 * stored data, not that value, and request taint does not flow into them. A
 * row read is still a `db_input` source of its own (`findJsDatabaseReadSources`).
 */
export function jsParameterisedReadDefIds(defs: readonly DFGDef[], code: string, language: string): Set<number> {
  const out = new Set<number>();
  if (language !== 'javascript' && language !== 'typescript') return out;
  if (!/\bselect\s/i.test(code)) return out;
  const masked = maskLiterals(code);
  const starts = lineStarts(code);
  const bound = new Set<string>();
  const declRe = new RegExp(String.raw`(?<![\w$.])(?:(?:const|let|var)\s+(${IDENT}|\{[^{}=]*\}|\[[^\[\]=]*\])|(${IDENT}))\s*(?::[^=;]+?)?=(?![=>])`, 'g');
  for (const m of masked.matchAll(declRe)) {
    const at = m.index! + m[0].length;
    const segs = readChain(masked, at);
    const fixedSelect = (sg: ChainSegment): boolean => {
      const sql = fixedSqlText(callArgs(code, masked, sg.open, sg.close)[0] ?? '', code, at);
      return sql !== undefined && isSelectText(sql);
    };
    let read = false;
    for (let k = 1; k < segs.length && !read; k++) {
      const sg = segs[k]!;
      if (sg.open < 0) continue;
      if (sg.name === 'prepare') {
        const next = segs[k + 1];
        read = !!next && next.open >= 0 && STATEMENT_READ_METHODS.has(next.name) && fixedSelect(sg);
        break;
      }
      read = SQL_READ_METHODS.has(sg.name) && fixedSelect(sg);
    }
    if (!read) continue;
    const line = lineOf(starts, m.index!);
    for (const name of boundNames(m[1] ?? m[2]!)) bound.add(`${line}:${name}`);
  }
  if (bound.size === 0) return out;
  for (const def of defs) {
    if (def.kind === 'local' && bound.has(`${def.line}:${def.variable}`)) out.add(def.id);
  }
  return out;
}

/** Is `s` a database-read or remote-response source found here? */
export function isJsStoredContentSource(s: TaintSource): boolean {
  return (s.type === 'db_input' && s.location.startsWith(`${LOCATION_DB}: `))
    || (s.type === 'network_input' && s.location.startsWith(`${LOCATION_REMOTE}: `));
}

function enclosing(methods: readonly MethodInfo[], line: number): MethodInfo | undefined {
  let best: MethodInfo | undefined;
  for (const m of methods) {
    if (m.start_line <= line && line <= m.end_line && (!best || m.end_line - m.start_line < best.end_line - best.start_line)) best = m;
  }
  return best;
}

function toSources(found: Found[], types: readonly TypeInfo[], type: 'db_input' | 'network_input', what: string): TaintSource[] {
  const methods = types.flatMap(t => t.methods);
  const out: TaintSource[] = [];
  for (const f of found) {
    if (out.some(s => s.line === f.line && (s.variable ?? '') === f.name)) continue;
    const owner = enclosing(methods, f.line);
    out.push({
      type,
      location: f.name ? `${what}: ${f.name} = ${f.detail}` : `${what}: ${f.detail}`,
      severity: 'medium',
      line: f.line,
      confidence: STORED_CONTENT_CONFIDENCE,
      ...(f.name ? { variable: f.name } : {}),
      ...(owner ? { in_method: owner.name } : {}),
    });
  }
  return out;
}

/**
 * `seeds` and the names assigned from an expression that mentions one of them
 * (`const t = rows[0].title`), to a fixed point.
 */
function derivedNames(code: string, seeds: Iterable<string>): Set<string> {
  const names = new Set(seeds);
  const masked = maskLiterals(code);
  const assigns = [...masked.matchAll(new RegExp(String.raw`(?<![\w$.])(?:(?:const|let|var)\s+)?(${IDENT})\s*(?::[^=;]+?)?=(?![=>])([^;\n]*)`, 'g'))]
    .map(m => ({ lhs: m[1]!, rhs: code.slice(m.index! + m[0].length - m[2]!.length, m.index! + m[0].length) }));
  let grew = true;
  while (grew) {
    grew = false;
    for (const a of assigns) {
      if (names.has(a.lhs)) continue;
      if ([...names].some(n => mentions(a.rhs, n))) { names.add(a.lhs); grew = true; }
    }
  }
  return names;
}

function mentions(text: string, name: string): boolean {
  return new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(text);
}

/** `text` with the arguments of numeric coercions (`Number(…)`, `parseInt(…)`, `.toFixed(…)` receivers) blanked. */
function withoutNumericCoercions(text: string): string {
  let out = text;
  for (const m of [...text.matchAll(/(?<![\w$.])(?:Number|parseInt|parseFloat|Math\.\w+)\s*\(/g)].reverse()) {
    const open = m.index! + m[0].length - 1;
    // Raw text: the call may sit inside a template literal's `${…}`.
    const end = closing(out, open);
    if (end > open) out = out.slice(0, open + 1) + ' '.repeat(end - open - 1) + out.slice(end);
  }
  // `row.views.toFixed(1)`: blank the receiver chain before `.toFixed(`.
  for (let at = out.indexOf('.toFixed('); at >= 0; at = out.indexOf('.toFixed(', at + 1)) {
    let k = at;
    while (k > 0 && /[\w$.[\]]/.test(out[k - 1]!)) k--;
    out = out.slice(0, k) + ' '.repeat(at - k) + out.slice(at);
  }
  return out;
}

/** A string or template literal holding a markup tag (`<h1>`, `</p>`, `<a href=…`). */
const MARKUP_LITERAL = /(['"`])(?:(?!\1)[^\\]|\\.)*<\/?[A-Za-z][\w-]*(?:\s[^<>]*)?\/?>(?:(?!\1)[^\\]|\\.)*\1|`[^`]*<\/?[A-Za-z][\w-]*[\s>/]/;
/** The function sets an HTML content type on the response. */
const HTML_CONTENT_TYPE = /\.\s*(?:type|contentType)\s*\(\s*['"`](?:text\/)?html\b|['"`]content-type['"`]\s*[,:]\s*['"`]text\/html\b/i;

/**
 * Is the XSS sink at `sinkLine` an HTML response: a DOM HTML sink, a function
 * that sets an HTML content type, or markup in a string between `fromLine`
 * and the sink?
 */
function isHtmlResponse(
  sinks: readonly TaintSink[],
  lines: readonly string[],
  methods: readonly MethodInfo[],
  scopeOf: (line: number) => [number, number] | undefined,
  sinkLine: number,
  fromLine: number,
): boolean {
  const sink = sinks.find(s => s.line === sinkLine && s.type === 'xss');
  if (sink && DOM_HTML_SINKS.has(sink.method ?? '')) return true;
  const scope = scopeOf(sinkLine);
  const m = scope ? undefined : enclosing(methods, sinkLine);
  const body = scope
    ? lines.slice(scope[0] - 1, scope[1]).join('\n')
    : m ? lines.slice(m.start_line - 1, m.end_line).join('\n') : lines[sinkLine - 1] ?? '';
  if (HTML_CONTENT_TYPE.test(body)) return true;
  return MARKUP_LITERAL.test(lines.slice(fromLine - 1, sinkLine).join('\n'));
}

/** `scopeOf` for a file: the innermost multi-line function body around a line. */
function scopeFinder(code: string): (line: number) => [number, number] | undefined {
  const spans = functionSpans(maskLiterals(code), lineStarts(code));
  return (line: number) => {
    let best: [number, number] | undefined;
    for (const sp of spans) {
      if (sp[0] === sp[1]) continue;
      if (sp[0] <= line && line <= sp[1] && (!best || sp[1] - sp[0] < best[1] - best[0])) best = sp;
    }
    return best;
  };
}

/**
 * `analyzeProject`: the same rule for a cross-file path whose source is a
 * database read or a remote API response. An XSS sink in the other file
 * counts when that file's function around it builds an HTML response.
 */
export function gateJsStoredContentPaths(
  paths: TaintPath[],
  files: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLines: ReadonlyMap<string, string[]>,
): TaintPath[] {
  const irOf = new Map(files.map(f => [f.file, f.analysis]));
  const scopes = new Map<string, (line: number) => [number, number] | undefined>();
  const callLines = new Map<string, Map<number, { callLine: number; name: string }>>();
  return paths.filter(p => {
    const src = irOf.get(p.source.file);
    const read = src?.taint.sources.find(s => s.line === p.source.line && s.type === p.source.type && isJsStoredContentSource(s));
    if (!read) return true;
    const kind = read.type === 'db_input' ? 'db' : 'remote';
    if (kind === 'db' && p.sink.type !== 'xss') return false;
    if (kind === 'remote' && !REMOTE_RESPONSE_SINKS.has(p.sink.type)) return false;
    if (p.sink.type === 'xss') {
      const sinkIR = irOf.get(p.sink.file);
      const lines = sourceLines.get(p.sink.file) ?? [];
      if (!sinkIR) return false;
      let scopeOf = scopes.get(p.sink.file);
      if (!scopeOf) scopes.set(p.sink.file, scopeOf = scopeFinder(lines.join('\n')));
      const from = p.sink.file === p.source.file ? Math.min(p.source.line, p.sink.line) : (scopeOf(p.sink.line)?.[0] ?? p.sink.line);
      if (!isHtmlResponse(sinkIR.taint.sinks, lines, sinkIR.types.flatMap(t => t.methods), scopeOf, p.sink.line, from)) return false;
    }
    p.confidence = Math.min(p.confidence, STORED_CONTENT_CONFIDENCE);
    if (kind === 'remote') {
      const srcLines = sourceLines.get(p.source.file) ?? [];
      let calls = callLines.get(p.source.file);
      if (!calls) callLines.set(p.source.file, calls = remoteResponseCallLines(srcLines.join('\n')));
      anchorPathAtResponseCall(p, calls, srcLines);
    }
    return true;
  });
}

/**
 * A path from a remote API response's text starts at the call that returned
 * the response; the read of its text becomes the hop after the source.
 */
function anchorPathAtResponseCall(
  p: TaintPath,
  calls: ReadonlyMap<number, { callLine: number; name: string }>,
  lines: readonly string[],
): void {
  const read = p.source.line;
  const call = calls.get(read);
  if (!call) return;
  const callCode = lines[call.callLine - 1] ?? '';
  p.source = { ...p.source, line: call.callLine, code: callCode };
  const first = p.hops[0];
  if (first && first.file === p.source.file && first.line === read) {
    const readHop = { ...first, variable: call.name, note: responseReadNote(call.name) };
    p.hops[0] = { ...first, line: call.callLine, code: callCode, variable: '' };
    // A read on the line of the next hop or of the sink is that hop.
    const next = p.hops[1];
    const atNext = next ? next.file === p.source.file && next.line === read : p.sink.file === p.source.file && p.sink.line === read;
    if (!atNext) p.hops.splice(1, 0, readHop);
  }
}

/**
 * Keep a flow from a database read or a remote API response only where the
 * module comment says, at the lower confidence. Other flows are untouched.
 * A kept flow from a remote API response's text names the call that returned
 * the response as its source and the read of the text as a step (in `file`).
 */
export function gateJsStoredContentFlows(
  taint: { sources: TaintSource[]; sinks: TaintSink[]; flows?: TaintFlowInfo[] },
  types: readonly TypeInfo[],
  code: string,
  file = '',
): void {
  if (!taint.flows || taint.flows.length === 0) return;
  const kindAt = new Map<number, 'db' | 'remote'>();
  const varsAt = new Map<number, Set<string>>();
  for (const s of taint.sources) {
    if (!isJsStoredContentSource(s)) continue;
    kindAt.set(s.line, s.type === 'db_input' ? 'db' : 'remote');
    if (s.variable) (varsAt.get(s.line) ?? varsAt.set(s.line, new Set()).get(s.line)!).add(s.variable);
  }
  if (kindAt.size === 0) return;
  const lines = code.split('\n');
  const methods = types.flatMap(t => t.methods);
  /** The innermost multi-line function body around a line (a one-line `r => r.id` is not a scope). */
  const scopeOf = scopeFinder(code);
  /** The sink is in the innermost function body around the source (or both are at module level). */
  const sameFunction = (sourceLine: number, sinkLine: number): boolean => {
    const best = scopeOf(sourceLine);
    return !best || (best[0] <= sinkLine && sinkLine <= best[1]);
  };
  const htmlResponse = (sourceLine: number, sinkLine: number): boolean =>
    isHtmlResponse(taint.sinks, lines, methods, scopeOf, sinkLine, Math.min(sourceLine, sinkLine));
  /**
   * A flow whose source is a same-named read in another function (sibling
   * anonymous handlers share one method name): the read of that name in the
   * sink's own function, before the sink, of the same kind; else undefined.
   */
  const reanchor = (f: TaintFlowInfo, kind: 'db' | 'remote'): number | undefined => {
    const names = varsAt.get(f.source_line);
    const scope = scopeOf(f.sink_line);
    if (!names || !scope) return undefined;
    let best: number | undefined;
    for (const [line, vars] of varsAt) {
      if (kindAt.get(line) !== kind || line > f.sink_line || line < scope[0] || line > scope[1]) continue;
      if (![...vars].some(v => names.has(v)) || !sameFunction(line, f.sink_line)) continue;
      if (best === undefined || line > best) best = line;
    }
    return best;
  };
  const derivedCache = new Map<number, Set<string>>();
  const derivedOf = (line: number): Set<string> => {
    let d = derivedCache.get(line);
    if (!d) derivedCache.set(line, d = derivedNames(code, varsAt.get(line) ?? []));
    return d;
  };
  const kept = new Set<string>();
  const responseCalls = [...kindAt.values()].includes('remote') ? remoteResponseCallLines(code) : new Map<number, { callLine: number; name: string }>();
  taint.flows = taint.flows.filter(f => {
    const kind = kindAt.get(f.source_line);
    if (!kind) return true;
    if (kind === 'db' && f.source_type !== 'db_input') return true;
    if (kind === 'remote' && f.source_type !== 'network_input') return true;
    if (kind === 'db' && f.sink_type !== 'xss') return false;
    if (kind === 'remote' && !REMOTE_RESPONSE_SINKS.has(f.sink_type)) return false;
    if (!sameFunction(f.source_line, f.sink_line)) {
      const line = reanchor(f, kind);
      if (line === undefined) return false;
      const from = f.source_line;
      f.source_line = line;
      for (const step of f.path) if (step.line === from && step.type === 'source') step.line = line;
    }
    // A read only ever converted to a number on the sink line (`Number(row.views)`) carries no markup.
    const sinkText = lines[f.sink_line - 1] ?? '';
    const names = derivedOf(f.source_line);
    if ([...names].some(n => mentions(sinkText, n))
        && ![...names].some(n => mentions(withoutNumericCoercions(sinkText), n))) return false;
    // Two reads of one response into one sink are one finding, from the call.
    const call = kind === 'remote' ? responseCalls.get(f.source_line) : undefined;
    const key = `${call?.callLine ?? f.source_line}:${f.sink_line}:${f.sink_type}`;
    if (kept.has(key)) return false;
    kept.add(key);
    if (f.sink_type === 'xss' && !htmlResponse(f.source_line, f.sink_line)) return false;
    f.confidence = Math.min(f.confidence, STORED_CONTENT_CONFIDENCE);
    if (call) {
      const read = f.source_line;
      f.source_line = call.callLine;
      for (const step of f.path) if (step.line === read && step.type === 'source') step.line = call.callLine;
      if (read !== f.sink_line) {
        f.steps = [{ file, line: read, note: responseReadNote(call.name) }, ...(f.steps ?? []).filter(st => st.line !== read)];
      }
    }
    return true;
  });
}
