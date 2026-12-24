/**
 * Record fetched by a request id without its owner (CWE-639, `missing-owner-check`).
 *
 * JavaScript / TypeScript project rule. A handler takes an id from the request
 * and reads, changes or deletes a record by that id alone, while the same
 * project shows that such records belong to a user:
 *
 *  - another query of the same model is limited to the signed-in user
 *    (`Order.find({ user: req.user.id })`), or
 *  - another handler compares the record's owner with the signed-in user, or
 *  - records of the model are created for the signed-in user (enough for a
 *    change or a delete; a read may be public, as with blog posts).
 *
 * Whether a record is private is not written in the code, so the rule only
 * reports where the project itself treats it as private somewhere else. It
 * needs no model declaration: the queries say which column holds the owner.
 *
 * Abstains when the handler mentions the signed-in user, a role, a permission
 * or the record's owner; when its route, router or mount has a role or
 * permission middleware or an `admin` path; when no route is found for it; for
 * reads, when the project also lists the model without a filter or the route
 * has no sign-in middleware. A handler that passes the id to a service in
 * another function is not followed.
 */

import type { SastFinding } from '../types/index.js';
import { isGeneratedFile, isTestFile } from './passes/scan-secrets-pass.js';
import { balancedEnd, expressionAt, isMinified, maskComments } from './passes/_source-text.js';

export const RECORD_OWNER_RULE_ID = 'missing-owner-check';
export const RECORD_OWNER_PASS = 'record-owner';

export interface RecordOwnerFile { filePath: string; code: string; language: string }

const OWNER_KEY = String.raw`(?:user|owner|author|creator|customer|member|account|seller|buyer)(?:_?id)?|(?:created|owned|posted|uploaded)_?by(?:_?id)?`;
const OWNER_KEY_RE = new RegExp(`(?:^|[{,\\s'"])(${OWNER_KEY})['"]?\\s{0,20}(?::|,|\\}|$)`, 'i');
const IDENTITY = String.raw`\b(?:req|request)\.(?:user|userId|user_id|auth|session|account|currentUser|decoded|jwt|token|payload|userData|uid|me)\b|\bres\.locals\.|\bctx\.(?:state|user|session)\b|\b(?:currentUser|loggedInUser|authUser|sessionUser|currentUserId|loggedInUserId|authenticatedUser|authUserId)\b`;
const IDENTITY_RE = new RegExp(IDENTITY);
const REQUEST_ID = String.raw`(?:\b(?:req|request|ctx|ctx\.request)\.(?:params|query|body)|(?<![\w$.])(?:params|query|body))(?:\.\w{0,40}id\b|\[['"]\w{0,40}id['"]\])`;
const REQUEST_ID_RE = new RegExp(REQUEST_ID, 'i');
const ROLE_RE = /admin|role|permission|authori[sz]|restrict|owner|\bcan[A-Z(]|\bacl\b|polic(?:y|ies)|staff|manager|super_?user|\bscopes?\b|access|forbidden|\b403\b|abilit(?:y|ies)|privileg/i;
const SIGN_IN_RE = /auth|jwt|token|log(?:ged)?_?in|session|protect|guard|verify|passport|secur|requireUser|isUser/i;

const READS = 'findById|findByPk|findOne|findOneBy|findUnique|findUniqueOrThrow|findFirst|findOneOrFail|findOneByOrFail';
const WRITES = 'findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOneAndReplace|updateOne|deleteOne|replaceOne|update|delete|destroy|remove';
const LISTS = 'find|findAll|findMany|findBy|findAndCountAll|findAndCount|countDocuments|count|paginate|aggregate';
const CREATES = 'create|insert|insertOne|save|build|insertMany';
const CALL_RE = new RegExp(`((?:[\\w$]{1,80}\\.){0,5}[\\w$]{1,80})\\s{0,20}\\.\\s{0,20}(${READS}|${WRITES}|${LISTS}|${CREATES})\\(`, 'g');
const READ_SET: ReadonlySet<string> = new Set(READS.split('|'));
const WRITE_SET: ReadonlySet<string> = new Set(WRITES.split('|'));
const LIST_SET: ReadonlySet<string> = new Set(LISTS.split('|'));

interface Fn { from: number; to: number; names: string[]; params: string }
interface Source { file: string; code: string; fns: Fn[] }
interface Lookup { src: Source; at: number; model: string; method: string; handler: Fn }

/** The model a receiver names: `db.Order`, `order_1.default`, `prisma.order`, `this.orderRepository` → `order`. */
export function modelName(receiver: string): string {
  const parts = receiver.split('.').filter((p) => p !== 'default' && p !== 'this');
  const last = (parts[parts.length - 1] ?? '')
    .replace(/_\d+$/, '')
    .replace(/(?:Model|Repository|Repo|Schema|Collection|Entity)$/, '')
    .toLowerCase();
  return last.endsWith('s') && !last.endsWith('ss') ? last.slice(0, -1) : last;
}

const NOT_NAMES: ReadonlySet<string> = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'return', 'function']);

/** Functions with their spans, and the names a route can refer to them by. */
function functionsIn(code: string): Fn[] {
  const out: Fn[] = [];
  const add = (at: number, bodyAt: number, name: string, params: string): void => {
    let from = bodyAt;
    while (/\s/.test(code[from] ?? '')) from++;
    const to = code[from] === '{' ? balancedEnd(code, from) : from + expressionAt(code, from).length;
    const names = name === '' ? [] : [name];
    // `exports.getOrder = wrap(async (req, res) => …`, `getOrder: async (…) => …`
    const before = /([\w$]{1,80})\s{0,10}(?::[^=\n]{0,80})?[:=]\s{0,10}(?:[\w$.()]{1,60}\(\s{0,40}){0,2}(?:async\s{0,10})?$/.exec(code.slice(Math.max(0, at - 260), at));
    if (before) names.push(before[1]);
    out.push({ from: at, to, names, params });
  };
  for (const m of code.matchAll(/\bfunction\b\*?\s{0,10}([\w$]{0,80})\s{0,10}\(([^()]{0,300})\)\s{0,10}(?::[^={;]{0,120})?(?=\{)/g)) {
    add(m.index, m.index + m[0].length, m[1], m[2]);
  }
  for (const m of code.matchAll(/(?:\(([^()]{0,300})\)\s{0,10}(?::[^={;()]{0,80})?|(?<![\w$.])([\w$]{1,60})\s{0,10})=>/g)) {
    add(m.index, m.index + m[0].length, '', m[1] ?? m[2]);
  }
  for (const m of code.matchAll(/(?<![\w$.])([\w$]{1,80})\s{0,10}\(([^()]{0,300})\)\s{0,10}(?::[^={;()]{0,120})?(?=\{)/g)) {
    if (!NOT_NAMES.has(m[1])) add(m.index, m.index + m[0].length, m[1], m[2]);
  }
  return out;
}

const REQUEST_PARAM_RE = /^\s*(?:_?req|request|ctx|context)\b|^\s*\{[^}]*\b(?:params|body|query)\b/;

/** Outermost function around `at` that takes the request, with the names of the functions around it. */
function handlerAt(src: Source, at: number): Fn | null {
  const around = src.fns.filter((f) => at >= f.from && at < f.to).sort((a, b) => a.from - b.from || b.to - a.to);
  const handler = around.find((f) => REQUEST_PARAM_RE.test(f.params));
  if (!handler) return null;
  const outer = around.filter((f) => f.from <= handler.from);
  return { ...handler, names: [...new Set(outer.flatMap((f) => f.names))] };
}

/** Local names that hold a value matching `source`, up to `end` characters of the text. */
function namesFrom(text: string, source: RegExp): Set<string> {
  const names = new Set<string>();
  for (const m of text.matchAll(/\b(?:const|let|var)\s{1,10}(?:([\w$]{1,80})|\{([^}]{0,300})\})\s{0,10}(?::[^=\n]{0,80})?=\s{0,10}/g)) {
    const value = expressionAt(text, m.index + m[0].length);
    if (m[1]) {
      if (source.test(value) || [...names].some((n) => new RegExp(`(?<![\\w$.])${escaped(n)}(?![\\w$])`).test(value))) names.add(m[1]);
      continue;
    }
    for (const part of m[2].split(',')) {
      const [key, alias] = part.split(':').map((p) => p.split('=')[0].trim());
      if (key && source.test(`${value.trim()}.${key}`)) names.add(alias || key);
    }
  }
  return names;
}

function escaped(name: string): string {
  return name.replace(/\$/g, '\\$');
}

function mentions(text: string, source: RegExp, names: ReadonlySet<string>): boolean {
  if (source.test(text)) return true;
  return [...names].some((n) => new RegExp(`(?<![\\w$.])${escaped(n)}(?![\\w$])`).test(text));
}

/** The owner column a filter or a new record sets from the signed-in user, or null. */
function ownerSetFrom(args: string, identity: ReadonlySet<string>): string | null {
  const m = OWNER_KEY_RE.exec(args);
  if (!m) return null;
  return mentions(args, IDENTITY_RE, identity) ? m[1] : null;
}

interface Route { text: string; before: string; file: string }

function routesIn(src: Source): Route[] {
  const out: Route[] = [];
  for (const m of src.code.matchAll(/\.(?:get|post|put|patch|delete|del|all)\(/g)) {
    const end = balancedEnd(src.code, m.index + m[0].length - 1);
    out.push({ text: src.code.slice(m.index, end), before: src.code.slice(Math.max(0, m.index - 200), m.index), file: src.file });
  }
  return out;
}

function stem(file: string): string {
  const parts = file.replace(/\\/g, '/').replace(/\.[cm]?[jt]sx?$/, '').split('/');
  const last = parts.pop() ?? '';
  return last === 'index' ? parts.pop() ?? '' : last;
}

/** `use(…)` statements that guard a route file: its own, and the ones that mount it. */
function mountsOf(file: string, sources: readonly Source[]): string {
  const name = stem(file);
  const out: string[] = [];
  for (const src of sources) {
    const own = src.file === file;
    const imported = own ? null : new RegExp(`(?:import\\s{1,10}(?:\\*\\s{1,10}as\\s{1,10})?\\{?\\s{0,10}|(?:const|let|var)\\s{1,10}\\{?\\s{0,10})([\\w$]{1,80})[^;\\n]{0,120}['"/]${name.replace(/[.$]/g, '\\$&')}(?:\\.[cm]?[jt]s|/index)?['"]`).exec(src.code);
    for (const m of src.code.matchAll(/\.use\(/g)) {
      const text = src.code.slice(m.index, balancedEnd(src.code, m.index + 4));
      if (own ? !/\bfunction\b|=>/.test(text) : imported ? new RegExp(`(?<![\\w$])${escaped(imported[1])}(?![\\w$])`).test(text) : text.includes(`/${name}'`) || text.includes(`/${name}"`)) out.push(text);
    }
  }
  return out.join('\n');
}

/** Whether the last of `names` in a route is followed by another handler. */
function isMiddlewareIn(route: string, names: readonly string[]): boolean {
  const last = Math.max(...names.map((n) => route.lastIndexOf(n) + n.length));
  return /^[^\w$]*,\s*[\w$[(]/.test(route.slice(last));
}

/** Findings for a whole project; `files` are its sources. */
export function scanProjectRecordOwner(files: readonly RecordOwnerFile[]): SastFinding[] {
  const sources: Source[] = [];
  for (const f of files) {
    if (f.language !== 'javascript' && f.language !== 'typescript') continue;
    if (isTestFile(f.filePath) || isGeneratedFile(f.filePath) || f.code.length > 400_000 || isMinified(f.filePath, f.code)) continue;
    const code = maskComments(f.code);
    if (!/\.(?:get|post|put|patch|delete|use)\(|\.(?:find|create|update|destroy|delete)/.test(code)) continue;
    sources.push({ file: f.filePath, code, fns: functionsIn(code) });
  }

  const scoped = new Map<string, Set<string>>(); // model → owner columns the project limits its queries by
  const created = new Map<string, Set<string>>(); // model → owner columns it sets for new records
  const openLists = new Set<string>();
  const lookups: Lookup[] = [];
  const note = (map: Map<string, Set<string>>, model: string, key: string): void => {
    const set = map.get(model) ?? new Set<string>();
    map.set(model, set.add(key));
  };

  for (const src of sources) {
    for (const m of src.code.matchAll(CALL_RE)) {
      const model = modelName(m[1]);
      const method = m[2];
      if (model.length < 3) continue;
      const args = src.code.slice(m.index + m[0].length, balancedEnd(src.code, m.index + m[0].length - 1) - 1);
      const handler = handlerAt(src, m.index);
      const body = handler ? src.code.slice(handler.from, handler.to) : '';
      const identity = handler ? namesFrom(body, IDENTITY_RE) : new Set<string>();
      const owner = ownerSetFrom(args, identity);
      if (READ_SET.has(method) || WRITE_SET.has(method) || LIST_SET.has(method)) {
        if (owner) { note(scoped, model, owner); continue; }
        if (LIST_SET.has(method)) {
          if (handler && /^\s*(?:\{\s*\}\s*)?(?:,|$)/.test(args) && !ROLE_RE.test(body)) openLists.add(model);
          continue;
        }
        if (!handler || OWNER_KEY_RE.test(args)) continue;
        const ids = namesFrom(src.code.slice(handler.from, m.index), REQUEST_ID_RE);
        for (const p of handler.params.matchAll(/\bparams\s*:\s*\{([^}]*)\}/g)) for (const n of p[1].split(',')) if (/id$/i.test(n.trim())) ids.add(n.trim());
        if (mentions(args, REQUEST_ID_RE, ids)) lookups.push({ src, at: m.index, model, method, handler });
      } else if (owner) note(created, model, owner);
    }
    // `const order = await Order.findById(id); if (order.user !== req.user.id)` elsewhere.
    for (const m of src.code.matchAll(new RegExp(`\\b([\\w$]{1,80})\\.(${OWNER_KEY})\\b[^;{}\\n]{0,60}(?:[!=]==?|\\.equals\\()`, 'gi'))) {
      const handler = handlerAt(src, m.index);
      if (!handler) continue;
      const body = src.code.slice(handler.from, handler.to);
      const line = src.code.slice(m.index, m.index + 200).split('\n')[0];
      if (!mentions(line, IDENTITY_RE, namesFrom(body, IDENTITY_RE))) continue;
      const from = new RegExp(`(?<![\\w$.])${escaped(m[1])}\\s{0,10}=\\s{0,10}(?:await\\s{1,10})?((?:[\\w$]{1,80}\\.){0,5}[\\w$]{1,80})\\s{0,20}\\.\\s{0,20}(?:${READS})\\(`).exec(body);
      if (from) note(scoped, modelName(from[1]), m[2]);
    }
  }

  const out: SastFinding[] = [];
  const routes = sources.flatMap(routesIn);
  // Functions that look at both the request's id and the signed-in user: `ownsOrder`, `inTeam`.
  const ownerGuards = new Set(sources.flatMap((s) => s.fns
    .filter((f) => REQUEST_PARAM_RE.test(f.params))
    .filter((f) => { const t = s.code.slice(f.from, f.to); return IDENTITY_RE.test(t) && REQUEST_ID_RE.test(t); })
    .flatMap((f) => f.names)));
  const seen = new Set<string>();
  for (const { src, at, model, method, handler } of lookups) {
    const write = WRITE_SET.has(method) || new RegExp(`\\.(?:save|remove|destroy|delete|deleteOne|update|updateOne)\\(`).test(src.code.slice(at, handler.to));
    const columns = scoped.get(model) ?? (write ? created.get(model) : undefined);
    if (!columns) continue;
    const body = src.code.slice(handler.from, handler.to);
    if (IDENTITY_RE.test(body) || ROLE_RE.test(body)) continue;
    if ([...columns].some((c) => new RegExp(`\\.${escaped(c)}\\b`).test(body))) continue;
    const inline = routes.filter((r) => r.file === src.file && r.text.includes(body));
    const named = handler.names.length === 0 ? [] : routes.filter((r) => handler.names.some((n) => new RegExp(`(?<![\\w$])${escaped(n)}(?![\\w$])`).test(r.text.slice(0, 600))));
    const own = inline.length > 0 ? inline : named;
    if (own.length === 0) continue;
    // A middleware is not the end of the route: what follows it may check the owner.
    if (inline.length === 0 && own.every((r) => isMiddlewareIn(r.text, handler.names))) continue;
    if (own.some((r) => (r.text.replace(body, '').match(/[\w$]+/g) ?? []).some((w) => ownerGuards.has(w) && !handler.names.includes(w)))) continue;
    const guards = own.map((r) => `${r.before.split(/;|\n(?![ \t]{0,80}\.)/).pop() ?? ''}${r.text.replace(body, '')}\n${mountsOf(r.file, sources)}`);
    if (guards.some((g) => ROLE_RE.test(g))) continue;
    if (!write && (openLists.has(model) || !guards.every((g) => SIGN_IN_RE.test(g)))) continue;
    const line = src.code.slice(0, at).split('\n').length;
    const key = `${src.file}:${handler.from}:${model}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const column = [...columns][0];
    out.push({
      id: `${RECORD_OWNER_RULE_ID}-${src.file}-${line}`,
      pass: RECORD_OWNER_PASS,
      category: 'security',
      rule_id: RECORD_OWNER_RULE_ID,
      cwe: 'CWE-639',
      severity: 'medium',
      level: 'warning',
      message:
        `A record is ${write ? 'changed or deleted' : 'read'} by an id from the request (\`${method}\`) and its owner is not checked. ` +
        `Elsewhere this project ties the same records to the signed-in user through \`${column}\`.`,
      file: src.file,
      line,
      fix: `Add the signed-in user to the query (\`${column}\`), or compare the record's owner with the signed-in user before using it.`,
      evidence: { model, method, owner_column: column, access: write ? 'write' : 'read', owned_by: scoped.has(model) ? 'query' : 'creation' },
    });
  }
  return out;
}
