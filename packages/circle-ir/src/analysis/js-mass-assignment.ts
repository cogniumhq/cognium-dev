/**
 * Mass assignment through an ORM write (JS/TS, CWE-915).
 *
 * A handler that writes the whole request body into a persisted model lets
 * the client set every column the model has, including the ones the form
 * never shows (`role`, `isAdmin`, `ownerId`). Reported when the value given
 * to an ORM write is the request body itself (`req.body`, `request.body`,
 * `ctx.request.body`, `await req.json()`, or an object read from it such as
 * `req.body.user`), or a local bound to it whole (`const obj = req.body`,
 * `const user: User = req.body`, `const { id, ...rest } = req.body`):
 *
 *   - drizzle: `db.update(t).set(v)`, `db.insert(t).values(v)`;
 *   - Sequelize / Mongoose model statics: `Model.create(v)`, `Model.build(v)`,
 *     `Model.upsert(v)`, `Model.insertMany(v)`, `Model.update(v, …)`,
 *     `Model.findByIdAndUpdate(id, v)`, `Model.findOneAndUpdate(q, v)`,
 *     `Model.updateOne(q, v)` / `updateMany` / `replaceOne`, also as `{ $set: v }`;
 *   - an instance the handler loaded (`await Model.findByPk(id)`):
 *     `inst.update(v)`, and `inst.set(v)` when `inst.save()` follows;
 *   - Mongoose `new Model(v).save()`, or `const doc = new Model(v)` and `doc.save()`;
 *   - TypeORM repositories (`userRepository`, `this.repo`,
 *     `getRepository(User)`, `manager`): `save(v)`, `insert(v)`, `create(v)`,
 *     `upsert(v)`, `update(id, v)`, `merge(entity, v)`;
 *   - Prisma: `prisma.<model>.create/update/upsert/createMany/updateMany({ data: v })`.
 *
 * A Model is a capitalised name the file imports from an ORM package or a
 * relative module, or defines (`mongoose.model`, `sequelize.define`,
 * `extends Model`, `@Entity`). Explicit fields (`{ name: body.name }`),
 * `pick(...)`, and any parse or validation result (`schema.parse(body)`) are
 * not the whole body and are not reported; a zod `safeParse` that only
 * checks the body before the body itself is saved does not change that.
 *
 * A local stays the body through other locals (`const record: Account = payload`)
 * and object spreads (`{ ...payload, role: 'member' }`), and when the handler
 * sets or overwrites a property on it (`payload.id = Number(req.params.id)`):
 * the client's other fields are still there. It stops being the body when it
 * is reassigned to another value (`payload = { name: payload.name }`,
 * `payload = pick(…)`), or when `delete payload.role` removals take out every sensitive column (ids,
 * ownership, roles and privilege flags, account state, secrets) of a model
 * or table this file defines. When the columns are not known, removals do
 * not end it.
 *
 * When the value is a parameter of the enclosing function
 * (`saveUser(user) { db.update(t).set(user) }`) the write is returned as a
 * sink for the cross-file phase, which links the callers that pass the body.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { CallInfo, TaintFlowInfo, TaintFlowStep, TaintSink } from '../types/index.js';

const FUNCTION_TYPES = new Set([
  'arrow_function', 'function_expression', 'function', 'function_declaration', 'method_definition',
  'generator_function', 'generator_function_declaration',
]);
const BAG = /^(?:req|request|ctx\.request)\.body(?:\.[A-Za-z_$][\w$]*)*$/;
const JSON_BODY = /^(?:req|request|c\.req)\.json\(\)$/;
const GLOBALS = new Set([
  'Object', 'Array', 'JSON', 'Promise', 'Math', 'Date', 'Number', 'String', 'Boolean', 'Reflect', 'Buffer',
  'URL', 'URLSearchParams', 'Map', 'Set', 'WeakMap', 'Error', 'RegExp', 'Symbol', 'Proxy', 'React', 'Intl',
]);
const ORM_PACKAGE = /^(?:sequelize|sequelize-typescript|mongoose|typeorm|@mikro-orm\/[\w-]+|objection|bookshelf|waterline|@prisma\/client|drizzle-orm(?:\/[\w-]+)?)$/;
const MODEL_STATIC_ARG0 = new Set(['create', 'build', 'upsert', 'insertMany', 'bulkCreate', 'update']);
const MODEL_STATIC_ARG1 = new Set(['update', 'findByIdAndUpdate', 'findOneAndUpdate', 'updateOne', 'updateMany', 'replaceOne', 'findOneAndReplace']);
const MODEL_FETCH = /^(?:findByPk|findOne|findById|findOneBy|findOneOrFail|findOneByOrFail|findByIdOrFail|findOrFail|getById)$/;
const REPO_ARG0 = new Set(['save', 'insert', 'create', 'upsert']);
const REPO_ARG1 = new Set(['update', 'merge']);
const PRISMA_WRITE = new Set(['create', 'update', 'upsert', 'createMany', 'updateMany']);

/** Prefix of the `location` of the sinks this module returns. */
export const JS_MASS_ASSIGNMENT_SINK = 'Whole object persisted by';

function unwrap(n: SyntaxNode | null | undefined): SyntaxNode | null {
  let cur = n ?? null;
  while (cur && ['parenthesized_expression', 'non_null_expression', 'as_expression', 'satisfies_expression', 'type_assertion', 'await_expression'].includes(cur.type)) {
    cur = cur.namedChild(0);
  }
  return cur;
}

const norm = (t: string): string => t.replace(/\s+/g, '').replace(/\?\./g, '.');

function enclosingFunction(n: SyntaxNode): SyntaxNode | null {
  for (let p = n.parent; p; p = p.parent) if (FUNCTION_TYPES.has(p.type)) return p;
  return null;
}

function isAncestor(a: SyntaxNode, b: SyntaxNode): boolean {
  for (let n: SyntaxNode | null = b; n; n = n.parent) if (n.id === a.id) return true;
  return false;
}

/** The request body expression `n` reads whole (or an object inside it), or null. */
function bagRead(n: SyntaxNode | null): SyntaxNode | null {
  const e = unwrap(n);
  if (!e) return null;
  if (e.type === 'member_expression' && BAG.test(norm(e.text))) return e;
  if (e.type === 'call_expression' && JSON_BODY.test(norm(e.text)) && n?.text.trimStart().startsWith('await')) return e;
  return null;
}

/** Parameter names of a function node. */
function paramNames(fn: SyntaxNode): string[] {
  const out: string[] = [];
  const single = fn.childForFieldName('parameter');
  if (single?.type === 'identifier') return [single.text];
  const params = fn.childForFieldName('parameters');
  for (let i = 0; i < (params?.namedChildCount ?? 0); i++) {
    let p = params!.namedChild(i);
    if (p && (p.type === 'required_parameter' || p.type === 'optional_parameter')) p = p.childForFieldName('pattern');
    if (p?.type === 'assignment_pattern') p = p.childForFieldName('left');
    out.push(p?.type === 'identifier' ? p.text : '');
  }
  return out;
}

/** Name the cross-file phase knows a function by, or null for an anonymous one. */
function functionName(fn: SyntaxNode): string | null {
  const own = fn.childForFieldName('name');
  if (own) return own.text;
  const p = fn.parent;
  if (p?.type === 'variable_declarator' || p?.type === 'pair') {
    const k = p.childForFieldName(p.type === 'pair' ? 'key' : 'name');
    if (k && /^[A-Za-z_$][\w$]*$/.test(k.text)) return k.text;
  }
  return null;
}

interface Alias {
  scope: SyntaxNode;
  line: number;
  bag: SyntaxNode;
  /** The locals the body passed through before this one (`payload` for `const record = payload`), oldest first. */
  via: Array<{ name: string; line: number }>;
}

/** A binding of a local: a declarator or an assignment to the bare name. */
interface Binding {
  scope: SyntaxNode;
  /** Offset from which the binding holds (the end of its statement's value). */
  at: number;
  /** Set when the value is still the whole request body. */
  alias?: Alias;
}

export interface JsMassAssignment {
  /** In-file flows from the request body to the write. */
  flows: TaintFlowInfo[];
  /** The writes those flows end at, and the writes of a whole parameter. */
  sinks: TaintSink[];
}

interface BodyIndex {
  declarators: SyntaxNode[];
  assignments: SyntaxNode[];
  calls: SyntaxNode[];
  news: SyntaxNode[];
  /**
   * The binding of the whole request body that the local `id` reads, or
   * undefined. Setting or overwriting a property (`payload.id = …`) keeps it
   * the body: the client's other fields are still there. Reassigning the local
   * to another value (`payload = { name: payload.name }`, `payload = pick(…)`)
   * ends it. `delete payload.role` removals end it only when `sensitive` (the columns of
   * the written model that a client must not set) is known and all of them
   * are removed.
   */
  aliasOf(id: SyntaxNode, sensitive?: ReadonlySet<string>): Alias | undefined;
  /**
   * The parameter `id` names, when no binding in its function replaces it
   * before `id` and its sensitive fields (see `aliasOf`) are not all removed.
   */
  wholeParameter(id: SyntaxNode, sensitive?: ReadonlySet<string>): boolean;
  /** `aliasOf` for a written value: a body read, a local, or an object spreading one (`{ ...req.body, role: 'member' }`). */
  valueAliasOf(value: SyntaxNode, sensitive?: ReadonlySet<string>): Alias | undefined;
}

/** A field a client must not set itself: identity, ownership, privilege, account state, secrets. */
const SENSITIVE_FIELD = /^(?:_?id|uuid|(?:user|owner|author|creator|tenant|org|organization|account|team|company)_?id|owner|roles?|(?:is_?)?(?:admin|staff|superuser|moderator)|permissions?|privileges?|scopes?|(?:is_?)?(?:verified|approved|active|banned)|email_?verified|balance|credits?|plan|tier|password(?:_?hash)?|hash|salt|(?:api_?|access_?|refresh_?|reset_?)?(?:token|key|secret))$/i;

/** The nodes of a file that bind, change and write the request body. */
function indexBodies(root: SyntaxNode): BodyIndex {
  const declarators: SyntaxNode[] = [];
  const assignments: SyntaxNode[] = [];
  const deletes: SyntaxNode[] = [];
  const calls: SyntaxNode[] = [];
  const news: SyntaxNode[] = [];
  const stack: SyntaxNode[] = [root];
  while (stack.length > 0) {
    const n = stack.pop()!;
    if (n.type === 'variable_declarator') declarators.push(n);
    else if (n.type === 'assignment_expression') assignments.push(n);
    else if (n.type === 'unary_expression' && n.child(0)?.type === 'delete') deletes.push(n);
    else if (n.type === 'call_expression') calls.push(n);
    else if (n.type === 'new_expression') news.push(n);
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }

  // Bindings of locals in source order: a later one reads the earlier ones
  // (`const payload = req.body; const record = payload;`).
  const bindings = new Map<string, Binding[]>();
  const latest = (id: SyntaxNode): Binding | undefined => {
    let best: Binding | undefined;
    for (const b of bindings.get(id.text) ?? []) {
      if (b.at <= id.startIndex && isAncestor(b.scope, id) && (!best || b.at > best.at)) best = b;
    }
    return best;
  };
  /** The alias a value is, when it is the whole body: a body read, a local bound to it, or `{ ...body }`. */
  const valueAlias = (value: SyntaxNode | null, scope: SyntaxNode, line: number): Alias | undefined => {
    const fromNode = (n: SyntaxNode | null): Alias | undefined => {
      const bag = bagRead(n);
      if (bag) return { scope, line, bag, via: [] };
      const v = unwrap(n);
      const prev = v?.type === 'identifier' ? latest(v)?.alias : undefined;
      return prev ? { scope, line, bag: prev.bag, via: [...prev.via, { name: v!.text, line: prev.line }] } : undefined;
    };
    const direct = fromNode(value);
    if (direct) return direct;
    const v = unwrap(value);
    if (v?.type !== 'object') return undefined;
    for (let i = 0; i < v.namedChildCount; i++) {
      const el = v.namedChild(i);
      const spread = el?.type === 'spread_element' ? fromNode(el.namedChild(0)) : undefined;
      if (spread) return spread;
    }
    return undefined;
  };
  const ordered = [...declarators, ...assignments].sort((a, b) => a.startIndex - b.startIndex);
  for (const n of ordered) {
    const scope = enclosingFunction(n);
    if (!scope) continue;
    if (n.type === 'variable_declarator') {
      const name = n.childForFieldName('name');
      const value = n.childForFieldName('value');
      if (!name) continue;
      const line = name.startPosition.row + 1;
      if (name.type === 'identifier') {
        const alias = value ? valueAlias(value, scope, line) : undefined;
        const list = bindings.get(name.text) ?? [];
        list.push({ scope, at: n.endIndex, ...(alias ? { alias } : {}) });
        bindings.set(name.text, list);
      } else if (name.type === 'object_pattern') {
        // `const { id, ...rest } = req.body`: the rest is the body without `id`.
        const bag = bagRead(value);
        for (let i = 0; i < name.namedChildCount; i++) {
          const p = name.namedChild(i);
          const id = p?.type === 'rest_pattern' ? p.namedChild(0) : null;
          if (id?.type !== 'identifier') continue;
          const list = bindings.get(id.text) ?? [];
          list.push({ scope, at: n.endIndex, ...(bag ? { alias: { scope, line: id.startPosition.row + 1, bag, via: [] } } : {}) });
          bindings.set(id.text, list);
        }
      }
    } else {
      const left = n.childForFieldName('left');
      if (left?.type !== 'identifier') continue;
      const alias = valueAlias(n.childForFieldName('right'), scope, left.startPosition.row + 1);
      const list = bindings.get(left.text) ?? [];
      list.push({ scope, at: n.endIndex, ...(alias ? { alias } : {}) });
      bindings.set(left.text, list);
    }
  }

  /** Fields `delete x.f` / `delete x['f']` removes from one of `names` in `scope` between `from` and `to`. */
  const deletedFields = (names: ReadonlySet<string>, scope: SyntaxNode, from: number, to: number): Set<string> => {
    const out = new Set<string>();
    for (const d of deletes) {
      if (d.startIndex < from || d.startIndex >= to || !isAncestor(scope, d)) continue;
      const m = /^delete\s+([A-Za-z_$][\w$]*)\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"]+)\3\s*\])/.exec(d.text);
      if (m && names.has(m[1]!)) out.add(m[2] ?? m[4]!);
    }
    return out;
  };
  const allRemoved = (sensitive: ReadonlySet<string> | undefined, removed: ReadonlySet<string>): boolean =>
    !!sensitive && removed.size > 0 && [...sensitive].every((f) => removed.has(f));

  const aliasOf = (id: SyntaxNode, sensitive?: ReadonlySet<string>): Alias | undefined => {
    const b = latest(id);
    const a = b?.alias;
    if (!a) return undefined;
    const names = new Set([id.text, ...a.via.map((v) => v.name)]);
    return allRemoved(sensitive, deletedFields(names, a.scope, a.bag.startIndex, id.startIndex)) ? undefined : a;
  };
  const wholeParameter = (id: SyntaxNode, sensitive?: ReadonlySet<string>): boolean => {
    const fn = enclosingFunction(id);
    if (!fn || !paramNames(fn).includes(id.text)) return false;
    // A binding of the name inside the function replaced the parameter.
    const b = latest(id);
    if (b && isAncestor(fn, b.scope)) return false;
    return !allRemoved(sensitive, deletedFields(new Set([id.text]), fn, fn.startIndex, id.startIndex));
  };
  const valueAliasOf = (value: SyntaxNode, sensitive?: ReadonlySet<string>): Alias | undefined => {
    const v = unwrap(value);
    if (!v) return undefined;
    if (v.type === 'identifier') return aliasOf(v, sensitive);
    return valueAlias(value, enclosingFunction(v) ?? root, v.startPosition.row + 1);
  };
  return { declarators, assignments, calls, news, aliasOf, wholeParameter, valueAliasOf };
}

/** The request body a call argument passes whole, and the locals it passed through. */
export interface JsWholeBodyArgument {
  /** The request-body read. */
  bag: SyntaxNode;
  /** The locals bound to it on the way to the argument, oldest first (`payload`, then `record`). */
  steps: Array<{ name: string; line: number }>;
}

/**
 * The request-body read that the argument `index` of the call to `method` on
 * `line` passes whole (`saveUser(id, user)` after `const user = req.body`), or
 * null when that argument is not the whole body.
 */
export function jsWholeBodyArgument(root: SyntaxNode, line: number, method: string, index: number): JsWholeBodyArgument | null {
  const idx = indexBodies(root);
  for (const call of idx.calls) {
    if (call.startPosition.row + 1 !== line) continue;
    const f = call.childForFieldName('function');
    const name = f?.type === 'member_expression' ? f.childForFieldName('property')?.text : f?.text;
    if (name !== method) continue;
    const arg = call.childForFieldName('arguments')?.namedChild(index) ?? null;
    const alias = arg ? idx.valueAliasOf(arg) : undefined;
    if (!alias) continue;
    const v = unwrap(arg);
    const steps = [...alias.via, ...(v?.type === 'identifier' ? [{ name: v.text, line: alias.line }] : [])];
    return { bag: alias.bag, steps };
  }
  return null;
}

/** Find the mass-assignment writes of a JS/TS file (see the module comment). */
export function findJsMassAssignment(root: SyntaxNode, code: string): JsMassAssignment {
  const out: JsMassAssignment = { flows: [], sinks: [] };
  if (!/\.body\b|\.json\s*\(/.test(code) && !/\.(?:set|values|save|create|update|insert|upsert|merge)\s*\(/.test(code)) return out;

  const models = modelNames(root, code);
  const { declarators, calls, news, valueAliasOf, wholeParameter } = indexBodies(root);
  const columns = schemaColumns(root);
  /** The columns of model or table `target` a client must not set, when the file defines it. */
  const sensitiveOf = (target: string | undefined): ReadonlySet<string> | undefined => {
    const cols = target ? columns.get(target) : undefined;
    return cols ? new Set([...cols].filter((c) => SENSITIVE_FIELD.test(c))) : undefined;
  };

  /** A local the scope reads a model instance into (`await Model.findByPk(id)`), with the model. */
  const loadedInstances = new Map<string, SyntaxNode[]>();
  const loadedModel = new Map<string, string>();
  /** A local holding `new Model(…)`. */
  const constructed = new Map<string, SyntaxNode[]>();
  for (const d of declarators) {
    const name = d.childForFieldName('name');
    const value = unwrap(d.childForFieldName('value'));
    const scope = enclosingFunction(d);
    if (name?.type !== 'identifier' || !value || !scope) continue;
    if (value.type === 'call_expression') {
      const f = value.childForFieldName('function');
      const prop = f?.type === 'member_expression' ? f.childForFieldName('property')?.text ?? '' : '';
      const obj = f?.type === 'member_expression' ? unwrap(f.childForFieldName('object')) : null;
      if (MODEL_FETCH.test(prop) && obj && (models.has(obj.text) || isRepository(obj))) {
        loadedInstances.set(name.text, [...(loadedInstances.get(name.text) ?? []), scope]);
        if (models.has(obj.text)) loadedModel.set(name.text, obj.text);
      }
    } else if (value.type === 'new_expression' && models.has(value.childForFieldName('constructor')?.text ?? '')) {
      constructed.set(name.text, [...(constructed.get(name.text) ?? []), scope]);
    }
  }
  const inScope = (map: Map<string, SyntaxNode[]>, id: SyntaxNode): boolean =>
    (map.get(id.text) ?? []).some((s) => isAncestor(s, id));
  const savedLater = (name: string, at: SyntaxNode): boolean => {
    const scope = enclosingFunction(at);
    return !!scope && calls.some((c) => isAncestor(scope, c) && c.startIndex > at.startIndex &&
      norm(c.childForFieldName('function')?.text ?? '') === `${name}.save`);
  };

  const emitted = new Set<number>();
  /** `target` is the model or table written, when known (for `delete` removals, see `aliasOf`). */
  const report = (call: SyntaxNode, method: string, pos: number, value: SyntaxNode, target?: string): void => {
    const line = call.startPosition.row + 1;
    const v = unwrap(value);
    if (!v || emitted.has(line)) return;
    const sensitive = sensitiveOf(target);
    const alias = valueAliasOf(value, sensitive);
    const sink: TaintSink = {
      type: 'mass_assignment',
      cwe: 'CWE-915',
      location: `${JS_MASS_ASSIGNMENT_SINK} ${method}(): ${v.text}`,
      line,
      confidence: 0.85,
      method,
      argPositions: [pos],
    };
    if (alias) {
      const srcLine = alias.bag.startPosition.row + 1;
      const path: TaintFlowStep[] = [{ variable: alias.bag.text, line: srcLine, type: 'source' }];
      for (const step of alias.via) path.push({ variable: step.name, line: step.line, type: 'assignment' });
      if (v.type === 'identifier') path.push({ variable: v.text, line: alias.line, type: 'assignment' });
      path.push({ variable: v.text, line, type: 'sink' });
      emitted.add(line);
      out.sinks.push(sink);
      out.flows.push({
        source_line: srcLine,
        sink_line: line,
        source_type: 'http_body',
        sink_type: 'mass_assignment',
        path,
        confidence: 0.85,
        sanitized: false,
      });
      return;
    }
    // A whole parameter: a sink for the callers the cross-file phase links.
    const fn = v.type === 'identifier' ? enclosingFunction(v) : null;
    if (fn && functionName(fn) && wholeParameter(v, sensitive)) {
      emitted.add(line);
      out.sinks.push(sink);
    }
  };

  /** The value of key `key` in an object literal argument, or null. */
  const keyValue = (obj: SyntaxNode | null | undefined, key: string): SyntaxNode | null => {
    const o = unwrap(obj);
    if (o?.type !== 'object') return null;
    for (let i = 0; i < o.namedChildCount; i++) {
      const p = o.namedChild(i);
      if (p?.type === 'pair' && p.childForFieldName('key')?.text.replace(/^["']|["']$/g, '') === key) return p.childForFieldName('value');
    }
    return null;
  };

  for (const call of calls) {
    const f = call.childForFieldName('function');
    if (f?.type !== 'member_expression') continue;
    const prop = f.childForFieldName('property')?.text ?? '';
    const obj = unwrap(f.childForFieldName('object'));
    const args = call.childForFieldName('arguments');
    const arg = (i: number): SyntaxNode | null => args?.namedChild(i) ?? null;
    if (!obj) continue;
    const objCallProp = obj.type === 'call_expression' && obj.childForFieldName('function')?.type === 'member_expression'
      ? obj.childForFieldName('function')!.childForFieldName('property')?.text : undefined;

    // drizzle
    // drizzle: the table is the argument of `update(t)` / `insert(t)`.
    const table = objCallProp ? unwrap(obj.childForFieldName('arguments')?.namedChild(0))?.text : undefined;
    if (prop === 'set' && objCallProp === 'update' && arg(0)) { report(call, 'set', 0, arg(0)!, table); continue; }
    if (prop === 'values' && objCallProp === 'insert' && arg(0)) { report(call, 'values', 0, arg(0)!, table); continue; }
    // `new Model(v).save()`
    if (prop === 'save' && obj.type === 'new_expression' && models.has(obj.childForFieldName('constructor')?.text ?? '')) {
      const v = obj.childForFieldName('arguments')?.namedChild(0);
      if (v) report(call, 'save', 0, v, obj.childForFieldName('constructor')?.text);
      continue;
    }
    // Prisma
    if (PRISMA_WRITE.has(prop) && /(?:^|\.)prisma\.[A-Za-z_$][\w$]*$/.test(norm(obj.text))) {
      for (const key of ['data', 'create', 'update']) {
        const v = keyValue(arg(0), key);
        if (v) report(call, prop, 0, v);
      }
      continue;
    }
    // Model statics
    if (obj.type === 'identifier' && models.has(obj.text)) {
      if (MODEL_STATIC_ARG0.has(prop) && arg(0)) report(call, prop, 0, arg(0)!, obj.text);
      if (MODEL_STATIC_ARG1.has(prop) && arg(1)) {
        report(call, prop, 1, keyValue(arg(1), '$set') ?? arg(1)!, obj.text);
      }
      continue;
    }
    // A loaded model instance.
    if (obj.type === 'identifier' && inScope(loadedInstances, obj)) {
      const model = loadedModel.get(obj.text);
      if (prop === 'update' && arg(0)) report(call, prop, 0, arg(0)!, model);
      else if ((prop === 'set' || prop === 'setAttributes') && arg(0) && savedLater(obj.text, call)) report(call, prop, 0, arg(0)!, model);
      continue;
    }
    // TypeORM repositories and entity managers.
    if (isRepository(obj)) {
      const manager = /(?:^|\.)(?:manager|entityManager|em)$/i.test(norm(obj.text));
      if (REPO_ARG0.has(prop)) {
        const pos = manager && args && args.namedChildCount > 1 ? 1 : 0;
        if (arg(pos)) report(call, prop, pos, arg(pos)!);
      } else if (REPO_ARG1.has(prop) && arg(1)) {
        report(call, prop, 1, arg(1)!);
      }
    }
  }

  // `const doc = new Model(req.body); await doc.save();`
  for (const n of news) {
    const ctor = n.childForFieldName('constructor')?.text ?? '';
    const decl = n.parent?.type === 'variable_declarator' ? n.parent : null;
    const name = decl?.childForFieldName('name');
    const v = n.childForFieldName('arguments')?.namedChild(0);
    if (!models.has(ctor) || !v || name?.type !== 'identifier' || !inScope(constructed, name)) continue;
    if (savedLater(name.text, n)) report(n, `new ${ctor}`, 0, v, ctor);
  }

  return out;
}

/** The keys of an object literal (`{ id: …, role: …, name }`). */
function objectKeys(o: SyntaxNode | null | undefined): string[] {
  const lit = unwrap(o);
  if (lit?.type !== 'object') return [];
  const keys: string[] = [];
  for (let i = 0; i < lit.namedChildCount; i++) {
    const p = lit.namedChild(i);
    if (p?.type === 'pair') {
      const k = p.childForFieldName('key');
      if (k) keys.push(k.text.replace(/^["'`]|["'`]$/g, ''));
    } else if (p?.type === 'shorthand_property_identifier') keys.push(p.text);
  }
  return keys;
}

const DRIZZLE_TABLE = /^(?:pgTable|mysqlTable|sqliteTable|singlestoreTable)$/;

/**
 * The columns of the models and tables this file defines, by local name:
 * drizzle `pgTable('users', { … })` (and the MySQL / SQLite forms),
 * Sequelize `sequelize.define('Account', { … })` and `Account.init({ … })`,
 * Mongoose `model('Account', new Schema({ … }))` or a schema local.
 */
function schemaColumns(root: SyntaxNode): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const schemas = new Map<string, string[]>();
  const add = (name: string, keys: string[]): void => {
    if (keys.length === 0) return;
    const set = out.get(name) ?? new Set<string>();
    for (const k of keys) set.add(k);
    out.set(name, set);
  };
  const stack: SyntaxNode[] = [root];
  const decls: Array<{ name: string; value: SyntaxNode }> = [];
  const inits: SyntaxNode[] = [];
  while (stack.length > 0) {
    const n = stack.pop()!;
    if (n.type === 'variable_declarator') {
      const name = n.childForFieldName('name');
      const value = unwrap(n.childForFieldName('value'));
      if (name?.type === 'identifier' && value) decls.push({ name: name.text, value });
    } else if (n.type === 'call_expression' && /\.init$/.test(norm(n.childForFieldName('function')?.text ?? ''))) {
      inits.push(n);
    }
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }
  const lastName = (f: SyntaxNode | null): string => {
    const t = norm(f?.text ?? '');
    return t.slice(t.lastIndexOf('.') + 1);
  };
  const schemaKeys = (n: SyntaxNode | null | undefined): string[] => {
    const v = unwrap(n);
    if (v?.type === 'new_expression' && lastName(v.childForFieldName('constructor')) === 'Schema') {
      return objectKeys(v.childForFieldName('arguments')?.namedChild(0));
    }
    return v?.type === 'identifier' ? schemas.get(v.text) ?? [] : [];
  };
  for (const { name, value } of decls.sort((a, b) => a.value.startIndex - b.value.startIndex)) {
    if (value.type === 'new_expression') {
      const keys = schemaKeys(value);
      if (keys.length > 0) schemas.set(name, keys);
      continue;
    }
    if (value.type !== 'call_expression') continue;
    const fn = lastName(value.childForFieldName('function'));
    const args = value.childForFieldName('arguments');
    if (DRIZZLE_TABLE.test(fn) || fn === 'define') add(name, objectKeys(args?.namedChild(1)));
    else if (fn === 'model') add(name, schemaKeys(args?.namedChild(1)));
  }
  for (const call of inits) {
    const f = call.childForFieldName('function');
    const model = f?.type === 'member_expression' ? unwrap(f.childForFieldName('object')) : null;
    if (model?.type === 'identifier') add(model.text, objectKeys(call.childForFieldName('arguments')?.namedChild(0)));
  }
  return out;
}

/** A TypeORM repository or entity manager receiver. */
function isRepository(obj: SyntaxNode): boolean {
  const t = norm(obj.text);
  if (/(?:^|\.)[A-Za-z_$][\w$]*(?:Repo|Repository|repo|repository)$/.test(t) || /(?:^|\.)(?:repo|repository|manager|entityManager)$/.test(t)) return true;
  return obj.type === 'call_expression' && /(?:^|\.)getRepository$/.test(norm(obj.childForFieldName('function')?.text ?? ''));
}

/**
 * Capitalised names this file can use as ORM models: imported from an ORM
 * package, imported from a relative module (in a file that imports an ORM,
 * or from a module whose path names models: `./models`, `../entities/user`,
 * `../db/schema`), or defined in the file as a model.
 */
function modelNames(root: SyntaxNode, code: string): Set<string> {
  const names = new Set<string>();
  const capital = /^[A-Z][A-Za-z0-9_]*$/;
  // `import { User, Post as P } from '…'`, `import User from '…'`,
  // `const { User } = require('…')`, `const User = require('…')`: the local names by module.
  const imports: Array<{ spec: string; locals: string[] }> = [];
  const stringValue = (n: SyntaxNode | null | undefined): string =>
    n?.type === 'string' ? n.text.slice(1, -1) : '';
  for (let i = 0; i < root.namedChildCount; i++) {
    const stmt = root.namedChild(i);
    if (stmt?.type === 'import_statement') {
      const locals: string[] = [];
      const clause = stmt.namedChildren.find((c) => c?.type === 'import_clause');
      for (const c of clause?.namedChildren ?? []) {
        if (c?.type === 'identifier') locals.push(c.text);
        else if (c?.type === 'named_imports') {
          for (const sp of c.namedChildren) {
            if (sp?.type !== 'import_specifier') continue;
            const local = sp.childForFieldName('alias') ?? sp.childForFieldName('name');
            if (local) locals.push(local.text);
          }
        }
      }
      imports.push({ spec: stringValue(stmt.childForFieldName('source')), locals });
    } else if (stmt?.type === 'lexical_declaration' || stmt?.type === 'variable_declaration') {
      for (const d of stmt.namedChildren) {
        if (d?.type !== 'variable_declarator') continue;
        const value = unwrap(d.childForFieldName('value'));
        if (value?.type !== 'call_expression' || value.childForFieldName('function')?.text !== 'require') continue;
        const name = d.childForFieldName('name');
        const locals: string[] = [];
        if (name?.type === 'identifier') locals.push(name.text);
        for (const p of name?.type === 'object_pattern' ? name.namedChildren : []) {
          if (p?.type === 'shorthand_property_identifier_pattern') locals.push(p.text);
          else if (p?.type === 'pair_pattern' && p.childForFieldName('value')?.type === 'identifier') locals.push(p.childForFieldName('value')!.text);
        }
        imports.push({ spec: stringValue(value.childForFieldName('arguments')?.namedChild(0)), locals });
      }
    }
  }
  const fileUsesOrm = imports.some((i) => ORM_PACKAGE.test(i.spec));
  for (const { spec, locals } of imports) {
    const fromOrm = ORM_PACKAGE.test(spec);
    const fromModels = spec.startsWith('.') && (fileUsesOrm || /model|entit|schema|\bdb\b|database|orm/i.test(spec));
    if (!fromOrm && !fromModels) continue;
    for (const local of locals) if (capital.test(local) && !GLOBALS.has(local)) names.add(local);
  }
  for (const m of code.matchAll(/(?:const|let|var)\s+([A-Z][\w$]*)\s*=\s*(?:[\w$.]+\.)?(?:model|define)\s*\(/g)) names.add(m[1]!);
  for (const m of code.matchAll(/class\s+([A-Z][\w$]*)\s+extends\s+(?:[\w$.]+\.)?Model\b/g)) names.add(m[1]!);
  for (const m of code.matchAll(/@Entity\s*\([^)]*\)\s*(?:export\s+)?class\s+([A-Z][\w$]*)/g)) names.add(m[1]!);
  return names;
}

/**
 * An argument built field by field: an object literal without a spread
 * (`{ name: body.name }`), or a `pick(...)` result.
 */
function isFieldPickedArgument(expr: string): boolean {
  const e = expr.trim();
  if (/^\{[\s\S]*\}$/.test(e) && !/\.\.\./.test(e)) return true;
  return /^(?:_|lodash|R)?\.?pick\s*\(/.test(e);
}

const MERGE_METHODS = new Set(['assign', 'merge', 'extend', 'defaultsDeep', 'defineProperties']);

/**
 * In-file flows into a merge sink (`Object.assign(user, …)`, `_.merge`) whose
 * merged arguments are all built field by field (`{ name: body.name }`,
 * `pick(body, [...])`) are dropped: the client sets only those fields.
 */
export function dropFieldPickedMassAssignmentFlows(flows: TaintFlowInfo[], calls: readonly CallInfo[]): TaintFlowInfo[] {
  return flows.filter((f) => {
    if (f.sink_type !== 'mass_assignment') return true;
    const merges = calls.filter((c) => c.location.line === f.sink_line && MERGE_METHODS.has(c.method_name));
    if (merges.length === 0) return true;
    return merges.some((c) => {
      const merged = c.arguments.filter((a) => a.position >= 1 && a.expression);
      return merged.length === 0 || !merged.every((a) => isFieldPickedArgument(a.expression));
    });
  });
}
