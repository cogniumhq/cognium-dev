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
 *   - TypeORM repositories and entity managers: `save(v)`, `insert(v)`,
 *     `create(v)`, `upsert(v)`, `update(id, v)`, `merge(entity, v)`, and
 *     `manager.save(Entity, v)`. A receiver is a repository by its type
 *     (`Repository<User>`, `EntityManager`, `@InjectRepository(User)`), by
 *     its value (`dataSource.getRepository(User)`, `dataSource.manager`, a
 *     `transaction` callback's manager) or by what a project module binds
 *     it to, never by its name (see `repositoryIndex`);
 *   - Prisma: `prisma.<model>.create/update/upsert/createMany/updateMany({ data: v })`.
 *
 * A Model is a capitalised name the file defines as a model (`extends Model`,
 * `extends BaseEntity`, `@Entity()`, `sequelize.define('Name', …)`,
 * `mongoose.model('Name', schema)`), imports from an ORM package, imports
 * from a project module that defines it so, or imports from a module whose
 * path has a segment naming models (`./models`, `../entities/user`,
 * `../db/schema`) when the project does not show it is something else (see
 * `modelNames`). Explicit fields (`{ name: body.name }`), `pick(...)`, any
 * parse or validation result (`schema.parse(body)`) and a Sequelize
 * `{ fields: [...] }` allow-list are not the whole body and are not reported;
 * a zod `safeParse` that only checks the body before the body itself is saved
 * does not change that.
 *
 * A local stays the body through other locals (`const record: Account = payload`)
 * and object spreads (`{ ...payload, role: 'member' }`, `{ ...req.body, ownerId }`,
 * `{ ...(await req.json()) }`), and when the handler
 * sets or overwrites a property on it (`payload.id = Number(req.params.id)`):
 * the client's other fields are still there. It stops being the body when it
 * is reassigned to another value (`payload = { name: payload.name }`,
 * `payload = pick(…)`), or when `delete payload.role` removals take out every sensitive column (ids,
 * ownership, roles and privilege flags, account state, secrets) of a model
 * or table this file defines. When the columns are not known, removals do
 * not end it.
 *
 * When the value is a parameter of the enclosing function
 * (`storeAccount(user) { db.update(t).set(user) }`) the write is returned as a
 * sink for the cross-file phase, which links the callers that pass the body.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { CallInfo, TaintFlowInfo, TaintFlowStep, TaintSink } from '../types/index.js';
import { maskLiterals } from './passes/prototype-pollution-pass.js';
import { resolveJsRelativeModule } from './js-project-modules.js';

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

/** A local read by name: an identifier, or the shorthand `{ data }` of an object literal. */
const isName = (n: SyntaxNode): boolean => n.type === 'identifier' || n.type === 'shorthand_property_identifier';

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
  if (n && e.type === 'call_expression' && JSON_BODY.test(norm(e.text))) {
    // `await req.json()`, also inside parentheses (`{ ...(await req.json()) }`).
    const from = n.startIndex;
    const to = n.endIndex;
    for (let p = e.parent; p && p.startIndex >= from && p.endIndex <= to; p = p.parent) {
      if (p.type === 'await_expression') return e;
    }
  }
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
    if (v.type === 'identifier' || v.type === 'shorthand_property_identifier') return aliasOf(v, sensitive);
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
 * `line` passes whole (`storeAccount(id, user)` after `const user = req.body`), or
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

/**
 * Find the mass-assignment writes of a JS/TS file (see the module comment).
 * In a project scan, `project` gives the file's path and the project's ORM
 * evidence (`jsOrmEvidence`), which decides what an imported name is.
 */
export function findJsMassAssignment(root: SyntaxNode, code: string, project?: { file: string; evidence: JsOrmEvidence }): JsMassAssignment {
  const out: JsMassAssignment = { flows: [], sinks: [] };
  if (!/\.body\b|\.json\s*\(/.test(code) && !/\.(?:set|values|save|create|update|insert|upsert|merge)\s*\(/.test(code)) return out;

  const ctx: ProjectContext | undefined = project ? { ...project, known: knownFiles(project.evidence) } : undefined;
  const bindings = importBindings(root);
  const models = modelNames(code, bindings, ctx);
  const repositories = repositoryIndex(root, bindings, ctx);
  const isRepository = (obj: SyntaxNode): boolean => repositories.kindOf(obj) !== undefined;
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
  /**
   * Sequelize `Model.build(v)` persists nothing by itself: it is a write when
   * the instance is saved without a `{ fields: [...] }` limit
   * (`User.build(v).save()`, or `const u = User.build(v)` then `u.save()`),
   * or when its result is used some other way.
   */
  const builtAndSaved = (call: SyntaxNode): boolean => {
    let up = call.parent;
    while (up && (up.type === 'parenthesized_expression' || up.type === 'await_expression')) up = up.parent;
    if (up?.type === 'member_expression' && up.childForFieldName('property')?.text === 'save') {
      return !hasFieldsOption(up.parent?.type === 'call_expression' ? up.parent.childForFieldName('arguments')?.namedChild(0) : null);
    }
    const name = up?.type === 'variable_declarator' ? up.childForFieldName('name') : null;
    return name?.type === 'identifier' ? savedLater(name.text, call) : true;
  };
  /** A later `name.save()` in the scope, other than one limited to `{ fields: [...] }`. */
  const savedLater = (name: string, at: SyntaxNode): boolean => {
    const scope = enclosingFunction(at);
    return !!scope && calls.some((c) => isAncestor(scope, c) && c.startIndex > at.startIndex &&
      norm(c.childForFieldName('function')?.text ?? '') === `${name}.save` &&
      !hasFieldsOption(c.childForFieldName('arguments')?.namedChild(0)));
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
      if (isName(v)) path.push({ variable: v.text, line: alias.line, type: 'assignment' });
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
    const fn = isName(v) ? enclosingFunction(v) : null;
    if (fn && functionName(fn) && wholeParameter(v, sensitive)) {
      emitted.add(line);
      out.sinks.push(sink);
    }
  };

  /**
   * Sequelize's documented allow-list: `Model.create(v, { fields: ['name'] })`,
   * `Model.update(v, { where, fields })`, `inst.update(v, { fields })`,
   * `bulkCreate` / `build` / `upsert` the same. Only the listed attributes are
   * written, so the call is not a write of the whole body.
   */
  const allowListed = (options: SyntaxNode | null | undefined): boolean => keyValue(options, 'fields') !== null;

  /** The value of key `key` in an object literal argument, or null. */
  const keyValue = (obj: SyntaxNode | null | undefined, key: string): SyntaxNode | null => {
    const o = unwrap(obj);
    if (o?.type !== 'object') return null;
    for (let i = 0; i < o.namedChildCount; i++) {
      const p = o.namedChild(i);
      if (p?.type === 'pair' && p.childForFieldName('key')?.text.replace(/^["']|["']$/g, '') === key) return p.childForFieldName('value');
      // `{ data }`: the shorthand names a local of that name.
      if (p?.type === 'shorthand_property_identifier' && p.text === key) return p;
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
    if (prop === 'save' && obj.type === 'new_expression' && models.has(obj.childForFieldName('constructor')?.text ?? '') && !hasFieldsOption(arg(0))) {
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
      if (MODEL_STATIC_ARG0.has(prop) && arg(0) && !allowListed(arg(1)) && (prop !== 'build' || builtAndSaved(call))) {
        report(call, prop, 0, arg(0)!, obj.text);
      }
      if (MODEL_STATIC_ARG1.has(prop) && arg(1)) {
        report(call, prop, 1, keyValue(arg(1), '$set') ?? arg(1)!, obj.text);
      }
      continue;
    }
    // A loaded model instance.
    if (obj.type === 'identifier' && inScope(loadedInstances, obj)) {
      const model = loadedModel.get(obj.text);
      if (prop === 'update' && arg(0) && !allowListed(arg(1))) report(call, prop, 0, arg(0)!, model);
      else if ((prop === 'set' || prop === 'setAttributes') && arg(0) && savedLater(obj.text, call)) report(call, prop, 0, arg(0)!, model);
      continue;
    }
    // TypeORM repositories and entity managers.
    const repoKind = repositories.kindOf(obj);
    if (repoKind) {
      const manager = repoKind === 'manager';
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

/** An object literal with a `fields` key (Sequelize's `save({ fields: [...] })`). */
function hasFieldsOption(o: SyntaxNode | null | undefined): boolean {
  return objectKeys(o).includes('fields');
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

// ---------------------------------------------------------------------------
// ORM evidence: which names are models, repositories and data sources
// ---------------------------------------------------------------------------

/**
 * What one project file defines that decides whether a name another file
 * imports from it is an ORM model, a TypeORM repository or a TypeORM data
 * source. Plain data, so it can be handed to worker threads.
 */
export interface JsOrmModuleFacts {
  /** Names the file defines as ORM models (see `ormFacts`). */
  models?: string[];
  /** Names bound to a TypeORM repository (`AppDataSource.getRepository(User)`). */
  repositories?: string[];
  /** Names bound to a TypeORM data source (`new DataSource({ … })`). */
  dataSources?: string[];
  /** What the default export is, when it is one of the three. */
  defaultExport?: 'model' | 'repository' | 'dataSource';
  /** Capitalised names the file defines as something else: a class with no base class, a function, an object. */
  others?: string[];
  /** Relative modules the file imports or re-exports from (a barrel `index.ts`). */
  imports?: string[];
}

/** `JsOrmModuleFacts` of the JS/TS files of a project, by file path (`AnalyzerOptions.jsOrmEvidence`). */
export type JsOrmEvidence = Record<string, JsOrmModuleFacts>;

// The patterns below read compacted text (`compactCode`): one space between
// words, none beside punctuation, so they need no optional whitespace.
const MODEL_BASE = String.raw`(?:[\w$]+\.)?(?:Model|BaseEntity)\b`;
/** `sequelize.define('Name', …)`, `mongoose.model('Name', schema)`, `model<T>('Name', schema)`: a model named by a string. */
const MODEL_FACTORY = String.raw`(?:[\w$]+\.)?(?:define|model)(?:<[^>()]*>)?\(['"\x60]`;
const REPOSITORY_METHOD = /^(?:getRepository|getMongoRepository|getTreeRepository|getCustomRepository|withRepository)$/;
const REPOSITORY_CALL = String.raw`${REPOSITORY_METHOD.source.slice(1, -1)}\(`;
const DATA_SOURCE_NEW = String.raw`(?:await )?(?:new (?:[\w$]+\.)?DataSource\(|createConnection\()`;
/** A declaration's head: `const Name =`, `let Name: Type =` (compacted). */
const DECLARED = String.raw`(?:const|let|var) ([A-Za-z_$][\w$]*)(?::[^=;]+)?=`;
const DECORATORS = String.raw`(?:@[\w$.]+(?:\([^)]*\))? ?)*`;

/** `text` with whitespace runs as one space and none beside punctuation (as `compact` in js-untyped-query). */
function compactCode(text: string): string {
  return text.replace(/\s+/g, ' ').replace(/ ?([.,;:()[\]{}=<>?!&|+*/%-]) ?/g, '$1');
}

/**
 * The ORM facts of one JS/TS file, read from its text with literals and
 * comments masked. A model is a class extending `Model` (Sequelize,
 * sequelize-typescript, Objection) or `BaseEntity` (TypeORM), a class marked
 * `@Entity(…)` (TypeORM, MikroORM), or a name bound to `define('Name', …)`
 * (Sequelize) or `model('Name', schema)` (Mongoose).
 */
export function ormFacts(code: string): JsOrmModuleFacts {
  const m = compactCode(maskLiterals(code));
  const models = new Set<string>();
  const repositories = new Set<string>();
  const dataSources = new Set<string>();
  const others = new Set<string>();
  for (const x of m.matchAll(new RegExp(String.raw`class ([A-Z][\w$]*)(?:<[^>{]*>)? ?extends ${MODEL_BASE}`, 'g'))) models.add(x[1]!);
  for (const x of m.matchAll(new RegExp(String.raw`@Entity\([^)]*\)${DECORATORS}(?:export )?(?:default )?(?:abstract )?class ([A-Z][\w$]*)`, 'g'))) models.add(x[1]!);
  for (const x of m.matchAll(new RegExp(`${DECLARED}${MODEL_FACTORY}`, 'g'))) if (/^[A-Z]/.test(x[1]!)) models.add(x[1]!);
  for (const x of m.matchAll(new RegExp(String.raw`${DECLARED}[^;]*?\.${REPOSITORY_CALL}`, 'g'))) repositories.add(x[1]!);
  for (const x of m.matchAll(new RegExp(`${DECLARED}${DATA_SOURCE_NEW}`, 'g'))) dataSources.add(x[1]!);
  const other = new RegExp(String.raw`class ([A-Z][\w$]*)(?:<[^>{]*>)?(?: ?implements [^{]+)?\{|function[ *]([A-Z][\w$]*)\(|${DECLARED}(?:\{|\[|new |function\b|class\b|async\b|\([^()]*\)=>)`, 'g');
  for (const x of m.matchAll(other)) {
    const name = (x[1] ?? x[2] ?? x[3])!;
    if (/^[A-Z]/.test(name) && !models.has(name)) others.add(name);
  }
  let defaultExport: JsOrmModuleFacts['defaultExport'];
  const dflt = /(?:export default|module\.exports=)([^;]*)/.exec(m)?.[1]?.trim() ?? '';
  if (new RegExp(String.raw`^(?:class(?: [\w$]+)?(?:<[^>{]*>)? ?extends ${MODEL_BASE}|${MODEL_FACTORY})`).test(dflt)) defaultExport = 'model';
  else if (new RegExp(`^${DATA_SOURCE_NEW}`).test(dflt)) defaultExport = 'dataSource';
  else if (new RegExp(String.raw`\.${REPOSITORY_CALL}`).test(dflt)) defaultExport = 'repository';
  else {
    const id = /^[A-Za-z_$][\w$]*$/.test(dflt) ? dflt : undefined;
    if (id && models.has(id)) defaultExport = 'model';
    else if (id && repositories.has(id)) defaultExport = 'repository';
    else if (id && dataSources.has(id)) defaultExport = 'dataSource';
  }
  if (!defaultExport && new RegExp(String.raw`@Entity\([^)]*\)${DECORATORS}export default class\b`).test(m)) defaultExport = 'model';
  const imports = new Set<string>();
  for (const x of code.matchAll(/\b(?:from|require\(|import\()[ \t]*(['"])(\.\.?(?:\/[^'"\n]*)?)\1/g)) imports.add(x[2]!);
  const out: JsOrmModuleFacts = {};
  if (models.size > 0) out.models = [...models];
  if (repositories.size > 0) out.repositories = [...repositories];
  if (dataSources.size > 0) out.dataSources = [...dataSources];
  if (defaultExport) out.defaultExport = defaultExport;
  if (others.size > 0) out.others = [...others];
  if (imports.size > 0) out.imports = [...imports];
  return out;
}

/** The ORM facts of the JS/TS files of a project, for `AnalyzerOptions.jsOrmEvidence`. */
export function jsOrmEvidence(files: ReadonlyArray<{ filePath: string; code: string; language: string }>): JsOrmEvidence {
  const out: JsOrmEvidence = {};
  for (const f of files) {
    if (f.language !== 'javascript' && f.language !== 'typescript') continue;
    const facts = ormFacts(f.code);
    if (Object.keys(facts).length > 0) out[f.filePath] = facts;
  }
  return out;
}

type OrmKind = 'model' | 'repository' | 'dataSource';

/**
 * What the name `imported` (`'default'` for a default import) of module
 * `spec`, imported by `fromFile`, is in the project: one of the ORM kinds,
 * `'other'` when the module defines it as something else, or `'unknown'`
 * when the module is not in the project or does not say. Follows the
 * module's own relative imports (a barrel), three deep.
 */
function projectKind(evidence: JsOrmEvidence, known: ReadonlySet<string>, fromFile: string, spec: string, imported: string): OrmKind | 'other' | 'unknown' {
  const seen = new Set<string>();
  const visit = (file: string, name: string, depth: number): OrmKind | 'other' | 'unknown' => {
    if (seen.has(file)) return 'unknown';
    seen.add(file);
    const f = evidence[file];
    if (!f) return 'unknown';
    if (name === 'default') return f.defaultExport ?? 'unknown';
    if (f.models?.includes(name)) return 'model';
    if (f.repositories?.includes(name)) return 'repository';
    if (f.dataSources?.includes(name)) return 'dataSource';
    if (f.others?.includes(name)) return 'other';
    if (depth >= 3) return 'unknown';
    let verdict: OrmKind | 'other' | 'unknown' = 'unknown';
    for (const s of f.imports ?? []) {
      const next = resolveJsRelativeModule(file, s, known);
      if (!next) continue;
      const v = visit(next, name, depth + 1);
      if (v !== 'unknown' && v !== 'other') return v;
      if (v === 'other') verdict = 'other';
    }
    return verdict;
  };
  const target = resolveJsRelativeModule(fromFile, spec, known);
  return target ? visit(target, imported, 0) : 'unknown';
}

/** A module path one of whose segments names models: `./models`, `../entities/user`, `../db/schema.js`. */
const MODEL_PATH_SEGMENT = /(?:^|\/)(?:models?|entit(?:y|ies)|schemas?|db|database|orm)(?:\/|\.|$)/i;
/** A path alias inside the project (`@/models`, `~/db`, `#models`), not a package. */
const PROJECT_ALIAS = /^(?:@\/|~\/|#)/;

/** An import binding: the local name, the name it imports (`'default'` for a default import, `'*'` for a namespace). */
interface ImportBinding {
  spec: string;
  local: string;
  imported: string;
}

/** The module-level import and `require` bindings of a file. */
function importBindings(root: SyntaxNode): ImportBinding[] {
  const out: ImportBinding[] = [];
  const stringValue = (n: SyntaxNode | null | undefined): string =>
    n?.type === 'string' ? n.text.slice(1, -1) : '';
  for (let i = 0; i < root.namedChildCount; i++) {
    const stmt = root.namedChild(i);
    if (stmt?.type === 'import_statement') {
      if (/^import\s+type\b/.test(stmt.text)) continue;
      const spec = stringValue(stmt.childForFieldName('source'));
      const clause = stmt.namedChildren.find((c) => c?.type === 'import_clause');
      for (const c of clause?.namedChildren ?? []) {
        if (c?.type === 'identifier') out.push({ spec, local: c.text, imported: 'default' });
        else if (c?.type === 'namespace_import') {
          const id = c.namedChildren.find((x) => x?.type === 'identifier');
          if (id) out.push({ spec, local: id.text, imported: '*' });
        } else if (c?.type === 'named_imports') {
          for (const sp of c.namedChildren) {
            if (sp?.type !== 'import_specifier' || /^type\s/.test(sp.text)) continue;
            const name = sp.childForFieldName('name');
            const local = sp.childForFieldName('alias') ?? name;
            if (name && local) out.push({ spec, local: local.text, imported: name.text });
          }
        }
      }
    } else if (stmt?.type === 'lexical_declaration' || stmt?.type === 'variable_declaration') {
      for (const d of stmt.namedChildren) {
        if (d?.type !== 'variable_declarator') continue;
        const value = unwrap(d.childForFieldName('value'));
        if (value?.type !== 'call_expression' || value.childForFieldName('function')?.text !== 'require') continue;
        const spec = stringValue(value.childForFieldName('arguments')?.namedChild(0));
        const name = d.childForFieldName('name');
        if (name?.type === 'identifier') out.push({ spec, local: name.text, imported: 'default' });
        for (const p of name?.type === 'object_pattern' ? name.namedChildren : []) {
          if (p?.type === 'shorthand_property_identifier_pattern') out.push({ spec, local: p.text, imported: p.text });
          else if (p?.type === 'pair_pattern' && p.childForFieldName('value')?.type === 'identifier') {
            out.push({ spec, local: p.childForFieldName('value')!.text, imported: p.childForFieldName('key')?.text ?? '' });
          }
        }
      }
    }
  }
  return out;
}

const knownCache = new WeakMap<JsOrmEvidence, ReadonlySet<string>>();
/** The files the evidence covers (one set per evidence object). */
function knownFiles(evidence: JsOrmEvidence): ReadonlySet<string> {
  let set = knownCache.get(evidence);
  if (!set) knownCache.set(evidence, set = new Set(Object.keys(evidence)));
  return set;
}

/** Where a file is in its project, for `projectKind`. */
interface ProjectContext {
  file: string;
  evidence: JsOrmEvidence;
  known: ReadonlySet<string>;
}

/** The project kind of an import binding, `'unknown'` outside a project. */
function bindingKind(b: ImportBinding, project: ProjectContext | undefined): OrmKind | 'other' | 'unknown' {
  if (!project || b.imported === '*') return 'unknown';
  // A CommonJS `const X = require('./x')` is the module's `module.exports`: its default.
  const kind = projectKind(project.evidence, project.known, project.file, b.spec, b.imported);
  return kind === 'unknown' && b.imported === 'default' ? projectKind(project.evidence, project.known, project.file, b.spec, b.local) : kind;
}

/**
 * Capitalised names this file can use as ORM models:
 *
 *   - defined in the file as a model (see `ormFacts`);
 *   - imported from an ORM package;
 *   - imported from a project module that defines it as a model (through
 *     `options.jsOrmEvidence` in a project scan);
 *   - imported from a module whose path has a segment naming models
 *     (`./models`, `../entities/user`, `../db/schema`), unless the project
 *     shows the module defines the name as something else.
 */
function modelNames(code: string, bindings: readonly ImportBinding[], project: ProjectContext | undefined): Set<string> {
  const names = new Set<string>(ormFacts(code).models ?? []);
  const capital = /^[A-Z][A-Za-z0-9_]*$/;
  for (const b of bindings) {
    if (!capital.test(b.local) || GLOBALS.has(b.local)) continue;
    if (ORM_PACKAGE.test(b.spec)) { names.add(b.local); continue; }
    const relative = b.spec.startsWith('.') || PROJECT_ALIAS.test(b.spec);
    if (!relative) continue;
    const kind = bindingKind(b, project);
    if (kind === 'model' || (kind === 'unknown' && MODEL_PATH_SEGMENT.test(b.spec))) names.add(b.local);
  }
  return names;
}

/** A TypeORM / MikroORM type that is a repository or an entity manager. */
const REPOSITORY_TYPE = /^:\s*(?:Readonly\s*<\s*)?(?:Repository|MongoRepository|TreeRepository|EntityRepository)\s*</;
const MANAGER_TYPE = /^:\s*(?:EntityManager|MongoEntityManager|SqlEntityManager)\b/;
const DATA_SOURCE_TYPE = /^:\s*(?:DataSource|Connection)\b/;

/** The receivers of a file that are TypeORM repositories and entity managers, and its data sources. */
interface RepositoryIndex {
  /** The receiver is a repository or an entity manager (`'manager'` takes the entity class first). */
  kindOf(obj: SyntaxNode): 'repository' | 'manager' | undefined;
}

/**
 * Repositories and entity managers by evidence, not by name:
 *
 *   - a parameter, class field or local typed `Repository<…>` (and the Mongo
 *     and tree forms, MikroORM `EntityRepository<…>`), or `EntityManager`;
 *     a NestJS `@InjectRepository(…)` parameter;
 *   - a value from `getRepository(…)` / `dataSource.getRepository(…)` (and
 *     `.extend(…)` on it), bound to a local or `this.<field>`, or the call
 *     itself as the receiver;
 *   - `<dataSource>.manager`, where the data source is typed `DataSource`,
 *     bound to `new DataSource(…)`, or imported from a project module that
 *     binds it so; the first parameter of a `<dataSource>.transaction(…)`
 *     callback;
 *   - a repository or data source imported from a project module that binds
 *     it (through `options.jsOrmEvidence`).
 */
function repositoryIndex(root: SyntaxNode, bindings: readonly ImportBinding[], project: ProjectContext | undefined): RepositoryIndex {
  const repos = new Set<string>();
  const managers = new Set<string>();
  const dataSources = new Set<string>();
  for (const b of bindings) {
    const kind = bindingKind(b, project);
    if (kind === 'repository') repos.add(b.local);
    else if (kind === 'dataSource') dataSources.add(b.local);
  }
  const isRepositoryCall = (n: SyntaxNode | null): boolean => {
    let v = unwrap(n);
    // `getRepository(User).extend({ … })`
    while (v?.type === 'call_expression') {
      const f = v.childForFieldName('function');
      const name = f?.type === 'member_expression' ? f.childForFieldName('property')?.text : f?.text;
      if (name && REPOSITORY_METHOD.test(name)) return true;
      if (name !== 'extend' || f?.type !== 'member_expression') return false;
      v = unwrap(f.childForFieldName('object'));
    }
    return false;
  };
  const isDataSourceValue = (n: SyntaxNode | null): boolean => {
    const v = unwrap(n);
    return !!v && (v.type === 'new_expression' || v.type === 'call_expression') && new RegExp(`^${DATA_SOURCE_NEW}`).test(compactCode(n?.text ?? '').trim());
  };
  const typeOf = (n: SyntaxNode): string => n.namedChildren.find((c) => c?.type === 'type_annotation')?.text ?? '';
  const stack: SyntaxNode[] = [root];
  const nameOf = (p: SyntaxNode | null, member: boolean): string | undefined => {
    if (!p) return undefined;
    if (p.type === 'identifier') return member ? `this.${p.text}` : p.text;
    if (p.type === 'property_identifier' || p.type === 'private_property_identifier') return `this.${p.text}`;
    return undefined;
  };
  const classify = (name: string | undefined, type: string, value: SyntaxNode | null, decorated = false): void => {
    if (!name) return;
    if (REPOSITORY_TYPE.test(type) || decorated || isRepositoryCall(value)) repos.add(name);
    else if (MANAGER_TYPE.test(type)) managers.add(name);
    else if (DATA_SOURCE_TYPE.test(type) || isDataSourceValue(value)) dataSources.add(name);
  };
  const transactions: SyntaxNode[] = [];
  while (stack.length > 0) {
    const n = stack.pop()!;
    switch (n.type) {
      case 'required_parameter':
      case 'optional_parameter': {
        const pattern = n.childForFieldName('pattern');
        const property = n.namedChildren.some((c) => c?.type === 'accessibility_modifier' || c?.type === 'override_modifier') || /^readonly\s/.test(n.text);
        const decorated = n.namedChildren.some((c) => c?.type === 'decorator' && /^@InjectRepository\s*\(/.test(c.text));
        const type = typeOf(n);
        classify(nameOf(pattern, false), type, null, decorated);
        if (property) classify(nameOf(pattern, true), type, null, decorated);
        break;
      }
      case 'public_field_definition':
        classify(nameOf(n.childForFieldName('name'), true), typeOf(n), n.childForFieldName('value'));
        break;
      case 'variable_declarator': {
        const name = n.childForFieldName('name');
        if (name?.type === 'identifier') classify(name.text, typeOf(n), n.childForFieldName('value'));
        break;
      }
      case 'assignment_expression': {
        const left = n.childForFieldName('left');
        const name = left?.type === 'identifier' ? left.text
          : left?.type === 'member_expression' && left.childForFieldName('object')?.type === 'this' ? `this.${left.childForFieldName('property')?.text}` : undefined;
        classify(name, '', n.childForFieldName('right'));
        break;
      }
      case 'call_expression': {
        const f = n.childForFieldName('function');
        if (f?.type === 'member_expression' && f.childForFieldName('property')?.text === 'transaction') transactions.push(n);
        break;
      }
    }
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }
  const dataSource = (obj: SyntaxNode | null): boolean => !!obj && dataSources.has(norm(obj.text));
  // `ds.transaction(async (manager) => …)`, `ds.manager.transaction(async (em) => …)`.
  for (const t of transactions) {
    const recv = unwrap(t.childForFieldName('function')?.childForFieldName('object'));
    const onManager = recv?.type === 'member_expression' && recv.childForFieldName('property')?.text === 'manager' && dataSource(unwrap(recv.childForFieldName('object')));
    if (!dataSource(recv) && !onManager) continue;
    const args = t.childForFieldName('arguments');
    const cb = args?.namedChildren.find((a) => a && FUNCTION_TYPES.has(a.type));
    const first = cb ? paramNames(cb)[0] : undefined;
    if (first) managers.add(first);
  }
  return {
    kindOf(obj: SyntaxNode): 'repository' | 'manager' | undefined {
      if (isRepositoryCall(obj)) return 'repository';
      const t = norm(obj.text);
      if (repos.has(t)) return 'repository';
      if (managers.has(t)) return 'manager';
      if (obj.type === 'member_expression' && obj.childForFieldName('property')?.text === 'manager' && dataSource(unwrap(obj.childForFieldName('object')))) return 'manager';
      return undefined;
    },
  };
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
