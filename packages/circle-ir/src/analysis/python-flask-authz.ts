/**
 * Flask routes that write a record named by the URL (Python).
 *
 * Insecure direct object reference (CWE-639). A route with an id in its path
 * (`@bp.route('/delete/<int:id>')`) that loads the record by that id
 * (`Note.query.filter_by(id=id).first_or_404()`, `Note.query.get(id)`,
 * `db.session.get(Note, id)`, `db.get_or_404(Note, id)`) and then deletes it
 * (`db.session.delete(note)`, `note.delete()`, `Note.query.filter_by(id=id)
 * .delete()`) or changes it (`note.title = …`, `setattr(note, …)`,
 * `form.populate_obj(note)`, followed by a commit or save) lets any signed-in
 * user act on another user's record by changing the number. Reported, at
 * medium severity, when the function shows no authorisation of its own:
 *
 *   - no decorator other than the route and an authentication-only one
 *     (`login_required`, `fresh_login_required`, `jwt_required`,
 *     `auth_required`, `token_required`, `requires_auth`) — a role,
 *     permission, admin or owner decorator (`@roles_required`,
 *     `@admin_required`, `@permission_required('edit')`, any other
 *     `*_required`) counts as authorisation;
 *   - no `current_user` / `g.user` / `session[...]` in the function (an
 *     owner comparison `if note.owner_id != current_user.id: abort(403)`, or
 *     a query scoped to the user, `filter_by(id=id, owner=current_user)`);
 *   - no `abort(403)` / `abort(401)`, `Forbidden`, `PermissionDenied` and no
 *     call named like a permission check (`check_owner(note)`, `can_edit`);
 *   - the load filters on the id alone.
 * The path parameter is the source and the delete or first change is the sink.
 *
 * Mass assignment (CWE-915). `form.populate_obj(note)` copies every field of
 * a WTForms form onto the record. Reported when the form is bound to the
 * request (`NoteForm(request.form)`, or a Flask-WTF `FlaskForm` built without
 * form data, which reads the request itself) and the record is loaded by a
 * path id as above. A form class defined in the same file whose fields are
 * all plain content (none named like `role`, `is_admin`, `owner_id`,
 * `user_id`, `permissions`, `balance`) is not reported; a form defined
 * elsewhere cannot be judged and is.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { TaintFlowInfo, TaintSink } from '../types/index.js';

const AUTHN_ONLY = /^(?:login_required|fresh_login_required|jwt_required|auth_required|token_required|requires_auth|authenticated)$/;
const AUTHZ_DECORATOR = /required|role|permission|admin|owner|access|authori[sz]|allow|scope|privilege|policy|staff|superuser|can_/i;
const ROUTE_METHOD = /^(?:route|get|post|put|patch|delete)$/;
const PATH_PARAM = /<(?:[A-Za-z_]+(?:\([^)]*\))?:)?([A-Za-z_]\w*)>/g;
const GUARD =
  /\bcurrent_user\b|\bg\.user\b|(?<![\w.])session\s*(?:\[|\.get\s*\()|\babort\s*\(\s*(?:403|401|HTTPStatus\.(?:FORBIDDEN|UNAUTHORIZED))|\bForbidden\b|\bPermissionDenied\b|\bUnauthorized\b|\b(?:check|require|ensure|assert|verify|authori[sz]e|can|has|is)_\w*(?:owner|permission|perm|access|admin|role|allowed|authori[sz]ed)\w*\s*\(|\bcan_(?:edit|delete|modify|update|change|manage)\b|\bhas_permission\b/;
const LOAD = /\.query\b|\bdb\.session\b|\bdb\.(?:get_or_404|first_or_404|one_or_404)\s*\(|\bsession\.get\s*\(/;
const PRIVILEGED_FIELD =
  /^(?:is_)?(?:admin|administrator|superuser|staff|moderator|active|verified|confirmed|approved|banned|locked)$|(?:^|_)(?:role|roles|permission|permissions|owner|owner_id|user_id|author_id|created_by|account_id|tenant_id|org_id|organization_id|group_id|balance|credit|credits)(?:$|_)/i;

interface Load {
  name: string;
  line: number;
  param: string;
}

/** Text of a decorator without its `@`, and its callee's last name. */
function decoratorName(d: SyntaxNode): { text: string; last: string } {
  const expr = d.namedChild(0);
  const callee = expr?.type === 'call' ? expr.childForFieldName('function') : expr;
  const text = callee?.text ?? '';
  return { text, last: text.split('.').pop() ?? '' };
}

/** String content of the first argument of a call node, or null. */
function firstStringArg(call: SyntaxNode): string | null {
  const a = call.childForFieldName('arguments')?.namedChild(0);
  if (a?.type !== 'string') return null;
  return a.namedChildren.filter((c) => c?.type === 'string_content').map((c) => c!.text).join('');
}

/** Statements (any depth) of a function body, in source order, skipping nested functions and classes. */
function bodyNodes(body: SyntaxNode, type: string): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  const stack: SyntaxNode[] = [body];
  while (stack.length > 0) {
    const n = stack.pop()!;
    if (n.id !== body.id && (n.type === 'function_definition' || n.type === 'class_definition')) continue;
    if (n.type === type) out.push(n);
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }
  return out.sort((a, b) => a.startIndex - b.startIndex);
}

/** Path ids the load filters on alone, in the RHS of a load statement; null when it is not such a load. */
function loadedBy(rhs: SyntaxNode, params: readonly string[]): string | null {
  const text = rhs.text;
  if (!LOAD.test(text)) return null;
  for (const p of params) {
    // The id as a value, not as a keyword name (`filter_by(id=other)`).
    const word = new RegExp(`(?<![\\w.])${p}(?![\\w])(?!\\s*=(?!=))`);
    if (!word.test(text)) continue;
    // `filter_by(id=id, owner=…)` / `filter(A, B)`: another condition scopes the record.
    const filters = [...text.matchAll(/\.(filter_by|filter|where)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)];
    if (filters.some((m) => m[2]!.split(',').filter((x) => x.trim()).length > 1) || filters.length > 1) return null;
    return p;
  }
  return null;
}

export interface FlaskAuthz {
  flows: TaintFlowInfo[];
  sinks: TaintSink[];
}

/** Flask IDOR and `populate_obj` mass-assignment flows of a Python file (see the module comment). */
export function findFlaskAuthzFlows(root: SyntaxNode, code: string): FlaskAuthz {
  const out: FlaskAuthz = { flows: [], sinks: [] };
  if (!/@[\w.]+\.(?:route|get|post|put|patch|delete)\s*\(/.test(code) || !/<[^<>]*\w>/.test(code)) return out;
  const formClasses = formFieldsByClass(root);

  const stack: SyntaxNode[] = [root];
  while (stack.length > 0) {
    const n = stack.pop()!;
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
    if (n.type !== 'decorated_definition') continue;
    const fn = n.childForFieldName('definition');
    if (fn?.type !== 'function_definition') continue;
    const decorators = n.namedChildren.filter((c): c is SyntaxNode => c?.type === 'decorator');

    const pathParams = new Set<string>();
    let authzDecorator = false;
    for (const d of decorators) {
      const { last } = decoratorName(d);
      const expr = d.namedChild(0);
      if (ROUTE_METHOD.test(last) && expr?.type === 'call') {
        const route = firstStringArg(expr);
        if (route !== null) {
          for (const m of route.matchAll(PATH_PARAM)) pathParams.add(m[1]!);
          continue;
        }
      }
      // `@admin_permission.require(403)` names the permission on its receiver.
      if (!AUTHN_ONLY.test(last) && AUTHZ_DECORATOR.test(decoratorName(d).text)) authzDecorator = true;
    }
    if (pathParams.size === 0) continue;
    const params = (fn.childForFieldName('parameters')?.namedChildren ?? [])
      .map((p) => (p?.type === 'identifier' ? p.text : p?.childForFieldName('name')?.text ?? ''))
      .filter((p) => pathParams.has(p));
    const body = fn.childForFieldName('body');
    if (params.length === 0 || !body) continue;
    const defLine = fn.startPosition.row + 1;
    const guarded = authzDecorator || GUARD.test(body.text);

    // Records loaded by a path id.
    const loads: Load[] = [];
    for (const a of bodyNodes(body, 'assignment')) {
      const left = a.childForFieldName('left');
      const right = a.childForFieldName('right');
      if (left?.type !== 'identifier' || !right || right.type !== 'call') continue;
      const param = loadedBy(right, params);
      if (param) loads.push({ name: left.text, line: a.startPosition.row + 1, param });
    }
    const calls = bodyNodes(body, 'call');
    const commitAfter = (line: number): boolean =>
      calls.some((c) => c.startPosition.row + 1 >= line && /\.(?:commit|save)\s*\(\s*\)$/.test(c.text));

    // IDOR
    if (!guarded) {
      let reported = false;
      for (const load of loads) {
        const sink = firstWrite(body, calls, load, commitAfter);
        if (!sink) continue;
        out.flows.push(flow(defLine, load.param, load, sink.line, 'idor'));
        out.sinks.push({
          type: 'idor', cwe: 'CWE-639', line: sink.line, confidence: 0.6, method: sink.method,
          location: `Record loaded by path parameter ${load.param} is ${sink.method === 'delete' ? 'deleted' : 'changed'} without an ownership check`,
        });
        reported = true;
        break;
      }
      // `Note.query.filter_by(id=id).delete()` with no record loaded first.
      if (!reported) {
        for (const c of calls) {
          if (!/\.delete\s*\(\s*\)$/.test(c.text)) continue;
          const obj = c.childForFieldName('function')?.childForFieldName('object');
          const param = obj?.type === 'call' ? loadedBy(obj, params) : null;
          if (!param) continue;
          const line = c.startPosition.row + 1;
          out.flows.push({
            source_line: defLine, sink_line: line, source_type: 'http_path', sink_type: 'idor',
            path: [{ variable: param, line: defLine, type: 'source' }, { variable: param, line, type: 'sink' }],
            confidence: 0.6, sanitized: false,
          });
          out.sinks.push({
            type: 'idor', cwe: 'CWE-639', line, confidence: 0.6, method: 'delete',
            location: `Records selected by path parameter ${param} are deleted without an ownership check`,
          });
          break;
        }
      }
    }

    // `form.populate_obj(record)`
    for (const c of calls) {
      const f = c.childForFieldName('function');
      if (f?.type !== 'attribute' || f.childForFieldName('attribute')?.text !== 'populate_obj') continue;
      const formVar = f.childForFieldName('object');
      const target = c.childForFieldName('arguments')?.namedChild(0);
      const load = target?.type === 'identifier' ? loads.find((l) => l.name === target.text && l.line <= c.startPosition.row + 1) : undefined;
      if (formVar?.type !== 'identifier' || !load) continue;
      const built = bodyNodes(body, 'assignment').find((a) =>
        a.childForFieldName('left')?.text === formVar.text && a.childForFieldName('right')?.type === 'call');
      const ctor = built?.childForFieldName('right');
      const formClass = ctor?.childForFieldName('function')?.text ?? '';
      if (!built || !ctor || !/^[A-Z]\w*Form$/.test(formClass.split('.').pop() ?? '')) continue;
      const args = ctor.childForFieldName('arguments')?.text ?? '';
      const fromRequest = /\brequest\.(?:form|values|json|get_json\s*\(\s*\))/.test(args);
      const declared = formClasses.get(formClass);
      // A Flask-WTF form built without form data reads the request itself. A
      // form class defined elsewhere is taken to be one.
      const autoBound = (declared ? declared.flaskForm : true) && !/^\(\s*(?!obj\s*=|prefix\s*=|meta\s*=)[^)\s]/.test(args);
      if (!fromRequest && !autoBound) continue;
      if (declared && !declared.fields.some((x) => PRIVILEGED_FIELD.test(x))) continue;
      const formLine = built.startPosition.row + 1;
      const line = c.startPosition.row + 1;
      out.flows.push({
        source_line: formLine, sink_line: line, source_type: 'http_body', sink_type: 'mass_assignment',
        path: [
          { variable: formVar.text, line: formLine, type: 'source' },
          { variable: load.name, line: load.line, type: 'assignment' },
          { variable: load.name, line, type: 'sink' },
        ],
        confidence: 0.7, sanitized: false,
      });
      out.sinks.push({
        type: 'mass_assignment', cwe: 'CWE-915', line, confidence: 0.7, method: 'populate_obj',
        location: `${formClass} fields copied onto ${load.name} by populate_obj()`,
      });
    }
  }
  return out;
}

function flow(defLine: number, param: string, load: Load, sinkLine: number, type: 'idor'): TaintFlowInfo {
  return {
    source_line: defLine,
    sink_line: sinkLine,
    source_type: 'http_path',
    sink_type: type,
    path: [
      { variable: param, line: defLine, type: 'source' },
      { variable: load.name, line: load.line, type: 'assignment' },
      { variable: load.name, line: sinkLine, type: 'sink' },
    ],
    confidence: 0.6,
    sanitized: false,
  };
}

/** The first delete or committed change of the loaded record, after the load. */
function firstWrite(
  body: SyntaxNode,
  calls: SyntaxNode[],
  load: Load,
  commitAfter: (line: number) => boolean,
): { line: number; method: string } | null {
  const after = (n: SyntaxNode): boolean => n.startPosition.row + 1 > load.line;
  const writes: Array<{ line: number; method: string }> = [];
  for (const c of calls) {
    if (!after(c)) continue;
    const f = c.childForFieldName('function');
    const args = c.childForFieldName('arguments');
    const a0 = args?.namedChild(0)?.text;
    const line = c.startPosition.row + 1;
    if (/^(?:db\.)?session\.delete$/.test(f?.text ?? '') && a0 === load.name) writes.push({ line, method: 'delete' });
    else if (f?.text === `${load.name}.delete`) writes.push({ line, method: 'delete' });
    else if ((f?.text === 'setattr' && a0 === load.name) || (f?.type === 'attribute' &&
      f.childForFieldName('attribute')?.text === 'populate_obj' && a0 === load.name)) {
      if (commitAfter(line)) writes.push({ line, method: f.text.split('.').pop() ?? 'setattr' });
    }
  }
  for (const a of bodyNodes(body, 'assignment')) {
    const left = a.childForFieldName('left');
    if (!after(a) || left?.type !== 'attribute' || left.childForFieldName('object')?.text !== load.name) continue;
    const line = a.startPosition.row + 1;
    if (commitAfter(line)) writes.push({ line, method: left.childForFieldName('attribute')?.text ?? 'attribute' });
  }
  writes.sort((x, y) => x.line - y.line);
  return writes[0] ?? null;
}

/** Field names of the WTForms form classes defined in the file, and whether each is a Flask-WTF form. */
function formFieldsByClass(root: SyntaxNode): Map<string, { fields: string[]; flaskForm: boolean }> {
  const out = new Map<string, { fields: string[]; flaskForm: boolean }>();
  for (const n of root.namedChildren) {
    const cls = n?.type === 'decorated_definition' ? n.childForFieldName('definition') : n;
    if (cls?.type !== 'class_definition') continue;
    const bases = cls.childForFieldName('superclasses')?.text ?? '';
    if (!/\b(?:FlaskForm|Form|ModelForm|SecureForm)\b/.test(bases)) continue;
    const fields: string[] = [];
    for (const stmt of cls.childForFieldName('body')?.namedChildren ?? []) {
      const a = stmt?.type === 'expression_statement' ? stmt.namedChild(0) : null;
      if (a?.type !== 'assignment') continue;
      const left = a.childForFieldName('left');
      const right = a.childForFieldName('right');
      if (left?.type === 'identifier' && right?.type === 'call' && /Field$/.test(right.childForFieldName('function')?.text ?? '')) {
        fields.push(left.text);
      }
    }
    out.set(cls.childForFieldName('name')?.text ?? '', { fields, flaskForm: /\bFlaskForm\b/.test(bases) });
  }
  return out;
}
