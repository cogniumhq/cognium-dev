/**
 * Python web-framework parameter sources.
 *
 * Some Python frameworks hand request input to a handler as ordinary function
 * parameters instead of through a `request` object, so no call or property
 * read marks the value as a source:
 *
 * - **FastAPI.** A function decorated with `@<app>.get(...)` (also `post`,
 *   `put`, `patch`, `delete`, `head`, `options`, `trace`, `api_route`,
 *   `websocket`), where `<app>` is bound in the same file to `FastAPI()` or
 *   `APIRouter()`, receives its path, query, header, cookie, form, file and
 *   body values as parameters. Each parameter is a source unless it is a
 *   framework object (`Request`, `Response`, `BackgroundTasks`, `WebSocket`,
 *   …), is injected with `Depends(...)` / `Security(...)`, or is typed so that
 *   Pydantic converts it to a value that is not text before the handler runs
 *   (`int`, `float`, `bool`, `UUID`, `date` / `datetime`, `Decimal`, an
 *   `Enum` declared in the file, `Literal[...]`, and `Optional[...]` or lists
 *   of these). `str`, `bytes`, URL and e-mail types, Pydantic models and a
 *   union with any text arm stay sources.
 *   A parameter that carries a FastAPI marker — `Annotated[T, Query()]` or a
 *   default of `Query(...)` (also `Path`, `Body`, `Form`, `Header`, `Cookie`,
 *   `File`) — is a source in any function, since the marker only means
 *   something when FastAPI binds it from the request (a dependency function
 *   declares its inputs the same way). The marker must be imported from
 *   `fastapi` / `fastapi.params` or written on the module (`fastapi.Query`),
 *   so `pathlib.Path("/srv")` as a default is not one.
 * - **webargs, flask-apispec.** A function decorated with `@use_kwargs(...)`
 *   or `@use_args(...)` from a `webargs` parser (`webargs.flaskparser`,
 *   `aiohttpparser`, `djangoparser`, `tornadoparser`, …) or from
 *   `flask_apispec` (thin wrappers over webargs, same `location=` and
 *   default) receives the parsed request values as parameters. A bare
 *   decorator name must be one the file imported from either package, under
 *   its own name or an `as` alias. For `use_kwargs` with a literal field
 *   dictionary only the parameters named by its keys are sources; otherwise
 *   every parameter except `self`, `cls` and the framework request object.
 *   A `**kwargs` parameter of a `use_kwargs` view holds the parsed values no
 *   named parameter takes (`use_kwargs(SomeSchema)` then `kwargs['x']`), so
 *   it is a source too. The `<name>` placeholders of a route
 *   decorator on the same view (`@bp.route('/docs/<slug>')`) are request
 *   input as well.
 * - **Graphene.** GraphQL hands the arguments of a query to the resolver by
 *   name, after the parent value and `info`: `def resolve_user(root, info,
 *   name)`, `def mutate(root, info, **kwargs)` and, for a Relay mutation,
 *   `def mutate_and_get_payload(cls, root, info, **input)`. A function given
 *   as `resolver=` to a field works the same way. Each argument after `info`
 *   is a source unless its declaration (`Field(User, id=Int())`, `class
 *   Arguments:`, `class Input:`) or annotation is of a type Graphene converts
 *   to a value that is not text (`Int`, `Float`, `Boolean`, `Date`, `UUID`,
 *   an `Enum` declared in the file, lists of these).
 * - **OpenAPI (Connexion).** A function an OpenAPI file names in `operationId`
 *   (`api.users.get_user`) receives the path, query, form and body values of
 *   the operation as arguments of the same name. Each is a source unless the
 *   file gives it a type that is converted (`integer`, `number`, `boolean`) or
 *   a list of allowed values.
 *
 * Every source names its parameter (`variable`) and enclosing function
 * (`in_method`), so the data-flow seed covers that binding only.
 *
 * Text-based, like the other Python source detectors: the signature is read
 * from the source starting at the function's `def` line.
 */

import type { CircleIR, SourceType, TaintSource, TypeInfo, MethodInfo } from '../types/index.js';
import { openApiHandlerLookup } from './openapi-handlers.js';
import { isPythonHandlerMethod } from './python-server-requests.js';
import { isPythonClassViewMethod, pythonClassViewTypes } from './python-class-views.js';

// ---------------------------------------------------------------------------
// Signature parsing
// ---------------------------------------------------------------------------

interface PyParam {
  name: string;
  /** Annotation text, trimmed; '' when absent. */
  annotation: string;
  /** Default-value text, trimmed; '' when absent. */
  defaultValue: string;
  /** `*args` / `**kwargs` / bare `*` / `/`. */
  special: boolean;
  /** `**kwargs`: the catch-all keyword parameter. */
  doubleStar?: boolean;
  /** 0-based offset of the entry inside the signature text. */
  offset: number;
}

/**
 * Index of the bracket that closes the one at `open`, skipping string
 * literals. -1 when it does not close.
 */
function closeBracket(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = skipString(text, i);
      continue;
    }
    if (ch === '#') {
      const nl = text.indexOf('\n', i);
      if (nl < 0) return -1;
      i = nl;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Index of the closing quote of the string literal opening at `start`. */
function skipString(text: string, start: number): number {
  const q = text[start];
  const triple = text.startsWith(q.repeat(3), start);
  if (triple) {
    const end = text.indexOf(q.repeat(3), start + 3);
    return end < 0 ? text.length : end + 2;
  }
  for (let i = start + 1; i < text.length; i++) {
    if (text[i] === '\\') { i++; continue; }
    if (text[i] === q || text[i] === '\n') return i;
  }
  return text.length;
}

/**
 * Split `text` at top-level occurrences of `sep` (outside brackets and
 * strings). Returns each piece with its offset.
 */
function splitTopLevel(text: string, sep: string): Array<{ text: string; offset: number }> {
  const out: Array<{ text: string; offset: number }> = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(text, i); continue; }
    if (ch === '#') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? text.length : nl;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && text.startsWith(sep, i)) {
      out.push({ text: text.slice(start, i), offset: start });
      start = i + sep.length;
      i += sep.length - 1;
    }
  }
  out.push({ text: text.slice(start), offset: start });
  return out;
}

/** Index of the first top-level `=` that is an assignment (not `==`, `<=`, …). */
function topLevelEquals(text: string): number {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(text, i); continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === '=' && depth === 0) {
      const prev = text[i - 1];
      const next = text[i + 1];
      if (next === '=' || prev === '=' || prev === '!' || prev === '<' || prev === '>') continue;
      return i;
    }
  }
  return -1;
}

/** Index of the first top-level `:`. */
function topLevelColon(text: string): number {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(text, i); continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ':' && depth === 0) return i;
  }
  return -1;
}

/**
 * The parameter list of the function whose `def` sits on 1-based `defLine`.
 * Returns null when the signature cannot be read.
 */
function readSignature(lines: string[], defLine: number): { params: PyParam[]; startLine: number; text: string } | null {
  const idx = defLine - 1;
  if (idx < 0 || idx >= lines.length) return null;
  // A signature rarely spans more than a few dozen lines.
  const text = lines.slice(idx, Math.min(lines.length, idx + 60)).join('\n');
  const m = /\bdef\s+[\p{L}\p{N}_]+\s*\(/u.exec(text);
  if (!m) return null;
  const open = m.index + m[0].length - 1;
  const close = closeBracket(text, open);
  if (close < 0) return null;
  const inner = text.slice(open + 1, close);
  const params: PyParam[] = [];
  for (const piece of splitTopLevel(inner, ',')) {
    const raw = piece.text;
    const lead = raw.length - raw.trimStart().length;
    const entry = raw.trim();
    if (entry === '') continue;
    const offset = open + 1 + piece.offset + lead;
    if (entry === '*' || entry === '/' || entry.startsWith('*')) {
      params.push({
        name: entry.replace(/^\*+/, '').split(/[:=]/)[0].trim(), annotation: '', defaultValue: '', special: true,
        ...(entry.startsWith('**') ? { doubleStar: true } : {}), offset,
      });
      continue;
    }
    const eq = topLevelEquals(entry);
    const head = eq >= 0 ? entry.slice(0, eq) : entry;
    const defaultValue = eq >= 0 ? entry.slice(eq + 1).trim() : '';
    const colon = topLevelColon(head);
    const name = (colon >= 0 ? head.slice(0, colon) : head).trim();
    const annotation = colon >= 0 ? head.slice(colon + 1).trim() : '';
    if (!/^[\p{L}_][\p{L}\p{N}_]*$/u.test(name)) continue;
    params.push({ name, annotation, defaultValue, special: false, offset });
  }
  return { params, startLine: defLine, text };
}

/** 1-based line of `offset` inside a signature text that starts at `startLine`. */
function lineOfOffset(text: string, offset: number, startLine: number): number {
  let line = startLine;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === '\n') line++;
  return line;
}

// ---------------------------------------------------------------------------
// FastAPI
// ---------------------------------------------------------------------------

const FASTAPI_IMPORT_RE = /^[ \t]*(?:from[ \t]+fastapi(?:\.[\w.]+)?[ \t]+import\b|import[ \t]+fastapi\b)/m;

/** Names bound in the file to `FastAPI(...)` or `APIRouter(...)`. */
function fastApiReceivers(code: string): Set<string> {
  const names = new Set<string>();
  const re = /^[ \t]*([\p{L}_][\p{L}\p{N}_]*)\s*(?::\s*[\w.]+\s*)?=\s*(?:fastapi\s*\.\s*)?(?:FastAPI|APIRouter)\s*\(/gmu;
  for (const m of code.matchAll(re)) names.add(m[1]);
  return names;
}

const FASTAPI_ROUTE_DECORATOR_RE =
  /^\s*([\p{L}_][\p{L}\p{N}_]*)\s*\.\s*(?:get|post|put|patch|delete|head|options|trace|api_route|websocket)\s*\(/u;

/**
 * FastAPI parameter markers and the source type each one binds. `Path` is a
 * URL segment and `Form` an urlencoded field: both are plain request strings,
 * typed `http_param` so every string sink is in reach.
 */
const FASTAPI_MARKERS: Record<string, SourceType> = {
  Query: 'http_param',
  Path: 'http_param',
  Form: 'http_param',
  Body: 'http_body',
  Header: 'http_header',
  Cookie: 'http_cookie',
  File: 'file_input',
};

/**
 * The names this file binds to FastAPI's parameter markers. `local` maps a
 * bare name to its marker (`from fastapi import Query`, `from fastapi.params
 * import Path as P`); `modules` holds the names bound to the `fastapi` or
 * `fastapi.params` module (`import fastapi`, `import fastapi as fa`, `from
 * fastapi import params`), so `fa.Query(...)` counts. `star` is set by `from
 * fastapi import *`. A `Path(...)` default that comes from `pathlib` is not
 * a marker.
 */
interface FastApiMarkerNames {
  local: Map<string, string>;
  modules: Set<string>;
  star: boolean;
}

/** `Query as Q` → ['Query', 'Q']; `Query` → ['Query', undefined]. */
function nameAndAlias(part: string): [string, string | undefined] {
  const words = part.split(/\s/).filter(Boolean);
  return words.length === 3 && words[1] === 'as' ? [words[0]!, words[2]] : [words[0] ?? '', undefined];
}

function fastApiMarkerNames(code: string): FastApiMarkerNames {
  const out: FastApiMarkerNames = { local: new Map(), modules: new Set(), star: false };
  const fromRe = /^[ \t]*from[ \t]+(fastapi(?:\.params)?)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]*)/gm;
  for (const m of code.matchAll(fromRe)) {
    const list = m[2].replace(/^\(|\)$/g, '');
    for (const part of list.split(',')) {
      const [name, alias] = nameAndAlias(part);
      if (!name) continue;
      if (name === '*') { out.star = true; continue; }
      const bound = alias || name;
      if (Object.hasOwn(FASTAPI_MARKERS, name)) out.local.set(bound, name);
      else if (m[1] === 'fastapi' && name === 'params') out.modules.add(bound);
    }
  }
  const importRe = /^[ \t]*import[ \t]+([^\n#]+)/gm;
  for (const m of code.matchAll(importRe)) {
    for (const part of m[1].split(',')) {
      const [mod, alias] = nameAndAlias(part);
      if (mod === 'fastapi' || mod === 'fastapi.params') {
        // `import fastapi.params` binds `fastapi`; with `as x` it binds the submodule.
        out.modules.add(alias || 'fastapi');
      }
    }
  }
  return out;
}

/** Injected (not request-bound) parameters. */
const FASTAPI_INJECTION_MARKER_RE = /^(?:fastapi\s*\.\s*|params\s*\.\s*)?(?:Depends|Security)\s*\(/;

/** Framework objects FastAPI passes in by type. These are not request values themselves. */
const FASTAPI_FRAMEWORK_TYPES = new Set([
  'Request', 'Response', 'BackgroundTasks', 'WebSocket', 'HTTPConnection',
  'SecurityScopes', 'JSONResponse', 'HTMLResponse', 'PlainTextResponse',
  'StreamingResponse', 'FileResponse', 'RedirectResponse',
]);

/** Scalar annotations FastAPI binds from the path or query string. */
const SCALAR_TYPE_RE =
  /^(?:str|int|float|bool|bytes|complex|Decimal|UUID|uuid\.UUID|date|datetime|time|timedelta|datetime\.\w+|EmailStr|HttpUrl|AnyUrl|AnyHttpUrl|constr\b.*|conint\b.*|confloat\b.*|Literal\[.*\]|None)$/;

/**
 * Annotations Pydantic converts to a value that is not text before the
 * handler runs: numbers, booleans, UUIDs, dates and times, and Pydantic's
 * constrained and strict forms of these. A request value that does not
 * convert is rejected with a 422, so the parameter cannot carry injected
 * text. `Literal[...]` admits only its listed constants. `None` is the empty
 * arm of `Optional[T]`.
 */
const NON_TEXT_TYPES = new Set([
  'int', 'float', 'bool', 'complex', 'Decimal',
  'UUID', 'UUID1', 'UUID3', 'UUID4', 'UUID5',
  'date', 'datetime', 'time', 'timedelta',
  'conint', 'confloat', 'condecimal', 'condate',
  'PositiveInt', 'NegativeInt', 'NonNegativeInt', 'NonPositiveInt',
  'PositiveFloat', 'NegativeFloat', 'NonNegativeFloat', 'NonPositiveFloat', 'FiniteFloat',
  'StrictInt', 'StrictFloat', 'StrictBool',
  'PastDate', 'FutureDate', 'PastDatetime', 'FutureDatetime', 'AwareDatetime', 'NaiveDatetime',
  'Literal', 'None', 'NoneType',
]);

/** The type's own name: `uuid.UUID` → `UUID`, `conint(gt=0)` → `conint`, `Literal['a']` → `Literal`. */
function typeHead(annotation: string): string {
  const t = annotation.trim().replace(/^["']|["']$/g, '');
  const cut = t.search(/[([]/);
  return lastSegment(cut >= 0 ? t.slice(0, cut) : t);
}

/** Classes this file declares as enumerations (`class Color(str, Enum):`, and their subclasses). */
function enumClasses(code: string): Set<string> {
  const enums = new Set<string>();
  const re = /^[ \t]*class\s+([\p{L}_][\p{L}\p{N}_]*)\s*\(([^)]*)\)\s*:/gmu;
  const declared: Array<[string, string[]]> = [];
  for (const m of code.matchAll(re)) declared.push([m[1], m[2].split(',').map(b => lastSegment(b.trim()))]);
  const ENUM_BASES = new Set(['Enum', 'IntEnum', 'StrEnum', 'Flag', 'IntFlag']);
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, bases] of declared) {
      if (enums.has(name)) continue;
      if (bases.some(b => ENUM_BASES.has(b) || enums.has(b))) {
        enums.add(name);
        changed = true;
      }
    }
  }
  return enums;
}

/** True when every arm of the annotation converts to a value that is not text (see `NON_TEXT_TYPES`). */
function isNonTextAnnotation(bases: readonly string[], enums: ReadonlySet<string>): boolean {
  if (bases.length === 0) return false;
  const heads = bases.map(typeHead);
  return heads.every(h => NON_TEXT_TYPES.has(h) || enums.has(h)) && heads.some(h => h !== 'None' && h !== 'NoneType');
}

/** `Annotated[T, m1, m2]` → { inner: 'T', metadata: ['m1', 'm2'] }; otherwise null. */
function splitAnnotated(annotation: string): { inner: string; metadata: string[] } | null {
  const m = /^(?:typing\s*\.\s*|typing_extensions\s*\.\s*)?Annotated\s*\[/.exec(annotation);
  if (!m) return null;
  const open = m[0].length - 1;
  const close = closeBracket(annotation, open);
  if (close < 0) return null;
  const parts = splitTopLevel(annotation.slice(open + 1, close), ',').map(p => p.text.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  return { inner: parts[0], metadata: parts.slice(1) };
}

/**
 * The FastAPI marker a `Query(...)`-style expression names, if any: a name
 * imported from `fastapi` / `fastapi.params`, or `<module>.Query(...)` on a
 * name bound to one of those modules.
 */
function markerOf(expr: string, names: FastApiMarkerNames): string | undefined {
  const m = /^((?:[\p{L}_][\p{L}\p{N}_]*\s*\.\s*)*)([A-Z]\w*)\s*\(/u.exec(expr.trim());
  if (!m) return undefined;
  if (m[1] !== '') {
    // `fa.Query(...)`, `fastapi.params.Query(...)`.
    const q = m[1].replace(/\s+/g, '').replace(/\.$/, '');
    const bound = names.modules.has(q) || (q.endsWith('.params') && names.modules.has(q.slice(0, -'.params'.length)));
    return bound && Object.hasOwn(FASTAPI_MARKERS, m[2]) ? m[2] : undefined;
  }
  const local = names.local.get(m[2]);
  if (local) return local;
  return names.star && Object.hasOwn(FASTAPI_MARKERS, m[2]) ? m[2] : undefined;
}

/** Peel `Optional[T]`, `T | None`, `Union[T, None]`, `list[T]`, `List[T]` down to the base names. */
function baseTypeNames(annotation: string): string[] {
  const t = annotation.trim();
  if (t === '') return [];
  const union = splitTopLevel(t, '|');
  if (union.length > 1) return union.flatMap(u => baseTypeNames(u.text));
  const generic = /^(?:typing\s*\.\s*)?(Optional|Union|List|list|Set|set|Sequence|FrozenSet|frozenset|Tuple|tuple)\s*\[/.exec(t);
  if (generic) {
    const open = generic[0].length - 1;
    const close = closeBracket(t, open);
    if (close > 0) {
      return splitTopLevel(t.slice(open + 1, close), ',').flatMap(p => baseTypeNames(p.text));
    }
  }
  return [t.replace(/^["']|["']$/g, '')];
}

/** Last dotted segment: `fastapi.Request` → `Request`. */
const lastSegment = (name: string): string => name.split('.').pop()!.trim();

/** Classes this file declares as Pydantic models (`class Item(BaseModel):`). */
function pydanticModels(code: string): Set<string> {
  const models = new Set<string>();
  const re = /^[ \t]*class\s+([\p{L}_][\p{L}\p{N}_]*)\s*\(([^)]*)\)\s*:/gmu;
  const declared: Array<[string, string[]]> = [];
  for (const m of code.matchAll(re)) {
    declared.push([m[1], m[2].split(',').map(b => lastSegment(b.trim()))]);
  }
  // Fixed point so `class B(A)` with `class A(BaseModel)` counts as well.
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, bases] of declared) {
      if (models.has(name)) continue;
      if (bases.some(b => b === 'BaseModel' || models.has(b))) {
        models.add(name);
        changed = true;
      }
    }
  }
  return models;
}

/**
 * Source type for one FastAPI parameter, or null when it is not request
 * input. `route` is true when the function is a route handler of a FastAPI
 * app or router in this file.
 */
function fastApiParamSource(p: PyParam, route: boolean, ctx: FastApiFileContext): SourceType | null {
  if (p.special) return null;
  if (p.name === 'self' || p.name === 'cls') return null;

  let annotation = p.annotation;
  let marker: string | undefined;
  const annotated = splitAnnotated(annotation);
  if (annotated) {
    if (annotated.metadata.some(md => FASTAPI_INJECTION_MARKER_RE.test(md))) return null;
    for (const md of annotated.metadata) {
      marker = markerOf(md, ctx.markers);
      if (marker) break;
    }
    annotation = annotated.inner;
  }
  if (FASTAPI_INJECTION_MARKER_RE.test(p.defaultValue)) return null;
  if (!marker && p.defaultValue) marker = markerOf(p.defaultValue, ctx.markers);
  // Outside a route only a marker binds the parameter to the request.
  if (!marker && !route) return null;

  const rawBases = baseTypeNames(annotation);
  const bases = rawBases.map(typeHead);
  if (bases.some(b => FASTAPI_FRAMEWORK_TYPES.has(b))) return null;
  // `item_id: int`, `when: date`, `kind: Color` (an Enum), `mode: Literal['a', 'b']`:
  // Pydantic has converted the value before the handler runs.
  if (isNonTextAnnotation(rawBases, ctx.enums)) return null;
  const models = ctx.models;

  const isUpload = bases.some(b => b === 'UploadFile');
  if (marker) return isUpload ? 'file_input' : FASTAPI_MARKERS[marker];
  if (isUpload) return 'file_input';
  // No marker: scalars come from the path or query string, a model from the
  // JSON body.
  if (bases.length > 0 && bases.every(b => !SCALAR_TYPE_RE.test(b)) &&
      bases.some(b => models.has(b) || /^[A-Z]/.test(b))) {
    return 'http_body';
  }
  return 'http_param';
}

/** What one file declares that the parameter reading needs. */
interface FastApiFileContext {
  markers: FastApiMarkerNames;
  models: ReadonlySet<string>;
  enums: ReadonlySet<string>;
}

function findFastApiFunctions(code: string, lines: string[], types: TypeInfo[]): PythonWebFunction[] {
  if (!FASTAPI_IMPORT_RE.test(code)) return [];
  const receivers = fastApiReceivers(code);
  const ctx: FastApiFileContext = { markers: fastApiMarkerNames(code), models: pydanticModels(code), enums: enumClasses(code) };
  const out: PythonWebFunction[] = [];
  for (const method of allFunctions(types)) {
    const route = method.annotations.some(a => {
      const m = FASTAPI_ROUTE_DECORATOR_RE.exec(a);
      return !!m && receivers.has(m[1]);
    });
    const sig = readSignature(lines, method.start_line);
    if (!sig) continue;
    const sources: TaintSource[] = [];
    for (const p of sig.params) {
      const type = fastApiParamSource(p, route, ctx);
      if (!type) continue;
      sources.push(paramSource(type, `${FASTAPI_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
    }
    if (route || sources.length > 0) out.push({ method, handler: route, sources });
  }
  return out;
}

// ---------------------------------------------------------------------------
// webargs
// ---------------------------------------------------------------------------

/**
 * `from webargs[.x] import ...` / `from flask_apispec[.x] import ...` (also
 * parenthesised, multi-line) and `import webargs` / `import flask_apispec`.
 * flask-apispec's `use_kwargs` / `use_args` wrap the webargs ones with the
 * same `location=` argument and default.
 */
const WEBARGS_FROM_IMPORT_RE =
  /^[ \t]*from[ \t]+(?:webargs|flask_apispec)(?:\.[\w.]+)?[ \t]+import[ \t]+(\([^)]*\)|[^\n#]*)/gm;
const WEBARGS_MODULE_IMPORT_RE = /^[ \t]*import[ \t]+(?:webargs|flask_apispec)\b/m;
const WEBARGS_DECORATOR_NAMES = new Set(['use_kwargs', 'use_args']);
/** `@<name>(...)` or `@<receiver>.<name>(...)`; group 1 = receiver chain, group 2 = name. */
const WEBARGS_DECORATOR_RE = /^\s*((?:[\p{L}_][\p{L}\p{N}_]*\s*\.\s*)*)([\p{L}_][\p{L}\p{N}_]*)\s*\(/u;

/**
 * The webargs / flask-apispec decorators this file can name. `bare` maps a
 * local name (the imported one or its `as` alias) to `use_kwargs` /
 * `use_args`; `module` is true when either package is imported at all, which
 * is what an attribute form (`@parser.use_args(...)`) needs.
 */
function webargsDecorators(code: string): { bare: Map<string, string>; module: boolean } {
  const bare = new Map<string, string>();
  let module = WEBARGS_MODULE_IMPORT_RE.test(code);
  for (const m of code.matchAll(WEBARGS_FROM_IMPORT_RE)) {
    module = true;
    const list = m[1].replace(/^\(|\)$/g, '').replace(/#[^\n]*/g, '');
    for (const item of list.split(',')) {
      // `name` or `name as alias`.
      const [name, alias] = nameAndAlias(item);
      if (name === '*') {
        for (const d of WEBARGS_DECORATOR_NAMES) bare.set(d, d);
        continue;
      }
      if (!WEBARGS_DECORATOR_NAMES.has(name)) continue;
      const local = alias ?? name;
      if (/^[\p{L}_][\p{L}\p{N}_]*$/u.test(local)) bare.set(local, name);
    }
  }
  return { bare, module };
}

/** The handler's own request / view objects, passed positionally ahead of the parsed values. */
const WEBARGS_NON_INPUT = new Set(['self', 'cls', 'request', 'req']);

/** webargs `location=` → source type. The webargs default location is the JSON body. */
const WEBARGS_LOCATIONS: Record<string, SourceType> = {
  json: 'http_body',
  json_or_form: 'http_body',
  form: 'http_param',
  query: 'http_param',
  querystring: 'http_param',
  headers: 'http_header',
  cookies: 'http_cookie',
  files: 'file_input',
  view_args: 'http_param',
  match_info: 'http_param',
  path: 'http_param',
};

/** marshmallow / webargs fields whose parsed value is not a string. */
const NON_TEXT_FIELD_RE =
  /^\s*(?:[\p{L}_][\p{L}\p{N}_]*\s*\.\s*)?fields\s*\.\s*(?:Int|Integer|Float|Decimal|Number|Bool|Boolean|UUID|Date|DateTime|NaiveDateTime|AwareDateTime|Time|TimeDelta)\s*\(/u;

/** A route decorator: `@app.route(...)`, `@bp.get(...)`, `@blueprint.route(...)`. */
const ROUTE_DECORATOR_RE =
  /^\s*(?:[\p{L}_][\p{L}\p{N}_]*\s*\.\s*)+(?:route|get|post|put|patch|delete)\s*\(\s*(?:rule\s*=\s*)?[rRuU]?(['"])(.*?)\1/u;

/** Names of the `<name>` / `<converter:name>` placeholders in the route decorators of a view. */
function routePlaceholders(annotations: string[]): Set<string> {
  const names = new Set<string>();
  for (const a of annotations) {
    const m = ROUTE_DECORATOR_RE.exec(a);
    if (!m) continue;
    for (const ph of m[2].matchAll(/<(?:[\p{L}_][\p{L}\p{N}_]*(?:\([^)>]*\))?:)?([\p{L}_][\p{L}\p{N}_]*)>/gu)) names.add(ph[1]);
  }
  return names;
}

function findWebargsFunctions(code: string, lines: string[], types: TypeInfo[]): PythonWebFunction[] {
  const known = webargsDecorators(code);
  if (!known.module) return [];
  const out: PythonWebFunction[] = [];
  const views = pythonClassViewTypes(types, code);
  for (const method of allFunctions(types)) {
    const decorators: Array<{ text: string; open: number; kind: string }> = [];
    for (const a of method.annotations) {
      const m = WEBARGS_DECORATOR_RE.exec(a);
      if (!m) continue;
      // A bare name must be one this file imported from webargs / flask-apispec;
      // an attribute form (`parser.use_args`) is the webargs parser method.
      const kind = m[1] ? (WEBARGS_DECORATOR_NAMES.has(m[2]) ? m[2] : undefined) : known.bare.get(m[2]);
      if (kind) decorators.push({ text: a, open: m[0].length - 1, kind });
    }
    if (decorators.length === 0) continue;
    const sig = readSignature(lines, method.start_line);
    if (!sig) continue;

    // Names a literal `use_kwargs({...})` binds; null = any parameter.
    let kwargNames: Set<string> | null = new Set();
    let type: SourceType = 'http_body';
    let bindsKwargs = false;
    for (const d of decorators) {
      const open = d.open;
      const close = closeBracket(d.text, open);
      const args = close > 0 ? splitTopLevel(d.text.slice(open + 1, close), ',').map(a => a.text.trim()) : [];
      // `location='query'`, or flask-apispec's older `locations=('query',)`.
      const loc = args
        .map(a => /^location\s*=\s*(['"])(\w+)\1$/.exec(a) ?? /^locations\s*=\s*[([]\s*(['"])(\w+)\1/.exec(a))
        .find(x => x);
      if (loc && Object.hasOwn(WEBARGS_LOCATIONS, loc[2])) type = WEBARGS_LOCATIONS[loc[2]];
      if (d.kind === 'use_kwargs') bindsKwargs = true;
      const first = args[0] ?? '';
      if (d.kind === 'use_kwargs' && first.startsWith('{') && kwargNames) {
        for (const entry of splitTopLevel(first.slice(1, -1), ',')) {
          const key = /^\s*(['"])([\p{L}_][\p{L}\p{N}_]*)\1\s*:/u.exec(entry.text);
          if (!key) continue;
          // The parser converts a numeric, boolean, UUID or date field before
          // the view sees it: that value cannot carry injected text.
          if (NON_TEXT_FIELD_RE.test(entry.text.slice(key[0].length))) continue;
          kwargNames.add(key[2]);
        }
      } else {
        kwargNames = null;
      }
    }

    const routeNames = routePlaceholders(method.annotations);
    // A class-based view's verb method gets the URL rule's variables as its
    // other parameters.
    const urlParams = isPythonClassViewMethod(method, views);
    const sources: TaintSource[] = [];
    for (const p of sig.params) {
      if (p.special) {
        // `use_kwargs(...)` hands every parsed value to `**kwargs`.
        if (p.doubleStar && bindsKwargs && p.name) {
          sources.push(paramSource(type, `${WEBARGS_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
        }
        continue;
      }
      if (WEBARGS_NON_INPUT.has(p.name)) continue;
      if (kwargNames && !kwargNames.has(p.name)) {
        if (routeNames.has(p.name) || (urlParams && !p.defaultValue)) {
          sources.push(paramSource('http_param', `${WEBARGS_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
        }
        continue;
      }
      sources.push(paramSource(type, `${WEBARGS_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
    }
    out.push({ method, handler: true, sources });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Graphene
// ---------------------------------------------------------------------------

/** `import graphene`, `from graphene import relay`, `from graphene_django import DjangoObjectType`. */
const GRAPHENE_IMPORT_RE = /^[ \t]*(?:import|from)[ \t]+graphene(?:_\w+)?\b/m;
const GRAPHENE_MUTATION_METHODS = new Set(['mutate', 'mutate_and_get_payload']);
/** Graphene scalars whose value is not text once the resolver runs. */
const GRAPHENE_NON_TEXT = new Set([
  'Int', 'Float', 'Boolean', 'BigInt', 'Decimal', 'Date', 'DateTime', 'Time', 'UUID',
]);
/** Wrappers around the type of an argument: `Argument(Int)`, `List(Int)`, `NonNull(Int)`. */
const GRAPHENE_WRAPPERS = new Set(['Argument', 'List', 'NonNull']);
const PY_NAME_RE = /^[\p{L}_][\p{L}\p{N}_]*$/u;
const DICT_KEY_RE = /^(['"])([\p{L}_][\p{L}\p{N}_]*)\1\s*:/u;

/** Comments in front of an argument: `n=Int(),  # the count⏎ host=String()`. */
const LEADING_COMMENTS_RE = /^(?:\s*#[^\n]*(?:\n|$))+/;

/** `name = value` → its two sides; null for any other text. */
function namedValue(text: string): { name: string; value: string } | null {
  const eq = topLevelEquals(text);
  if (eq < 0) return null;
  const name = text.slice(0, eq).trim();
  return PY_NAME_RE.test(name) ? { name, value: text.slice(eq + 1).trim() } : null;
}

/** The declared arguments of one field or mutation: name → type expression. */
type GrapheneArgs = Map<string, string>;
/** Stands in `GrapheneArgs` for arguments declared where they are not read (`String(**COMMON)`, `class Arguments(Base)`). */
const MORE_ARGUMENTS = '**';
/** Fields with the arguments written there and no others; a connection field adds its own (`after`, filters). */
const GRAPHENE_PLAIN_FIELDS = new Set([...GRAPHENE_NON_TEXT, 'Field', 'List', 'String', 'ID', 'JSONString']);
/** Keywords of a field that describe the field, and are no arguments of it. */
const GRAPHENE_FIELD_OPTIONS = new Set(['required', 'description', 'deprecation_reason', 'default_value']);

/** True when a declared argument type (`graphene.Int(required=True)`, `List(NonNull(Int))`) is not text. */
function isNonTextGrapheneType(expr: string, enums: ReadonlySet<string>): boolean {
  const t = expr.trim();
  const open = t.indexOf('(');
  const callee = open >= 0 ? t.slice(0, open).trimEnd() : t;
  // A value without a call (`host = HOST_ARG`) says nothing about its type.
  if (!/^[\p{L}\p{N}_.]+$/u.test(callee)) return false;
  const name = lastSegment(callee);
  if (GRAPHENE_NON_TEXT.has(name) || enums.has(name)) return true;
  if (open < 0 || !GRAPHENE_WRAPPERS.has(name)) return false;
  const close = closeBracket(t, open);
  if (close < 0) return false;
  const first = splitTopLevel(t.slice(open + 1, close), ',')[0]?.text ?? '';
  return isNonTextGrapheneType(namedValue(first)?.value ?? first, enums);
}

/** Arguments a field call declares: its keywords, and the entries of a literal `args={...}`. */
function grapheneFieldArgs(call: string): GrapheneArgs {
  const args: GrapheneArgs = new Map();
  for (const piece of splitTopLevel(call, ',')) {
    const text = piece.text.replace(LEADING_COMMENTS_RE, '').trim();
    const kw = namedValue(text);
    if (!kw) {
      if (text.startsWith('**')) args.set(MORE_ARGUMENTS, '');
      continue;
    }
    const { name, value } = kw;
    if (GRAPHENE_FIELD_OPTIONS.has(name)) continue;
    if (name === 'args' && value.startsWith('{')) {
      const close = closeBracket(value, 0);
      if (close < 0) continue;
      for (const entry of splitTopLevel(value.slice(1, close), ',')) {
        const item = entry.text.replace(LEADING_COMMENTS_RE, '').trim();
        const key = DICT_KEY_RE.exec(item);
        if (key) args.set(key[2], item.slice(key[0].length));
        else if (item) args.set(MORE_ARGUMENTS, '');
      }
    } else {
      args.set(name, value);
    }
  }
  return args;
}

/** True when the declaration names every argument there can be, and none is text: `**kwargs` holds no text then. */
function holdsNoText(declared: GrapheneArgs, enums: ReadonlySet<string>): boolean {
  const types = [...declared].filter(([name]) => name !== 'resolver');
  return types.length > 0 && types.every(([, type]) => isNonTextGrapheneType(type, enums));
}

/** Fields assigned in `text`: name → declared arguments (`resolver` included, as written). */
function grapheneFields(text: string): [string, GrapheneArgs][] {
  const fields: [string, GrapheneArgs][] = [];
  const re = /^[ \t]*([\p{L}_][\p{L}\p{N}_]*)[ \t]*=[ \t]*([\p{L}_][\p{L}\p{N}_.]*)[ \t]*\(/gmu;
  for (const m of text.matchAll(re)) {
    const open = m.index + m[0].length - 1;
    const close = closeBracket(text, open);
    if (close < 0) continue;
    const args = grapheneFieldArgs(text.slice(open + 1, close));
    if (!GRAPHENE_PLAIN_FIELDS.has(lastSegment(m[2]))) args.set(MORE_ARGUMENTS, '');
    fields.push([m[1], args]);
  }
  return fields;
}

/** Arguments a mutation declares in its nested `class Arguments:` / `class Input:`. */
function grapheneMutationArgs(classLines: readonly string[]): GrapheneArgs {
  const args: GrapheneArgs = new Map();
  const at = classLines.findIndex(l => /^\s+class\s+(?:Arguments|Input)\b/.test(l));
  if (at < 0) return args;
  const indentOf = (l: string): number => l.length - l.trimStart().length;
  const indent = indentOf(classLines[at]);
  if (!BASELESS_CLASS_RE.test(classLines[at])) args.set(MORE_ARGUMENTS, '');
  for (let i = at + 1; i < classLines.length; i++) {
    const l = classLines[i];
    if (l.trim() === '' || l.trimStart().startsWith('#')) continue;
    if (indentOf(l) <= indent) break;
    if (l.includes(';')) args.set(MORE_ARGUMENTS, '');
    const field = namedValue(l);
    // A long declaration goes on below: `ids = List(⏎ NonNull(Int))`.
    if (field) args.set(field.name, [field.value, ...classLines.slice(i + 1, i + 10)].join('\n'));
    else if (/^\s*[\p{L}_][\p{L}\p{N}_]*\s*[:,]/u.test(l)) args.set(MORE_ARGUMENTS, ''); // `host: str = String()`, `a, b = …`
  }
  return args;
}

/** `class Dns:`, `class Dns():`, `class Dns(object):`. */
const BASELESS_CLASS_RE = /^\s*class\s+\w+\s{0,8}(?:\((?:\s{0,8}object)?\s{0,8}\)\s{0,8})?:/;

/**
 * Index of the first query argument of a resolver. The parameter called `info`
 * comes right before them; under another name it is the second one, or the
 * third after the `cls` of a class method.
 */
function firstGrapheneArgument(params: readonly PyParam[]): number {
  const info = params.findIndex(p => /^_*info$/.test(p.name));
  if (info >= 0) return info + 1;
  return params[0]?.name === 'cls' ? 3 : 2;
}

function findGrapheneFunctions(code: string, lines: string[], types: TypeInfo[]): PythonWebFunction[] {
  if (!GRAPHENE_IMPORT_RE.test(code)) return [];
  const enums = new Set(enumClasses(code));
  // `Color = graphene.Enum('Color', …)`, `Color = Enum.from_enum(…)`.
  for (const m of code.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(?:[\w.]*\.)?Enum(?:\.from_enum)?[ \t]*\(/gm)) enums.add(m[1]);
  // Functions a field names: `name = String(resolver=resolve_full_name)`.
  const named = new Map<string, GrapheneArgs[]>();
  for (const [, args] of grapheneFields(code)) {
    const resolver = args.get('resolver');
    if (resolver) named.set(resolver, [...(named.get(resolver) ?? []), args]);
  }
  const out: PythonWebFunction[] = [];
  for (const type of types) {
    const inClass = type.name !== '<module>';
    let classLines: string[] | undefined;
    let fields: [string, GrapheneArgs][] | undefined;
    for (const method of type.methods) {
      let declared = inClass ? undefined : named.get(method.name);
      if (inClass) {
        const field = /^resolve_(\w+)$/u.exec(method.name)?.[1];
        const mutation = GRAPHENE_MUTATION_METHODS.has(method.name);
        if (!field && !mutation) continue;
        classLines ??= lines.slice(type.start_line - 1, type.end_line);
        if (mutation) {
          declared = [grapheneMutationArgs(classLines)];
        } else if (field) {
          fields ??= grapheneFields(classLines.join('\n'));
          // A class without a base that has no such field is no GraphQL type.
          declared = fields.filter(([name]) => name === field).map(([, args]) => args);
          if (declared.length === 0 && BASELESS_CLASS_RE.test(classLines.find(l => /^\s*class\b/.test(l)) ?? '')) continue;
        }
      }
      if (!declared) continue;
      const sig = readSignature(lines, method.start_line);
      if (!sig) continue;
      const sources: TaintSource[] = [];
      for (const p of sig.params.slice(firstGrapheneArgument(sig.params))) {
        if (p.special) {
          if (!p.doubleStar || !p.name || (declared.length > 0 && declared.every(args => holdsNoText(args, enums)))) continue;
        } else if (!declared.some(args => args.has(p.name)) && isNonTextAnnotation(baseTypeNames(p.annotation), enums)) continue;
        // Quiet only when every declaration of the argument says so.
        const argTypes = p.special ? [] : declared.map(args => args.get(p.name));
        if (argTypes.length > 0 && argTypes.every(t => t !== undefined && isNonTextGrapheneType(t, enums))) continue;
        sources.push(paramSource('http_param', `${GRAPHENE_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
      }
      out.push({ method, handler: true, sources });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// OpenAPI
// ---------------------------------------------------------------------------

/** What of the project, besides the text of the file, says how a function is called. */
export interface PythonWebContext {
  filePath: string;
  /** Project resource files, where the OpenAPI specifications are. */
  resources?: ReadonlyMap<string, string>;
}

/** The class a method is declared in; null for a function of the module. */
const classNameOf = (type: TypeInfo): string | null => (type.name === '<module>' ? null : type.name);

function findOpenApiFunctions(lines: string[], types: TypeInfo[], ctx: PythonWebContext): PythonWebFunction[] {
  const handlersFor = openApiHandlerLookup(ctx.resources);
  const out: PythonWebFunction[] = [];
  for (const type of types) {
    for (const method of type.methods) {
      const operations = handlersFor(ctx.filePath, classNameOf(type), method.name);
      const sig = operations.length > 0 ? readSignature(lines, method.start_line) : null;
      if (!sig) continue;
      const sources: TaintSource[] = [];
      for (const p of sig.params) {
        // Operations may share a handler; the argument is text when it is in one.
        const kinds = p.special
          ? operations.flatMap(o => (p.doubleStar && p.name ? [...o.args.values()] : []))
          : operations.map(o => o.args.get(p.name));
        const source = kinds.includes('text') ? 'http_param' : kinds.includes('file') ? 'file_input' : undefined;
        if (source) sources.push(paramSource(source, `${OPENAPI_LOCATION} '${p.name}' in ${method.name}`, p, method, sig));
      }
      out.push({ method, handler: true, sources });
    }
  }
  return out;
}

/**
 * True for a method GraphQL runs for a query: a resolver or mutation of a class
 * in a file that imports Graphene, or a function a field names with `resolver=`
 * (known by the sources of its arguments).
 */
function isGrapheneEntryMethod(ir: CircleIR, type: TypeInfo, method: MethodInfo): boolean {
  if (!ir.imports.some(i => /^graphene(?:_\w+)?(?:\.|$)/.test(i.from_package ?? i.imported_name))) return false;
  if (type.name !== '<module>') {
    return method.name.startsWith('resolve_') || GRAPHENE_MUTATION_METHODS.has(method.name);
  }
  return ir.taint.sources.some(s =>
    s.in_method === method.name && s.line >= method.start_line && s.line <= method.end_line &&
    s.location.startsWith(`${GRAPHENE_LOCATION} '`));
}

/**
 * Test for the Python methods a framework runs for a request though nothing on
 * the method says so: Graphene resolvers, functions an OpenAPI file names, the
 * methods of an `http.server` or Tornado handler class, and functions that take
 * the request as a parameter and read a part of it (aiohttp, Starlette and
 * Sanic views registered by a call, Falcon responders).
 */
export function pythonWebEntryTest(
  resources: ReadonlyMap<string, string> | undefined,
): (filePath: string, ir: CircleIR, type: TypeInfo, method: MethodInfo) => boolean {
  const handlersFor = openApiHandlerLookup(resources);
  return (filePath, ir, type, method) =>
    isGrapheneEntryMethod(ir, type, method) || handlersFor(filePath, classNameOf(type), method.name).length > 0
    || isPythonHandlerMethod(type, method) || takesAndReadsRequest(ir, method);
}

const REQUEST_PARTS: ReadonlySet<SourceType> = new Set<SourceType>(['http_param', 'http_body', 'http_header', 'http_cookie', 'http_path', 'http_query']);

/** Their handlers are plain functions that a call registers (`app.router.add_get("/", show)`, `Route("/", show)`). */
const REGISTERS_BY_CALL_RE = /^(?:aiohttp|aiohttp_jinja2|starlette|sanic|pyramid)(?:\.|$)/;

/**
 * `async def show(request): … request.query["id"]` in a file that uses such a
 * framework, or a Falcon responder. In a Flask or Django project a function
 * with a `request` parameter may be a helper, and its routes say who calls it.
 */
function takesAndReadsRequest(ir: CircleIR, method: MethodInfo): boolean {
  if (!/^on_(?:get|post|put|patch|delete|head)(?:_|$)/.test(method.name)
    && !ir.imports.some(i => REGISTERS_BY_CALL_RE.test(i.from_package ?? i.imported_name))) return false;
  if (!method.parameters.some(p => p.name === 'request' || p.name === 'req')) return false;
  return ir.taint.sources.some(s => REQUEST_PARTS.has(s.type) && s.line > method.start_line && s.line <= method.end_line);
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

const FASTAPI_LOCATION = 'FastAPI parameter';
const WEBARGS_LOCATION = 'webargs parameter';
const GRAPHENE_LOCATION = 'GraphQL argument';
const OPENAPI_LOCATION = 'OpenAPI parameter';

/**
 * Names of the catch-all `**kwargs` parameters of the function whose `def` is
 * on 1-based `defLine`. Empty when there is none or the signature cannot be read.
 */
export function pythonCatchAllParams(lines: string[], defLine: number): string[] {
  const sig = readSignature(lines, defLine);
  if (!sig) return [];
  return sig.params.filter(p => p.doubleStar && p.name).map(p => p.name);
}

/**
 * True for a source this module emitted. Such a source names exactly one
 * parameter (`variable`); the other parameters on its signature line —
 * `request`, a `Depends(...)` value — must not share its seed.
 */
export function isPythonWebParamSource(source: { location?: string; variable?: string }): boolean {
  const loc = source.location ?? '';
  return source.variable !== undefined &&
    (loc.startsWith(`${FASTAPI_LOCATION} '`) || loc.startsWith(`${WEBARGS_LOCATION} '`) ||
      loc.startsWith(`${GRAPHENE_LOCATION} '`) || loc.startsWith(`${OPENAPI_LOCATION} '`));
}

function* allFunctions(types: TypeInfo[]): Generator<MethodInfo> {
  for (const t of types) for (const m of t.methods) yield m;
}

function paramSource(
  type: SourceType,
  location: string,
  p: PyParam,
  method: MethodInfo,
  sig: { startLine: number; text: string },
): TaintSource {
  const line = method.parameters.find(mp => mp.name === p.name)?.line
    ?? lineOfOffset(sig.text, p.offset, sig.startLine);
  return {
    type,
    location,
    severity: 'high',
    line,
    confidence: 0.95,
    variable: p.name,
    in_method: method.name,
  };
}

/** A function whose parameters this module models. */
export interface PythonWebFunction {
  method: MethodInfo;
  /**
   * True for a FastAPI route handler, a webargs-decorated view, a Graphene resolver or an OpenAPI handler: every
   * parameter that is request input is in `sources`, so a parameter that is
   * not (`request`, a `Depends(...)` value) carries no request data.
   */
  handler: boolean;
  /** One source per request-bound parameter. */
  sources: TaintSource[];
}

/**
 * FastAPI route handlers, functions with FastAPI parameter markers,
 * webargs-decorated views, Graphene resolvers and OpenAPI handlers in one
 * Python file.
 */
export function findPythonWebFunctions(code: string, types: TypeInfo[], ctx?: PythonWebContext): PythonWebFunction[] {
  const lines = code.split('\n');
  return [
    ...findFastApiFunctions(code, lines, types),
    ...findWebargsFunctions(code, lines, types),
    ...findGrapheneFunctions(code, lines, types),
    ...(ctx ? findOpenApiFunctions(lines, types, ctx) : []),
  ];
}

/**
 * Parameter sources for FastAPI route handlers, webargs-decorated views,
 * Graphene resolvers and OpenAPI handlers in one Python file. See the module comment for what counts.
 */
export function findPythonWebParamSources(code: string, types: TypeInfo[], ctx?: PythonWebContext): TaintSource[] {
  return findPythonWebFunctions(code, types, ctx).flatMap(f => f.sources);
}
