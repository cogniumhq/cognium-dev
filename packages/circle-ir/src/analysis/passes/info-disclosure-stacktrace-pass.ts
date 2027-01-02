/**
 * Pass: info-disclosure-stacktrace (CWE-209, category: security)
 *
 * Detects exception stack traces / messages being returned to remote clients
 * via an HTTP response handler. This leaks framework internals, file paths,
 * SQL fragments, and class names — useful reconnaissance for an attacker.
 *
 * Detection per language:
 *   Java:
 *     - `e.printStackTrace(response.getWriter())` / `.printStackTrace(out)`
 *       where `out` is a response writer.
 *     - `response.getWriter().write(e.toString())`
 *     - `response.getWriter().println(e.getMessage())`
 *     - `new ResponseEntity<>(e.getStackTrace(), …)`
 *     - `ExceptionUtils.getStackTrace(e)` / `Throwables.getStackTraceAsString(e)`
 *       in what a web handler returns or puts in the model
 *
 *   Python:
 *     - `return traceback.format_exc()` from a handler-like function
 *     - `flask.jsonify(error=traceback.format_exc())`
 *     - Bare `return str(e)` / `return {"error": str(e)}` in handler
 *
 *   JS/TS:
 *     - `res.send(err.stack)` / `res.json({error: err.stack})`
 *     - `res.json(err)` (whole error object)
 *     - `res.status(N).send(err.message + err.stack)` / similar
 *
 *   Go:
 *     - `http.Error(w, err.Error()+debug.Stack(), 500)` — narrow
 *     - `fmt.Fprintln(w, err)` in an HTTP handler
 *
 *   C# (ASP.NET Core), opt-in: `AnalyzerOptions.csharpStackTraceExposure`
 *   (off by default; issue #2145):
 *     - `return StatusCode(500, ex.StackTrace)`, `BadRequest(e.ToString())`,
 *       `Problem(detail: ex.ToString())` and the other controller result helpers
 *     - `Results.Problem(ex.StackTrace)` / `TypedResults.*` (minimal APIs)
 *     - `new ObjectResult(new { trace = ex.StackTrace })`, `new JsonResult(…)`
 *     - `await context.Response.WriteAsync(ex.ToString())` (middleware)
 *     where `ex` is the variable of the `catch` block the call sits in, and the
 *     argument holds its `StackTrace`, `ToString()` or the exception itself in an
 *     interpolated or concatenated string. Quiet for `ex.Message` alone (#133),
 *     inside an `if (… IsDevelopment())` block or an argument that tests
 *     `IsDevelopment()`, files that are not ASP.NET Core, and tests.
 *
 *   Go, opt-in: `AnalyzerOptions.goStackTraceExposure` (off by default;
 *   issue #2147): `debug.Stack()` from `runtime/debug` handed to a response
 *   writer or a framework responder: `w.Write(debug.Stack())`,
 *   `io.WriteString(w, …)`, gin / echo `c.String(500, string(debug.Stack()))`,
 *   `c.JSON(500, gin.H{"stack": …})`, fiber `c.SendString(…)`.
 *
 * Negative guard: if the consumer is a logger (`console.error`,
 * `logger.error`, `log.Error`), do NOT fire — logging stack traces
 * server-side is not a leak.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo, ArgumentInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';
import { balancedEnd, maskComments } from './_source-text.js';

export interface InfoDisclosureStacktraceOptions {
  /** The C# (ASP.NET Core) shape. Off by default: `AnalyzerOptions.csharpStackTraceExposure` (#2145). */
  csharp?: boolean;
  /** The Go `debug.Stack()` responder shape. Off by default: `AnalyzerOptions.goStackTraceExposure` (#2147). */
  go?: boolean;
}

/** Go response writers and framework responders (net/http, gin, echo, fiber) whose arguments reach the client. */
const GO_RESPOND_METHODS: ReadonlySet<string> = new Set([
  'Write', 'WriteString', 'String', 'JSON', 'IndentedJSON', 'PureJSON', 'AsciiJSON', 'JSONP', 'Data',
  'AbortWithStatusJSON', 'SendString', 'Send', 'Blob', 'HTML', 'XML', 'YAML',
]);
/** What a Go handler calls its response: `w`, gin / echo / fiber `c`, or the type the call list resolved. */
const GO_RESPONSE_RE = /^(?:w|rw|wr|writer|resp|response|res|c|ctx|ResponseWriter|Context|Ctx)$/;
/** The local name of the file's `runtime/debug` import (`debug`, or its alias), or null. */
function goDebugName(code: string): string | null {
  for (const line of code.split('\n')) {
    const at = line.indexOf('"runtime/debug"');
    if (at < 0 || line.trimStart().startsWith('//')) continue;
    const words = line.slice(0, at).trim().split(/[ \t]+/).filter((w) => w !== '' && w !== 'import');
    const name = words.length === 0 ? 'debug' : words[words.length - 1];
    return /^[A-Za-z_]\w*$/.test(name) && name !== '_' ? name : null;
  }
  return null;
}

/** Go: `debug.Stack()` in what a handler writes to the client. */
function detectGoStackWrite(call: CallInfo, debugName: string): string | null {
  const method = call.method_name ?? '';
  const rec = call.receiver ?? '';
  const stack = new RegExp(`\\b${debugName}\\.Stack\\(\\s*\\)`);
  let args = call.arguments;
  if (rec === 'io' && method === 'WriteString') {
    const w = call.arguments.find((a) => a.position === 0);
    if (!w || !GO_RESPONSE_RE.test((w.expression ?? '').trim())) return null;
    args = call.arguments.filter((a) => a.position !== 0);
  } else {
    if (!GO_RESPOND_METHODS.has(method)) return null;
    const head = rec.split('.')[0] ?? rec;
    if (!GO_RESPONSE_RE.test(head) && !GO_RESPONSE_RE.test(rec.split('.').pop() ?? rec)) return null;
  }
  return args.some((a) => stack.test(a.expression ?? '')) ? `${rec}.${method}(${debugName}.Stack())` : null;
}

export interface InfoDisclosureStacktraceResult {
  findings: Array<{ line: number; api: string; language: string }>;
}

/** Receiver names that almost always indicate an HTTP response handle. */
const RESPONSE_RECEIVER_RE = /^(res|response|w|writer|ctx|c)$/i;

/** Logger receivers (negative guard). */
const LOGGER_RECEIVER_RE = /^(log|logger|slog|console|pino|winston|sentry)$/i;

/** Method names on a response that send data to the client. */
const RESPONSE_SEND_METHODS = new Set([
  'send', 'json', 'write', 'writeHead', 'end', 'sendFile',
  'println', 'print', 'getWriter',
  'Fprintln', 'Fprintf', 'Fprint',
]);

/** Expression heuristics for "this is an exception value".
 *
 * #133 — `.message` / `.getMessage()` are intentionally NOT matched. They
 * return a single-line developer-controlled human description (e.g.
 * `new Error('Validation failed')`), not a stack trace. The rule's
 * canonical CWE-209 scope is stack-trace disclosure; `.stack`,
 * `.toString()`, `.getStackTrace()`, full error object, and
 * `traceback.format_exc()` remain in scope.
 */
function isExceptionExpression(expr: string | undefined | null): boolean {
  if (!expr) return false;
  const e = expr.trim();
  // err.stack | e.toString() | e.getStackTrace() | e.getLocalizedMessage() | e.getCause()
  // traceback.format_exc() | debug.Stack() | str(e) | String(e)
  return (
    /\b(err|error|exc|exception|e|t|throwable)\.(stack|toString\(|getStackTrace\(|getLocalizedMessage\(|getCause\()/i.test(e) ||
    /\btraceback\.(format_exc|format_exception|print_exc)\b/i.test(e) ||
    /\bdebug\.Stack\(\)/.test(e) ||
    /\bstr\(\s*(err|error|exc|exception|e)\s*\)/i.test(e) ||
    /\bString\(\s*(err|error|exc|exception|e)\s*\)/i.test(e)
  );
}

/** #133 — Python file-handle open patterns:
 *   with open(...) as f:
 *   f = open(...)
 */
const PY_FILE_HANDLE_OPEN_RE =
  /^\s*(?:with\s+open\s*\([^)]*\)\s+as\s+(\w+)\s*:|(\w+)\s*=\s*open\s*\()/;

/**
 * #133 — True if `receiver` was produced by `open(...)` within the prior
 * 10 source lines. Used to suppress Python file-handle writes
 * (`f.write(API_KEY)`) which are not response leaks. Bounded backward
 * scan; conservative-bias when not resolvable.
 */
function isPythonFileHandle(
  receiver: string,
  callLine: number,
  sourceLines: string[],
): boolean {
  if (!receiver || !/^[A-Za-z_]\w*$/.test(receiver)) return false;
  const start = Math.max(0, callLine - 11);
  for (let i = callLine - 2; i >= start; i--) {
    const ln = sourceLines[i] ?? '';
    const m = ln.match(PY_FILE_HANDLE_OPEN_RE);
    if (!m) continue;
    const name = m[1] ?? m[2];
    if (name === receiver) return true;
  }
  return false;
}

/** True if an argument carries an exception-like value.
 *
 * #133 — When `arg.variable` matches an exception name (`err`, `error`,
 * …) the parser may have extracted it from a containing object literal
 * (e.g. `res.json({ ok: false, error: err.message })` → `variable="err"`).
 * In that case we must defer to `isExceptionExpression` on the full
 * expression text, NOT short-circuit to true on the bare variable
 * match. Only treat as a leak when the expression IS the bare variable
 * (e.g. `res.json(err)`) or is a stack-trace property access on it.
 */
function argIsException(arg: ArgumentInfo | undefined): boolean {
  if (!arg) return false;
  const expr = (arg.expression ?? '').trim();
  if (arg.variable && /^(err|error|exc|exception|e|t|throwable)$/i.test(arg.variable)) {
    // Bare exception variable: `res.json(err)`.
    if (!expr || expr === arg.variable) return true;
    // Containing expression — defer to isExceptionExpression for shape check.
    return isExceptionExpression(expr);
  }
  return isExceptionExpression(expr);
}

/** Detect Java: e.printStackTrace(out) where out is a response writer. */
function detectJavaPrintStackTrace(call: CallInfo): string | null {
  if (call.method_name !== 'printStackTrace') return null;
  // Receiver should look like an exception variable name.
  const rec = call.receiver ?? '';
  if (!/^(e|ex|exc|exception|err|error|t|throwable)$/i.test(rec)) return null;
  // Arg 0 should be a response writer expression.
  const arg0 = call.arguments.find((a) => a.position === 0);
  if (!arg0) return null;
  const expr = (arg0.expression ?? arg0.variable ?? '').trim();
  if (
    /\bresponse\.getWriter\(\)/.test(expr) ||
    /\bresp\.getWriter\(\)/.test(expr) ||
    /\bout\b/.test(expr) || // common name; conservative
    /\bgetWriter\(\)/.test(expr)
  ) {
    return 'e.printStackTrace(response.getWriter())';
  }
  return null;
}

/** Detect calls of the shape `response.send(err.stack)` / `.json(err)`. */
function detectResponseLeakCall(
  call: CallInfo,
  language?: string,
  sourceLines?: string[],
): string | null {
  const method = call.method_name ?? '';
  const receiver = call.receiver ?? '';

  if (!RESPONSE_SEND_METHODS.has(method)) return null;
  if (LOGGER_RECEIVER_RE.test(receiver)) return null;

  // #133 — Python file-handle write is not a response leak. When the
  // receiver was produced by `open(...)` within the prior 10 lines,
  // skip. Independent of receiver-name overlap; cannot regress real
  // response leaks (response writers are never produced by `open(...)`).
  if (
    language === 'python' &&
    (method === 'write' || method === 'writelines') &&
    sourceLines &&
    isPythonFileHandle(receiver, call.location.line, sourceLines)
  ) {
    return null;
  }

  // Accept either a bare known receiver name, or one whose tail is a known name
  // (e.g. `ctx.response`, `event.res`, `response.status(500)` chained returns).
  const recTail = receiver.split('.').pop() ?? receiver;
  const recHead = receiver.split('.')[0] ?? receiver;
  if (!RESPONSE_RECEIVER_RE.test(recTail) && !RESPONSE_RECEIVER_RE.test(recHead)) {
    // Allow chained: res.status(500).send(...) — receiver text often contains
    // `.status(` substring.
    if (!/(?:^|[.\s])(res|response)\.(?:status|set|header|cookie)\b/i.test(receiver)) {
      return null;
    }
  }

  // Any argument contains an exception expression?
  for (const a of call.arguments) {
    if (argIsException(a)) {
      return `${receiver || ''}${receiver ? '.' : ''}${method}(${(a.expression ?? a.variable ?? '').trim()})`;
    }
  }
  return null;
}

/** Detect Python: `return traceback.format_exc()` inside any function. */
function detectPythonTracebackReturn(ctx: PassContext): Array<{ line: number; api: string }> {
  const out: Array<{ line: number; api: string }> = [];
  const lines = ctx.code.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i] ?? '';
    if (
      /\breturn\s+traceback\.format_exc\s*\(\s*\)/.test(ln) ||
      /\breturn\s+\{[^}]*traceback\.format_exc\s*\(\s*\)[^}]*\}/.test(ln) ||
      /\bjsonify\s*\([^)]*traceback\.format_exc\s*\(\s*\)/.test(ln)
    ) {
      out.push({ line: i + 1, api: 'return traceback.format_exc()' });
      continue;
    }
    // `return str(e)` in a handler context — conservative: require the
    // surrounding 5-line window to contain a Flask/FastAPI/Django marker.
    if (/\breturn\s+(?:str|repr)\s*\(\s*(?:e|err|error|exc|exception)\s*\)/.test(ln)) {
      const start = Math.max(0, i - 8);
      const end = Math.min(lines.length, i + 2);
      const window = lines.slice(start, end).join('\n');
      if (/@(?:app|router|blueprint)\.(?:route|get|post|put|delete|patch)\b/.test(window)) {
        out.push({ line: i + 1, api: 'return str(e) in handler' });
      }
    }
  }
  return out;
}

/** Library calls that turn an exception into its full stack trace as text. */
const JAVA_TRACE_TEXT_RE =
  /\b(?:ExceptionUtils\s*\.\s*(?:getStackTrace|getFullStackTrace)|Throwables\s*\.\s*getStackTraceAsString)\s*\(/;
const JAVA_HANDLER_ANNOTATION_RE = /^@?(?:\w+Mapping|GET|POST|PUT|DELETE|PATCH|ExceptionHandler|ResponseBody)\b/;
const JAVA_TO_CLIENT_RE = /\breturn\b|\.\s*(?:addAttribute|addObject|addFlashAttribute)\s*\(/;

/** Calls that keep the text of the trace, or put it in the answer they build. */
const TRACE_CARRIER_RE =
  /^(?:build|output|body|message|feedback|entity|error|details?|data|msg|description|content|trace|stackTrace|append|concat|format|formatted|valueOf|toString|trim|strip|substring|replace|replaceAll|abbreviate|with\w*|ok|failed|failure|fail|internalServerError|status|contentType|type|header)$/;
/** Calls that take the trace somewhere else, or make something else of it. */
const TRACE_KEPT_RE =
  /^(?:\w*(?:save|store|record|log|audit|persist|insert|register|report|capture|publish|notify|hash|digest|md5|sha|encrypt|mask|redact|sanitize)\w*|debug|info|warn|length|size|isEmpty|isBlank|contains|equals|indexOf|get(?:Id|Code|Key|Uuid)|id)$/i;

interface JavaStatement { text: string; line: number }

/** Split a method into statements at `;`, `{` and `}` outside parentheses. Comments go, strings become `""`. */
function javaStatements(lines: string[], from: number, to: number): JavaStatement[] {
  const code = lines.slice(from - 1, to).join('\n');
  const out: JavaStatement[] = [];
  let text = '';
  let depth = 0;
  let line = from;
  let start = from;
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '\n') line++;
    if (c === '/' && (code[i + 1] === '/' || code[i + 1] === '*')) {
      const end = code[i + 1] === '/' ? code.indexOf('\n', i) : code.indexOf('*/', i + 2) + 1;
      if (end <= 0) break;
      line += code.slice(i, end).split('\n').length - 1;
      i = code[i + 1] === '/' ? end - 1 : end;
      continue;
    }
    if (c === '"' || c === "'") {
      if (text.trim() === '') start = line;
      const close = code.startsWith('"""', i) ? code.indexOf('"""', i + 3) + 2 : -1;
      if (close > 1) {
        line += code.slice(i, close).split('\n').length - 1;
        i = close;
      } else {
        for (i++; i < code.length && code[i] !== c; i++) if (code[i] === '\\') i++;
      }
      text += '""';
      continue;
    }
    if (depth === 0 && (c === ';' || c === '{' || c === '}')) {
      if (text.trim() !== '') out.push({ text: text.trim(), line: start });
      text = '';
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') depth--;
    if (text.trim() === '' && c.trim() !== '') { text = ''; start = line; }
    text += c;
  }
  return out;
}

/** The variable a Java statement assigns to: `String t = …` gives `t`. */
function assignedName(statement: string): string | undefined {
  const eq = statement.indexOf('=');
  if (eq < 0 || statement[eq + 1] === '=' || '!<>'.includes(statement[eq - 1] ?? '')) return undefined;
  const left = statement.slice(0, eq);
  return left.includes('(') ? undefined : left.split(/\W+/).filter(Boolean).pop();
}

/** The calls whose parentheses are open at `at`, innermost first; a constructor as `new`. */
function openCalls(text: string, at: number): string[] {
  const out: string[] = [];
  let depth = 0;
  for (let i = at - 1; i >= 0; i--) {
    if (text[i] === ')') depth++;
    else if (text[i] === '(' && depth-- === 0) {
      depth = 0;
      let head = text.slice(0, i).trimEnd();
      // Type arguments: `new JsonResponse<>(…)`.
      if (head.endsWith('>')) head = head.slice(0, head.lastIndexOf('<')).trimEnd();
      if (!/\w$/.test(head)) continue;
      const words = head.split(/[^\w.]+/).filter(Boolean);
      const callee = words.pop() ?? '';
      out.push(words.pop() === 'new' ? 'new' : callee.split('.').pop() ?? '');
    }
  }
  return out;
}

/** Where the trace stands in a statement: the library call, or a variable that holds it. */
function tracePlaces(text: string, names: readonly string[]): Array<{ at: number; end: number; name?: string }> {
  const out: Array<{ at: number; end: number; name?: string }> = [];
  const call = JAVA_TRACE_TEXT_RE.exec(text);
  if (call) {
    let depth = 0;
    let end = call.index;
    do {
      if (text[end] === '(') depth++;
      if (text[end] === ')' && --depth === 0) break;
    } while (++end < text.length);
    out.push({ at: call.index, end: end + 1 });
  }
  for (const m of text.matchAll(/\w+/g)) {
    if (text[m.index - 1] !== '.' && names.includes(m[0])) out.push({ at: m.index, end: m.index + m[0].length, name: m[0] });
  }
  return out;
}

/** Is the trace itself in the value, and not an id, a length or a hash made of it? */
function keepsTrace(text: string, place: { at: number; end: number }, answer: boolean): boolean {
  const next = /^\s*\.\s*(\w+)/.exec(text.slice(place.end))?.[1];
  if (next && !TRACE_CARRIER_RE.test(next)) return false;
  return openCalls(text, place.at).every((c) =>
    answer ? !TRACE_KEPT_RE.test(c) : c === 'new' || TRACE_CARRIER_RE.test(c));
}

/**
 * Detect Java: a web handler (`@GetMapping`, `@POST`, `@ExceptionHandler`, …)
 * whose answer holds the stack trace as text, directly or through local
 * variables. A trace that is logged, or saved so that the answer names only
 * its id, is not reported.
 */
function detectJavaTraceInResponse(ctx: PassContext): Array<{ line: number; api: string }> {
  const found: number[] = [];
  if (!JAVA_TRACE_TEXT_RE.test(ctx.code)) return [];
  const lines = ctx.code.split('\n');
  for (const method of ctx.graph.ir.types.flatMap((t) => t.methods)) {
    if (!method.annotations.some((a) => JAVA_HANDLER_ANNOTATION_RE.test(a))) continue;
    let traced: Array<{ name: string; line: number }> = [];
    for (const { text, line } of javaStatements(lines, method.start_line, method.end_line)) {
      const answer = JAVA_TO_CLIENT_RE.test(text);
      // In an assignment only the right side counts.
      const target = answer ? undefined : assignedName(text);
      if (!answer && !target) continue;
      const valueAt = target ? text.indexOf('=') : 0;
      const place = tracePlaces(text, traced.map((t) => t.name))
        .find((p) => p.at >= valueAt && keepsTrace(text, p, answer));
      const from = place && (traced.find((t) => t.name === place.name)?.line ?? line);
      if (answer) {
        if (from !== undefined && !found.includes(from)) found.push(from);
        continue;
      }
      // A new value replaces the trace; `+=` adds to it.
      if (text[valueAt - 1] !== '+') traced = traced.filter((t) => t.name !== target);
      if (target && from !== undefined) traced.push({ name: target, line: from });
    }
  }
  return found.map((line) => ({ line, api: 'stack trace text in the response' }));
}

/** Controller result helpers whose argument becomes the response body. */
const CS_RESULT_HELPERS: ReadonlySet<string> = new Set([
  'StatusCode', 'BadRequest', 'Ok', 'Content', 'Problem', 'ValidationProblem', 'NotFound', 'Conflict',
  'UnprocessableEntity', 'Json', 'Accepted', 'Created', 'CreatedAtAction', 'CreatedAtRoute',
]);
/** Minimal-API result factories (`Results.X(…)`, `TypedResults.X(…)`) whose argument becomes the body. */
const CS_RESULTS_METHODS: ReadonlySet<string> = new Set([
  'Problem', 'ValidationProblem', 'Json', 'Ok', 'BadRequest', 'Content', 'Text', 'Conflict', 'NotFound',
  'UnprocessableEntity', 'InternalServerError', 'Accepted', 'Created',
]);
/** Result types built with `new` whose first argument is the body. */
const CS_RESULT_TYPES: ReadonlySet<string> = new Set([
  'ObjectResult', 'JsonResult', 'BadRequestObjectResult', 'OkObjectResult', 'NotFoundObjectResult',
  'ConflictObjectResult', 'UnprocessableEntityObjectResult',
]);
const CS_ASPNET_RE = /\busing\s+Microsoft\.AspNetCore\b|\b(?:ControllerBase|IActionResult|ActionResult|WebApplication|HttpContext|RequestDelegate)\b/;
const CS_CATCH_RE = /\bcatch\s*\(\s*[A-Za-z_][\w.]*\s+([A-Za-z_]\w*)\s*\)/g;
const CS_IF_RE = /\bif\s*\(/g;
/** `IsDevelopment()` not negated: `env.IsDevelopment()`, `app.Environment.IsDevelopment()`. */
const CS_DEV_TEST_RE = /(?:^|[^!\w.])[\w.]*IsDevelopment\s*\(\s*\)/;

/** Offset to 1-based line, by binary search over the line starts (once per file). */
function lineIndex(code: string): (offset: number) => number {
  const starts = [0];
  for (let i = 0; i < code.length; i++) if (code.charCodeAt(i) === 10) starts.push(i + 1);
  return (offset: number) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** The statement or block right after `from` (past spaces): its end offset. */
function statementEnd(code: string, from: number): number {
  let i = from;
  while (i < code.length && /\s/.test(code[i])) i++;
  if (code[i] === '{') return balancedEnd(code, i);
  const semi = code.indexOf(';', i);
  return semi < 0 ? code.length : semi + 1;
}

/** What `expr` shows of the caught exception `v`, or null: its stack trace, `ToString()`, or itself in a string. */
function csharpExposure(expr: string, v: string): string | null {
  if (expr.includes('IsDevelopment')) return null;
  const member = new RegExp(`\\b${v}(?:\\s*\\??\\.\\s*InnerException)*\\s*\\??\\.\\s*(StackTrace\\b|ToString\\s*\\(\\s*\\))`).exec(expr);
  if (member) return `${v}.${member[1].startsWith('StackTrace') ? 'StackTrace' : 'ToString()'}`;
  // `$"…{ex}…"` or `"…" + ex`: the string form is ToString(), the stack trace included.
  if (/\$@?"|@\$"/.test(expr) && new RegExp(`\\{\\s*${v}\\s*(?:[:,][^}]*)?\\}`).test(expr)) return `{${v}}`;
  if (new RegExp(`\\+\\s*${v}\\b(?!\\s*\\??\\.)|(?:^|[^.\\w])${v}\\s*\\+`).test(expr)) return `+ ${v}`;
  return null;
}

/** The call's place in an ASP.NET Core response, or null. */
function csharpResponseCallee(call: CallInfo): string | null {
  const method = call.method_name ?? '';
  const rec = call.receiver ?? null;
  const ctor = (call as { is_constructor?: boolean }).is_constructor === true;
  if (ctor) return CS_RESULT_TYPES.has(method) ? `new ${method}` : null;
  if ((rec === null || rec === 'this' || rec === 'base') && CS_RESULT_HELPERS.has(method)) return method;
  if ((rec === 'Results' || rec === 'TypedResults') && CS_RESULTS_METHODS.has(method)) return `${rec}.${method}`;
  if ((method === 'WriteAsync' || method === 'WriteAsJsonAsync') && rec !== null && /(?:^|\.)Response$/.test(rec)) return `${rec}.${method}`;
  return null;
}

/** C# (ASP.NET Core): a caught exception's stack trace sent to the client. Opt-in (#2145). */
function detectCsharpStackTraceExposure(ctx: PassContext): Array<{ line: number; api: string }> {
  const out: Array<{ line: number; api: string }> = [];
  if (isTestPath(ctx.graph.ir.meta.file)) return out;
  const code = maskComments(ctx.code);
  if (!CS_ASPNET_RE.test(code)) return out;
  const lineOf = lineIndex(code);

  // Each catch block: its variable and its lines.
  const blocks: Array<{ v: string; from: number; to: number }> = [];
  for (const m of code.matchAll(CS_CATCH_RE)) {
    const after = (m.index ?? 0) + m[0].length;
    let open = code.indexOf('{', after);
    if (open < 0) continue;
    // `catch (Exception ex) when (…) {`: the brace after the filter.
    const between = code.slice(after, open);
    if (/\bwhen\s*\(/.test(between)) {
      const p = code.indexOf('(', after + between.indexOf('when'));
      open = code.indexOf('{', balancedEnd(code, p));
      if (open < 0) continue;
    } else if (between.trim().length > 0) continue;
    blocks.push({ v: m[1], from: lineOf(open), to: lineOf(balancedEnd(code, open)) });
  }
  if (blocks.length === 0) return out;

  // Lines inside `if (… IsDevelopment())`: a page for the developer, left alone.
  const devLines: Array<[number, number]> = [];
  for (const m of code.matchAll(CS_IF_RE)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const close = balancedEnd(code, open);
    if (!CS_DEV_TEST_RE.test(code.slice(open + 1, close - 1))) continue;
    devLines.push([lineOf(close), lineOf(statementEnd(code, close))]);
  }

  const seen = new Set<number>();
  for (const call of ctx.graph.ir.calls) {
    const callee = csharpResponseCallee(call);
    if (callee === null) continue;
    const line = call.location.line;
    if (seen.has(line) || devLines.some(([a, b]) => line >= a && line <= b)) continue;
    const block = blocks.filter((b) => line >= b.from && line <= b.to).pop();
    if (!block) continue;
    for (const a of call.arguments) {
      const shown = csharpExposure(a.expression ?? '', block.v);
      if (shown === null) continue;
      out.push({ line, api: `${callee}(${shown})` });
      seen.add(line);
      break;
    }
  }
  return out;
}

export class InfoDisclosureStacktracePass implements AnalysisPass<InfoDisclosureStacktraceResult> {
  readonly name = 'info-disclosure-stacktrace';
  readonly category = 'security' as const;

  constructor(private readonly options: InfoDisclosureStacktraceOptions = {}) {}

  run(ctx: PassContext): InfoDisclosureStacktraceResult {
    const { graph, language } = ctx;
    const file = graph.ir.meta.file;
    const findings: InfoDisclosureStacktraceResult['findings'] = [];

    // #133 — split lines once for downstream file-handle backward scan.
    const sourceLines = ctx.code.split('\n');

    if (language === 'python') {
      for (const f of detectPythonTracebackReturn(ctx)) {
        findings.push({ line: f.line, api: f.api, language });
        ctx.addFinding(this.makeFinding(file, f.line, f.api));
      }
    }

    if (language === 'java') {
      for (const f of detectJavaTraceInResponse(ctx)) {
        findings.push({ line: f.line, api: f.api, language });
        ctx.addFinding(this.makeFinding(file, f.line, f.api));
      }
    }

    if (language === 'csharp' && this.options.csharp === true) {
      for (const f of detectCsharpStackTraceExposure(ctx)) {
        findings.push({ line: f.line, api: f.api, language });
        ctx.addFinding(this.makeFinding(file, f.line, f.api));
      }
    }

    // The local name of `runtime/debug` when the Go shape is on.
    let goDebug: string | null = null;
    if (language === 'go' && this.options.go === true && !isTestPath(file)) {
      goDebug = goDebugName(ctx.code);
    }

    for (const call of graph.ir.calls) {
      let api: string | null = null;

      if (language === 'java') {
        api = detectJavaPrintStackTrace(call);
        if (!api) api = detectResponseLeakCall(call, language, sourceLines);
      } else if (language === 'javascript' || language === 'typescript') {
        api = detectResponseLeakCall(call, language, sourceLines);
      } else if (language === 'go') {
        // http.Error(w, err.Error()+debug.Stack(), 500)
        // fmt.Fprintln(w, err)
        const method = call.method_name ?? '';
        const rec = call.receiver ?? '';
        if (rec === 'http' && method === 'Error') {
          const arg1 = call.arguments.find((a) => a.position === 1);
          if (argIsException(arg1)) api = 'http.Error(w, err.Error())';
        } else if (rec === 'fmt' && (method === 'Fprintln' || method === 'Fprintf' || method === 'Fprint')) {
          const arg0 = call.arguments.find((a) => a.position === 0);
          if (arg0 && /^(w|writer|resp|response)$/i.test((arg0.variable ?? arg0.expression ?? '').trim())) {
            for (const a of call.arguments) {
              if (a.position === 0) continue;
              if (argIsException(a)) { api = `fmt.${method}(w, err)`; break; }
            }
          }
        } else {
          api = detectResponseLeakCall(call, language, sourceLines);
        }
        if (!api && goDebug !== null) api = detectGoStackWrite(call, goDebug);
      } else if (language === 'python') {
        // Handle response leak shape too: e.g. `return jsonify(stack=...)`
        api = detectResponseLeakCall(call, language, sourceLines);
      }

      if (!api) continue;
      const line = call.location.line;
      findings.push({ line, api, language });
      ctx.addFinding(this.makeFinding(file, line, api));
    }

    return { findings };
  }

  private makeFinding(file: string, line: number, api: string) {
    return {
      id: `${this.name}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: this.name,
      cwe: 'CWE-209',
      severity: 'medium' as const,
      level: 'warning' as const,
      message:
        `Exception detail returned to client via \`${api}\`. ` +
        'Leaking stack traces / exception messages reveals framework internals, ' +
        'file paths, and class names — useful reconnaissance for an attacker.',
      file,
      line,
      fix:
        'Return a generic error response to the client (e.g. status 500 + a ' +
        'request id) and log the full exception server-side via your logger ' +
        '(e.g. `logger.error("…", e)` or `console.error(err)`).',
      evidence: { api },
    };
  }
}
