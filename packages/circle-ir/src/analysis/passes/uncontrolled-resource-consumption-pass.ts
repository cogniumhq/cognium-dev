/**
 * Pass: uncontrolled-resource-consumption (CWE-400, category: security)
 *
 * Opt-in pass (OFF by default; enable via `AnalyzerOptions.uncontrolledResourceConsumption`).
 *
 * Detects two classes of uncontrolled resource consumption across JS/TS,
 * Python, Java, Go, and C#:
 *
 *   1. Unbounded or explicitly disabled upload / request body size limits:
 *      - JS/TS: `multer()` or `multer({ ... })` without a `limits` option
 *        (silent when an opaque variable or object spread is passed), `multer`
 *        with `fileSize: Infinity | -1 | 0`, or `express.json` /
 *        `bodyParser.json` / `urlencoded` / `raw` / `text` with
 *        `limit: Infinity` or `limit: false`.
 *      - Python: Django `DATA_UPLOAD_MAX_MEMORY_SIZE = None`; Flask
 *        `MAX_CONTENT_LENGTH = None` / `app.config['MAX_CONTENT_LENGTH'] = None`.
 *      - Java: `setMaxFileSize(-1)` / `setMaxRequestSize(-1)` and
 *        `@MultipartConfig(maxFileSize = -1 | maxRequestSize = -1)`.
 *      - Go: `io.ReadAll(<req>.Body)` / `ioutil.ReadAll(<req>.Body)` inside an
 *        HTTP handler (matching the `*http.Request` parameter name) without
 *        `http.MaxBytesReader` or `io.LimitReader`.
 *      - C#: `[DisableRequestSizeLimit]` (standalone or combined attribute),
 *        `MaxRequestBodySize = null`, `MultipartBodyLengthLimit = long.MaxValue`
 *        / `Int64.MaxValue`.
 *
 *   2. Allocations sized directly by an untrusted request value without an
 *      upper-bound guard in the enclosing scope:
 *      - JS/TS: `Buffer.alloc(n)`, `Buffer.allocUnsafe(n)`, `new Array(n)`,
 *        `new ArrayBuffer(n)`, `str.repeat(n)`.
 *      - Python: `bytearray(n)`, single-arg `bytes(n)`, `[...] * n`, `b'...' * n`.
 *      - Java: `new byte[n]` / `char[n]` / `int[n]` / `long[n]` / `Object[n]`,
 *        `ByteBuffer.allocate(n)`, `ByteBuffer.allocateDirect(n)`.
 *      - Go: `make([]T, n)` / `make([]T, 0, n)`.
 *      - C#: `new byte[n]` / `char[n]` / `int[n]` / `long[n]` / `object[n]`.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { MethodInfo } from '../../types/index.js';

export interface UncontrolledResourceConsumptionFinding {
  line: number;
  kind: 'unbounded-limit' | 'tainted-allocation';
  api: string;
  language: string;
}

export interface UncontrolledResourceConsumptionResult {
  findings: UncontrolledResourceConsumptionFinding[];
}

const SUPPORTED_LANGUAGES = new Set([
  'javascript',
  'typescript',
  'tsx',
  'python',
  'java',
  'go',
  'csharp',
]);

function isCommentLine(trimmed: string, language: string): boolean {
  if (trimmed.length === 0) return true;
  if (language === 'python') return trimmed.startsWith('#');
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('* ') ||
    trimmed === '*' ||
    trimmed.startsWith('*/')
  );
}

// --- Direct request-input patterns ---
const JS_REQ_READ_RE =
  /\b(?:req|request|ctx\.request)\.(?:query|body|params|headers)\b/;
const PY_REQ_READ_RE =
  /\brequest\.(?:args|form|values|json|GET|POST|query_params|headers)\b/;
const JAVA_REQ_READ_RE =
  /\b(?:request|req)\.(?:getParameter|getHeader|getQueryString)\s*\(|@RequestParam\b|@PathVariable\b/;
const GO_REQ_READ_RE =
  /\b(?:r|req)\.(?:URL\.Query\s*\(\)|FormValue\s*\(|PostFormValue\s*\(|Header\.Get\s*\()|\bc\.(?:Query|Param|DefaultQuery)\s*\(/;
const CS_REQ_READ_RE =
  /\b(?:Request|HttpContext\.Request)\.(?:Query|Form|Headers|RouteValues)\b|\[FromQuery\]|\[FromRoute\]/;

function requestReadReFor(language: string): RegExp | null {
  if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
    return JS_REQ_READ_RE;
  }
  if (language === 'python') return PY_REQ_READ_RE;
  if (language === 'java') return JAVA_REQ_READ_RE;
  if (language === 'go') return GO_REQ_READ_RE;
  if (language === 'csharp') return CS_REQ_READ_RE;
  return null;
}

// --- Assignment & destructuring extraction (linear-time) ---
const JS_ASSIGN_RE = /^(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^=\s].*)$/;
const JS_DESTRUCT_RE = /^(?:const|let|var)\s*\{([^}]+)\}\s*=\s*([^=\s].*)$/;
const PY_ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*([^=\s].*)$/;
const JAVA_CS_ASSIGN_RE =
  /^(?:(?:final|var|int|long|short|byte|Integer|Long|String|double|float)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^=\s].*)$/;
const GO_ASSIGN_RE =
  /^([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?\s*:?=\s*([^=\s].*)$/;

const SKIP_LHS = new Set(['if', 'while', 'for', 'return', 'switch', 'case', 'throw']);

function extractAssignments(trimmed: string, language: string): Array<{ lhs: string; rhs: string }> {
  if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
    const dm = JS_DESTRUCT_RE.exec(trimmed);
    if (dm) {
      const rhs = dm[2]!;
      const parts = dm[1]!.split(',');
      const out: Array<{ lhs: string; rhs: string }> = [];
      for (const rawPart of parts) {
        const cleaned = rawPart.split('=')[0]!.trim();
        const colonIdx = cleaned.indexOf(':');
        const ident = (colonIdx >= 0 ? cleaned.slice(colonIdx + 1) : cleaned).trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(ident) && !SKIP_LHS.has(ident)) {
          out.push({ lhs: ident, rhs });
        }
      }
      return out;
    }
    const m = JS_ASSIGN_RE.exec(trimmed);
    if (m && !SKIP_LHS.has(m[1]!)) return [{ lhs: m[1]!, rhs: m[2]! }];
    return [];
  }
  let m: RegExpExecArray | null = null;
  if (language === 'python') m = PY_ASSIGN_RE.exec(trimmed);
  else if (language === 'go') m = GO_ASSIGN_RE.exec(trimmed);
  else if (language === 'java' || language === 'csharp') m = JAVA_CS_ASSIGN_RE.exec(trimmed);
  if (!m || SKIP_LHS.has(m[1]!)) return [];
  return [{ lhs: m[1]!, rhs: m[2]! }];
}

function tokenizeIdents(text: string): Set<string> {
  const out = new Set<string>();
  const re = /[A-Za-z_$][A-Za-z0-9_$]*/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    out.add(m[0]!);
  }
  return out;
}

// --- Upper-bound guard detection ---
const CLAMP_CALL_RE = /\b(?:Math\.min|Math\.Min|Math\.Clamp|min|clamp)\s*\(/;
const RECEIVED_LENGTH_RE = /\.length\b|\blen\s*\(/;

function hasUpperBoundGuard(
  lines: string[],
  scopeStart: number,
  allocLine: number,
  varName: string | null,
): boolean {
  const startIdx = Math.max(0, scopeStart - 1);
  const endIdx = Math.min(lines.length, allocLine);

  for (let i = startIdx; i < endIdx; i++) {
    const t = lines[i]!.trim();
    if (CLAMP_CALL_RE.test(t)) {
      if (!varName || tokenizeIdents(t).has(varName)) return true;
    }
    if (!varName) continue;
    if (!tokenizeIdents(t).has(varName)) continue;
    if (!/\b(?:if|assert|require|check)\b|\?/.test(t) && i !== allocLine - 1) continue;

    // Require a comparison against a non-zero upper bound (so `if (n > 0)` does NOT suppress).
    const cmpRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(>=?|<=?)\s*([A-Za-z0-9_]+)/g;
    let cm: RegExpExecArray | null;
    while ((cm = cmpRe.exec(t)) !== null) {
      const left = cm[1]!;
      const right = cm[3]!;
      if (left === varName && right !== '0' && right !== '1') return true;
      if (right === varName && left !== '0' && left !== '1') return true;
    }
  }
  return false;
}

// --- Config / size-limit patterns (linear-time) ---
const JS_BODY_PARSER_UNBOUNDED_RE =
  /\b(?:express|bodyParser)\.(?:json|urlencoded|raw|text)\s*\([^)]*\blimit\s*:\s*(?:Infinity|false)\b/;
const PY_DJANGO_UPLOAD_NONE_RE =
  /\bDATA_UPLOAD_MAX_MEMORY_SIZE\s*=\s*None\b/;
const PY_FLASK_MAX_CONTENT_NONE_RE =
  /(?:\bMAX_CONTENT_LENGTH\s*=\s*None\b|\.config\s*\[\s*['"]MAX_CONTENT_LENGTH['"]\s*\]\s*=\s*None\b)/;
const JAVA_SET_MAX_NEG1_RE =
  /\bsetMax(?:File|Request)Size\s*\(\s*-1L?\s*\)/;
const JAVA_MULTIPART_ANNOT_NEG1_RE =
  /@MultipartConfig\s*\([^)]*\bmax(?:File|Request)Size\s*=\s*-1L?\b/;
const GO_READALL_BODY_RE =
  /\b(?:io|ioutil)\.ReadAll\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\.Body\s*\)/;
const GO_BODY_LIMIT_RE = /\b(?:http\.MaxBytesReader|io\.LimitReader)\b/;
const GO_HTTP_REQ_PARAM_RE = /\b([A-Za-z_][A-Za-z0-9_]*)\s+\*http\.Request\b/;
const CS_DISABLE_LIMIT_ATTR_RE = /\[[^[\]]*\bDisableRequestSizeLimit\b[^[\]]*\]/;
const CS_MAX_REQ_NULL_RE = /\bMaxRequestBodySize\s*=\s*null\b/;
const CS_MULTIPART_MAXVAL_RE = /\bMultipartBodyLengthLimit\s*=\s*(?:long|Int64)\.MaxValue\b/;

// --- Allocation sink patterns (linear-time) ---
const JS_ALLOC_PATTERNS: Array<{ re: RegExp; api: string }> = [
  { re: /\bBuffer\.(?:alloc|allocUnsafe|allocUnsafeSlow)\s*\(([^,)]+)/, api: 'Buffer.alloc' },
  { re: /\bnew\s+Array\s*\(([^,)]+)/, api: 'new Array' },
  { re: /\bnew\s+ArrayBuffer\s*\(([^,)]+)/, api: 'new ArrayBuffer' },
  { re: /\.repeat\s*\(([^,)]+)/, api: 'String.prototype.repeat' },
];

const PY_ALLOC_PATTERNS: Array<{ re: RegExp; api: string }> = [
  { re: /\bbytearray\s*\(([^,)]+)\)/, api: 'bytearray' },
  { re: /\bbytes\s*\(([^,)]+)\)/, api: 'bytes' },
];

const JAVA_ALLOC_PATTERNS: Array<{ re: RegExp; api: string }> = [
  { re: /\bnew\s+(?:byte|char|int|long|short|float|double|Object|String)\s*\[([^\]]+)\]/, api: 'new T[size]' },
  { re: /\bByteBuffer\.allocate(?:Direct)?\s*\(([^,)]+)/, api: 'ByteBuffer.allocate' },
];

const GO_ALLOC_PATTERNS: Array<{ re: RegExp; api: string }> = [
  { re: /\bmake\s*\(\s*\[\][A-Za-z0-9_.*]+\s*,([^,)]+)(?:,([^,)]+))?\)/, api: 'make([]T, size)' },
];

const CS_ALLOC_PATTERNS: Array<{ re: RegExp; api: string }> = [
  { re: /\bnew\s+(?:byte|char|int|long|short|float|double|object|string)\s*\[([^\]]+)\]/, api: 'new T[size]' },
];

const PURE_NUMBER_RE = /^(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)[lLuU]?$/;

interface FunctionScope {
  startLine: number;
  endLine: number;
  onlyOutsideMethods?: boolean;
}

function collectScopes(methods: readonly MethodInfo[], totalLines: number): {
  scopes: FunctionScope[];
  methodLines: Set<number>;
} {
  const scopes: FunctionScope[] = [];
  const methodLines = new Set<number>();
  for (const m of methods) {
    scopes.push({ startLine: m.start_line, endLine: m.end_line });
    for (let ln = m.start_line; ln <= m.end_line; ln++) methodLines.add(ln);
  }
  if (methodLines.size < totalLines && totalLines > 0) {
    scopes.push({ startLine: 1, endLine: totalLines, onlyOutsideMethods: true });
  }
  return { scopes, methodLines };
}

function scopeForLine(scopes: FunctionScope[], line: number, totalLines: number): FunctionScope {
  let best: FunctionScope | null = null;
  for (const s of scopes) {
    if (line >= s.startLine && line <= s.endLine) {
      if (!best || (s.endLine - s.startLine) < (best.endLine - best.startLine)) {
        best = s;
      }
    }
  }
  return best ?? { startLine: 1, endLine: totalLines };
}

function collectCallWindow(lines: string[], startIdx: number, maxLines = 30): string {
  const endIdx = Math.min(lines.length, startIdx + maxLines);
  let text = '';
  let depth = 0;
  let seenOpen = false;
  for (let i = startIdx; i < endIdx; i++) {
    const line = lines[i]!;
    text += (i > startIdx ? '\n' : '') + line;
    for (const ch of line) {
      if (ch === '(') {
        depth++;
        seenOpen = true;
      } else if (ch === ')') {
        depth--;
        if (seenOpen && depth <= 0) return text;
      }
    }
  }
  return text;
}

function extractPythonRepetitionArg(trimmed: string): string | null {
  const starIdx = trimmed.indexOf('*');
  if (starIdx <= 0) return null;
  const left = trimmed.slice(0, starIdx).trimEnd();
  const isSeqLiteral =
    (left.endsWith(']') && left.includes('[')) ||
    left.endsWith("'") ||
    left.endsWith('"');
  if (!isSeqLiteral) return null;
  const right = trimmed.slice(starIdx + 1).trim();
  const m = /^([A-Za-z_][A-Za-z0-9_.]*(?:\([^)]*\))?)/.exec(right);
  return m ? m[1]! : null;
}

export class UncontrolledResourceConsumptionPass
  implements AnalysisPass<UncontrolledResourceConsumptionResult>
{
  readonly name = 'uncontrolled-resource-consumption';
  readonly category = 'security' as const;

  run(ctx: PassContext): UncontrolledResourceConsumptionResult {
    const { graph, code, language } = ctx;
    if (!SUPPORTED_LANGUAGES.has(language)) {
      return { findings: [] };
    }

    const file = graph.ir.meta.file;
    const lines = code.split('\n');
    const findings: UncontrolledResourceConsumptionFinding[] = [];
    const reportedLines = new Set<number>();

    const methods: MethodInfo[] = [];
    for (const t of graph.ir.types) {
      for (const m of t.methods) methods.push(m);
    }
    const { scopes, methodLines } = collectScopes(methods, lines.length);

    // ------------------------------------------------------------------
    // 1. Unbounded or disabled upload / request body size limits
    // ------------------------------------------------------------------
    if (language === 'javascript' || language === 'typescript' || language === 'tsx') {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const lineNo = i + 1;

        const multerMatch = /\bmulter\s*\(/.exec(trimmed);
        if (multerMatch) {
          const rawWindow = collectCallWindow(lines, i, 30);
          const mIdx = rawWindow.search(/\bmulter\s*\(/);
          const callText = mIdx >= 0 ? rawWindow.slice(mIdx) : rawWindow;
          const openIdx = callText.indexOf('(');
          const inside = openIdx >= 0 ? callText.slice(openIdx + 1).trim() : '';
          // Skip opaque options variable (`multer(opts)`) or spread (`multer({ ...cfg })`)
          const isEmptyCall = inside.startsWith(')');
          const isObjectLiteral = inside.startsWith('{');
          if (!isEmptyCall && !isObjectLiteral) continue;
          if (isObjectLiteral && /\.\.\./.test(inside)) continue;

          const hasLimits = /\blimits\b/.test(callText);
          const unboundedFileSize = /\bfileSize\s*:\s*(?:Infinity|-1|0(?!\s*\.))\b/.test(callText);
          if (!hasLimits) {
            this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'multer() without limits');
          } else if (unboundedFileSize) {
            this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'multer() with unbounded fileSize');
          }
          continue;
        }

        if (JS_BODY_PARSER_UNBOUNDED_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'body parser with unbounded limit');
        }
      }
    } else if (language === 'python') {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const lineNo = i + 1;
        if (PY_DJANGO_UPLOAD_NONE_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'Django DATA_UPLOAD_MAX_MEMORY_SIZE set to None');
        } else if (PY_FLASK_MAX_CONTENT_NONE_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'Flask MAX_CONTENT_LENGTH set to None');
        }
      }
    } else if (language === 'java') {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const lineNo = i + 1;
        if (JAVA_SET_MAX_NEG1_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'setMaxFileSize/setMaxRequestSize(-1)');
        } else if (/@MultipartConfig\s*\(/.test(trimmed)) {
          const annotText = collectCallWindow(lines, i, 8);
          if (JAVA_MULTIPART_ANNOT_NEG1_RE.test(annotText)) {
            this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', '@MultipartConfig with -1 size limit');
          }
        }
      }
    } else if (language === 'go') {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const rm = GO_READALL_BODY_RE.exec(trimmed);
        if (!rm) continue;
        const bodyOwner = rm[1]!;
        const lineNo = i + 1;
        const scope = scopeForLine(scopes, lineNo, lines.length);
        const scopeText = lines.slice(Math.max(0, scope.startLine - 1), scope.endLine).join('\n');
        const reqParamMatch = GO_HTTP_REQ_PARAM_RE.exec(scopeText);
        // Only flag when reading the HTTP handler's own *http.Request body (not an outbound resp.Body)
        if (reqParamMatch && reqParamMatch[1] === bodyOwner && !GO_BODY_LIMIT_RE.test(scopeText)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', `io.ReadAll(${bodyOwner}.Body) without MaxBytesReader/LimitReader`);
        }
      }
    } else if (language === 'csharp') {
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const lineNo = i + 1;
        if (CS_DISABLE_LIMIT_ATTR_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', '[DisableRequestSizeLimit]');
        } else if (CS_MAX_REQ_NULL_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'MaxRequestBodySize = null');
        } else if (CS_MULTIPART_MAXVAL_RE.test(trimmed)) {
          this.emit(ctx, findings, reportedLines, file, lineNo, language, 'unbounded-limit', 'MultipartBodyLengthLimit = long.MaxValue');
        }
      }
    }

    // ------------------------------------------------------------------
    // 2. Allocations sized by an untrusted request value
    // ------------------------------------------------------------------
    const reqRe = requestReadReFor(language);
    if (!reqRe) return { findings };

    const allocPatterns =
      language === 'javascript' || language === 'typescript' || language === 'tsx'
        ? JS_ALLOC_PATTERNS
        : language === 'python'
          ? PY_ALLOC_PATTERNS
          : language === 'java'
            ? JAVA_ALLOC_PATTERNS
            : language === 'go'
              ? GO_ALLOC_PATTERNS
              : CS_ALLOC_PATTERNS;

    for (const scope of scopes) {
      const taintedVars = new Set<string>();

      // Seed from Java @RequestParam / @PathVariable and C# [FromQuery] / [FromRoute]
      if (language === 'java' || language === 'csharp') {
        const sigText = lines
          .slice(Math.max(0, scope.startLine - 1), Math.min(lines.length, scope.startLine + 3))
          .join(' ');
        const paramRe = /(?:@RequestParam(?:\([^)]*\))?|@PathVariable(?:\([^)]*\))?|\[FromQuery(?:\([^)]*\))?\]|\[FromRoute(?:\([^)]*\))?\])\s+(?:final\s+)?[A-Za-z0-9_<>?]+\s+([A-Za-z_][A-Za-z0-9_]*)/g;
        let pm: RegExpExecArray | null;
        while ((pm = paramRe.exec(sigText)) !== null) {
          taintedVars.add(pm[1]!);
        }
      }

      // 2-pass assignment propagation inside this scope (only from request reads)
      const startIdx = Math.max(0, scope.startLine - 1);
      const endIdx = Math.min(lines.length, scope.endLine);
      const skipLine = (lineNo: number): boolean =>
        Boolean(scope.onlyOutsideMethods && methodLines.has(lineNo));

      for (let pass = 0; pass < 2; pass++) {
        for (let i = startIdx; i < endIdx; i++) {
          if (skipLine(i + 1)) continue;
          const trimmed = lines[i]!.trim();
          if (isCommentLine(trimmed, language)) continue;
          const assigns = extractAssignments(trimmed, language);
          for (const assign of assigns) {
            if (RECEIVED_LENGTH_RE.test(assign.rhs)) continue;
            if (reqRe.test(assign.rhs)) {
              taintedVars.add(assign.lhs);
              continue;
            }
            const rhsIdents = tokenizeIdents(assign.rhs);
            for (const tv of taintedVars) {
              if (rhsIdents.has(tv)) {
                taintedVars.add(assign.lhs);
                break;
              }
            }
          }
        }
      }

      // Scan lines in this scope for allocation sinks
      for (let i = startIdx; i < endIdx; i++) {
        if (skipLine(i + 1)) continue;
        const trimmed = lines[i]!.trim();
        if (isCommentLine(trimmed, language)) continue;
        const lineNo = i + 1;
        if (reportedLines.has(lineNo)) continue;

        const candidates: Array<{ arg: string; api: string }> = [];
        for (const { re, api } of allocPatterns) {
          const m = re.exec(trimmed);
          if (!m) continue;
          if (m[1]) candidates.push({ arg: m[1].trim(), api });
          if (m[2]) candidates.push({ arg: m[2].trim(), api });
        }
        if (language === 'python') {
          const repArg = extractPythonRepetitionArg(trimmed);
          if (repArg) candidates.push({ arg: repArg, api: 'sequence repetition (*)' });
        }

        for (const { arg, api } of candidates) {
          if (!arg || PURE_NUMBER_RE.test(arg)) continue;
          if (CLAMP_CALL_RE.test(arg)) continue;
          if (RECEIVED_LENGTH_RE.test(arg)) continue;

          if (reqRe.test(arg)) {
            if (!hasUpperBoundGuard(lines, scope.startLine, lineNo, null)) {
              this.emit(ctx, findings, reportedLines, file, lineNo, language, 'tainted-allocation', api);
            }
            break;
          }

          const argIdents = tokenizeIdents(arg);
          let matchedVar: string | null = null;
          for (const tv of taintedVars) {
            if (argIdents.has(tv)) {
              matchedVar = tv;
              break;
            }
          }
          if (matchedVar && !hasUpperBoundGuard(lines, scope.startLine, lineNo, matchedVar)) {
            this.emit(ctx, findings, reportedLines, file, lineNo, language, 'tainted-allocation', api);
            break;
          }
        }
      }
    }

    return { findings };
  }

  private emit(
    ctx: PassContext,
    findings: UncontrolledResourceConsumptionFinding[],
    reportedLines: Set<number>,
    file: string,
    line: number,
    language: string,
    kind: 'unbounded-limit' | 'tainted-allocation',
    api: string,
  ): void {
    if (reportedLines.has(line)) return;
    reportedLines.add(line);
    findings.push({ line, kind, api, language });

    const isAlloc = kind === 'tainted-allocation';
    ctx.addFinding({
      id: `${this.name}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: this.name,
      cwe: 'CWE-400',
      severity: isAlloc ? 'high' : 'medium',
      level: isAlloc ? 'error' : 'warning',
      message: isAlloc
        ? `Allocation sized by untrusted request input (${api}) with no upper-bound check — an attacker can supply a large size to exhaust memory (CWE-400).`
        : `Request or upload size limit is missing or disabled (${api}) — an attacker can send arbitrarily large payloads to exhaust memory or disk (CWE-400).`,
      file,
      line,
      fix: isAlloc
        ? 'Validate and cap the requested size against a strict upper bound (e.g. Math.min / explicit max check) before allocating.'
        : 'Configure an explicit upper bound on request body and file upload sizes (e.g. multer limits.fileSize, http.MaxBytesReader, MAX_CONTENT_LENGTH).',
      evidence: { kind, api, language },
    });
  }
}
