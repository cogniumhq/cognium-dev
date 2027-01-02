/**
 * Pass: unrestricted-file-upload (CWE-434, category: security)
 *
 * Detects when an HTTP-uploaded file is saved to disk WITHOUT a filename
 * allow-list (extension check) or `secure_filename` normalization.
 *
 * Detection (per language):
 *
 *   Java (Spring MultipartFile / Servlet Part):
 *     - `file.transferTo(new File(dir, file.getOriginalFilename()))`
 *     - `Files.copy(part.getInputStream(), Path.of(dir, part.getSubmittedFileName()))`
 *     - `part.write(dir + part.getSubmittedFileName())` (Servlet 3.0 Part.write)
 *     - Without preceding `ALLOWED_*.contains(ext)` or
 *       `FilenameUtils.getExtension(name)` + check.
 *
 *   JS/TS (multer / express-fileupload):
 *     - `multer({ dest: '…' })` with NO `fileFilter` option.
 *     - `fs.writeFile(path, req.file.buffer)` / `req.files.x.mv(path)`
 *       without prior `path.extname` allow-list check.
 *     - Opt-in (`AnalyzerOptions.jsUploadOriginalName`, off by default; #2162):
 *       a `multer.diskStorage` whose `filename` callback passes the client's
 *       `file.originalname` (`cb(null, file.originalname)`), in a file with no
 *       `fileFilter` or other allow-list marker; an express-fileupload
 *       `f.mv(<dir> + f.name)` whose path holds the upload's own `.name`.
 *       Quiet in test files.
 *
 *   Python (Flask / Django / FastAPI):
 *     - `f.save(os.path.join(UPLOAD_DIR, f.filename))` without prior
 *       `secure_filename(f.filename)` wrapping.
 *
 *   Go:
 *     - `io.Copy(dst, file)` where `dst = os.Create(fileHeader.Filename)`
 *       without an extension allow-list.
 *
 * The pass is intentionally conservative — it only fires when an upload-name
 * expression flows directly into a save sink in the same function and no
 * known allow-list / canonicalizer call appears earlier in the function.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface UnrestrictedFileUploadOptions {
  /** The JS/TS original-name shapes. Off by default: `AnalyzerOptions.jsUploadOriginalName` (#2162). */
  jsOriginalName?: boolean;
}

/** `cb(null, file.originalname)`: the storage keeps the client's name (and extension). */
const MULTER_ORIGINAL_NAME_ARG_RE = /^[\w$]+(?:\.[\w$]+)*\.originalname$/;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export interface UnrestrictedFileUploadResult {
  findings: Array<{ line: number; api: string; language: string }>;
}

/** Receivers / expressions that look like an uploaded file value. */
const UPLOAD_NAME_RE =
  /(?:getOriginalFilename|getSubmittedFileName|originalname|originalName|\.filename|\.Filename|FileHeader\.Filename|UploadFile)/;

/** Identifier-level allow-list / canonicalization calls that defang upload paths. */
const FILE_SAFE_CALL_RE =
  /(?:secure_filename|FilenameUtils\.getExtension|\.lastIndexOf\(['"]\.['"]\)|ALLOWED_EXT|ALLOWED_EXTENSIONS|allowedExtensions|\bfileFilter\b|filepath\.Ext|path\.extname)/;

// Takes the pre-split source lines so the whole file is not re-split on every
// call (was O(methods · lines) ≈ O(n²) on large files — cognium-ai#305).
function lineWindow(lines: string[], startLine: number, endLine: number): string {
  const s = Math.max(0, startLine - 1);
  const e = Math.min(lines.length, endLine);
  return lines.slice(s, e).join('\n');
}

function callHasUploadName(call: CallInfo): boolean {
  for (const a of call.arguments) {
    const expr = (a.expression ?? a.variable ?? '').trim();
    if (UPLOAD_NAME_RE.test(expr)) return true;
  }
  // Receiver too (e.g. multipart `file.transferTo(...)`).
  if (UPLOAD_NAME_RE.test(call.receiver ?? '')) return true;
  return false;
}

export class UnrestrictedFileUploadPass implements AnalysisPass<UnrestrictedFileUploadResult> {
  readonly name = 'unrestricted-file-upload';
  readonly category = 'security' as const;

  constructor(private readonly options: UnrestrictedFileUploadOptions = {}) {}

  run(ctx: PassContext): UnrestrictedFileUploadResult {
    const { graph, language, code } = ctx;
    const file = graph.ir.meta.file;
    const findings: UnrestrictedFileUploadResult['findings'] = [];
    const codeLines = code.split('\n'); // split once; reused by every lineWindow

    // Build per-function safety windows: a function is "safe" if its body
    // contains any FILE_SAFE_CALL_RE marker. Used to suppress findings inside
    // that scope.
    const safeFunctionRanges: Array<{ start: number; end: number }> = [];
    for (const t of graph.ir.types) {
      for (const m of t.methods) {
        const body = lineWindow(codeLines, m.start_line, m.end_line);
        if (FILE_SAFE_CALL_RE.test(body)) {
          safeFunctionRanges.push({ start: m.start_line, end: m.end_line });
        }
      }
    }

    const inSafeRange = (line: number): boolean => {
      for (const r of safeFunctionRanges) {
        if (line >= r.start && line <= r.end) return true;
      }
      // No method information — fall back to a ±20-line window around the call.
      const win = lineWindow(codeLines, Math.max(1, line - 20), line + 5);
      return FILE_SAFE_CALL_RE.test(win);
    };

    // --- Per-language detection -----------------------------------------------

    if (language === 'java') {
      for (const call of graph.ir.calls) {
        const m = call.method_name ?? '';
        // file.transferTo(...)
        if (m === 'transferTo' && callHasUploadName(call)) {
          if (inSafeRange(call.location.line)) continue;
          this.emit(ctx, findings, file, call.location.line, language,
                    'MultipartFile.transferTo(<original filename>)');
          continue;
        }
        // Files.copy(getInputStream, Path.of(dir, getOriginalFilename))
        if (m === 'copy' && (call.receiver === 'Files' || (call.receiver ?? '').endsWith('.Files'))) {
          if (callHasUploadName(call)) {
            if (inSafeRange(call.location.line)) continue;
            this.emit(ctx, findings, file, call.location.line, language,
                      'Files.copy(input, Path.of(dir, <original filename>))');
          }
        }
        // Servlet 3.0 Part.write(filename) — Sprint 59 #201.
        // Receiver is usually a Part variable; we cannot rely on receiver-type
        // resolution here, so we use the call-shape heuristic: method is
        // `write` AND at least one arg expression references an upload-name
        // accessor. Distinct from Java's Files.write (Files receiver) and
        // FilePath.write (Jenkins) which use different sink wiring.
        if (m === 'write' && callHasUploadName(call)) {
          const rec = call.receiver ?? '';
          // Exclude Files.write / FilePath.write which are pre-existing
          // path_traversal sinks; only fire on plain-variable receivers
          // (typical for `part.write(...)`).
          if (rec === 'Files' || rec === 'FilePath' || rec.endsWith('.Files')) continue;
          if (inSafeRange(call.location.line)) continue;
          this.emit(ctx, findings, file, call.location.line, language,
                    'Part.write(<dir> + <original filename>)');
        }
      }
    }

    if (language === 'javascript' || language === 'typescript') {
      for (const call of graph.ir.calls) {
        const m = call.method_name ?? '';
        const rec = call.receiver ?? '';

        // multer({ dest: '...' }) — flag if same call object lacks fileFilter.
        if (m === 'multer' || (rec === '' && m === 'multer')) {
          const arg0 = call.arguments.find((a) => a.position === 0);
          const expr = (arg0?.expression ?? '').trim();
          if (/\bdest\s*:/.test(expr) && !/\bfileFilter\s*:/.test(expr)) {
            if (inSafeRange(call.location.line)) continue;
            this.emit(ctx, findings, file, call.location.line, language,
                      'multer({ dest }) without fileFilter');
            continue;
          }
        }

        // fs.writeFile(<path>, req.file.buffer) / req.files.x.mv(<path>)
        if (rec === 'fs' && (m === 'writeFile' || m === 'writeFileSync' || m === 'appendFile')) {
          if (callHasUploadName(call) ||
              call.arguments.some((a) => /\breq\.file(?:s)?\b/.test((a.expression ?? a.variable ?? '')))) {
            if (inSafeRange(call.location.line)) continue;
            this.emit(ctx, findings, file, call.location.line, language,
                      `fs.${m}(<path>, req.file.buffer)`);
          }
        }
      }
      if (this.options.jsOriginalName === true && !isTestPath(file)) {
        this.jsOriginalName(ctx, findings, file, language, inSafeRange);
      }
    }

    if (language === 'python') {
      for (const call of graph.ir.calls) {
        const m = call.method_name ?? '';
        // f.save(os.path.join(UPLOAD_DIR, f.filename))
        if (m === 'save') {
          const rec = call.receiver ?? '';
          // Accept any receiver that looks file-ish or empty (`f.save`, `file.save`).
          if (!/^(f|file|upload|attachment)$/i.test(rec) && rec !== '') continue;
          if (!callHasUploadName(call)) continue;
          if (inSafeRange(call.location.line)) continue;
          this.emit(ctx, findings, file, call.location.line, language,
                    'f.save(<dir>, f.filename) without secure_filename');
        }
      }
    }

    if (language === 'go') {
      for (const call of graph.ir.calls) {
        const m = call.method_name ?? '';
        const rec = call.receiver ?? '';
        // os.Create(header.Filename)
        if (rec === 'os' && (m === 'Create' || m === 'OpenFile')) {
          if (callHasUploadName(call)) {
            if (inSafeRange(call.location.line)) continue;
            this.emit(ctx, findings, file, call.location.line, language,
                      `os.${m}(<uploaded filename>)`);
          }
        }
        // ioutil.WriteFile(header.Filename, …)
        if ((rec === 'os' || rec === 'ioutil') && m === 'WriteFile') {
          if (callHasUploadName(call)) {
            if (inSafeRange(call.location.line)) continue;
            this.emit(ctx, findings, file, call.location.line, language,
                      `${rec}.WriteFile(<uploaded filename>, …)`);
          }
        }
      }
    }

    return { findings };
  }

  /** The opt-in JS/TS shapes that keep the client's file name (#2162). */
  private jsOriginalName(
    ctx: PassContext,
    findings: UnrestrictedFileUploadResult['findings'],
    file: string,
    language: string,
    inSafeRange: (line: number) => boolean,
  ): void {
    const { graph, code } = ctx;
    const calls = graph.ir.calls;
    // multer.diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) })
    const fileIsSafe = FILE_SAFE_CALL_RE.test(code);
    for (const storage of calls) {
      if (fileIsSafe) break;
      if (storage.method_name !== 'diskStorage') continue;
      const rec = storage.receiver ?? '';
      if (rec !== '' && rec !== 'multer' && !rec.endsWith('.multer')) continue;
      const arg0 = (storage.arguments.find((a) => a.position === 0)?.expression ?? '').trim();
      if (!/\bfilename\s{0,8}:/.test(arg0)) continue;
      const first = storage.location.line;
      const last = first + arg0.split('\n').length - 1;
      for (const cb of calls) {
        const line = cb.location.line;
        if (line < first || line > last || cb.receiver) continue;
        const a0 = (cb.arguments.find((a) => a.position === 0)?.expression ?? '').trim();
        const a1 = (cb.arguments.find((a) => a.position === 1)?.expression ?? '').trim();
        if (a0 !== 'null' || !MULTER_ORIGINAL_NAME_ARG_RE.test(a1)) continue;
        this.emit(ctx, findings, file, line, language,
                  'multer.diskStorage filename: cb(null, file.originalname)');
      }
    }
    // express-fileupload: f.mv(<dir> + f.name)
    if (!/express-fileupload|\breq\.files\b/.test(code)) return;
    for (const call of calls) {
      if (call.method_name !== 'mv') continue;
      const rec = (call.receiver ?? '').trim();
      if (!/^[\w$]+(?:\.[\w$]+)*$/.test(rec)) continue;
      const a0 = (call.arguments.find((a) => a.position === 0)?.expression ?? '').trim();
      if (!new RegExp(`(?:^|[^\\w$.])${escapeRegExp(rec)}\\.name\\b`).test(a0)) continue;
      if (inSafeRange(call.location.line)) continue;
      this.emit(ctx, findings, file, call.location.line, language, `${rec}.mv(<dir> + ${rec}.name)`);
    }
  }

  private emit(
    ctx: PassContext,
    findings: UnrestrictedFileUploadResult['findings'],
    file: string,
    line: number,
    language: string,
    api: string,
  ) {
    findings.push({ line, api, language });
    ctx.addFinding({
      id: `${this.name}-${file}-${line}`,
      pass: this.name,
      category: this.category,
      rule_id: this.name,
      cwe: 'CWE-434',
      severity: 'high',
      level: 'error',
      message:
        `File upload saved using untrusted name (${api}) — no extension allow-list or ` +
        'filename canonicalization detected. An attacker can upload a `.jsp`/`.php`/`.html` ' +
        'file and request it back, achieving RCE or stored XSS.',
      file,
      line,
      fix:
        'Validate the uploaded extension against an allow-list (e.g. ' +
        '`Set.of("png","jpg")`), then save with a sanitized filename. In Python use ' +
        '`werkzeug.utils.secure_filename`. In multer pass a `fileFilter`. Never ' +
        'concatenate the upload\'s original filename into a save path without ' +
        'validation.',
      evidence: { api, language },
    });
  }
}
