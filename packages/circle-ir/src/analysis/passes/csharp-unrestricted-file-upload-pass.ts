/**
 * Pass: csharp-unrestricted-file-upload (CWE-434, category: security)
 *
 * Opt-in pass (OFF by default; enable via AnalyzerOptions.csharpUnrestrictedFileUpload).
 *
 * C#. Reports a method that saves an uploaded file under the client-supplied
 * file name and does not check the extension or the content type:
 *   - IFormFile / HttpPostedFile / Request.Files, using .FileName
 *   - saved with CopyTo, CopyToAsync, SaveAs, FileStream, File.Create,
 *     File.WriteAllBytes, File.WriteAllBytesAsync or File.OpenWrite
 *
 * Quiet when the same method compares the extension or the content type
 * with an allowed value. Path.GetFileName alone only strips the
 * directory, so it does not count as a type check.
 *
 * The existing unrestricted-file-upload pass (CWE-434) covers Java, JS/TS,
 * Python and Go, not C#. C# uploads that keep the client name in the path
 * are otherwise seen only as a CWE-22 path-traversal flow.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { maskComments } from './_source-text.js';

export interface CsharpUnrestrictedFileUploadResult {
  findings: Array<{ line: number; api: string }>;
}

const UPLOAD_SOURCE_RE = /\b(?:IFormFile|HttpPostedFile|HttpPostedFileBase|Request\.Files|Request\.Form\.Files)\b/;
const FILE_NAME_RE = /\.FileName\b/;
const SAVE_RE = /\.(?:CopyToAsync|CopyTo|SaveAs)\s*\(|\bnew\s+FileStream\s*\(|\bFile\.(?:Create|WriteAllBytesAsync|WriteAllBytes|OpenWrite)\s*\(/;
function hasTypeCheck(body: string): boolean {
  // A mention is not a check. The extension or content type must be compared
  // with something other than null, tested with Equals/StartsWith/EndsWith,
  // passed to Contains, or used as a switch / is subject.
  if (!/(?:Path\.GetExtension\s*\(|\.ContentType\b)/.test(body)) {
    return /\b(?:AllowedExtensions?|ALLOWED_EXT\w*|allowedExtensions|allowedContentTypes)\s*\.(?:Contains|ContainsKey|Any)\s*\(/.test(body);
  }
  if (/\.(?:Contains|ContainsKey|Any)\s*\([^)]*(?:Path\.GetExtension\s*\(|\.ContentType\b)/.test(body)) return true;
  if (/(?:Path\.GetExtension\s*\([^)]*\)(?:\s*\.\s*\w+\s*\(\s*\))?|\.ContentType)\s*\.\s*(?:Equals|StartsWith|EndsWith)\s*\(/.test(body)) return true;
  const extVars = [...body.matchAll(/\b(?:var|string)\s+(\w+)\s*=\s*Path\.GetExtension\s*\(/g)].map((x) => x[1]);
  for (const v of extVars) {
    if (new RegExp('\\b' + v + '\\s*\\.\\s*(?:Equals|StartsWith|EndsWith)\\s*\\(').test(body)) return true;
    if (new RegExp('\\.(?:Contains|ContainsKey|Any)\\s*\\(\\s*' + v + '\\b').test(body)) return true;
    if (new RegExp('\\bswitch\\s*\\(\\s*' + v + '\\s*\\)').test(body)) return true;
    if (new RegExp('\\b' + v + '\\s+is\\s+(?!null\\b|not\\s+null\\b)').test(body)) return true;
    const vc = new RegExp('\\b' + v + '\\s*(?:==|!=)\\s*([^\\s;)]+)|([^\\s;(]+)\\s*(?:==|!=)\\s*' + v + '\\b', 'g');
    let vm: RegExpExecArray | null;
    while ((vm = vc.exec(body)) !== null) {
      const other = (vm[1] ?? vm[2] ?? '').trim();
      if (other && other !== 'null' && other !== '""' && other !== 'string.Empty' && other !== 'String.Empty') return true;
    }
  }
  const cmp = /(?:Path\.GetExtension\s*\([^)]*\)(?:\s*\.\s*\w+\s*\(\s*\))?|\.ContentType\b)\s*(?:==|!=)\s*([^\s;)]+)|([^\s;(]+)\s*(?:==|!=)\s*(?:Path\.GetExtension\s*\(|[\w.]*ContentType\b)/g;
  let m: RegExpExecArray | null;
  while ((m = cmp.exec(body)) !== null) {
    const other = (m[1] ?? m[2] ?? '').trim();
    if (other && other !== 'null' && other !== '""' && other !== 'string.Empty' && other !== 'String.Empty') return true;
  }
  return false;
}

function clientNameReachesSave(body: string): boolean {
  const save = SAVE_RE.exec(body);
  if (!save) return false;
  const stmtStart = Math.max(body.lastIndexOf(';', save.index), body.lastIndexOf('{', save.index), body.lastIndexOf('}', save.index));
  const stmtEndSemi = body.indexOf(';', save.index);
  const stmt = body.slice(stmtStart + 1, stmtEndSemi < 0 ? body.length : stmtEndSemi);
  if (/\.FileName\b/.test(stmt)) return true;
  const assign = /\b(?:var|string)\s+(\w+)\s*=\s*([^;]*\.FileName[^;]*);/g;
  let m: RegExpExecArray | null;
  const named: string[] = [];
  while ((m = assign.exec(body)) !== null) named.push(m[1]);
  for (const name of named) {
    if (new RegExp('\\b' + name + '\\b').test(stmt)) return true;
    const pathAssign = new RegExp('\\b(?:var|string)\\s+(\\w+)\\s*=\\s*[^;]*\\b' + name + '\\b[^;]*;');
    const pm = body.match(pathAssign);
    if (pm && new RegExp('\\b' + pm[1] + '\\b').test(stmt)) return true;
  }
  return false;
}

function lineOf(code: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++;
  return n;
}

/** Split masked C# into method-sized windows by brace depth of method bodies. */
function methodWindows(code: string): Array<{ start: number; end: number }> {
  const windows: Array<{ start: number; end: number }> = [];
  const re = /\b(?:public|private|protected|internal|static|async|override|virtual|sealed|partial|\s)+[\w.<>,\[\]?]+\s+\w+\s*\([^;{}]*\)\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = code.length;
    for (let i = open; i < code.length; i++) {
      const ch = code[i];
      if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) { end = i + 1; break; }
      }
    }
    windows.push({ start: m.index, end });
  }
  return windows;
}

export class CsharpUnrestrictedFileUploadPass implements AnalysisPass<CsharpUnrestrictedFileUploadResult> {
  readonly name = 'csharp-unrestricted-file-upload';
  readonly category = 'security' as const;

  run(ctx: PassContext): CsharpUnrestrictedFileUploadResult {
    const findings: CsharpUnrestrictedFileUploadResult['findings'] = [];
    if (ctx.language !== 'csharp') return { findings };
    const code = maskComments(ctx.code);
    if (!UPLOAD_SOURCE_RE.test(code) || !FILE_NAME_RE.test(code)) return { findings };
    const file = ctx.graph.ir.meta.file;
    const seen = new Set<number>();
    for (const w of methodWindows(code)) {
      const body = code.slice(w.start, w.end);
      if (!UPLOAD_SOURCE_RE.test(body) || !FILE_NAME_RE.test(body)) continue;
      if (hasTypeCheck(body)) continue;
      if (!clientNameReachesSave(body)) continue;
      const save = SAVE_RE.exec(body);
      if (!save) continue;
      const line = lineOf(code, w.start + save.index);
      if (seen.has(line)) continue;
      seen.add(line);
      const api = save[0].replace(/\s*\($/, '').trim();
      findings.push({ line, api });
      ctx.addFinding({
        id: this.name + '-' + file + '-' + line,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-434',
        severity: 'high',
        level: 'warning',
        message: 'Uploaded file is saved under the client-supplied file name (' + api + ') with no extension or content-type check.',
        file,
        line,
        fix: 'Allow only expected extensions with Path.GetExtension, and store the file under a generated name.',
        evidence: { api, language: ctx.language },
      });
    }
    return { findings };
  }
}
