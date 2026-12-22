/**
 * Pass: unsafe-formatter-deserialize (CWE-502, category: security)
 *
 * Config-style / call-shape pass for C#. `BinaryFormatter`, `SoapFormatter`,
 * `LosFormatter`, `NetDataContractSerializer`, and `ObjectStateFormatter`
 * instantiate types named in the payload, so `.Deserialize(` /
 * `.UnsafeDeserialize(` is unsafe on any stream an attacker can influence
 * (a temp file, a named pipe). Taint analysis reports CWE-502 only when a
 * source reaches the stream; this pass covers the remaining call sites at
 * medium severity, and stays silent when a deserialization taint flow
 * already covers the same line (that finding stays high/critical).
 *
 * Complements `insecure-deserialization-config` (pass 117), which flags
 * Json.NET `TypeNameHandling` rather than these BCL formatters.
 *
 * `Serialize` alone is not reported. Test and generated paths follow the
 * same skip rules as other pattern passes (`isTestPath`, `isGeneratedFile`).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';
import { isGeneratedFile } from './scan-secrets-pass.js';
import type { InterproceduralPassResult } from './interprocedural-pass.js';

export interface UnsafeFormatterDeserializeResult {
  findings: Array<{ line: number; api: string }>;
}

const UNSAFE_FORMATTERS = new Set([
  'BinaryFormatter',
  'SoapFormatter',
  'LosFormatter',
  'NetDataContractSerializer',
  'ObjectStateFormatter',
]);

const DESERIALIZE_METHODS = new Set(['Deserialize', 'UnsafeDeserialize']);

function simpleTypeName(type: string): string {
  let bare = '';
  let depth = 0;
  for (const ch of type) {
    if (ch === '<') { depth++; continue; }
    if (ch === '>') { if (depth > 0) depth--; continue; }
    if (depth === 0) bare += ch;
  }
  const parts = bare.split('.');
  return (parts[parts.length - 1] ?? bare).trim();
}

function fieldTypes(ctx: PassContext): Map<string, string> {
  const map = new Map<string, string>();
  for (const t of ctx.graph.ir.types) {
    for (const f of t.fields) {
      if (f.type) map.set(f.name, simpleTypeName(f.type));
    }
  }
  return map;
}

function isIdentChar(ch: string): boolean {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '_';
}

function receiverSimpleName(receiver: string | null): string | null {
  if (!receiver) return null;
  let stripped = receiver.trim();
  if (stripped.startsWith('this.')) stripped = stripped.slice(5).trim();
  if (stripped.startsWith('new ')) {
    let i = 4;
    while (i < stripped.length && stripped[i] === ' ') i++;
    let j = i;
    while (j < stripped.length && (isIdentChar(stripped[j]!) || stripped[j] === '.')) j++;
    const typeName = stripped.slice(i, j);
    return typeName ? simpleTypeName(typeName) : null;
  }
  let end = stripped.length;
  while (end > 0 && !isIdentChar(stripped[end - 1]!)) end--;
  let start = end;
  while (start > 0 && isIdentChar(stripped[start - 1]!)) start--;
  const ident = stripped.slice(start, end);
  return ident || null;
}

function formatterClass(call: CallInfo, fields: Map<string, string>): string | null {
  if (call.is_constructor) return null;
  if (!DESERIALIZE_METHODS.has(call.method_name)) return null;

  if (call.receiver_type) {
    const simple = simpleTypeName(call.receiver_type);
    return UNSAFE_FORMATTERS.has(simple) ? simple : null;
  }

  const recv = call.receiver;
  if (!recv) return null;
  const created = receiverSimpleName(recv);
  if (created && UNSAFE_FORMATTERS.has(created) && recv.trim().startsWith('new ')) {
    return created;
  }
  const name = receiverSimpleName(recv);
  if (!name) return null;
  if (UNSAFE_FORMATTERS.has(name)) return name;
  const fromField = fields.get(name);
  return fromField && UNSAFE_FORMATTERS.has(fromField) ? fromField : null;
}

function taintDeserializationLines(ctx: PassContext): Set<number> {
  const lines = new Set<number>();
  if (ctx.hasResult('interprocedural')) {
    const flows = ctx.getResult<InterproceduralPassResult>('interprocedural').additionalFlows;
    for (const f of flows) {
      if (f.sink_type === 'deserialization' && !f.sanitized) lines.add(f.sink_line);
    }
  }
  for (const f of ctx.getFindings?.() ?? []) {
    if (f.cwe === 'CWE-502') lines.add(f.line);
  }
  return lines;
}

export class UnsafeFormatterDeserializePass
  implements AnalysisPass<UnsafeFormatterDeserializeResult>
{
  readonly name = 'unsafe-formatter-deserialize';
  readonly category = 'security' as const;

  run(ctx: PassContext): UnsafeFormatterDeserializeResult {
    const findings: UnsafeFormatterDeserializeResult['findings'] = [];
    if (ctx.language !== 'csharp') return { findings };

    const file = ctx.graph.ir.meta.file;
    if (isTestPath(file) || isGeneratedFile(file)) return { findings };

    const fields = fieldTypes(ctx);
    const covered = taintDeserializationLines(ctx);
    const seen = new Set<number>();

    for (const call of ctx.graph.ir.calls) {
      const cls = formatterClass(call, fields);
      if (!cls) continue;
      const line = call.location.line;
      if (covered.has(line) || seen.has(line)) continue;
      seen.add(line);

      const api = `${cls}.${call.method_name}`;
      findings.push({ line, api });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-502',
        severity: 'medium',
        level: 'warning',
        message:
          `${api} deserializes arbitrary types named in the payload. ` +
          'A file, pipe, or other stream an attacker can influence is enough for remote code execution.',
        file,
        line,
        fix:
          'Replace the formatter with a serializer that cannot instantiate payload-named types ' +
          '(for example System.Text.Json with TypeNameHandling disabled), and do not deserialize untrusted streams.',
        evidence: { api, language: 'csharp' },
      });
    }

    return { findings };
  }
}
