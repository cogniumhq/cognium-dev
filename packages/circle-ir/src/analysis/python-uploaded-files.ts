/**
 * Python: a parser that reads back a file the same function saved from the
 * request.
 *
 *   f = request.files['file']
 *   f.save(path)
 *   with open(path) as handle:
 *       data = yaml.load(handle.read())
 *
 * The path is the program's own, so no value of the request is in it; the
 * content still is the caller's.
 */

import type { MethodInfo, TaintFlowInfo, TaintSink, TaintSource, TypeInfo } from '../types/index.js';

const NAME = '[A-Za-z_]\\w*';
const PARSERS: ReadonlySet<string> = new Set(['deserialization', 'xxe']);

/** The flows from an uploaded file to the parser that opens the copy of it. */
export function uploadedFileFlows(
  code: string,
  types: ReadonlyArray<TypeInfo>,
  sources: ReadonlyArray<TaintSource>,
  sinks: ReadonlyArray<TaintSink>,
): TaintFlowInfo[] {
  if (!code.includes('.save(') || !code.includes('open(')) return [];
  const parsers = sinks.filter(s => PARSERS.has(s.type));
  if (parsers.length === 0) return [];
  const lines = code.split('\n');
  const methods: MethodInfo[] = types.flatMap(t => t.methods);
  const flows: TaintFlowInfo[] = [];
  for (const sink of parsers) {
    const method = methods.filter(m => m.start_line <= sink.line && sink.line <= m.end_line).sort((a, b) => b.start_line - a.start_line)[0];
    if (!method) continue;
    const upload = sources.find(s => s.type === 'file_input' && s.variable && s.line >= method.start_line && s.line < sink.line
      && new RegExp(`(?<![\\w.])${s.variable}\\s*=[^=]*\\brequest\\s*\\.\\s*(?:files|FILES)\\b`).test(lines[s.line - 1] ?? ''));
    if (!upload) continue;
    /** Path the upload was saved to → its handles and texts. */
    let path: string | undefined;
    const holds = new Set<string>();
    for (let l = upload.line + 1; l < sink.line; l++) {
      const row = lines[l - 1]!;
      const saved = new RegExp(`(?<![\\w.])${upload.variable!}\\.save\\(\\s*(${NAME})\\s*\\)`).exec(row);
      if (saved) { path = saved[1]; continue; }
      if (path === undefined) continue;
      const opened = new RegExp(`\\bopen\\(\\s*${path}\\s*[,)][^\\n]*\\bas\\s+(${NAME})|(${NAME})\\s*=\\s*(?:io\\.)?open\\(\\s*${path}\\s*[,)]`).exec(row);
      if (opened) { holds.add(opened[1] ?? opened[2]!); continue; }
      const set = new RegExp(`^(${NAME})\\s*=(?!=)(.*)$`).exec(row.trim());
      if (!set) continue;
      if (set[1] === path) path = undefined;
      const read = new RegExp(`^(${NAME})(?:\\.read\\(\\s*\\))?\\s*$`).exec(set[2]!.trim());
      if (read && holds.has(read[1]!)) holds.add(set[1]!);
      else holds.delete(set[1]!);
    }
    const argument = new RegExp(`\\b${sink.method ?? ''}\\(\\s*(${NAME})(?:\\.read\\(\\s*\\))?\\s*[,)]`).exec(lines[sink.line - 1] ?? '')?.[1];
    if (!argument || !holds.has(argument)) continue;
    flows.push({
      source_line: upload.line,
      sink_line: sink.line,
      source_type: upload.type,
      sink_type: sink.type,
      path: [
        { variable: upload.variable!, line: upload.line, type: 'source' },
        { variable: argument, line: sink.line, type: 'sink' },
      ],
      confidence: 0.9,
      sanitized: false,
    });
  }
  return flows;
}
