/**
 * JS/TS: a request value set as a field of the object a document database is
 * then asked with:
 *
 *   const query = {};
 *   if (req.query.origin) query.origin = req.query.origin;
 *   await posts.find(query).toArray();
 *
 * `?origin[$ne]=x` makes that value an object, and the database reads its `$ne`
 * as an operator. The write to a field does not define the name `query` again,
 * so the general walk does not follow it. Only a field that takes the request
 * value as it came counts: a value made into text or a number, or one whose
 * type the code tests, cannot be such an object.
 */

import type { TaintFlowInfo, TaintSink, TaintSource } from '../types/index.js';
import { jsCodeLines } from './js-guard-lines.js';

const REQUEST_READ = String.raw`(?:req|request|ctx|context)(?:\s*\.\s*request)?\s*\.\s*(?:query|body)\s*(?:\??\.\s*[\w$]+|\[\s*(?:"[^"\n]*"|'[^'\n]*')\s*\])`;
const FIELD_WRITE = new RegExp(
  String.raw`(?:^|[;{)]|\belse\b)\s*([A-Za-z_$][\w$]*)\s*(?:\.\s*[\w$]+|\[\s*["'][^"'\n]*["']\s*\])\s*=\s*(${REQUEST_READ}|[A-Za-z_$][\w$]*)\s*(?:;|\}|$)`,
);
/** How many lines above the call the object may be made. */
const REACH = 80;

const escaped = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const indentOf = (line: string): number => line.length - line.trimStart().length;

/** The line that declares `name` as an object literal in a block around the line `at`, or -1. */
function objectMadeAt(code: readonly string[], name: string, at: number): number {
  const declares = new RegExp(String.raw`(?<![\w$.])(?:const|let|var)\s+${escaped(name)}\s*(?::[^=]+)?=\s*\{`);
  const sets = new RegExp(String.raw`(?<![\w$.])${escaped(name)}\s*=(?![=>])`);
  let indent = Infinity;
  for (let i = at; i >= 0 && i >= at - REACH; i--) {
    const line = code[i] ?? '';
    if (line.trim() === '') continue;
    indent = Math.min(indent, indentOf(line));
    if (declares.test(line)) return indentOf(line) <= indent ? i : -1;
    if (sets.test(line)) return -1;
  }
  return -1;
}

/** The line that sets `name` to a request value as it came, `const origin = req.query.origin;`, or -1. */
function requestReadInto(raw: readonly string[], code: readonly string[], name: string, at: number): number {
  const declares = new RegExp(String.raw`(?<![\w$.])(?:const|let|var)\s+${escaped(name)}\s*=\s*${REQUEST_READ}\s*;?\s*(?://.*)?$`);
  const binds = new RegExp(String.raw`(?<![\w$.])${escaped(name)}\s*(?:=(?![=>])|,|\)|\})`);
  let indent = Infinity;
  for (let i = at; i >= 0 && i >= at - REACH; i--) {
    if ((code[i] ?? '').trim() === '') continue;
    indent = Math.min(indent, indentOf(code[i]!));
    if (declares.test(raw[i] ?? '')) return indentOf(code[i]!) <= indent ? i : -1;
    if (i < at && binds.test(code[i]!) && !/^\s*(?:\}\s*(?:else\s*)?)?if\b/.test(code[i]!)) return -1;
  }
  return -1;
}

/** Does the code test the type of `read`, or the shape of the request it is in? */
function isTypeTested(raw: readonly string[], from: number, to: number, read: string): boolean {
  const value = escaped(read.replace(/\s+/g, ''));
  const tested = new RegExp(String.raw`typeof\(?${value}(?![\w$.])|(?:isString|isNumber|isInteger|isValid|isInt|isNaN|isMongoId|\.test|\.includes|\.has)\(${value}(?![\w$.])`);
  return raw.slice(from, to + 1).some(line => tested.test(line.replace(/\s+/g, '')));
}

export function queryObjectFieldFlows(
  code: string,
  sources: readonly TaintSource[],
  sinks: readonly TaintSink[],
): TaintFlowInfo[] {
  const flows: TaintFlowInfo[] = [];
  const queries = sinks.filter(s => s.type === 'nosql_injection' && s.method);
  if (queries.length === 0) return flows;
  const raw = code.split('\n');
  const plain = jsCodeLines(raw);
  for (const sink of queries) {
    const at = sink.line - 1;
    const name = new RegExp(String.raw`\.\s*${escaped(sink.method!)}\s*(?:<[^()]*>)?\(\s*([A-Za-z_$][\w$]*)\s*[,)]`).exec(plain[at] ?? '')?.[1];
    if (!name) continue;
    const made = objectMadeAt(plain, name, at - 1);
    if (made < 0) continue;
    for (let i = made + 1; i < at; i++) {
      if ((plain[i] ?? '').trim() === '') continue;
      const write = FIELD_WRITE.exec((raw[i] ?? '').split('//')[0]!.trimEnd());
      if (!write || write[1] !== name) continue;
      const read = write[2]!;
      const readAt = /^[\w$]+$/.test(read) ? requestReadInto(raw, plain, read, i) : i;
      if (readAt < 0 || isTypeTested(raw, Math.min(made, readAt), i, read)) continue;
      const source = sources.find(s => s.line === readAt + 1 && s.type.startsWith('http_'));
      if (!source) continue;
      flows.push({
        source_line: source.line,
        sink_line: sink.line,
        source_type: source.type,
        sink_type: sink.type,
        path: [
          { variable: name, line: source.line, type: 'source' },
          { variable: name, line: sink.line, type: 'sink' },
        ],
        confidence: (source.confidence ?? 1) * (sink.confidence ?? 1),
        sanitized: false,
      });
    }
  }
  return flows;
}
