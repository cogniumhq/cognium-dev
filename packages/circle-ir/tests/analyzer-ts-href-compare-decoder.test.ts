/**
 * Two TypeScript false matches seen on a first-look scan:
 *
 *  1. `a.href === b.href` is a comparison read. The DOM-XSS sink pattern
 *     `/\.href\s*=/` also matched the first `=` of `===`, so the line became an
 *     XSS sink. Only a real assignment (`el.href = x`) is one.
 *  2. `new TextDecoder().decode(chunk)` turns bytes into a string. It does not
 *     read a request, but a bare `decode()` was typed as an HTTP-path source.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../src/analyzer.js';

const compare = [
  'export function addUnique(targets: URL[], url: URL | null) {',
  '  if (url && !targets.some((t) => t.href === url.href)) targets.push(url);',
  '  if (url && targets.every((t) => t.href !== url.href)) targets.push(url);',
  '  return targets;',
  '}',
].join('\n');

const assign = [
  'export function setLink(link: HTMLAnchorElement, target: string) {',
  '  link.href = target;',
  '}',
].join('\n');

const decoder = [
  'export async function readAll(res: Response) {',
  '  const decoder = new TextDecoder();',
  '  const reader = res.body!.getReader();',
  "  let text = '';",
  '  while (true) {',
  '    const { done, value } = await reader.read();',
  '    if (done) break;',
  '    text += decoder.decode(value, { stream: true });',
  '  }',
  '  return text;',
  '}',
].join('\n');

const decoderChained = [
  'export function textOf(bytes: Uint8Array) {',
  '  return new TextDecoder("utf-8").decode(bytes);',
  '}',
].join('\n');

describe('TypeScript: .href comparison is not an XSS sink', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('reports no XSS sink for === and !== on .href', async () => {
    const ir = await analyze(compare, 'compare.ts', 'typescript');
    expect(ir.taint.sinks.filter((s) => s.type === 'xss')).toEqual([]);
  });

  it('still reports an XSS sink for a real .href assignment', async () => {
    const ir = await analyze(assign, 'assign.ts', 'typescript');
    const xss = ir.taint.sinks.filter((s) => s.type === 'xss');
    expect(xss.map((s) => s.line)).toContain(2);
  });
});

describe('TypeScript: TextDecoder.decode() is not an HTTP source', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('has no http_* source for a decoder reading a stream', async () => {
    const ir = await analyze(decoder, 'decoder.ts', 'typescript');
    expect(ir.taint.sources.filter((s) => s.type.startsWith('http_'))).toEqual([]);
  });

  it('has no http_* source for a chained new TextDecoder().decode()', async () => {
    const ir = await analyze(decoderChained, 'chained.ts', 'typescript');
    expect(ir.taint.sources.filter((s) => s.type.startsWith('http_'))).toEqual([]);
  });

  it('keeps java.net.URLDecoder.decode as an http_path source in Java', async () => {
    const java = [
      'import java.net.URLDecoder;',
      'class Redirector {',
      '  String back(String raw) throws Exception {',
      '    String next = URLDecoder.decode(raw, "UTF-8");',
      '    return next;',
      '  }',
      '}',
    ].join('\n');
    const ir = await analyze(java, 'Redirector.java', 'java');
    expect(ir.taint.sources.some((s) => s.type === 'http_path' && s.line === 4)).toBe(true);
  });
});
