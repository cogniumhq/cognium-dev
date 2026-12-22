/**
 * cognium-dev#1652: dogfood scans of cross-service / HTML pass sources must not
 * report CWE-94 on analyzer `eval` methods or CWE-79 on probe string templates.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));

function read(rel: string): string {
  return readFileSync(SRC + rel, 'utf8');
}

async function securitySinkLines(code: string, file: string): Promise<string[]> {
  const ir = await analyze(code, file, 'typescript');
  const fromFlows = ir.taint.flows.map(
    f => `${f.sink_type ?? f.sink?.type}@${f.sink_line ?? f.sink?.location?.line}`,
  );
  const fromSinks = ir.taint.sinks.map(s => `${s.type}@${s.location?.line ?? s.line}`);
  return [...new Set([...fromFlows, ...fromSinks])].sort();
}

describe('#1652 dogfood: analyzer sources are not self-FP sinks', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('go-backend.ts: no code_injection from class eval walkers', async () => {
    const file = 'analysis/cross-service/go-backend.ts';
    const hits = await securitySinkLines(read(file), file);
    expect(hits.filter(h => h.startsWith('code_injection'))).toEqual([]);
  });

  it('java-backend.ts: no code_injection from class eval walkers', async () => {
    const file = 'analysis/cross-service/java-backend.ts';
    const hits = await securitySinkLines(read(file), file);
    expect(hits.filter(h => h.startsWith('code_injection'))).toEqual([]);
  });

  it('vue-template-xss-pass.ts: no xss from innerHTML text inside probe templates', async () => {
    const file = 'analysis/html/vue-template-xss-pass.ts';
    const hits = await securitySinkLines(read(file), file);
    expect(hits.filter(h => h.startsWith('xss'))).toEqual([]);
  });

  it('keeps a real innerHTML assignment when innerHTML appears only as code', async () => {
    const code = `export function bad(el: HTMLElement, v: string) {\n  el.innerHTML = v;\n}`;
    expect(await securitySinkLines(code, 'sink.ts')).toContain('xss@2');
  });

  it('drops xss when innerHTML appears only inside a string literal on the line', async () => {
    const code = `export function probe(v: string) {\n  return '__x' + '.innerHTML = (' + v + ')';\n}`;
    expect((await securitySinkLines(code, 'probe.ts')).filter(h => h.startsWith('xss'))).toEqual([]);
  });
});