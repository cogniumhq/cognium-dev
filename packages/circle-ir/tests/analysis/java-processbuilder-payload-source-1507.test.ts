/**
 * Java `command_injection` (CWE-78): the request-derived payload must stay a
 * source of the flow when an unrelated `System.getProperty("os.name")` only
 * picks one of two fixed shell executables (cognium-dev#1507).
 *
 * BenchmarkTest00006 / 00015-shaped fixtures in
 * `tests/fixtures/java-processbuilder-payload-source/` (written for this repo,
 * not copies of the external benchmark). Each has a request header read, a
 * `URLDecoder.decode`, an `argList.add("echo " + param)`, an OS lookup that
 * chooses `cmd.exe /c` or `sh -c`, then `pb.command(argList)` / `pb.start()`:
 *
 *   - HeaderOs*   — `request.getHeader` (00006 shape)
 *   - HeadersOs*  — `request.getHeaders` (00015 shape)
 *
 * and, per shape, the one-expression controls from the issue:
 *   - *OsLookup             — original: OS lookup present, payload appended
 *   - *OsLookupSafePayload  — payload replaced by the constant "echo safe"
 *   - *OsConstant           — OS lookup replaced by the constant "Linux"
 *
 * Observed today: the two `*OsLookup` fixtures return one command_injection
 * flow whose only source is `env_input` at the `System.getProperty` line, with
 * no http_header/http_path source on the payload. The controls behave as
 * expected and are asserted as live regression guards. The two `*OsLookup`
 * cases assert the expected behaviour and stay `it.skip` until the engine
 * owner decides the source-attribution policy (data vs control dependence).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const FIXTURES = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../fixtures/java-processbuilder-payload-source',
);
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');

/** 1-based line of the first fixture line containing `needle`. */
const lineOf = (code: string, needle: string): number => {
  const i = code.split('\n').findIndex((l) => l.includes(needle));
  if (i < 0) throw new Error(`fixture has no line containing ${needle}`);
  return i + 1;
};

type R = Awaited<ReturnType<typeof analyze>>;
const cmdFlows = (r: R) => (r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection');

const REQUEST_SOURCES = ['http_header', 'http_path'];
const SHAPES = ['Header', 'Headers'] as const;

describe('Java ProcessBuilder payload provenance with an OS-name selector (cognium-dev#1507)', () => {
  beforeAll(async () => { await initAnalyzer(); });

  // --- Expected behaviour: known open bug, skipped with the issue reference ---

  it.skip.each(SHAPES)(
    '%sOsLookup.java: command flow keeps the request payload as a source — pending cognium-dev#1507',
    async (shape) => {
      const name = `${shape}OsLookup.java`;
      const code = fixture(name);
      const decodeLine = lineOf(code, 'URLDecoder.decode');
      const readLine = lineOf(code, shape === 'Header' ? 'request.getHeader(' : 'request.getHeaders(');
      const flows = cmdFlows(await analyze(code, name, 'java'));

      expect(flows.length).toBeGreaterThanOrEqual(1);
      expect(
        flows.some(
          (f) => REQUEST_SOURCES.includes(f.source_type) && [readLine, decodeLine].includes(f.source_line),
        ),
      ).toBe(true);
    },
  );

  // --- Controls: pass today, guard against regressions while #1507 is open ---

  it.each(SHAPES)('%sOsLookupSafePayload.java: payload replaced by a constant — no command flow', async (shape) => {
    const name = `${shape}OsLookupSafePayload.java`;
    expect(cmdFlows(await analyze(fixture(name), name, 'java'))).toEqual([]);
  });

  it.each(SHAPES)('%sOsConstant.java: OS lookup replaced by a constant — flow sourced at the decoder', async (shape) => {
    const name = `${shape}OsConstant.java`;
    const code = fixture(name);
    const flows = cmdFlows(await analyze(code, name, 'java'));

    expect(flows).toHaveLength(1);
    expect(flows[0].source_type).toBe('http_path');
    expect(flows[0].source_line).toBe(lineOf(code, 'URLDecoder.decode'));
    expect(flows[0].sink_line).toBe(lineOf(code, 'pb.command('));
  });

  it.each(SHAPES)('%sOsLookup.java: the command_injection flow is still reported (category not lost)', async (shape) => {
    const name = `${shape}OsLookup.java`;
    const code = fixture(name);
    const flows = cmdFlows(await analyze(code, name, 'java'));

    expect(flows.length).toBeGreaterThanOrEqual(1);
    expect(flows.every((f) => f.sink_line === lineOf(code, 'pb.command('))).toBe(true);
  });
});
