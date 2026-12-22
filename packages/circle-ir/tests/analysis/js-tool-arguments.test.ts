/**
 * JS/TS: a path-traversal flow whose source is a Node CLI's own command line
 * (`process.argv`, also when handed to yargs or another parser) is tagged
 * `tool-arguments:local-input` and reported at half its confidence, as Java
 * does for `main`'s arguments. So is a flow from a parameter of a module
 * function that only the file calls, each time with a value from the command
 * line. Severity is unchanged. Request input, a function exported or used as
 * a value, and one also called with other data are not tagged.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { TOOL_ARGUMENTS_TAG } from '../../src/analysis/tool-arguments.js';

type Flow = { source_line: number; sink_line: number; tags?: string[]; confidence: number };

async function pathFlows(code: string, file = 'cli.ts'): Promise<Flow[]> {
  const language = file.endsWith('.ts') ? 'typescript' : 'javascript';
  const ir = await analyze(code, file, language);
  return (ir.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal');
}

const tagged = (flows: Flow[]): boolean[] => flows.map(f => f.tags?.includes(TOOL_ARGUMENTS_TAG) === true);

beforeAll(async () => {
  await initAnalyzer();
});

describe('JS/TS: a CLI\'s own arguments', () => {
  it('process.argv read directly is the tool\'s own input', async () => {
    const flows = await pathFlows("const fs = require('fs');\nconst file = process.argv[2];\nconsole.log(fs.readFileSync(file, 'utf8'));\n", 'cli.js');
    expect(flows.map(f => `${f.source_line}->${f.sink_line}`)).toEqual(['2->3']);
    expect(tagged(flows)).toEqual([true]);
  });

  it('process.argv handed to yargs', async () => {
    const flows = await pathFlows([
      "const fs = require('fs');",
      "const yargs = require('yargs/yargs');",
      "const { hideBin } = require('yargs/helpers');",
      'const argv = yargs(hideBin(process.argv)).argv;',
      "console.log(fs.readFileSync(argv.config, 'utf8'));",
    ].join('\n'), 'cli.js');
    expect(flows.length).toBeGreaterThan(0);
    expect(tagged(flows).every(Boolean)).toBe(true);
  });

  it('a helper that main calls with a command-line value', async () => {
    const code = [
      "import { readFileSync } from 'node:fs';",
      'async function load(p: string): Promise<void> {',
      "  console.log(readFileSync(p, 'utf8'));",
      '}',
      'async function main(): Promise<void> {',
      '  const { command, args } = parse(process.argv.slice(2));',
      "  const target = args[0] || '.';",
      "  if (command === 'show') await load(target);",
      '}',
      'main();',
    ].join('\n');
    const flows = await pathFlows(code);
    expect(flows.map(f => `${f.source_line}->${f.sink_line}`)).toEqual(['2->3']);
    expect(tagged(flows)).toEqual([true]);
    // Half the confidence of the same flow untagged.
    const untagged = await pathFlows(code.replace('export ', '').replace('main();', 'main();\nexport { load };'));
    expect(flows[0]!.confidence).toBeCloseTo(untagged[0]!.confidence / 2, 5);
  });

  it('a cross-file path from the command line into an exported helper', async () => {
    const r = await analyzeProject([
      {
        filePath: 'src/cli.ts', language: 'typescript', code: [
          "import { load } from './load';",
          'const args = process.argv.slice(2);',
          'load(args[0]);',
        ].join('\n'),
      },
      {
        filePath: 'src/load.ts', language: 'typescript', code: [
          "import { readFileSync } from 'node:fs';",
          'export function load(p: string): string {',
          "  return readFileSync(p, 'utf8');",
          '}',
        ].join('\n'),
      },
    ]);
    const paths = r.taint_paths.filter(p => p.sink.type === 'path_traversal');
    expect(paths.map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`)).toEqual(['src/cli.ts:2->src/load.ts:3']);
    expect(paths[0]!.tags).toContain(TOOL_ARGUMENTS_TAG);
  });

  // ---------------------------------------------------------------------
  // Negatives: not the tool's own command line
  // ---------------------------------------------------------------------

  it('negative: an Express route reading a file named by the request', async () => {
    const flows = await pathFlows([
      "import express from 'express';",
      "import { readFileSync } from 'node:fs';",
      'const app = express();',
      "app.get('/f', (req, res) => { res.send(readFileSync(req.query.f as string, 'utf8')); });",
    ].join('\n'));
    expect(flows.length).toBeGreaterThan(0);
    expect(tagged(flows).some(Boolean)).toBe(false);
  });

  it('negative: a helper also called with request input', async () => {
    const flows = await pathFlows([
      "import { readFileSync } from 'node:fs';",
      "import express from 'express';",
      'function load(p: string) {',
      "  return readFileSync(p, 'utf8');",
      '}',
      'function main() {',
      '  const args = process.argv.slice(2);',
      '  console.log(load(args[0]));',
      '}',
      'const app = express();',
      "app.get('/f', (req, res) => { res.send(load(req.query.f as string)); });",
      'main();',
    ].join('\n'));
    expect(flows.length).toBeGreaterThan(0);
    expect(tagged(flows).some(Boolean)).toBe(false);
  });

  it('negative: a helper the module exports or hands out as a value', async () => {
    const helper = (extra: string, decl = 'function load') => [
      "import { readFileSync } from 'node:fs';",
      `${decl}(p: string) {`,
      "  return readFileSync(p, 'utf8');",
      '}',
      'function main() {',
      '  const args = process.argv.slice(2);',
      '  console.log(load(args[0]));',
      '}',
      extra,
      'main();',
    ].join('\n');
    for (const code of [helper('export const handlers = [load];'), helper('', 'export function load'), helper('module.exports = { load };')]) {
      const flows = await pathFlows(code);
      expect(flows.length).toBeGreaterThan(0);
      expect(tagged(flows).some(Boolean)).toBe(false);
    }
  });
});
