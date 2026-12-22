/**
 * `facts@2` Arrow IPC folder export (`exportFacts2Arrow`, `writeFactsArrow`,
 * and the `code-facts` CLI) for Java, TypeScript and JavaScript trees.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { FACTS2_RELATION_NAMES } from 'circle-ir';
import { exportFacts2Arrow } from '../src/index.js';

interface FactsManifest {
  facts: string;
  ids: string;
  source?: string;
  engine?: string;
  relations: Record<string, { file: string; rows: number }>;
}

let work: string;
let tsTree: string;
let jsTree: string;
let javaTree: string;
let pyTree: string;
let mixedTree: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), 'code-facts-arrow-'));

  tsTree = join(work, 'ts-tree');
  mkdirSync(join(tsTree, 'src'), { recursive: true });
  writeFileSync(join(tsTree, 'package.json'), JSON.stringify({ name: 'ts-fixture', version: '1.0.0', main: 'src/index.ts' }));
  writeFileSync(join(tsTree, 'src', 'util.ts'), 'export function clean(s: string): string { return s.trim(); }\n');
  writeFileSync(join(tsTree, 'src', 'index.ts'), "import { clean } from './util';\nexport function run(x: string): string { return clean(x); }\n");

  jsTree = join(work, 'js-tree');
  mkdirSync(join(jsTree, 'lib'), { recursive: true });
  writeFileSync(join(jsTree, 'package.json'), JSON.stringify({ name: 'js-fixture', version: '1.0.0', main: 'lib/index.js' }));
  writeFileSync(join(jsTree, 'lib', 'util.js'), 'function trim(s) { return s.trim(); }\nmodule.exports = { trim };\n');
  writeFileSync(join(jsTree, 'lib', 'index.js'), "const { trim } = require('./util');\nfunction main(x) { return trim(x); }\nmodule.exports = { main };\n");

  javaTree = join(work, 'java-tree');
  mkdirSync(join(javaTree, 'src', 'demo'), { recursive: true });
  writeFileSync(
    join(javaTree, 'src', 'demo', 'App.java'),
    'package demo;\npublic class App {\n  public static void main(String[] args) { helper(); }\n  private static int helper() { return 1; }\n}\n',
  );

  pyTree = join(work, 'py-tree');
  mkdirSync(pyTree, { recursive: true });
  writeFileSync(join(pyTree, 'app.py'), 'def main():\n    return 1\n');

  mixedTree = join(work, 'mixed-tree');
  mkdirSync(mixedTree, { recursive: true });
  writeFileSync(join(mixedTree, 'App.java'), 'public class App {}\n');
  writeFileSync(join(mixedTree, 'index.ts'), 'export const x = 1;\n');
});

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

function assertValidFacts2Dir(dir: string): FactsManifest {
  const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as FactsManifest;
  const files = readdirSync(dir).sort();
  expect(files).toEqual([...FACTS2_RELATION_NAMES.map((r) => `${r}.arrow`), 'manifest.json'].sort());
  for (const r of FACTS2_RELATION_NAMES) {
    expect(manifest.relations[r]?.file).toBe(`${r}.arrow`);
    const bytes = readFileSync(join(dir, `${r}.arrow`));
    expect(bytes.subarray(0, 6).toString('latin1')).toBe('ARROW1');
  }
  expect(manifest.facts).toBe('facts@2');
  expect(manifest.ids).toBe('ids@0.1');
  expect(manifest.engine).toMatch(/^circle-ir@\d+\.\d+\.\d+/);
  return manifest;
}

describe('exportFacts2Arrow', () => {
  it('writes facts@2 Arrow folder for a TypeScript tree', async () => {
    const out = join(work, 'out-ts');
    const res = await exportFacts2Arrow(tsTree, { language: 'typescript', outDir: out });
    expect(res.scheme).toBe('facts@2');
    expect(res.language).toBe('typescript');
    expect(res.files?.length).toBe(FACTS2_RELATION_NAMES.length + 1);
    const m = assertValidFacts2Dir(out);
    expect(m.source).toBe('ts-call-edges@0.1');
    expect(m.relations.files.rows).toBe(2);
    expect(m.relations.decl.rows).toBeGreaterThan(0);
    expect(m.relations.call.rows).toBeGreaterThan(0);
  });

  it('auto-detects and writes facts@2 for a JavaScript tree', async () => {
    const out = join(work, 'out-js');
    const res = await exportFacts2Arrow(jsTree, { outDir: out });
    expect(res.language).toBe('typescript');
    const m = assertValidFacts2Dir(out);
    expect(m.relations.files.rows).toBe(2);
    expect(m.relations.decl.rows).toBeGreaterThan(0);
  });

  it('auto-detects and writes facts@2 for a Java tree', async () => {
    const out = join(work, 'out-java');
    const res = await exportFacts2Arrow(javaTree, { outDir: out });
    expect(res.language).toBe('java');
    const m = assertValidFacts2Dir(out);
    expect(m.relations.files.rows).toBe(1);
    expect(m.relations.decl.rows).toBeGreaterThan(0);
    expect(m.relations.call.rows).toBeGreaterThan(0);
  });

  it('produces byte-identical files across repeated runs', async () => {
    const a = join(work, 'det-a');
    const b = join(work, 'det-b');
    await exportFacts2Arrow(tsTree, { outDir: a });
    await exportFacts2Arrow(tsTree, { outDir: b });
    for (const f of readdirSync(a)) {
      expect(readFileSync(join(b, f)).equals(readFileSync(join(a, f)))).toBe(true);
    }
  });

  it('refuses Python trees and mixed trees without explicit language', async () => {
    await expect(exportFacts2Arrow(pyTree)).rejects.toThrow(/Python/);
    await expect(exportFacts2Arrow(mixedTree)).rejects.toThrow(/multiple languages/);
    await expect(exportFacts2Arrow(tsTree, { language: 'typescript', exportedPackages: true })).rejects.toThrow(/Java/);
  });

  it('CLI writes facts@2 folder and exits 2 on invalid arguments', () => {
    const cliPath = resolve(import.meta.dirname, '..', 'dist', 'cli.js');
    const out = join(work, 'out-cli');
    execFileSync(process.execPath, [cliPath, tsTree, '--out', out], { encoding: 'utf8' });
    const m = assertValidFacts2Dir(out);
    expect(m.relations.files.rows).toBe(2);

    let failedCode: number | undefined;
    try {
      execFileSync(process.execPath, [cliPath, pyTree, '--out', join(work, 'out-py')], { encoding: 'utf8', stdio: 'pipe' });
    } catch (err) {
      failedCode = (err as { status?: number }).status;
    }
    expect(failedCode).toBe(2);
    // Two child `node` processes, each loading the circle-ir WASM parsers:
    // well over vitest's 5 s default on a loaded runner.
  }, 30_000);
});
