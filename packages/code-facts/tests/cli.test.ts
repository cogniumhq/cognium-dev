/**
 * Unit tests for the `@cognium/code-facts` CLI argument parser and entrypoint.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs, runCli, USAGE } from '../src/cli.js';

let work: string;
let tsTree: string;
let javaTree: string;
let pyTree: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), 'code-facts-cli-'));

  tsTree = join(work, 'ts-tree');
  mkdirSync(join(tsTree, 'src'), { recursive: true });
  writeFileSync(join(tsTree, 'package.json'), JSON.stringify({ name: 'ts-cli', version: '1.0.0', main: 'src/index.ts' }));
  writeFileSync(join(tsTree, 'src', 'index.ts'), 'export function hi(): number { return 1; }\n');

  javaTree = join(work, 'java-tree');
  mkdirSync(join(javaTree, 'src', 'demo'), { recursive: true });
  writeFileSync(
    join(javaTree, 'src', 'demo', 'App.java'),
    'package demo;\npublic class App { public static void main(String[] args) {} }\n',
  );

  pyTree = join(work, 'py-tree');
  mkdirSync(pyTree, { recursive: true });
  writeFileSync(join(pyTree, 'app.py'), 'def main():\n    return 1\n');
});

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

function captureIo() {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      stdout: (chunk: string) => {
        stdout += chunk;
      },
      stderr: (chunk: string) => {
        stderr += chunk;
      },
    },
    get stdout() {
      return stdout;
    },
    get stderr() {
      return stderr;
    },
  };
}

describe('parseArgs', () => {
  it('parses help flags', () => {
    expect(parseArgs(['-h'])).toEqual({ help: true, exportedPackages: false });
    expect(parseArgs(['--help'])).toEqual({ help: true, exportedPackages: false });
  });

  it('parses directory, out aliases, language aliases, and exported-packages', () => {
    expect(parseArgs(['/repo', '-o', '/out', '-l', 'ts'])).toEqual({
      help: false,
      root: '/repo',
      outDir: '/out',
      language: 'ts',
      exportedPackages: false,
    });
    expect(parseArgs(['/repo', '--facts-arrow', '/out2', '--language', 'java', '--exported-packages'])).toEqual({
      help: false,
      root: '/repo',
      outDir: '/out2',
      language: 'java',
      exportedPackages: true,
    });
  });

  it('rejects missing option values, unknown flags, and extra positional arguments', () => {
    expect(() => parseArgs(['--out'])).toThrow(/requires a directory path/);
    expect(() => parseArgs(['--out', '--help'])).toThrow(/requires a directory path/);
    expect(() => parseArgs(['-l'])).toThrow(/requires a value/);
    expect(() => parseArgs(['--language', '-o'])).toThrow(/requires a value/);
    expect(() => parseArgs(['--bogus'])).toThrow(/unknown option/);
    expect(() => parseArgs(['/one', '/two', '--out', '/out'])).toThrow(/unexpected extra argument/);
  });
});

describe('runCli', () => {
  it('prints usage and exits 0 for --help', async () => {
    const cap = captureIo();
    const code = await runCli(['--help'], cap.io);
    expect(code).toBe(0);
    expect(cap.stdout).toBe(USAGE);
    expect(cap.stderr).toBe('');
  });

  it('returns 2 on parse errors and missing required arguments', async () => {
    const capBad = captureIo();
    expect(await runCli(['--nope'], capBad.io)).toBe(2);
    expect(capBad.stderr).toContain('unknown option: --nope');

    const capMissing = captureIo();
    expect(await runCli([tsTree], capMissing.io)).toBe(2);
    expect(capMissing.stderr).toContain('both <dir> and --out <facts-dir> are required');
  });

  it('writes facts@2 for TypeScript and Java with --exported-packages', async () => {
    const capTs = captureIo();
    const outTs = join(work, 'out-ts');
    expect(await runCli([tsTree, '--out', outTs, '--language', 'ts'], capTs.io)).toBe(0);
    expect(capTs.stderr).toContain('Wrote facts@2');

    const capJava = captureIo();
    const outJava = join(work, 'out-java');
    expect(await runCli([javaTree, '-o', outJava, '-l', 'java', '--exported-packages'], capJava.io)).toBe(0);
    expect(capJava.stderr).toContain('Wrote facts@2');
  });

  it('returns 2 when exportFacts2Arrow fails', async () => {
    const cap = captureIo();
    const code = await runCli([pyTree, '--out', join(work, 'out-py')], cap.io);
    expect(code).toBe(2);
    expect(cap.stderr).toContain('code-facts:');
  });
});
