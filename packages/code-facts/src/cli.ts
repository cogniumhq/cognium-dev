#!/usr/bin/env node
/**
 * Command-line entrypoint for `@cognium/code-facts`: writes a local `facts@2`
 * Arrow IPC folder (`<relation>.arrow` + `manifest.json`) for Java, TypeScript,
 * or JavaScript trees (end-to-end-model D33 / CF-D33 option (a)).
 */
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { exportFacts2Arrow, type FactsArrowLanguage } from './facts-arrow.js';

export const USAGE = [
  'Usage: code-facts <dir> --out <facts-dir> [--language java|ts|js] [--exported-packages]',
  '',
  'Write a facts@2 Arrow IPC folder (<relation>.arrow + manifest.json) for a',
  'Java, TypeScript, or JavaScript tree.',
  '',
  'Options:',
  '  -o, --out, --facts-arrow <dir>  Output directory for the facts@2 folder (required)',
  '  -l, --language <lang>           Source language: java | ts | typescript | js | javascript',
  '      --exported-packages         Java only: include exported packages in the entry index',
  '  -h, --help                      Show this help text',
  '',
].join('\n');

export interface ParsedCliArgs {
  help: boolean;
  root?: string;
  outDir?: string;
  language?: FactsArrowLanguage;
  exportedPackages: boolean;
}

export function parseArgs(argv: readonly string[]): ParsedCliArgs {
  let root: string | undefined;
  let outDir: string | undefined;
  let language: string | undefined;
  let exportedPackages = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      return { help: true, exportedPackages: false };
    }
    if (arg === '--exported-packages') {
      exportedPackages = true;
      continue;
    }
    if (arg === '-o' || arg === '--out' || arg === '--facts-arrow') {
      const val = argv[++i];
      if (!val || val.startsWith('-')) throw new Error(`${arg} requires a directory path`);
      outDir = val;
      continue;
    }
    if (arg === '-l' || arg === '--language') {
      const val = argv[++i];
      if (!val || val.startsWith('-')) throw new Error(`${arg} requires a value (java|ts|js)`);
      language = val;
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`unknown option: ${arg}`);
    }
    if (root !== undefined) {
      throw new Error(`unexpected extra argument: ${arg}`);
    }
    root = arg;
  }

  return {
    help: false,
    root,
    outDir,
    language: language as FactsArrowLanguage | undefined,
    exportedPackages,
  };
}

export interface CliIo {
  stdout: (chunk: string) => void;
  stderr: (chunk: string) => void;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = {
    stdout: (chunk) => {
      process.stdout.write(chunk);
    },
    stderr: (chunk) => {
      process.stderr.write(chunk);
    },
  },
): Promise<number> {
  let parsed: ParsedCliArgs;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    io.stderr(`code-facts: ${err instanceof Error ? err.message : String(err)}\n${USAGE}`);
    return 2;
  }

  if (parsed.help) {
    io.stdout(USAGE);
    return 0;
  }
  if (!parsed.root || !parsed.outDir) {
    io.stderr(`code-facts: both <dir> and --out <facts-dir> are required\n${USAGE}`);
    return 2;
  }

  try {
    const res = await exportFacts2Arrow(parsed.root, {
      outDir: parsed.outDir,
      ...(parsed.language !== undefined ? { language: parsed.language } : {}),
      ...(parsed.exportedPackages ? { exportedPackages: true } : {}),
    });
    const relCount = Object.keys(res.facts.relations).length;
    io.stderr(`Wrote ${res.scheme} (${relCount} relations + manifest.json) to ${res.outDir}\n`);
    return 0;
  } catch (err) {
    io.stderr(`code-facts: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
}

/* v8 ignore next 7 */
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  void runCli(process.argv.slice(2)).then((code) => {
    if (code !== 0) process.exitCode = code;
  });
}
