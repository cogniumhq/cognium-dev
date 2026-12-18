#!/usr/bin/env node
/**
 * Command-line entrypoint for `@cognium/code-facts`: writes a local `facts@2`
 * Arrow IPC folder (`<relation>.arrow` + `manifest.json`) for Java, TypeScript,
 * or JavaScript trees (end-to-end-model D33 / CF-D33 option (a)).
 */
import { exportFacts2Arrow, type FactsArrowLanguage } from './facts-arrow.js';

const USAGE = [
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

function parseArgs(argv: readonly string[]): {
  help: boolean;
  root?: string;
  outDir?: string;
  language?: FactsArrowLanguage;
  exportedPackages: boolean;
} {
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

async function main(): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`code-facts: ${err instanceof Error ? err.message : String(err)}\n${USAGE}`);
    process.exitCode = 2;
    return;
  }

  if (parsed.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (!parsed.root || !parsed.outDir) {
    process.stderr.write(`code-facts: both <dir> and --out <facts-dir> are required\n${USAGE}`);
    process.exitCode = 2;
    return;
  }

  try {
    const res = await exportFacts2Arrow(parsed.root, {
      outDir: parsed.outDir,
      ...(parsed.language !== undefined ? { language: parsed.language } : {}),
      ...(parsed.exportedPackages ? { exportedPackages: true } : {}),
    });
    const relCount = Object.keys(res.facts.relations).length;
    process.stderr.write(`Wrote ${res.scheme} (${relCount} relations + manifest.json) to ${res.outDir}\n`);
  } catch (err) {
    process.stderr.write(`code-facts: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  }
}

void main();
