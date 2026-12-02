#!/usr/bin/env node
// cognium-dev is now cognium. This last cognium-dev release runs the installed
// `cognium` 5 with the same arguments, prints one notice on stderr and exits
// with cognium's exit code. (One-CLI plan, design §7.)
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const NOTICE = 'cognium-dev is now cognium: this ran `cognium`. Install it with `npm i -g cognium`.';

/** Locate the `cognium` package's bin without relying on its `exports` map. */
export function findCogniumBin(require = createRequire(import.meta.url)) {
  const paths = require.resolve.paths('cognium') ?? [];
  for (const dir of paths) {
    const pkgPath = join(dir, 'cognium', 'package.json');
    if (!existsSync(pkgPath)) continue;
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
    const rel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin && pkg.bin.cognium;
    if (rel) return join(dirname(pkgPath), rel);
  }
  return null;
}

/** `list-passes` became `passes`; everything else keeps its name. */
export function mapArgs(argv) {
  if (argv[0] === 'list-passes') return ['passes', ...argv.slice(1)];
  return argv;
}

function main() {
  const bin = findCogniumBin();
  if (!bin) {
    process.stderr.write('cognium-dev is now cognium, and cognium is not installed. Install it with `npm i -g cognium`.\n');
    process.exit(2);
  }
  if (!process.env.COGNIUM_DEV_NO_NOTICE) process.stderr.write(NOTICE + '\n');
  const res = spawnSync(process.execPath, [bin, ...mapArgs(process.argv.slice(2))], { stdio: 'inherit' });
  if (res.error) {
    process.stderr.write(`cognium-dev: could not run cognium: ${res.error.message}\n`);
    process.exit(2);
  }
  if (res.signal) process.kill(process.pid, res.signal);
  process.exit(res.status ?? 2);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('/cognium-dev')) main();
