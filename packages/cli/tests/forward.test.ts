import { describe, it, expect } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { join } from 'node:path';
// @ts-expect-error — plain .mjs, no types
import { findCogniumBin, mapArgs } from '../forward.mjs';

const forward = join(import.meta.dir, '..', 'forward.mjs');

function fixture(withCognium: boolean): { bin: string } {
  const root = mkdtempSync(join(tmpdir(), 'cognium-dev-forward-'));
  const pkg = join(root, 'node_modules', 'cognium-dev');
  mkdirSync(pkg, { recursive: true });
  copyFileSync(forward, join(pkg, 'forward.mjs'));
  writeFileSync(join(pkg, 'package.json'), JSON.stringify({ name: 'cognium-dev', type: 'module', bin: { 'cognium-dev': 'forward.mjs' } }));
  if (withCognium) {
    const c = join(root, 'node_modules', 'cognium');
    mkdirSync(c, { recursive: true });
    writeFileSync(join(c, 'package.json'), JSON.stringify({ name: 'cognium', version: '5.0.0', bin: { cognium: 'cli.js' }, exports: { '.': './cli.js' } }));
    writeFileSync(join(c, 'cli.js'), 'process.stdout.write(JSON.stringify(process.argv.slice(2))); process.exit(3);\n');
  }
  const binDir = join(root, 'node_modules', '.bin');
  mkdirSync(binDir, { recursive: true });
  const bin = join(binDir, 'cognium-dev');
  symlinkSync(join(pkg, 'forward.mjs'), bin);
  return { bin };
}

describe('cognium-dev forwarder', () => {
  it('runs cognium with the same arguments, one stderr notice, and its exit code', () => {
    const { bin } = fixture(true);
    const r = spawnSync('node', [bin, 'scan', './src', '--format', 'sarif'], { encoding: 'utf8' });
    expect(r.status).toBe(3);
    expect(JSON.parse(r.stdout)).toEqual(['scan', './src', '--format', 'sarif']);
    const lines = r.stderr.trim().split('\n');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('npm i -g cognium');
  });

  it('maps list-passes to passes', () => {
    expect(mapArgs(['list-passes', 'security'])).toEqual(['passes', 'security']);
    expect(mapArgs(['scan', 'list-passes'])).toEqual(['scan', 'list-passes']);
  });

  it('exits 2 naming the install when cognium is missing', () => {
    const { bin } = fixture(false);
    const r = spawnSync('node', [bin, 'scan', '.'], { encoding: 'utf8' });
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('npm i -g cognium');
  });

  it('can silence the notice', () => {
    const { bin } = fixture(true);
    const r = spawnSync('node', [bin, 'version'], { encoding: 'utf8', env: { ...process.env, COGNIUM_DEV_NO_NOTICE: '1' } });
    expect(r.stderr).toBe('');
  });

  it('finds the cognium bin from the package manifest, and null when it is not installed', () => {
    const { bin } = fixture(true);
    const pkgDir = join(bin, '..', '..', 'cognium-dev');
    const found = findCogniumBin(createRequire(join(pkgDir, 'forward.mjs')));
    expect(found).toBe(join(pkgDir, '..', 'cognium', 'cli.js'));
    const empty = mkdtempSync(join(tmpdir(), 'cognium-dev-none-'));
    expect(findCogniumBin(createRequire(join(empty, 'x.mjs')))).toBeNull();
  });
});
