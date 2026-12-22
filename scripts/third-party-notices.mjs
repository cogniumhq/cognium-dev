#!/usr/bin/env node
/**
 * Generate THIRD_PARTY_NOTICES for the packages that ship third-party code
 * inside their own files. Today that is circle-ir alone: the cognium-dev
 * package is a forwarder to `cognium` and bundles nothing, and the `cognium`
 * CLI is published, with its own notices, from cogniumhq/cognium-mcp.
 *
 *   packages/circle-ir  dist/browser and dist/core inline web-tree-sitter;
 *                       dist/wasm ships the tree-sitter runtime and the
 *                       prebuilt grammars from wasm/.
 *
 * Every licence is reproduced in full, with the NOTICE file a package ships
 * (Apache-2.0 §4(d)).
 *
 * What is bundled is read from the build output, not kept as a list: bun and
 * esbuild mark each inlined module with a `// <path>` comment, and every path
 * under node_modules/ names a package. A dependency that starts being bundled
 * shows up on the next run, and `--check` fails until the file is regenerated.
 *
 * The grammars are prebuilt binaries committed to the repository, so their
 * source is recorded in GRAMMARS below, each with the SHA-256 of the file. A
 * grammar file that changes without its record changing fails the run.
 *
 * Usage, after `npm run build:all`:
 *   node scripts/third-party-notices.mjs           write each file
 *   node scripts/third-party-notices.mjs --check   exit 1 if any is stale
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Source of each grammar in packages/circle-ir/wasm. `version` is the npm
 * release whose own .wasm has this exact SHA-256; `null` where none matched.
 */
export const GRAMMARS = {
  'tree-sitter-bash.wasm': {
    package: 'tree-sitter-bash', version: '0.25.1',
    sha256: '8292919c88a0f7d3fb31d0cd0253ca5a9531bc1ede82b0537f2c63dd8abe6a7a',
  },
  'tree-sitter-c.wasm': {
    package: 'tree-sitter-c', version: '0.24.1',
    sha256: 'c852c2a85ebf2beb636aa3b0ef7f7e70458684d74f6741b20dcb296885bed9f9',
  },
  'tree-sitter-csharp.wasm': {
    package: 'tree-sitter-c-sharp', version: '0.23.5',
    sha256: '6f69e1cae44e1c32c1eccc170dc5a9778fb94ff716f71113fe1f8c4299aa2f40',
  },
  'tree-sitter-go.wasm': {
    package: 'tree-sitter-go', version: '0.25.0',
    sha256: '9504573f352b20be7f2f1911754d710622aedc15afff16d5ed8fb5645681aee7',
  },
  'tree-sitter-html.wasm': {
    package: 'tree-sitter-html', version: '0.23.2',
    sha256: 'c48fcd82c7ea8bf943180088ba7f28c48b2bb5287874179168bf9d31e394cf85',
  },
  'tree-sitter-java.wasm': {
    package: 'tree-sitter-java', version: '0.23.5',
    sha256: '4fdeac4ca6ca089f06c6f7e562abcac1733cd465728cc7031ebb73c2019122c4',
  },
  'tree-sitter-javascript.wasm': {
    package: 'tree-sitter-javascript', version: '0.25.0',
    sha256: '5fb488d0cabb4775a594bab85682de5ad6ce83c0d6ac997a9f82dd084d571240',
  },
  'tree-sitter-python.wasm': {
    package: 'tree-sitter-python', version: '0.25.0',
    sha256: '16108b50df4ee9a30168794252ab55e7c93bfc5765d7fa0aa3e335752c515f47',
  },
  'tree-sitter-rust.wasm': {
    package: 'tree-sitter-rust', version: null,
    sha256: 'c95f37bdb883b78f292dba26b97c465a8b505dd544064cf393e848d353968679',
    note: 'source version not recorded; matches no tree-sitter-rust release from 0.23.1 to 0.24.0 on npm',
  },
  'tree-sitter-tsx.wasm': {
    package: 'tree-sitter-typescript', version: '0.23.2',
    sha256: '79e5da75ea62855a0cd67177685f0164eac87d5f630b3cbe1e0a099751ad30f8',
  },
  'tree-sitter-typescript.wasm': {
    package: 'tree-sitter-typescript', version: '0.23.2',
    sha256: '778025db5a8be0e70f8ccc3671e486dfeddd048c25d9e8a70c26de2e1bf6f97d',
  },
};

/** The packages that get a THIRD_PARTY_NOTICES, and what each ships. */
export const TARGETS = [
  {
    dir: 'packages/circle-ir',
    title: 'circle-ir',
    bundles: ['dist/browser/circle-ir.js', 'dist/core/circle-ir-core.js', 'dist/core/circle-ir-core.cjs'],
    wasm: 'dist/wasm',
    intro: 'The browser and core bundles inline the tree-sitter runtime, and dist/wasm\nships it together with prebuilt tree-sitter grammars.',
  },
];

const LICENSE_FILE = /^(licen[cs]e|copying|notice|copyright)/i;
const RULE = '='.repeat(78);

const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
const posix = (p) => p.split(sep).join('/');

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

function repositoryUrl(repository) {
  const raw = typeof repository === 'string' ? repository : repository?.url;
  if (!raw) return undefined;
  return raw
    .replace(/^github:/, 'https://github.com/')
    .replace(/^git\+/, '')
    .replace(/^git:\/\//, 'https://')
    .replace(/\.git$/, '');
}

/**
 * Third-party packages inlined into a bundle: Map of package directory →
 * package name, from the bundler's module comments. Paths in those comments
 * are relative to the directory the bundle was built from.
 */
export function bundledPackages(bundleText, baseDir) {
  const found = new Map();
  for (const m of bundleText.matchAll(/^\/\/ (\S*node_modules\/\S+)$/gm)) {
    const path = m[1];
    const cut = path.lastIndexOf('node_modules/') + 'node_modules/'.length;
    const parts = path.slice(cut).split('/');
    const name = parts[0].startsWith('@') ? `${parts[0]}/${parts[1]}` : parts[0];
    found.set(resolve(baseDir, path.slice(0, cut), name), name);
  }
  return found;
}

/** Licence and notice files in a package directory, NOTICE first. */
export function licenseTexts(pkgDir) {
  const names = readdirSync(pkgDir).filter((n) => LICENSE_FILE.test(n)).sort((a, b) => {
    const rank = (n) => (/^notice/i.test(n) ? 0 : 1);
    return rank(a) - rank(b) || a.localeCompare(b);
  });
  return names.map((name) => ({ name, text: readFileSync(join(pkgDir, name), 'utf8') }));
}

/** One entry per package: name, version, licence, source, files shipped, texts. */
function collect(target, root) {
  const pkgRoot = join(root, target.dir);
  const entries = new Map();
  const add = (key, fields, shippedIn) => {
    const entry = entries.get(key) ?? { ...fields, shippedIn: [] };
    entry.shippedIn.push(shippedIn);
    entries.set(key, entry);
  };
  const fromInstalled = (pkgDir) => {
    const manifest = readJson(join(pkgDir, 'package.json'));
    return {
      name: manifest.name,
      version: manifest.version,
      license: manifest.license ?? 'UNKNOWN',
      source: repositoryUrl(manifest.repository) ?? manifest.homepage,
      texts: licenseTexts(pkgDir),
    };
  };

  for (const bundle of target.bundles) {
    const file = join(pkgRoot, bundle);
    if (!existsSync(file)) throw new Error(`${target.dir}/${bundle} is missing; run \`npm run build:all\` first`);
    for (const [pkgDir, name] of bundledPackages(readFileSync(file, 'utf8'), pkgRoot)) {
      const fields = fromInstalled(pkgDir);
      if (fields.name !== name) throw new Error(`${pkgDir} holds ${fields.name}, expected ${name}`);
      add(`${fields.name}@${fields.version}`, fields, bundle);
    }
  }

  const wasm = [];
  if (target.wasm) {
    const wasmDir = join(pkgRoot, target.wasm);
    if (!existsSync(wasmDir)) throw new Error(`${target.dir}/${target.wasm} is missing; run \`npm run build:all\` first`);
    for (const name of readdirSync(wasmDir).filter((n) => n.endsWith('.wasm')).sort()) {
      const shipped = `${target.wasm}/${name}`;
      const digest = sha256(join(wasmDir, name));
      if (name === 'web-tree-sitter.wasm') {
        // Copied from the installed runtime at build time (scripts/copy-wasm.mjs).
        const fields = fromInstalled(join(root, 'node_modules', 'web-tree-sitter'));
        add(`${fields.name}@${fields.version}`, fields, shipped);
        wasm.push({ shipped, digest, origin: `copied from ${fields.name}@${fields.version} at build time` });
        continue;
      }
      const grammar = GRAMMARS[name];
      if (!grammar) throw new Error(`${shipped} has no entry in GRAMMARS; record its source package and version`);
      if (grammar.sha256 !== digest) {
        throw new Error(`${shipped} changed (SHA-256 ${digest}); update its GRAMMARS entry with the package version it was built from`);
      }
      const installed = join(root, 'node_modules', grammar.package);
      const vendored = join(root, 'scripts', 'third-party-licenses', `${grammar.package}.LICENSE`);
      let fields;
      if (existsSync(join(installed, 'package.json'))) {
        const manifest = readJson(join(installed, 'package.json'));
        fields = { license: manifest.license, source: repositoryUrl(manifest.repository), texts: licenseTexts(installed) };
      } else if (existsSync(vendored)) {
        fields = { license: 'MIT', source: `https://github.com/tree-sitter/${grammar.package}`, texts: [{ name: 'LICENSE', text: readFileSync(vendored, 'utf8') }] };
      } else {
        throw new Error(`no licence text for ${grammar.package}: install it or add scripts/third-party-licenses/${grammar.package}.LICENSE`);
      }
      add(`${grammar.package}@${grammar.version ?? '?'}`, { name: grammar.package, version: grammar.version, ...fields }, shipped);
      wasm.push({
        shipped,
        digest,
        origin: grammar.version ? `same bytes as the .wasm in ${grammar.package}@${grammar.version} on npm` : `${grammar.package}; ${grammar.note}`,
      });
    }
  }

  const sorted = [...entries.values()].sort((a, b) => a.name.localeCompare(b.name) || String(a.version).localeCompare(String(b.version)));
  return { entries: sorted, wasm };
}

/** The full text of one THIRD_PARTY_NOTICES file. */
export function render(target, root = REPO) {
  const { entries, wasm } = collect(target, root);
  const out = [];
  out.push(`THIRD-PARTY SOFTWARE NOTICES: ${target.title}`, '');
  out.push(target.intro);
  out.push('Each keeps its own licence, reproduced in full below together with any');
  out.push('NOTICE file the package ships.', '');
  out.push('Generated by scripts/third-party-notices.mjs from the build output. Do not');
  out.push('edit by hand; run `npm run build:all && npm run notices`.', '');

  const rows = entries.map((e) => [e.name, e.version ?? '(not recorded)', e.license, e.shippedIn.join(', ')]);
  const header = ['Package', 'Version', 'Licence', 'Shipped in'];
  const widths = [0, 1, 2].map((i) => Math.max(header[i].length, ...rows.map((r) => r[i].length)));
  const line = (r) => [r[0].padEnd(widths[0]), r[1].padEnd(widths[1]), r[2].padEnd(widths[2]), r[3]].join('  ');
  out.push(line(header), ...rows.map(line), '');

  if (wasm.length > 0) {
    out.push('WebAssembly files, with SHA-256 and origin:', '');
    for (const w of wasm) out.push(`  ${w.shipped}`, `    ${w.digest}`, `    ${w.origin}`);
    out.push('');
  }

  for (const e of entries) {
    out.push(RULE, `${e.name} ${e.version ?? '(version not recorded)'} (${e.license})`);
    if (e.source) out.push(`Source: ${e.source}`);
    out.push(`Shipped in: ${e.shippedIn.join(', ')}`, '');
    for (const t of e.texts) {
      out.push(`--- ${t.name} ${'-'.repeat(Math.max(3, 73 - t.name.length))}`, '');
      out.push(t.text.replace(/\r\n/g, '\n').replace(/^(?:[ \t]*\n)+/, '').replace(/\s+$/, ''), '');
    }
  }
  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const check = process.argv.includes('--check');
  let stale = 0;
  try {
    for (const target of TARGETS) {
      const file = join(REPO, target.dir, 'THIRD_PARTY_NOTICES');
      const text = render(target);
      const current = existsSync(file) ? readFileSync(file, 'utf8') : '';
      const name = posix(relative(REPO, file));
      if (current === text) {
        console.log(`notices: ${name} is up to date`);
      } else if (check) {
        stale += 1;
        console.error(`notices: ${name} is stale; run \`npm run build:all && npm run notices\` and commit it`);
      } else {
        writeFileSync(file, text);
        console.log(`notices: wrote ${name}`);
      }
    }
  } catch (error) {
    console.error(`notices: ${error.message}`);
    process.exit(1);
  }
  process.exit(stale > 0 ? 1 : 0);
}
