#!/usr/bin/env node
// Generates src/analysis/pass-registry.generated.ts from docs/PASSES.md, the
// canonical pass registry. Run: `npm run passes:gen`. `npm run passes:check`
// exits 1 when the committed file is out of date (CI and the drift test use it).
//
// The library never reads files at runtime (browser compatibility), so the
// registry ships as code generated from the document.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const docPath = join(root, 'docs', 'PASSES.md');
const outPath = join(root, 'src', 'analysis', 'pass-registry.generated.ts');

export function parsePassesMarkdown(md) {
  const entries = [];
  let category = null;
  let header = null;
  for (const raw of md.split('\n')) {
    const line = raw.trimEnd();
    const heading = /^#{2,4}\s/.test(line) ? line : null;
    if (heading) {
      header = null;
      if (/^##\s+[F-Z]\./.test(heading)) { category = null; continue; }
      const m = heading.match(/category\s*=\s*`([a-z]+)`/);
      if (m) category = m[1];
      continue;
    }
    if (!category || !line.startsWith('|')) continue;
    const cells = line.slice(1, line.endsWith('|') ? -1 : undefined).split('|').map((c) => c.trim());
    if (cells[0] === '#') { header = cells.map((c) => c.toLowerCase()); continue; }
    if (!header || /^-+$/.test(cells[0].replace(/:/g, ''))) continue;
    if (!/^\d+[a-z]?$/.test(cells[0])) continue;
    const col = (name) => { const i = header.indexOf(name); return i >= 0 ? cells[i] ?? '' : ''; };
    const ruleId = col('rule_id').replace(/`/g, '').trim();
    if (!/^[a-z0-9][a-z0-9-]*$/.test(ruleId)) continue;
    const cwe = (col('cwe').match(/CWE-\d+/g) ?? []);
    const level = col('level').replace(/`/g, '') || 'error';
    const status = (col('status').replace(/\*/g, '').trim().split(/\s/)[0] || 'shipped').toLowerCase();
    let description = col('description').replace(/\*\*/g, '').replace(/`/g, '');
    const cut = description.search(/\.\s|\s\((?:sprint|issue|#)/i);
    if (cut > 0) description = description.slice(0, cut);
    description = description.replace(/\.$/, '').trim();
    if (description.length > 160) description = description.slice(0, 157).trimEnd() + '...';
    entries.push({ number: cells[0], ruleId, category, cwe, level, status, description });
  }
  // Only what circle-ir runs: rows the legend scopes to another package, and
  // removed passes, stay in the document but not in the registry.
  const seen = new Set();
  return entries
    .filter((e) => e.status === 'shipped' || e.status.startsWith('phase'))
    .filter((e) => (seen.has(e.ruleId) ? false : (seen.add(e.ruleId), true)));
}

export function render(entries) {
  const rows = entries.map((e) => `  ${JSON.stringify({
    number: e.number, rule_id: e.ruleId, category: e.category, cwe: e.cwe,
    level: e.level, status: e.status, description: e.description,
  })},`);
  return `// GENERATED from docs/PASSES.md by scripts/gen-pass-registry.mjs. Do not edit.
// Regenerate with \`npm run passes:gen\`.
import type { PassRegistryEntry } from './pass-registry.js';

export const GENERATED_PASS_REGISTRY: readonly PassRegistryEntry[] = [
${rows.join('\n')}
];
`;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const out = render(parsePassesMarkdown(readFileSync(docPath, 'utf8')));
  if (process.argv.includes('--check')) {
    let current = '';
    try { current = readFileSync(outPath, 'utf8'); } catch { /* missing */ }
    if (current !== out) {
      console.error('pass-registry.generated.ts is out of date with docs/PASSES.md: run `npm run passes:gen`');
      process.exit(1);
    }
    console.log('pass registry matches docs/PASSES.md');
  } else {
    writeFileSync(outPath, out);
    console.log(`wrote ${outPath}`);
  }
}
