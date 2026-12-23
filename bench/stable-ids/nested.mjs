#!/usr/bin/env node
// How often nested and anonymous functions keep their id when only the body
// around them changes, on the labelled pairs in nested/cases.mjs.
//
//   node bench/stable-ids/nested.mjs [--json out.json] [pair-id...]
//
// Offline; the engine is this checkout's packages/circle-ir/dist/index.js
// (`npm run build:all`) or $CIRCLE_IR. Measurement only: it never fails on
// a low figure.

import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { formatRatio, ratio } from './score.mjs';
import { indexSide, languageOf, loadCircleIr, setDigest } from './moves.mjs';
import { pairs as allPairs } from './nested/cases.mjs';

const ANON = 'unstable:anonymous';

/** 1-based line and 0-based column of the single occurrence of `anchor` in `text`. */
export function locate(text, anchor, where) {
  const at = text.indexOf(anchor);
  if (at < 0) throw new Error(`${where}: anchor not found: ${JSON.stringify(anchor)}`);
  if (text.indexOf(anchor, at + 1) >= 0) throw new Error(`${where}: anchor occurs more than once: ${JSON.stringify(anchor)}`);
  const head = text.slice(0, at);
  const line = head.split('\n').length;
  return { line, column: at - (head.lastIndexOf('\n') + 1) };
}

const before = (a, b) => a.line < b.line || (a.line === b.line && a.column <= b.column);

/** The innermost declaration flagged anonymous whose span holds `pos`, or null. */
export function nestedAt(decls, pos) {
  const holding = decls.filter(d => (d.flags ?? []).includes(ANON)
    && before({ line: d.start_line, column: d.start_column }, pos)
    && before(pos, { line: d.end_line, column: d.end_column }));
  holding.sort((x, y) => y.start_line - x.start_line || y.start_column - x.start_column);
  return holding[0] ?? null;
}

/** Score one pair from the two derived files. */
export function scorePair(p, b, a) {
  const B = indexSide([b]);
  const A = indexSide([a]);
  const enclosingBefore = B.byLabel.get(p.enclosing);
  const enclosingAfter = A.byLabel.get(p.enclosing);
  const nested = p.nested.map(n => {
    const db = nestedAt(b.decls, locate(p.before, n.anchor, `${p.id} before`));
    const da = nestedAt(a.decls, locate(p.after, n.anchor, `${p.id} after`));
    let outcome;
    if (!db || !da) outcome = 'no-decl';
    else if (db.id !== da.id) outcome = 'new-id';
    else outcome = db.body_id === da.body_id ? 'kept' : 'kept-id-body-changed';
    return { pair: p.id, kind: n.kind, edit: n.edit ?? p.edit, anchor: n.anchor, outcome, before: db?.qualified_name ?? null, after: da?.qualified_name ?? null };
  });
  // Named declarations: everything not flagged anonymous, matched by name.
  const named = [...B.byLabel].map(([label, d]) => ({ label, kept: A.byLabel.get(label)?.id === d.id }));
  return {
    id: p.id,
    language: languageOf(p.file) === 'java' ? 'java' : 'typescript',
    edit: p.edit,
    nested,
    named: { kept: named.filter(x => x.kept).length, total: named.length, lost: named.filter(x => !x.kept).map(x => x.label) },
    enclosing: {
      found: !!enclosingBefore && !!enclosingAfter,
      keptId: !!enclosingBefore && enclosingBefore.id === enclosingAfter?.id,
      bodyChanged: !!enclosingBefore && !!enclosingAfter && enclosingBefore.body_id !== enclosingAfter.body_id,
    },
  };
}

function tally(list) {
  const kept = list.filter(n => n.outcome === 'kept').length;
  const keptId = kept + list.filter(n => n.outcome === 'kept-id-body-changed').length;
  return { keptId: ratio(keptId, list.length), kept: ratio(kept, list.length), noDecl: list.filter(n => n.outcome === 'no-decl').length };
}

export function summarize(results) {
  const nested = results.flatMap(r => r.nested);
  const group = key => Object.fromEntries([...new Set(nested.map(n => n[key]))].sort().map(k => [k, tally(nested.filter(n => n[key] === k))]));
  return {
    pairs: results.length,
    nested: tally(nested),
    byLanguage: Object.fromEntries(['typescript', 'java'].map(l => [l, tally(results.filter(r => r.language === l).flatMap(r => r.nested))])),
    byKind: group('kind'),
    byEdit: group('edit'),
    named: ratio(results.reduce((s, r) => s + r.named.kept, 0), results.reduce((s, r) => s + r.named.total, 0)),
    enclosingKeptId: ratio(results.filter(r => r.enclosing.keptId).length, results.length),
    enclosingBodyChanged: ratio(results.filter(r => r.enclosing.bodyChanged).length, results.length),
  };
}

export function formatReport(results, { digest = null } = {}) {
  const s = summarize(results);
  const out = [];
  if (digest) out.push(`set ${digest}`);
  const nested = results.flatMap(r => r.nested);
  out.push(`nested and anonymous functions: ${s.pairs} pairs (${results.filter(r => r.language === 'typescript').length} TypeScript, ${results.filter(r => r.language === 'java').length} Java), ${nested.length} nested functions, own text unchanged in every pair`);
  out.push('');
  out.push(`nested functions keep their id      ${formatRatio(s.nested.keptId)}`);
  out.push(`  and their body id                 ${formatRatio(s.nested.kept)}`);
  out.push(`  no declaration found              ${s.nested.noDecl}`);
  out.push(`named declarations keep their id    ${formatRatio(s.named)}`);
  out.push(`  enclosing declaration keeps id    ${formatRatio(s.enclosingKeptId)} (its body id changes: ${formatRatio(s.enclosingBodyChanged)})`);
  out.push('');
  const table = (title, groups) => {
    out.push(`${title.padEnd(23)}keep id                  keep body id`);
    for (const [k, t] of Object.entries(groups)) out.push(`  ${k.padEnd(21)}${formatRatio(t.keptId).padEnd(25)}${formatRatio(t.kept)}`);
    out.push('');
  };
  table('by language', s.byLanguage);
  table('by function kind', s.byKind);
  table('by enclosing edit', s.byEdit);
  const lost = nested.filter(n => n.outcome !== 'kept');
  out.push(`nested functions that lost their id or body id (${lost.length}):`);
  for (const n of lost) out.push(`  ${n.pair} [${n.edit}] ${n.kind} ${JSON.stringify(n.anchor)}: ${n.outcome} (${n.before} -> ${n.after})`);
  if (lost.length === 0) out.push('  none');
  return out.join('\n') + '\n';
}

export async function runPairs(lib, pairs) {
  const results = [];
  for (const p of pairs) {
    const lang = languageOf(p.file);
    const b = await lib.deriveStableIds(p.before, p.file, lang);
    const a = await lib.deriveStableIds(p.after, p.file, lang);
    if (b.partial || a.partial) throw new Error(`${p.id}: did not parse cleanly`);
    results.push(scorePair(p, b, a));
  }
  return results;
}

export async function main(argv) {
  let json = null;
  const ids = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--json') json = argv[++i];
    else if (argv[i] === '--help' || argv[i] === '-h') {
      console.log('usage: node bench/stable-ids/nested.mjs [--json out.json] [pair-id...]');
      return 0;
    } else ids.push(argv[i]);
  }
  const unknown = ids.filter(id => !allPairs.some(p => p.id === id));
  if (unknown.length > 0) throw new Error(`unknown pair: ${unknown.join(', ')}`);
  const pairs = ids.length > 0 ? allPairs.filter(p => ids.includes(p.id)) : allPairs;
  const results = await runPairs(await loadCircleIr(), pairs);
  process.stdout.write(formatReport(results, { digest: ids.length === 0 ? setDigest(['nested/cases.mjs']) : null }));
  if (json) writeFileSync(resolve(json), JSON.stringify({ summary: summarize(results), results }, null, 2) + '\n');
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(code => process.exit(code), e => {
    console.error(e.message);
    process.exit(2);
  });
}
