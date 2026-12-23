#!/usr/bin/env node
// Score `detectMoves` against the seeded move and rename set in moves/.
//
//   node bench/stable-ids/moves.mjs [--json out.json] [--strict] [case-id...]
//
// Offline: the cases are inline source, and the engine is this checkout's
// packages/circle-ir/dist/index.js (`npm run build:all`) or $CIRCLE_IR.
// `--strict` exits 1 when any settled pair is a false match.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sha256 } from './pairs.mjs';
import { formatRatio, ratio } from './score.mjs';
import { cases as tsCases } from './moves/cases-ts.mjs';
import { cases as javaCases } from './moves/cases-java.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

/** Similarity bars the report walks; 0.8 is the engine default. */
export const BARS = [0.5, 0.6, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95, 1];
export const DEFAULT_BAR = 0.8;

export const allCases = () => [...tsCases, ...javaCases];

/** Digest of the given set files, in order: a changed case shows up in every report. */
export function setDigest(files) {
  return sha256(files.map(f => readFileSync(join(HERE, f))).reduce((a, b) => Buffer.concat([a, b]), Buffer.alloc(0)));
}
export const MOVE_SET_FILES = ['moves/cases-ts.mjs', 'moves/cases-java.mjs'];

export function languageOf(file) {
  if (file.endsWith('.java')) return 'java';
  return file.endsWith('.tsx') ? 'tsx' : 'typescript';
}

/** circle-ir from $CIRCLE_IR or this checkout's dist, with its parsers initialised. */
let libPromise = null;
export function loadCircleIr() {
  const entry = process.env.CIRCLE_IR ?? join(HERE, '..', '..', 'packages', 'circle-ir', 'dist', 'index.js');
  libPromise ??= (async () => {
    if (!existsSync(entry)) throw new Error(`${entry} not found; run \`npm run build:all\` or set CIRCLE_IR`);
    const mod = await import(pathToFileURL(entry).href);
    if (typeof mod.initAnalyzer === 'function') await mod.initAnalyzer();
    return mod;
  })();
  return libPromise;
}

/** A declaration's label name: `<file>#<qualified name after the module>`, the module itself `<file>#`. */
export function labelOf(file, decl) {
  if (decl.parent === null) return `${file}#`;
  const q = decl.qualified_name;
  return `${file}#${q.slice(q.indexOf(':') + 1)}`;
}

/**
 * Index one side's declarations by label name. Declarations flagged
 * `unstable:anonymous` (callbacks and nested functions) are never labelled
 * here; a label that two declarations share is recorded as ambiguous.
 */
export function indexSide(files) {
  const byLabel = new Map();
  const ambiguous = new Set();
  for (const f of files) {
    for (const d of f.decls) {
      if ((d.flags ?? []).includes('unstable:anonymous')) continue;
      const l = labelOf(f.file, d);
      if (byLabel.has(l)) ambiguous.add(l);
      else byLabel.set(l, d);
    }
  }
  return { byLabel, ambiguous };
}

function resolveLabel(side, label, caseId) {
  if (side.ambiguous.has(label)) throw new Error(`${caseId}: label ${label} names more than one declaration`);
  const d = side.byLabel.get(label);
  if (!d) throw new Error(`${caseId}: label ${label} names no declaration (have: ${[...side.byLabel.keys()].join(', ')})`);
  return d;
}

/**
 * Score one case.
 *
 * `detection` is `detectMoves(before, after, { similarityBar: 0 })`, so every
 * similar-body candidate is present and the bar is applied here. A predicted
 * pair is *correct* when the case pairs its two ends, a *false match* when
 * either end is a labelled declaration and the pair is not a true one, and
 * *unlabelled* otherwise (nested callbacks, constructors and the like that
 * the case does not name). `similarity(a, b)` scores two declarations' bodies.
 */
export function scoreCase(c, before, after, detection, similarity, bars = BARS) {
  const B = indexSide(before);
  const A = indexSide(after);
  const truth = (c.pairs ?? []).map(([f, t]) => ({ from: resolveLabel(B, f, c.id), to: resolveLabel(A, t, c.id), fromLabel: f, toLabel: t }));
  const noPartner = [...(c.removed ?? []).map(l => resolveLabel(B, l, c.id)), ...(c.added ?? []).map(l => resolveLabel(A, l, c.id))];
  const labelled = new Set([...truth.flatMap(p => [p.from.id + '<', p.to.id + '>']), ...noPartner.map(d => d.id + (before.some(f => f.decls.includes(d)) ? '<' : '>'))]);
  const trueKey = new Set(truth.map(p => `${p.from.id}\u0000${p.to.id}`));
  const labelOfDecl = new Map();
  for (const side of [B, A]) for (const [l, d] of side.byLabel) labelOfDecl.set(d, l);

  const judge = (from, to) => {
    if (trueKey.has(`${from.id}\u0000${to.id}`)) return 'correct';
    if (labelled.has(from.id + '<') || labelled.has(to.id + '>')) return 'false';
    return 'unlabelled';
  };
  const describe = (p, extra = {}) => ({ case: c.id, from: labelOfDecl.get(p.from) ?? p.from.qualified_name, to: labelOfDecl.get(p.to) ?? p.to.qualified_name, ...extra });

  const settled = { correct: 0, false: 0, unlabelled: 0, falseList: [] };
  for (const m of detection.moves) {
    const j = judge(m.from, m.to);
    settled[j]++;
    if (j === 'false') settled.falseList.push(describe(m, { evidence: m.evidence }));
  }
  const hashCands = { correct: 0, false: 0, unlabelled: 0, falseList: [] };
  const simCands = detection.candidates.filter(x => x.evidence === 'similar-body').map(x => ({ ...x, judged: judge(x.from, x.to) }));
  for (const x of detection.candidates) {
    if (x.evidence === 'similar-body') continue;
    const j = judge(x.from, x.to);
    hashCands[j]++;
    if (j === 'false') hashCands.falseList.push(describe(x, { evidence: x.evidence }));
  }
  const byBar = Object.fromEntries(bars.map(b => {
    const over = simCands.filter(x => x.similarity >= b);
    return [b, {
      correct: over.filter(x => x.judged === 'correct').length,
      false: over.filter(x => x.judged === 'false').length,
      unlabelled: over.filter(x => x.judged === 'unlabelled').length,
      falseList: over.filter(x => x.judged === 'false').map(x => describe(x, { similarity: x.similarity })),
    }];
  }));

  const settledKey = new Set(detection.moves.map(m => `${m.from.id}\u0000${m.to.id}`));
  const hashKey = new Set(detection.candidates.filter(x => x.evidence !== 'similar-body').map(x => `${x.from.id}\u0000${x.to.id}`));
  const simOf = new Map(simCands.map(x => [`${x.from.id}\u0000${x.to.id}`, x.similarity]));
  const removedLeft = new Set(detection.diff.removed);
  const addedLeft = new Set(detection.diff.added);
  const pairs = truth.map(p => {
    const k = `${p.from.id}\u0000${p.to.id}`;
    // The engine's own figure where it made a candidate, else the same measure here.
    const sim = simOf.get(k) ?? Math.round(similarity(p.from, p.to) * 10000) / 10000;
    let outcome;
    if (p.from.id === p.to.id) outcome = 'kept-id';
    else if (settledKey.has(k)) outcome = 'settled';
    else if (hashKey.has(k)) outcome = 'hash-candidate';
    else if (simOf.has(k)) outcome = 'similar-candidate';
    else outcome = 'no-candidate';
    // A pair not settled must stay one removal plus one addition.
    const leftInDiff = outcome === 'kept-id' || outcome === 'settled' ? null : removedLeft.has(p.from) && addedLeft.has(p.to);
    return { case: c.id, from: p.fromLabel, to: p.toLabel, kind: p.from.kind === p.to.kind ? p.from.kind : `${p.from.kind}->${p.to.kind}`, outcome, similarity: sim, leftInDiff };
  });
  return { id: c.id, kind: c.kind, language: c.id.startsWith('java') ? 'java' : 'typescript', pairs, noPartner: noPartner.length, settled, hashCands, byBar };
}

/** Totals over scored cases, per bar. */
export function aggregate(results, bars = BARS) {
  const pairs = results.flatMap(r => r.pairs);
  const count = o => pairs.filter(p => p.outcome === o).length;
  const facts = count('kept-id') + count('settled');
  const sum = (f) => results.reduce((n, r) => n + f(r), 0);
  const settled = { correct: sum(r => r.settled.correct), false: sum(r => r.settled.false), unlabelled: sum(r => r.settled.unlabelled) };
  const hashCands = { correct: sum(r => r.hashCands.correct), false: sum(r => r.hashCands.false), unlabelled: sum(r => r.hashCands.unlabelled) };
  const byBar = bars.map(b => {
    const found = facts + count('hash-candidate') + pairs.filter(p => p.outcome === 'similar-candidate' && p.similarity >= b).length;
    const correct = sum(r => r.byBar[b].correct);
    const wrong = sum(r => r.byBar[b].false);
    return {
      bar: b,
      recall: ratio(found, pairs.length),
      similarFalse: ratio(wrong, correct + wrong),
      unpaired: pairs.length - found,
      unlabelled: sum(r => r.byBar[b].unlabelled),
    };
  });
  // The lowest bar at which no similar-body candidate is a false match.
  const clean = byBar.filter(x => x.similarFalse.num === 0);
  const chosen = clean.length > 0 ? clean[0].bar : null;
  return {
    cases: results.length,
    pairs: pairs.length,
    noPartner: sum(r => r.noPartner),
    outcomes: Object.fromEntries(['kept-id', 'settled', 'hash-candidate', 'similar-candidate', 'no-candidate'].map(o => [o, count(o)])),
    factsRecall: ratio(facts, pairs.length),
    leftInDiff: ratio(pairs.filter(p => p.leftInDiff === true).length, pairs.filter(p => p.leftInDiff !== null).length),
    settled,
    settledFalse: ratio(settled.false, settled.correct + settled.false),
    hashCands,
    hashFalse: ratio(hashCands.false, hashCands.correct + hashCands.false),
    byBar,
    chosenBar: chosen,
  };
}

const pct = r => formatRatio(r);

/** The printed report: totals per language and overall, per-bar table, and the misses. */
export function formatReport(results, { bars = BARS, show = 100, digest = null } = {}) {
  const out = [];
  if (digest) out.push(`set ${digest}`);
  const langs = [['typescript', 'TypeScript'], ['java', 'Java']];
  const all = aggregate(results, bars);
  out.push(`move and rename set: ${all.cases} cases (${langs.map(([l, n]) => `${results.filter(r => r.language === l).length} ${n}`).join(', ')}), ${all.pairs} true pairs, ${all.noPartner} declarations with no counterpart`);
  out.push('');
  for (const [scope, label] of [...langs.map(([l, n]) => [results.filter(r => r.language === l), n]), [results, 'all']]) {
    if (scope.length === 0) continue;
    const a = aggregate(scope, bars);
    out.push(`[${label}]`);
    out.push(`  settled (facts) recall      ${pct(a.factsRecall)}   (kept id ${a.outcomes['kept-id']}, settled ${a.outcomes.settled})`);
    out.push(`  settled false matches       ${a.settled.false} (${pct(a.settledFalse)} of settled pairs on labelled declarations; ${a.settled.unlabelled} unlabelled)`);
    out.push(`  not settled, left as removed + added  ${pct(a.leftInDiff)}`);
    out.push(`  hash candidates             ${a.hashCands.correct} correct, ${a.hashCands.false} false (${pct(a.hashFalse)}) (body under the settling size, or shared)`);
    out.push(`  true pairs by outcome       (similar-candidate: at any similarity) ${Object.entries(a.outcomes).map(([k, v]) => `${k} ${v}`).join(', ')}`);
    out.push('  bar   recall (facts + candidates)   similar-body false matches     unpaired (removed + added)');
    for (const x of a.byBar) {
      const mark = x.bar === DEFAULT_BAR ? '*' : ' ';
      out.push(`  ${x.bar.toFixed(2)}${mark} ${pct(x.recall).padEnd(30)}${`${x.similarFalse.num} (${pct(x.similarFalse)})`.padEnd(31)}${x.unpaired} of ${a.pairs}`);
    }
    out.push(`  lowest bar with 0 similar-body false matches: ${a.chosenBar === null ? 'none' : a.chosenBar.toFixed(2)}`);
    out.push('');
  }
  out.push('(* the engine default, 0.8)');
  out.push('');
  const settledFalse = results.flatMap(r => r.settled.falseList);
  const hashFalse = results.flatMap(r => r.hashCands.falseList);
  const simFalse = results.flatMap(r => r.byBar[bars[0]].falseList).sort((x, y) => y.similarity - x.similarity);
  const lines = (title, list, fmt) => {
    out.push(`${title} (${list.length}${list.length > show ? `; first ${show}` : ''}):`);
    for (const x of list.slice(0, show)) out.push(`  ${fmt(x)}`);
    if (list.length === 0) out.push('  none');
  };
  lines('false matches, settled', settledFalse, x => `${x.case} ${x.from} -> ${x.to} (${x.evidence})`);
  lines('false matches, hash candidates', hashFalse, x => `${x.case} ${x.from} -> ${x.to} (${x.evidence})`);
  lines(`false matches, similar-body candidates at bar ${bars[0].toFixed(2)} and above`, simFalse, x => `${x.case} ${x.from} -> ${x.to} similarity ${x.similarity.toFixed(4)}`);
  const missed = results.flatMap(r => r.pairs).filter(p => p.outcome !== 'kept-id' && p.outcome !== 'settled');
  lines('true pairs not settled', missed, p => `${p.case} ${p.from} -> ${p.to} [${p.kind}] ${p.outcome}, similarity ${p.similarity.toFixed(4)}`);
  return out.join('\n') + '\n';
}

/** Derive ids for every file of every selected case and run `detectMoves` on each. */
export async function runCases(lib, cases) {
  const derive = async files => Promise.all(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(
    ([file, code]) => lib.deriveStableIds(code, file, languageOf(file), { keepBodyTokens: true }),
  ));
  const similarity = (a, b) => (a.body_tokens && b.body_tokens ? lib.bodySimilarity(a.body_tokens, b.body_tokens) : 0);
  const results = [];
  for (const c of cases) {
    const before = await derive(c.before);
    const after = await derive(c.after);
    for (const f of [...before, ...after]) if (f.partial) throw new Error(`${c.id}: ${f.file} did not parse cleanly`);
    const detection = lib.detectMoves(before, after, { similarityBar: 0 });
    results.push(scoreCase(c, before, after, detection, similarity));
  }
  return results;
}

export async function main(argv) {
  const opts = { json: null, strict: false, ids: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--json') opts.json = argv[++i];
    else if (argv[i] === '--strict') opts.strict = true;
    else if (argv[i] === '--help' || argv[i] === '-h') {
      console.log('usage: node bench/stable-ids/moves.mjs [--json out.json] [--strict] [case-id...]');
      return 0;
    } else opts.ids.push(argv[i]);
  }
  let cases = allCases();
  if (opts.ids.length > 0) {
    const unknown = opts.ids.filter(id => !cases.some(c => c.id === id));
    if (unknown.length > 0) throw new Error(`unknown case: ${unknown.join(', ')}`);
    cases = cases.filter(c => opts.ids.includes(c.id));
  }
  const lib = await loadCircleIr();
  const results = await runCases(lib, cases);
  process.stdout.write(formatReport(results, { digest: opts.ids.length === 0 ? setDigest(MOVE_SET_FILES) : null }));
  if (opts.json) writeFileSync(resolve(opts.json), JSON.stringify({ summary: aggregate(results), results }, null, 2) + '\n');
  return opts.strict && aggregate(results).settled.false > 0 ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(code => process.exit(code), e => {
    console.error(e.message);
    process.exit(2);
  });
}
