#!/usr/bin/env node
// CI gate for the stable-ids conformance set. See README.md ("CI gate").
//
//   node bench/stable-ids/gate.mjs floors <report.json> [floors.json]
//       fail when the report is for another set or label rule than the floors,
//       when the provider failed on a file, when precision of stable is below
//       floors.precision.min_percent, or when recall of stable is below the
//       recorded floors.recall count (integer counts, so no rounding).
//   node bench/stable-ids/gate.mjs compare <a.json> <b.json>
//       fail when two reports differ in anything but provider.entry (the
//       absolute path of the provider's entry point, which is per checkout).

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { HERE } from './pairs.mjs';

export const FLOORS = join(HERE, 'floors.json');

/** Problems that make `report` fail `floors`; empty when it passes. */
export function checkFloors(report, floors) {
  const problems = [];
  if (report.missing) return [`pairs missing from the corpus: ${report.missing.length}`];
  if (report.set !== floors.set || report.digest !== floors.digest) {
    problems.push(`report is for ${report.set} ${report.digest}, floors are for ${floors.set} ${floors.digest}; re-record bench/stable-ids/floors.json with the new set`);
  }
  if (report.label_rule !== floors.label_rule) problems.push(`report label rule ${report.label_rule}, floors ${floors.label_rule}`);
  const errors = report.provider_errors ?? [];
  if (errors.length > 0) problems.push(`provider failed on ${errors.length} file(s)`);
  const p = report.metrics?.precision;
  const r = report.metrics?.recall;
  if (!p || !r) return [...problems, 'report has no precision or recall'];
  // num/den >= min/100, kept in integers.
  if (p.den === 0 || p.num * 100 < floors.precision.min_percent * p.den) {
    problems.push(`precision of stable ${p.num}/${p.den} is below ${floors.precision.min_percent}%`);
  }
  if (r.den !== floors.recall.den) {
    problems.push(`recall denominator ${r.den} differs from the recorded ${floors.recall.den}; the labels changed, re-record the floors`);
  } else if (r.num < floors.recall.num) {
    problems.push(`recall of stable ${r.num}/${r.den} is below the recorded ${floors.recall.num}/${floors.recall.den}`);
  }
  return problems;
}

/** The report without fields that depend on the checkout, as canonical text. */
export function comparable(report) {
  const copy = structuredClone(report);
  if (copy.provider) delete copy.provider.entry;
  return JSON.stringify(copy, null, 2);
}

/** First differing line of two reports, or null when they are the same. */
export function compareReports(a, b) {
  const x = comparable(a).split('\n');
  const y = comparable(b).split('\n');
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] !== y[i]) return { line: i + 1, a: x[i] ?? '<end>', b: y[i] ?? '<end>' };
  }
  return null;
}

const readJson = (f) => JSON.parse(readFileSync(f, 'utf8'));

export function main(argv) {
  const [cmd, ...args] = argv;
  if (cmd === 'floors' && args.length >= 1) {
    const report = readJson(args[0]);
    const floors = readJson(args[1] ?? FLOORS);
    const problems = checkFloors(report, floors);
    const m = report.metrics ?? {};
    if (m.precision && m.recall) {
      console.log(`precision of stable ${m.precision.num}/${m.precision.den} (floor ${floors.precision.min_percent}%)`);
      console.log(`recall of stable    ${m.recall.num}/${m.recall.den} (floor ${floors.recall.num}/${floors.recall.den})`);
    }
    for (const p of problems) console.error(`FAIL  ${p}`);
    if (problems.length === 0) console.log('ok    the report meets the recorded floors');
    return problems.length === 0 ? 0 : 1;
  }
  if (cmd === 'compare' && args.length === 2) {
    const diff = compareReports(readJson(args[0]), readJson(args[1]));
    if (!diff) { console.log('ok    the reports are identical (provider.entry aside)'); return 0; }
    console.error(`FAIL  the reports differ at line ${diff.line}:\n  ${args[0]}: ${diff.a}\n  ${args[1]}: ${diff.b}`);
    return 1;
  }
  console.error('usage: node bench/stable-ids/gate.mjs floors <report.json> [floors.json]\n       node bench/stable-ids/gate.mjs compare <a.json> <b.json>');
  return 2;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exitCode = main(process.argv.slice(2));
