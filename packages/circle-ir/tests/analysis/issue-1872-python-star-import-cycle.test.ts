/**
 * cognium-dev#1872 — what `url_for` stands for after star imports of modules
 * that import each other does not depend on the order of the files.
 */
import { describe, expect, it } from 'vitest';
import { pythonStarNames } from '../../src/index.js';

type Files = Record<string, string>;

const OWN = 'def url_for(name, **values):\n    return values["id"]\n';
const FLASK = 'from flask import url_for\n';
const star = (...modules: string[]): string => modules.map((m) => `from app.${m} import *\n`).join('');
/** A view that has Flask's `url_for` and then the names of `app/<module>.py`. */
const view = (module: string): string =>
  `from flask import request, redirect, url_for\n${star(module)}\n@app.route('/x')\ndef x():\n    return redirect(url_for('index', id=request.args.get('u')))\n`;

/** The views, by name, in which `url_for` is replaced. */
const replaced = (files: Files, order: readonly string[]): string[] =>
  [...pythonStarNames(order.map((file) => ({ filePath: `app/${file}.py`, code: files[file], language: 'python' }))).keys()].map((file) => file.slice(4, -3)).sort();

function permutations<T>(list: readonly T[]): T[][] {
  return list.length < 2 ? [[...list]]
    : list.flatMap((item, i) => permutations(list.filter((_, j) => j !== i)).map((rest) => [item, ...rest]));
}

describe('star imports in a cycle (#1872)', () => {
  it.each<[string, Files, string[]]>([
    ['one module of the cycle takes the name from outside',
      { a: view('p'), b: view('q'), d: OWN, p: star('d', 'q'), q: star('p') }, ['a', 'b']],
    ['one module of the cycle binds the name itself',
      { a: view('p'), b: view('q'), p: star('q'), q: OWN + star('p') }, ['a', 'b']],
    ['the name is imported through the cycle',
      { a: view('p'), b: view('q'), d: OWN, p: 'from app.d import url_for\n' + star('q'), q: star('p') }, ['a', 'b']],
    ['two cycles, the first imports the second',
      { a: view('p'), b: view('r'), p: star('q'), q: star('r', 'p'), r: star('s'), s: OWN + star('r') }, ['a', 'b']],
    ['nothing in the cycle binds the name', { a: view('p'), b: view('q'), p: star('q'), q: star('p') }, []],
    ['the cycle passes on the name of Flask', { a: view('p'), b: view('q'), p: star('q'), q: FLASK + star('p') }, []],
    ['a module imports itself', { a: view('p'), b: view('q'), p: star('p'), q: OWN + star('q') }, ['b']],
    // Each module of this cycle has its own answer.
    ['the last binding of each module decides',
      { a: view('p'), b: view('q'), p: star('q') + OWN, q: star('p') + FLASK }, ['a']],
    ['each module sees the other one first',
      { a: view('p'), b: view('q'), p: OWN + star('q'), q: FLASK + star('p') }, ['b', 'q']],
  ])('%s: the same in any file order', (_name, files, want) => {
    const seen = new Set(permutations(Object.keys(files)).map((order) => replaced(files, order).join()));
    expect([...seen]).toEqual([want.join()]);
  });

  it('a file is judged as when it is the only view', () => {
    const files = { a: view('p'), b: view('q'), d: OWN, p: star('d', 'q'), q: star('p') };
    expect(replaced(files, ['b', 'd', 'p', 'q'])).toEqual(['b']);
    expect(replaced(files, ['a', 'd', 'p', 'q'])).toEqual(['a']);
  });

  it('reads long cycles and branched imports once', () => {
    const ring = (length: number, first: (i: number) => string): Files => Object.fromEntries([
      ['v', view('m0')], ['w', view(`m${length - 1}`)],
      ...Array.from({ length }, (_, i) => [`m${i}`, first(i) + star(`m${(i + 1) % length}`)]),
    ]);
    const own = ring(3000, (i) => (i === 7 ? OWN : ''));
    expect(replaced(own, Object.keys(own))).toEqual(['v', 'w']);
    // The way back from the end of the ring meets the later one of the two first.
    const mixed = ring(3000, (i) => (i === 7 ? FLASK : i === 1500 ? OWN : ''));
    expect(replaced(mixed, Object.keys(mixed))).toEqual(['m7', 'v', 'w']);
    expect(replaced(mixed, Object.keys(mixed).reverse())).toEqual(['m7', 'v', 'w']);

    // Two modules on each of 40 levels, each importing both of the next level.
    const levels: Files = { v: view('l0a'), l40a: '', l40b: OWN };
    for (let i = 0; i < 40; i++) for (const s of ['a', 'b']) levels[`l${i}${s}`] = star(`l${i + 1}a`, `l${i + 1}b`);
    expect(replaced(levels, Object.keys(levels))).toEqual(['v']);
    // The last level imports the first one again.
    levels.l40a = star('l0a');
    expect(replaced(levels, Object.keys(levels).reverse())).toEqual(['v']);
  });
});
