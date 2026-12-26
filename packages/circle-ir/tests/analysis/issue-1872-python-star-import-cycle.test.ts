/**
 * cognium-dev#1872 — what `url_for` stands for after star imports of modules
 * that import each other does not depend on the order of the files. The answer
 * for a view is what Python gives when the view is the first module that runs.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer, pythonStarNames } from '../../src/index.js';

type Files = Record<string, string>;

const OWN = 'def url_for(name, **values):\n    return values["id"]\n';
const FLASK = 'from flask import url_for\n';
const HIDE = "__all__ = ['other']\n";
const star = (...modules: string[]): string => modules.map((m) => `from app.${m} import *\n`).join('');
/** The names of `app/__init__.py`. */
const APP = 'from app import *\n';
const USE = "\n@app.route('/x')\ndef x():\n    return redirect(url_for('index', id=request.args.get('u')))\n";
/** A view that has Flask's `url_for` and then the names of `app/<module>.py`. */
const view = (module: string): string => `from flask import request, redirect, url_for\n${star(module)}${USE}`;

/** The views, by name, in which `url_for` is replaced. */
const replaced = (files: Files, order: readonly string[]): string[] =>
  [...pythonStarNames(order.map((file) => ({ filePath: `app/${file}.py`, code: files[file], language: 'python' }))).keys()].map((file) => file.slice(4, -3)).sort();

function permutations<T>(list: readonly T[]): T[][] {
  return list.length < 2 ? [[...list]]
    : list.flatMap((item, i) => permutations(list.filter((_, j) => j !== i)).map((rest) => [item, ...rest]));
}

describe('star imports in a cycle (#1872)', () => {
  beforeAll(async () => { await initAnalyzer(); });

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
    // `q` runs while `p` has bound its own function, and takes it.
    ['a module that is still running shows what it has bound so far',
      { a: view('p'), b: view('q'), p: OWN + star('q'), q: FLASK + star('p') }, ['a']],
    ['a module that is still running has not bound what stands below',
      { a: view('n') + star('q'), b: view('q'), n: star('p') + FLASK, p: star('q') + OWN, q: star('p') }, ['b']],
    ['the first star import of the view starts the cycle',
      { a: view('p') + star('q'), b: view('q') + star('p'), p: OWN + star('q'), q: FLASK + star('p') }, ['a']],
    ['the cycle is behind another module',
      { a: view('m'), b: view('n'), m: star('p'), n: star('q'), p: OWN + star('q'), q: FLASK + star('p') }, ['a']],
    ['`__all__` hides the name from where it stands',
      { a: view('q'), b: view('t'), p: OWN + star('q') + HIDE, q: star('p') + FLASK, s: OWN + star('t') + HIDE, t: FLASK + star('s') }, []],
    ['`__all__` below the import does not hide the name yet',
      { a: view('m'), m: OWN + star('q') + HIDE + star('q'), q: star('m') }, []],
    ['`__all__` below the import, the name comes back through the cycle',
      { a: view('m') + star('q'), m: OWN + star('q') + HIDE, q: star('m') }, ['a']],
    ['`__all__` above the import hides it in the cycle as well',
      { a: view('m') + star('q'), m: OWN + HIDE + star('q'), q: star('m') }, []],
    // Python runs the `__init__.py` of each package above a module first.
    ['the package stars a module that stars the package',
      { __init__: OWN + star('models'), models: FLASK + APP, a: view('models'), b: FLASK + APP + USE }, ['a', 'b', 'models']],
    ['the package of the module, not the one of the view, comes first',
      { 'api/__init__': star('core.m'), 'api/a': view('core.m'), b: view('core.m'), 'core/__init__': OWN + star('core.m'), 'core/m': FLASK + star('core') }, ['api/a', 'b', 'core/m']],
    ['a package inside another one, with a relative import',
      { __init__: FLASK + star('core'), 'core/__init__': OWN + 'from .helpers import *\n', 'core/helpers': FLASK + star('core'),
        a: FLASK + APP + USE, b: view('core'), c: view('core.helpers') }, ['__init__', 'a', 'b', 'c', 'core/helpers']],
    ['the package as `.`', { __init__: OWN + 'from .m import *\n', m: FLASK + 'from . import *\n', a: view('m') }, ['a', 'm']],
    ['the package binds the name after the import', { __init__: star('m') + OWN, m: FLASK + APP, a: view('m') }, []],
    ['the package has the name of Flask', { __init__: FLASK + star('m'), m: APP, a: view('m'), b: FLASK + APP + USE }, []],
    ['a folder without an `__init__.py`', { __init__: OWN + star('api.m'), 'api/m': FLASK + APP, 'api/a': view('api.m') }, ['api/a', 'api/m']],
    ['a module that has the name itself', { __init__: FLASK, url_for: 'X = 1\n', m: star('url_for') + APP, a: view('m'), b: view('url_for') }, []],
    ['a function in a module of its name', { url_for: OWN, m: 'from app.url_for import url_for\n', a: view('m') }, ['a']],
  ])('%s: the same in any file order', (_name, files, want) => {
    const seen = new Set(permutations(Object.keys(files)).map((order) => replaced(files, order).join()));
    expect([...seen]).toEqual([want.join()]);
  });

  it('a project scan reports the view that gets the function of the project', async () => {
    const files: Files = {
      views: view('util'), views2: view('other'),
      util: "def url_for(endpoint, **values):\n    return values.get('id') or '/'\n" + star('other'),
      other: FLASK + star('util'),
    };
    for (const order of permutations(Object.keys(files))) {
      const { files: done } = await analyzeProject(order.map((file) => ({ filePath: `app/${file}.py`, code: files[file], language: 'python' as const })), {});
      const reported = done.filter((f) => f.analysis.taint.flows?.some((flow) => flow.sink_type === 'open_redirect')).map((f) => f.file);
      expect(reported).toEqual(['app/views.py']);
    }
  });

  it('a file is judged as when it is the only view', () => {
    const files = { a: view('p'), b: view('q'), d: OWN, p: star('d', 'q'), q: star('p') };
    expect(replaced(files, ['b', 'd', 'p', 'q'])).toEqual(['b']);
    expect(replaced(files, ['a', 'd', 'p', 'q'])).toEqual(['a']);
  });

  it('reads long cycles and branched imports once', () => {
    const ring = (length: number, first: (i: number) => string): Files => Object.fromEntries([
      ['v', view('m0')], ['w', view(`m${length - 1}`)], ['x', view('m7')],
      ...Array.from({ length }, (_, i) => [`m${i}`, first(i) + star(`m${(i + 1) % length}`)]),
    ]);
    const own = ring(3000, (i) => (i === 7 ? OWN : ''));
    expect(replaced(own, Object.keys(own))).toEqual(['v', 'w', 'x']);
    // `m1500` runs below `m7` and hands its name back through the ring, unless `m7` is the first one.
    const mixed = ring(3000, (i) => (i === 7 ? FLASK : i === 1500 ? OWN : ''));
    expect(replaced(mixed, Object.keys(mixed))).toEqual(['v', 'w']);
    expect(replaced(mixed, Object.keys(mixed).reverse())).toEqual(['v', 'w']);

    // Two modules on each of 40 levels, each importing both of the next level.
    const levels: Files = { v: view('l0a'), l40a: '', l40b: OWN };
    for (let i = 0; i < 40; i++) for (const s of ['a', 'b']) levels[`l${i}${s}`] = star(`l${i + 1}a`, `l${i + 1}b`);
    expect(replaced(levels, Object.keys(levels))).toEqual(['v']);
    // The last level imports the first one again.
    levels.l40a = star('l0a');
    expect(replaced(levels, Object.keys(levels).reverse())).toEqual(['v']);
  });
});
