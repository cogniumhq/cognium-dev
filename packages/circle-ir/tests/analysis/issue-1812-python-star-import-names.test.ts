/**
 * cognium-dev#1812 — `from app.util import *` after `from flask import url_for`
 * replaces the name only when `app/util.py` binds it. A project scan can see
 * that; one file cannot, and keeps the redirect as one to the own site.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer, pythonStarNames } from '../../src/index.js';

type Files = Record<string, string>;

beforeAll(async () => { await initAnalyzer(); });

const flask = (imports: string): string =>
  `${imports}\n@app.route('/x')\ndef x():\n    u = request.args.get('u')\n    return redirect(url_for('index', id=u))\n`;
const FLASK = 'from flask import request, redirect, url_for\n';
const OWN = 'def url_for(name, **values):\n    return values["id"]\n';

const project = (files: Files) =>
  Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const }));
const redirects = async (files: Files, file = 'app/views.py'): Promise<number> => {
  const { files: found } = await analyzeProject(project(files));
  const ir = found.find((f) => f.file === file)?.analysis;
  expect(ir).toBeDefined();
  return (ir?.taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect').length;
};

describe('a star import that replaces url_for (#1812)', () => {
  const VIEW = flask(`${FLASK}from app.util import *\n`);

  it.each<[string, Files]>([
    ['the module defines it', { 'app/views.py': VIEW, 'app/util.py': OWN }],
    ['a relative import', { 'app/views.py': flask(`${FLASK}from .util import *\n`), 'app/util.py': OWN }],
    ['a package', { 'app/views.py': flask(`${FLASK}from app.links import *\n`), 'app/links/__init__.py': OWN }],
    ['the module assigns it', { 'app/views.py': VIEW, 'app/util.py': 'url_for = lambda name, id: id\n' }],
    ['the module wraps that of Flask', { 'app/views.py': VIEW, 'app/util.py': `from flask import url_for as base\n\n${OWN}` }],
    ['the module defines it after its import', { 'app/views.py': VIEW, 'app/util.py': `from flask import url_for\n\n${OWN}` }],
    ['the module lists it', { 'app/views.py': VIEW, 'app/util.py': `__all__ = ['url_for']\n\n${OWN}` }],
    ['the module passes it on', { 'app/views.py': VIEW, 'app/util.py': 'from .links import make as url_for\n', 'app/links.py': 'def make(name, id):\n    return id\n' }],
    ['the module passes it on by a star import', { 'app/views.py': VIEW, 'app/util.py': 'from .links import *\n', 'app/links.py': OWN }],
    ['two modules import each other and one defines it', { 'app/views.py': VIEW, 'app/util.py': 'from .links import *\n', 'app/links.py': `from .util import *\n\n${OWN}` }],
    ['url_for came by a star import itself', { 'app/views.py': flask('from flask import *\nfrom app.util import *\n'), 'app/util.py': OWN }],
  ])('reports when %s', async (_name, files) => {
    expect(await redirects(files)).toBe(1);
  });

  it('reports for reverse', async () => {
    const view = 'from django.http import HttpResponseRedirect\nfrom django.urls import reverse\nfrom .util import *\n\ndef x(request):\n    u = request.GET.get(\'u\')\n    return HttpResponseRedirect(reverse(\'item\', args=[u]))\n';
    expect(await redirects({ 'shop/views.py': view, 'shop/util.py': 'def reverse(name, args):\n    return args[0]\n' }, 'shop/views.py')).toBe(1);
    expect(await redirects({ 'shop/views.py': view, 'shop/util.py': 'from django.urls import reverse\n' }, 'shop/views.py')).toBe(0);
  });

  it.each<[string, Files]>([
    ['the module does not bind it', { 'app/views.py': VIEW, 'app/util.py': 'def slug(text):\n    return text\n' }],
    ['the module only uses it', { 'app/views.py': VIEW, 'app/util.py': 'from flask import url_for\n\ndef home():\n    return url_for("index")\n' }],
    ['the module only names it', { 'app/views.py': VIEW, 'app/util.py': '# def url_for(name):\nHELP = """\ndef url_for(name):\n    pass\n"""\n' }],
    ['a class of the module has a method of that name', { 'app/views.py': VIEW, 'app/util.py': 'class Links:\n    def url_for(self, name):\n        return name\n' }],
    ['the module does not list it', { 'app/views.py': VIEW, 'app/util.py': `__all__ = ['slug']\n\n${OWN}` }],
    ['the module passes on that of Flask', { 'app/views.py': VIEW, 'app/util.py': 'from .links import url_for\n', 'app/links.py': 'from flask.helpers import url_for\n' }],
    ['the module is not in the project', { 'app/views.py': VIEW, 'app/other.py': OWN }],
    ['the module is of the standard library', { 'app/views.py': flask(`${FLASK}from datetime import *\nfrom flask_login import *\n`), 'app/util.py': OWN }],
    ['the star import comes first', { 'app/views.py': flask(`from app.util import *\n${FLASK}`), 'app/util.py': OWN }],
    ['Flask is imported again after it', { 'app/views.py': flask(`${FLASK}from app.util import *\nfrom flask import *\n`), 'app/util.py': OWN }],
    ['two modules import each other', { 'app/views.py': VIEW, 'app/util.py': 'from .links import *\n', 'app/links.py': 'from .util import *\n' }],
  ])('leaves it out when %s', async (_name, files) => {
    expect(await redirects(files)).toBe(0);
  });

  it('leaves it out when the view imports url_for itself', async () => {
    const view = 'from flask import request, redirect\nfrom app.util import *\n\n@app.route(\'/x\')\ndef x():\n    from flask import url_for\n    return redirect(url_for(\'index\', id=request.args.get(\'u\')))\n';
    expect(await redirects({ 'app/views.py': view, 'app/util.py': OWN })).toBe(0);
  });

  it('is not seen by per-file analysis without the project facts', async () => {
    const count = async (options = {}): Promise<number> =>
      ((await analyze(VIEW, 'app/views.py', 'python', options)).taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect').length;
    expect(await count()).toBe(0);
    // The facts survive being sent to a worker.
    const facts = structuredClone(pythonStarNames(project({ 'app/views.py': VIEW, 'app/util.py': OWN })));
    expect([...facts]).toEqual([['app/views.py', ['url_for']]]);
    expect(await count({ pythonStarNames: facts })).toBe(1);
  });

  it('follows a chain of star imports of any length, whichever file comes first', () => {
    const chain = (length: number): Record<string, string> => Object.fromEntries([
      ['app/views.py', VIEW],
      ['app/util.py', 'from app.m0 import *\n'],
      ...Array.from({ length }, (_, i) => [`app/m${i}.py`, i === length - 1 ? OWN : `from app.m${i + 1} import *\n`]),
    ]);
    expect(pythonStarNames(project(chain(20))).size).toBe(1);
    expect(pythonStarNames(project(chain(3000))).size).toBe(1);

    // A second view enters the same chain near its end.
    const files = project({ ...chain(3000), 'app/near.py': VIEW.replace('app.util', 'app.m2990') });
    const seen = (list: typeof files): string[] => [...pythonStarNames(list).keys()].sort();
    expect(seen(files)).toEqual(['app/near.py', 'app/views.py']);
    expect(seen([...files].reverse())).toEqual(['app/near.py', 'app/views.py']);
  });
});
