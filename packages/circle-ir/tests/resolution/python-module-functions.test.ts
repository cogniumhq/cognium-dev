/** Python: a call on an object is not a call of a function that a module declares under the same name. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const files = 'import os\n\ndef load(name):\n    with open(os.path.join("data", name)) as f:\n        return f.readline()\n';
const paths = async (caller: string, target = files): Promise<string[]> =>
  (await analyzeProject([
    { filePath: 'app/views.py', language: 'python', code: `from flask import request\n${caller}` },
    { filePath: 'app/files.py', language: 'python', code: target },
  ])).taint_paths.map((p) => `${p.source.file} -> ${p.sink.file}`);
const FLOW = 'app/views.py -> app/files.py';

describe('Python module functions', () => {
  it.each([
    ['an object', '\ndef view(store):\n    name = request.args.get("name")\n    return store.load(name)\n'],
    ['the result of a call', '\ndef view():\n    name = request.args.get("name")\n    return make().load(name)\n'],
    ['the object itself', '\nclass View:\n    def get(self):\n        name = request.args.get("name")\n        return self.load(name)\n'],
  ])('are not reached through %s', async (_what, caller) => {
    expect(await paths(caller)).toEqual([]);
  });

  it.each([
    ['the module', 'from app import files\n\ndef view():\n    name = request.args.get("name")\n    return files.load(name)\n'],
    ['the module under another name', 'import app.files as fs\n\ndef view():\n    name = request.args.get("name")\n    return fs.load(name)\n'],
    ['its full name', 'import app.files\n\ndef view():\n    name = request.args.get("name")\n    return app.files.load(name)\n'],
    ['a star import', 'from app import *\n\ndef view():\n    name = request.args.get("name")\n    return files.load(name)\n'],
    ['a parameter with the name of the module', '\ndef view(files):\n    name = request.args.get("name")\n    return files.load(name)\n'],
    ['the name alone', 'from app.files import load\n\ndef view():\n    name = request.args.get("name")\n    return load(name)\n'],
  ])('are reached through %s', async (_what, caller) => {
    expect(await paths(caller)).toContain(FLOW);
  });

  it('leave a method of that name to be found', async () => {
    const store = 'import os\n\ndef load(name):\n    return name\n\nclass Store:\n    def load(self, name):\n        with open(os.path.join("data", name)) as f:\n            return f.readline()\n';
    expect(await paths('\ndef view(store):\n    name = request.args.get("name")\n    return store.load(name)\n', store)).toContain(FLOW);
  });

  const project = async (caller: string, ...others: [string, string][]): Promise<string[]> =>
    (await analyzeProject([
      { filePath: 'app/views.py', language: 'python', code: `from flask import request\n${caller}` },
      ...others.map(([filePath, code]) => ({ filePath, language: 'python' as const, code })),
    ])).taint_paths.map((p) => `${p.source.file} -> ${p.sink.file}`);
  const view = (param: string, call: string): string => `\ndef view(${param}):\n    name = request.args.get("name")\n    return ${call}(name)\n`;

  it.each<[string, string, [string, string][]]>([
    ['an import of that module', 'from app.all import *\n' + view('', 'fs.load'), [['app/all.py', 'import app.files as fs\n']]],
    ['another star import', 'from app.all import *\n' + view('', 'fs.load'), [['app/all.py', 'from .more import *\n'], ['app/more.py', 'import app.files as fs\n']]],
    ['its package, with a method of that name in a class', 'from app import *\n' + view('', 'files.load'), [['app/store.py', 'class Store:\n    def load(self, name):\n        return name\n']]],
  ])('are reached through a star import that brings %s', async (_what, caller, others) => {
    expect(await project(caller, ...others, ['app/files.py', files])).toContain(FLOW);
  });

  it('are reached through a star import of a package that hands the function on', async () => {
    const found = await project('from app import *\n' + view('', 'storage.load'), ['app/storage/__init__.py', 'from .impl import load\n'], ['app/storage/impl.py', files]);
    expect(found).toContain('app/views.py -> app/storage/impl.py');
  });

  const store = 'import os\n\nclass Store:\n    def load(self, name):\n        with open(os.path.join("data", name)) as f:\n            return f.readline()\n\nstore = Store()\n';
  const safe = 'def load(name):\n    return 1\n';
  it.each<[string, string, string, [string, string][]]>([
    ['another module', 'app.db', 'app/db.py', [['lib/store.py', safe], ['app/db.py', store]]],
    ['its own module', 'app.store', 'app/store.py', [['app/store.py', safe + store]]],
  ])('do not hide the method of an imported object with the name of %s', async (_what, from, file, others) => {
    expect(await project(`from ${from} import store\n` + view('', 'store.load'), ...others)).toContain(`app/views.py -> ${file}`);
  });

  it.each<[string, string, [string, string][]]>([
    ['a package outside the project', 'from helpers import *\n', []],
    ['a module of the project', 'from app.helpers import *\n', [['app/helpers.py', 'import app.names as names\n\ndef clean(v):\n    return v\n']]],
    ['two modules that import each other', 'from app.a import *\n', [['app/a.py', 'from app.b import *\n'], ['app/b.py', 'from app.a import *\n']]],
  ])('are not reached through a parameter beside a star import of %s', async (_what, star, others) => {
    expect(await project(star + view('upload', 'upload.load'), ...others, ['setup.py', files])).toEqual([]);
  });
});
