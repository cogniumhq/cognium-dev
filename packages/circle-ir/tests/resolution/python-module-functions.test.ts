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

  it('are reached through a name that a star import brings', async () => {
    const found = await analyzeProject([
      { filePath: 'app/views.py', language: 'python', code: 'from flask import request\nfrom app.all import *\n\ndef view():\n    name = request.args.get("name")\n    return fs.load(name)\n' },
      { filePath: 'app/all.py', language: 'python', code: 'import app.files as fs\n' },
      { filePath: 'app/files.py', language: 'python', code: files },
    ]);
    expect(found.taint_paths.map((p) => `${p.source.file} -> ${p.sink.file}`)).toContain(FLOW);
  });
});
