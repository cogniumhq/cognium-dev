import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const reported = async (body: string, params = ''): Promise<boolean> => {
  const code = `import io\nimport os\nimport zipfile\nfrom pathlib import Path\nfrom flask import request\n\ndef check(${params}):\n    raw = request.get_data()\n${body.replace(/^/gm, '    ')}\n`;
  return (await analyze(code, 'views.py', 'python')).taint.flows.some((f) => f.sink_type === 'path_traversal');
};

describe('Python: an archive in memory', () => {
  it.each([
    ['opened directly', 'return zipfile.ZipFile(io.BytesIO(raw)).testzip()'],
    ['unpacked by the library', 'with zipfile.ZipFile(io.BytesIO(raw)) as z:\n    z.extractall("/srv")'],
    ['by name', 'data = io.BytesIO(raw)\nwith zipfile.ZipFile(data) as z:\n    return z.read("a.json")'],
  ])('is no path: %s', async (_what, body) => {
    expect(await reported(body)).toBe(false);
  });

  it.each([
    ['a path', 'return zipfile.ZipFile(raw).testzip()'],
    ['a path when there is no archive', 'data = io.BytesIO(raw) if raw else request.args.get("path")\nreturn zipfile.ZipFile(data).testzip()'],
    ['a name set to a path elsewhere', 'data = io.BytesIO(raw)\ndata = request.args.get("path")\nreturn zipfile.ZipFile(data).testzip()'],
    ['a name set with another one', 'data = io.BytesIO(raw)\ndata, k = request.args.get("path"), 1\nreturn zipfile.ZipFile(data).testzip()'],
    ['a name set by a loop', 'data = io.BytesIO(raw)\nfor k, data in request.args.items():\n    zipfile.ZipFile(data).testzip()'],
    ['a name set in brackets', 'data = io.BytesIO(raw)\n(data) = request.args.get("path")\nreturn zipfile.ZipFile(data).testzip()'],
    ['a second archive on the row', 'name = request.args.get("path")\nreturn [zipfile.ZipFile(io.BytesIO(raw)), zipfile.ZipFile(name)]'],
    ['entries written under their own names', 'with zipfile.ZipFile(io.BytesIO(raw)) as z:\n    for n in z.namelist():\n        with open(os.path.join("/srv", n), "wb") as f:\n            f.write(z.read(n))'],
    ['entries written by a function of another file', 'with zipfile.ZipFile(io.BytesIO(raw)) as z:\n    for n in z.namelist():\n        write_file("/srv/" + n, z.read(n))'],
    ['entries written with pathlib', 'with zipfile.ZipFile(io.BytesIO(raw)) as z:\n    for i in z.infolist():\n        (Path("/srv") / i.filename).write_bytes(z.read(i))'],
  ])('keeps %s', async (_what, body) => {
    expect(await reported(body)).toBe(true);
  });

  it('keeps a parameter that has the name of an archive in another function', async () => {
    const first = 'import io, zipfile\nfrom fastapi import FastAPI, File, Query, UploadFile\napp = FastAPI()\n\n@app.post("/a")\nasync def a(file: UploadFile = File(...)):\n    data = io.BytesIO(await file.read())\n    return zipfile.ZipFile(data).testzip()\n\n';
    const both = `${first}@app.get("/b")\nasync def b(q: str = Query(""), data: str = ""):\n    return zipfile.ZipFile(data).testzip()\n`;
    const pathFlows = async (code: string) =>
      (await analyze(code, 'views.py', 'python')).taint.flows.filter((f) => f.sink_type === 'path_traversal');
    expect(await pathFlows(first)).toHaveLength(0);
    expect(await pathFlows(both)).toHaveLength(1);
  });
});
