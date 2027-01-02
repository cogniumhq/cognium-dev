import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Python calls named like a sink that what is written at them makes harmless, and near misses. */
describe('Python calls that are harmless as written', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (code: string): Promise<string[]> => (await analyze(code, 'app/views.py', 'python')).taint.sinks.map(s => s.type);
  const django = 'from django.shortcuts import get_object_or_404, redirect\nfrom django.urls import reverse\nfrom app.models import Item\n\ndef view(request, pk):\n    name = request.POST["name"]\n';
  const flask = 'from flask import Flask, redirect, request\nfrom app.models import Item\nfrom app import settings\n\ndef view():\n    name = request.args["name"]\n';

  it.each([
    ['a path with a value in it', `${django}    return redirect(f"/items/{name}/edit")`],
    ['a path joined to a value', `${django}    return redirect("/items/" + name)`],
    ['a path with %', `${django}    return redirect("/items/%s" % name)`],
    ['a path with format', `${flask}    return redirect("/items/{}".format(name))`],
    ['a path on a written host', `${flask}    return redirect(f"https://shop.example/items/{name}")`],
    ['an address of the settings', `${flask}    return redirect(f"{settings.SITE_URL}/items/{name}")`],
    ['a path kept in a name', `${flask}    target = "/items?name=" + name\n    return redirect(target)`],
    ['a route with a query', `${django}    return redirect("{}?{}".format(reverse("items"), name))`],
    ['a route with a query in an f-string', `${django}    return redirect(f"{reverse('items')}?name={name}")`],
    ['a route in a name with a query', `${django}    url = reverse("items")\n    url += "?name=" + name\n    return redirect(url)`],
    ['one of two paths', `${flask}    return redirect("/a?x=" + name if name else "/b")`],
    ['the page of a record', `${django}    item = get_object_or_404(Item, name=name)\n    return redirect(item)`],
    ['the path of a record', `${django}    item = Item.objects.filter(name=name).first()\n    return redirect(item.local_path)`],
    ['the address a record gives', `${django}    item = make(name)\n    return redirect(item.get_absolute_url())`],
    ['another redirect class', 'from starlette.responses import RedirectResponse\n\n@app.get("/x")\ndef view(name: str):\n    return RedirectResponse(url=f"/items/{name}")'],
  ])('redirect to %s', async (_what, code) => {
    expect(await sinks(code)).not.toContain('open_redirect');
  });

  it.each([
    ['a value', `${django}    return redirect(name)`],
    ['a value after one slash', `${django}    return redirect(f"/{name}")`],
    ['a value joined to one slash', `${flask}    return redirect("/" + name)`],
    ['a value after a slash and a backslash', `${flask}    return redirect("/\\\\" + name)`],
    ['a value after a scheme', `${flask}    return redirect("https://" + name)`],
    ['a value that goes on with the host', `${flask}    return redirect(f"https://shop.example{name}")`],
    ['a value that goes on with the host of the settings', `${flask}    return redirect(f"{settings.SITE_URL}{name}")`],
    ['a value after a route', `${django}    return redirect(reverse("items") + name)`],
    ['a value or a path', `${flask}    return redirect(name or "/")`],
    ['a name that is a path in one branch only', `${flask}    target = "/items"\n    if name:\n        target = name\n    return redirect(target)`],
    ['a name with a value in front', `${flask}    target = "/items"\n    target = name + target\n    return redirect(target)`],
    ['the address a record holds', `${django}    item = get_object_or_404(Item, name=name)\n    return redirect(item.website_url)`],
    ['a field written before', `${django}    item = get_object_or_404(Item, name=name)\n    item.path = name\n    return redirect(item.path)`],
    ['a record that a form fills', `${django}    item = get_object_or_404(Item, name=name)\n    form = ItemForm(request.POST, instance=item)\n    form.is_valid()\n    return redirect(item.path)`],
    ['a function of the same name', 'from flask import Flask, redirect, request\n\ndef reverse(x):\n    return request.args["next"]\n\ndef view():\n    return redirect(f"{reverse(\'items\')}?a=" + request.args["a"])'],
  ])('stays reported: redirect to %s', async (_what, code) => {
    expect(await sinks(code)).toContain('open_redirect');
  });

  const pil = 'from io import BytesIO\nfrom PIL import Image\nfrom flask import request\n\n';
  it.each([
    ['an upload', `${pil}def view():\n    photo = request.files["photo"]\n    return Image.open(photo)`],
    ['an upload of Django', `${pil}def view(request):\n    return Image.open(request.FILES.get("photo"))`],
    ['the stream of an upload', `${pil}def view():\n    return Image.open(request.files["photo"].stream)`],
    ['bytes in memory', `${pil}def view():\n    return Image.open(BytesIO(request.data))`],
    ['an upload of FastAPI', `${pil}@app.post("/x")\ndef view(photo: UploadFile):\n    return Image.open(photo.file)`],
  ])('no path: %s', async (_what, code) => {
    expect(await sinks(code)).not.toContain('path_traversal');
  });

  it.each([
    ['the name of an upload', `${pil}def view():\n    photo = request.files["photo"]\n    return Image.open("/srv/" + photo.filename)`],
    ['a name out of the form', `${pil}def view():\n    return Image.open(request.form["photo"])`],
    ['a name that is an upload in one branch only', `${pil}def view():\n    photo = request.files["photo"]\n    if request.args.get("path"):\n        photo = request.args["path"]\n    return Image.open(photo)`],
    ['an archive whose entries name the files', `${flask}    with zipfile.ZipFile(io.BytesIO(request.get_data())) as z:\n        for n in z.namelist():\n            with open(os.path.join("/srv", n), "wb") as f:\n                f.write(z.read(n))\n    return ""`],
  ])('stays reported: %s', async (_what, code) => {
    expect(await sinks(code)).toContain('path_traversal');
  });

  it('a template of Django escapes, one of Jinja may not', async () => {
    const body = 'def view(request):\n    template = get_template("a.html")\n    return HttpResponse(template.render({"q": request.GET["q"]}))';
    const head = 'from django.http import HttpResponse\n';
    const rendered = async (code: string) => (await analyze(code, 'app/views.py', 'python')).taint.sinks.filter(s => s.type === 'xss' && s.method === 'render').length;
    expect(await rendered(`${head}from django.template.loader import get_template\n\n${body}`)).toBe(0);
    expect(await rendered(`${head}from app.pages import get_template\n\n${body}`)).toBeGreaterThan(0);
  });

  it('keys of the cache of Django are no query; a collection of that name is', async () => {
    const body = 'def view(request):\n    cache.delete_many([request.GET["k"]])';
    expect(await sinks(`from django.core.cache import cache\n\n${body}`)).not.toContain('nosql_injection');
    expect(await sinks(`from app.db import cache\n\n${body}`)).toContain('nosql_injection');
  });

  const files = 'import os, shutil, tempfile, uuid\nfrom pathlib import Path\nfrom flask import current_app, request\n\ndef view():\n    name = request.form["name"]\n    data = request.get_data()\n';
  it.each([
    ['a new temporary file', '    with tempfile.NamedTemporaryFile(delete=False) as t:\n        pass\n    open(t.name, "wb").write(data)'],
    ['a file in a new folder', '    folder = tempfile.mkdtemp()\n    path = os.path.join(folder, "in.bin")\n    open(path, "wb").write(data)'],
    ['a file in a folder of the block', '    with tempfile.TemporaryDirectory() as folder:\n        open(Path(folder) / "in.bin", "wb").write(data)'],
    ['mkstemp', '    fd, path = tempfile.mkstemp(suffix=".bin")\n    open(path, "wb").write(data)\n    os.unlink(path)'],
    ['a random name with the ending of the upload', '    ext = os.path.splitext(name)[1]\n    path = os.path.join(current_app.config["UPLOADS"], f"{uuid.uuid4().hex}{ext}")\n    open(path, "wb").write(data)'],
    ['a number as the only variable part', '    n = int(name)\n    open(f"/data/{n}.bin").read()'],
    ['a written path', '    open("/data/last.bin", "wb").write(data)'],
  ])('a path of the program: %s', async (_what, body) => {
    expect(await sinks(files + body)).not.toContain('path_traversal');
  });

  it.each([
    ['a name in a new folder', '    with tempfile.TemporaryDirectory() as folder:\n        open(os.path.join(folder, name), "wb").write(data)'],
    ['a temporary file whose ending is given', '    fd, path = tempfile.mkstemp(suffix=name)\n    open(path, "wb").write(data)'],
    ['a temporary file in a folder that is given', '    path = os.path.join(tempfile.mkdtemp(dir=name), "a")\n    open(path, "wb").write(data)'],
    ['a random name behind a given one', '    open(f"/data/{name}/{uuid.uuid4()}", "wb").write(data)'],
    ['the first part of a split name', '    base = os.path.splitext(name)[0]\n    open(f"/data/{base}.bin", "wb").write(data)'],
    ['a name that is temporary in one branch only', '    path = tempfile.mktemp()\n    if name:\n        path = name\n    open(path, "wb").write(data)'],
    ['one that is given in the block', '    with tempfile.TemporaryDirectory() as folder:\n        folder = name\n        open(folder + "/a", "wb").write(data)'],
  ])('stays reported: %s', async (_what, body) => {
    expect(await sinks(files + body)).toContain('path_traversal');
  });

  describe('a name in capitals', () => {
    const head = 'import os, sys\nfrom flask import Flask, redirect, request\nfrom app import settings\n\nDATA = "/data/"\nSITE = "https://a.example"\n\n';
    const view = (...body: string[]): string => `${head}def view(name):\n${body.map(l => `    ${l}`).join('\n')}\n`;

    it.each([
      ['a path made of a request value', view('PATH = "/data/" + request.args["f"]', 'return open(PATH).read()'), 'path_traversal'],
      ['a request value', view('TARGET = request.args["d"]', 'os.remove(TARGET)'), 'path_traversal'],
      ['one letter', view('F = request.args["d"]', 'os.remove(F)'), 'path_traversal'],
      ['a path made of a parameter', view('PATH = "/data/" + name', 'return open(PATH).read()'), 'path_traversal'],
      ['a parameter', `${head}def view(PATH):\n    return open(PATH).read()\n`, 'path_traversal'],
      ['a loop', view('for F in request.args.getlist("f"):', '    os.remove(F)'), 'path_traversal'],
      ['a field another method sets', `${head}class A:\n    def set(self, name):\n        self.PATH = name\n    def read(self):\n        return open(self.PATH).read()\n`, 'path_traversal'],
      ['the start of an address', view('URL = request.args["f"]', 'return redirect(URL + "/a")'), 'open_redirect'],
      ['an address in a text', view('BASE = request.args["f"]', 'return redirect(f"{BASE}/home")'), 'open_redirect'],
    ])('that holds %s is no constant', async (_what, code, type) => {
      expect(await sinks(code)).toContain(type);
    });

    it.each([
      ['a constant of the file', view('return open(DATA).read()'), 'path_traversal'],
      ['a constant of the settings', view('return open(settings.DATA_FILE).read()'), 'path_traversal'],
      ['a local with a written path', view('PATH = DATA + "a.txt"', 'return open(PATH).read()'), 'path_traversal'],
      ['the address of the site', view('return redirect(SITE + "/a?b=" + request.args["f"])'), 'open_redirect'],
    ])('that is %s stays quiet', async (_what, code, type) => {
      expect(await sinks(code)).not.toContain(type);
    });
  });

  it('looks a function through once for its names', async () => {
    const code = 'BASE = "/data"\n\ndef view():\n' + Array.from({ length: 2000 }, (_, i) => `    open(BASE + "/a${i}")\n`).join('');
    const start = Date.now();
    expect(await sinks(code)).not.toContain('path_traversal');
    expect(Date.now() - start).toBeLessThan(8000);
  });
});
