/**
 * Python answers that a browser does not run as HTML: Django's `render(request,
 * template, context)` shortcut, and responses with a literal data content type.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const xss = async (code: string): Promise<number[]> => {
  const r = await analyze(code, 'views.py', 'python');
  const lines = [
    ...r.taint.flows.filter((f) => f.sink_type === 'xss').map((f) => f.sink_line),
    ...(r.findings ?? []).filter((f) => f.rule_id === 'xss').map((f) => f.line),
  ];
  return [...new Set(lines)].sort((a, b) => a - b);
};

const VIEW = `def checks(request):
    if request.GET.get("sort") in VALID:
        request.profile.sort = request.GET["sort"]
    ctx = {"page": "checks"}
`;

describe('Django render shortcut', () => {
  it.each([
    ['one line', 'from django.shortcuts import render\n', 'render'],
    ['among others', 'from django.shortcuts import get_object_or_404, render, redirect\n', 'render'],
    ['in parentheses', 'from django.shortcuts import (\n    redirect,  # login\n    render,\n)\n', 'render'],
    ['through the module', 'from django import shortcuts\n', 'shortcuts.render'],
  ])('does not report the request as HTML: %s', async (_name, head, call) => {
    expect(await xss(`${head}${VIEW}    return ${call}(request, "checks.html", ctx)\n`)).toEqual([]);
  });

  it('does not report it under another module\'s star import', async () => {
    expect(await xss(`from django.shortcuts import render\nfrom .models import *\n${VIEW}    return render(request, "checks.html", ctx)\n`)).toEqual([]);
  });

  it('does not report the shortcut when a call uses render= as a keyword', async () => {
    expect(await xss(`from django.shortcuts import render
helper(flag=True, render=False)
${VIEW}    return render(request, "checks.html", ctx)
`)).toEqual([]);
  });

  it('does not report the shortcut when dict() passes render= as a keyword', async () => {
    expect(await xss(`from django.shortcuts import render
opts = dict(debug=False, render=engine)
${VIEW}    return render(request, "checks.html", ctx)
`)).toEqual([]);
  });

  it.each([
    ['another shortcuts module', 'from app import shortcuts\nfrom django.shortcuts import redirect\n', 'shortcuts.render'],
    ['a later import', 'from django.shortcuts import render\nfrom app.html import render\n', 'render'],
    ['a later import under that name', 'from django.shortcuts import render\nfrom app.html import page as render\n', 'render'],
    ['a function in the file', 'from django.shortcuts import render\ndef render(html):\n    return html\n', 'render'],
    ['an assignment', 'from django.shortcuts import render\nrender = page.render\n', 'render'],
    ['a chained assignment', 'from django.shortcuts import render\nx = render = lambda html: html\n', 'render'],
    ['an import in a docstring', '"""\nfrom django.shortcuts import render\n"""\n', 'render'],
    ['an import in a comment', '# from django.shortcuts import render\n', 'render'],
  ])('keeps the finding with %s', async (_name, head, call) => {
    const code = `${head}def hello(request):\n    name = request.GET["name"]\n    return ${call}(name)\n`;
    expect(await xss(code)).toEqual([code.split('\n').length - 1]);
  });

  it('keeps a function of that name from elsewhere', async () => {
    expect(await xss(`from app.html import render\n${VIEW}    return render(request, "checks.html", ctx)\n`)).toEqual([6]);
  });

  it('keeps XSS when a typed parameter shadows the Django shortcut (#1800)', async () => {
    expect(await xss(`from django.shortcuts import render
def hello(request: object, render):
    name = request.GET["name"]
    return render(name)
`)).toEqual([4]);
  });

  it('keeps XSS when a typed default contains parentheses (#1800)', async () => {
    expect(await xss(`from django.shortcuts import render
def hello(request: object, render=str()):
    name = request.GET["name"]
    return render(name)
`)).toEqual([4]);
  });

  it('keeps XSS when an earlier typed default contains parentheses (#1800)', async () => {
    expect(await xss(`from django.shortcuts import render
def hello(timeout: int = int(1), render):
    name = request.GET["name"]
    return render(name)
`)).toEqual([4]);
  });

  it('keeps HTML built by hand in a view that also uses the shortcut', async () => {
    expect(await xss(`from django.http import HttpResponse
from django.shortcuts import render
def hello(request):
    name = request.GET["name"]
    return HttpResponse("<b>" + name + "</b>")
`)).toEqual([5]);
  });
});

const ANSWER = (ret: string): string => `from django.http import HttpResponse
def hello(request):
    name = request.GET["name"]
    ${ret}
`;

describe('Python answers with a data content type', () => {
  it.each([
    'return HttpResponse(f"hello {name}", content_type="text/plain")',
    "return HttpResponse('hello ' + name, content_type='text/plain; charset=utf-8')",
    'return Response("a," + name, mimetype="text/csv")',
    'return HttpResponse(\n        f"hello {name}",\n        content_type="text/plain",\n    )',
    'return HttpResponse("hello " + name, content_type="text/plain")  # not HTML',
  ])('does not report %s', async (ret) => {
    expect(await xss(ANSWER(ret))).toEqual([]);
  });

  it.each([
    'return HttpResponse(f"<b>{name}</b>")',
    'return HttpResponse(f"<b>{name}</b>", content_type="text/html")',
    'return HttpResponse(f"<b>{name}</b>", content_type="image/svg+xml")',
    'return HttpResponse(f"<b>{name}</b>", content_type=kind)',
    'return HttpResponse(f"<b>{name}</b>", content_type="text/plain, text/html")',
    'return HttpResponse(f"<b>{name}</b>", content_type="multipart/x-mixed-replace")',
    'return HttpResponse(f"<b>{name}</b>", content_type="unknown/unknown")',
    'return HttpResponse(name, content_type="text/plain") if raw else HttpResponse(f"<b>{name}</b>")',
    'return Response(f"<b>{name}</b>", headers={"content-type": "text/html"}, media_type="text/plain")',
    'return HttpResponse(f"<b>{name}</b>", **{"content_type": "text/plain"})',
    'return HttpResponse(wrap(f"<b>{name}</b>", content_type="text/plain"))',
    'return HttpResponse(f"<b>{name}</b>",  # was: content_type="text/plain",\n    )',
    `return HttpResponse(f"<b>{name}</b>, content_type='text/plain'")`,
  ])('still reports %s', async (ret) => {
    expect(await xss(ANSWER(ret))).toEqual([4]);
  });
});

const STREAM = (ret: string): string => `from django.http import HttpResponse
def metrics(request):
    key = request.GET["key"]

    def output():
        yield "up "
        for part in range(3):
            yield f"key {key}\\n"

    ${ret}
`;

describe('Python generator behind an answer', () => {
  it('does not report a local generator of a text answer', async () => {
    expect(await xss(STREAM('return HttpResponse(output(), content_type="text/plain")'))).toEqual([]);
  });

  it('does not take a function called output for an HTML writer', async () => {
    expect(await xss(`from django.http import HttpResponse
def metrics(request):
    key = request.GET["key"]
    def output(rows):
        yield f"key {rows}"
    return HttpResponse(output(key), content_type="text/plain")
`)).toEqual([]);
  });

  it.each([
    'return HttpResponse(output())',
    'return HttpResponse(output(), content_type="text/plain") if raw else HttpResponse(output())',
    'if request.GET.get("html"):\n        return HttpResponse(output())\n    return HttpResponse(output(), content_type="text/plain")',
    'body = output()\n    return HttpResponse(body, content_type="text/plain")',
  ])('still reports it with %s', async (ret) => {
    expect(await xss(STREAM(ret))).toContain(8);
  });

  it('still reports a generator that a decorator can hand on', async () => {
    expect(await xss(STREAM('return HttpResponse(output(), content_type="text/plain")').replace('    def output', '    @app.route("/x")\n    def output'))).toContain(9);
  });

  it('still reports a generator when a comment sits between decorator and def (#1802)', async () => {
    expect(await xss(STREAM('return HttpResponse(output(), content_type="text/plain")').replace(
      '    def output',
      '    @app.route("/x")\n    # handoff\n    def output',
    ))).toContain(10);
  });

  it('still reports a generator that other files can call', async () => {
    expect(await xss(`from django.http import HttpResponse
def output(request):
    key = request.GET["key"]
    yield f"<b>{key}</b>"
def metrics(request):
    return HttpResponse(output(request), content_type="text/plain")
`)).toContain(4);
  });
});
