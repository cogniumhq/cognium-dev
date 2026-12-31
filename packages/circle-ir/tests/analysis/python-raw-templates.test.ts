/** Python: a request value handed to a template that prints it with `|safe`. */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

const flask = (...rows: string[]) => ['from flask import Flask, request, render_template', 'app = Flask(__name__)', '', '@app.route("/find")', 'def find():', '    q = request.args.get("q")', ...rows.map(r => `    ${r}`), ''].join('\n');

async function xss(view: string, template: string, path = 'web/templates/list.html'): Promise<number[]> {
  const result = await analyzeProject([
    { filePath: 'web/app.py', code: view, language: 'python' },
    { filePath: path, code: template, language: 'html' },
  ]);
  const file = result.files.find(f => f.file === 'web/app.py');
  return (file?.analysis.taint.flows ?? []).filter(f => f.sink_type === 'xss').map(f => f.sink_line);
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('a value printed raw by a template', () => {
  it.each([
    ['a keyword argument', flask('return render_template("list.html", title="x", query=q)'), '<p>{{ query|safe }}</p>'],
    ['a call over several rows', flask('return render_template(', '    "list.html",', '    query=q,', ')'), '<p>{{ query | trim | safe }}</p>'],
    ['a value changed on the way', flask('text = q.strip()', 'return render_template("list.html", query="for " + text)').replace('", query', '", query'), '<p>{{- query|default("")|safe -}}</p>'],
  ])('reports %s', async (_name, view, template) => {
    expect(await xss(view, template)).toHaveLength(1);
  });

  it('reports a dictionary written in a Django view, on the row of the call', async () => {
    const view = 'from django.shortcuts import render\nfrom django.views.decorators.csrf import csrf_exempt\n\n@csrf_exempt\ndef find(request):\n    q = request.GET.get("q")\n    return render(request, "shop/list.html", {"title": "x", "query": q})\n';
    expect(await xss(view, '<p>{{ query|safe }}</p>', 'web/shop/templates/shop/list.html')).toEqual([7]);
  });

  it.each([
    ['a name that is escaped', 'query=q', '<p>{{ query }}</p>'],
    ['another name that is raw', 'query=q, note="x"', '<p>{{ query }} {{ note|safe }}</p>'],
    ['a filter that escapes', 'query=q', '<p>{{ query|e|safe }} {{ query|tojson|safe }} {{ query|clean|safe }}</p>'],
    ['a name the template sets', 'query=q', '{% for query in fixed %}{{ query|safe }}{% endfor %}'],
    ['a comment', 'query=q', '{# {{ query|safe }} #}<!-- {{ query|safe }} -->'],
    ['an escaped value', 'query=escape(q)', '<p>{{ query|safe }}</p>'],
    ['a fixed value', 'query="none", other=q', '<p>{{ query|safe }}</p>'],
  ])('is quiet for %s', async (_name, args, template) => {
    expect(await xss(flask(`return render_template("list.html", ${args})`).replace('import Flask', 'import escape, Flask'), template)).toEqual([]);
  });

  it('is quiet for a template of another name', async () => {
    expect(await xss(flask('return render_template("list.html", query=q)'), '<p>{{ query|safe }}</p>', 'web/templates/other-list.html')).toEqual([]);
  });

  it('takes the nearest of two templates with the same name', async () => {
    const result = await analyzeProject([
      { filePath: 'a/app.py', code: flask('return render_template("list.html", query=q)'), language: 'python' },
      { filePath: 'a/templates/list.html', code: '<p>{{ query }}</p>', language: 'html' },
      { filePath: 'b/templates/list.html', code: '<p>{{ query|safe }}</p>', language: 'html' },
    ]);
    expect(result.files.flatMap(f => f.analysis.taint.flows ?? []).filter(f => f.sink_type === 'xss')).toEqual([]);
  });
});
