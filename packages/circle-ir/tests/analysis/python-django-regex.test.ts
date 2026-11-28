/**
 * Django regex lookups (`__regex` / `__iregex`) with a pattern from the
 * request, and Python `re` patterns from the request: `redos` (CWE-1333)
 * flows from the request read to the call.
 *
 * Fixtures in `tests/fixtures/django-regex/`:
 *   - views_vulnerable.py — every FLAG line gives exactly one `redos` flow,
 *                           from the line marked as the source
 *   - views_safe.py       — `re.escape`, a lookup table with no regex entry,
 *                           an allow-listed lookup name, a constant pattern
 *                           or value, `icontains`: zero
 *   - search/             — the lookup name comes from `parse_filter`, imported
 *                           from a module whose table maps `~` to `regex`
 *   - search_safe/        — the same, with a table that has no regex entry
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { findDjangoRegexLookups, projectHelperResolver } from '../../src/analysis/python-django-regex.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/django-regex');
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');
const marked = (code: string, mark: string) => code.split('\n').flatMap((l, i) => (l.includes(mark) ? [i + 1] : []));
type R = Awaited<ReturnType<typeof analyze>>;
/** One `[source, sink]` per sink line: the first flow reported for it. */
const redosFlows = (r: R) => {
  const bySink = new Map<number, number>();
  for (const f of r.taint.flows ?? []) if (f.sink_type === 'redos' && !bySink.has(f.sink_line)) bySink.set(f.sink_line, f.source_line);
  return [...bySink].sort((a, b) => a[0] - b[0]).map(([sink, source]) => [source, sink]);
};

describe('Django regex lookups: the detector', () => {
  it.each([
    ['a keyword argument', "def v(request):\n    return A.objects.filter(title__regex=request.GET['q'])\n", [[2, 2]]],
    ['a related field', "def v(request):\n    q = request.POST.get('q')\n    return A.objects.exclude(author__name__iregex=q)\n", [[3, 2]]],
    ['inside Q', "def v(request):\n    q = request.GET['q']\n    return A.objects.filter(Q(title__regex=q) | Q(body__regex=q))\n", [[3, 2]]],
    ['a literal key in **{…}', "def v(request):\n    return A.objects.filter(**{'title__regex': request.GET['q']})\n", [[2, 2]]],
    ['the lookup name from the request', "def v(request):\n    op = request.GET['op']\n    v = request.GET['v']\n    return A.objects.filter(**{f'title__{op}': v})\n", [[4, 3]]],
    ['a table entry chosen by the request', "T = {'a': 'exact', 'b': 'iregex'}\ndef v(request):\n    op = T[request.GET['op']]\n    return A.objects.filter(**{f'title__{op}': request.GET['v']})\n", [[4, 4]]],
    ['split into a tuple', "def v(request):\n    field, op, value = request.GET['f'].split(':')\n    return A.objects.filter(**{f'{field}__{op}': value})\n", [[3, 2]]],
  ])('%s', (_label, code, expected) => {
    expect(findDjangoRegexLookups(code).map((r) => [r.sinkLine, r.sourceLine])).toEqual(expected);
  });

  it.each([
    ['re.escape on the value', "def v(request):\n    return A.objects.filter(title__regex=re.escape(request.GET['q']))\n"],
    ['a value through another function', "def v(request):\n    q = clean(request.GET['q'])\n    return A.objects.filter(title__regex=q)\n"],
    ['a table with no regex entry', "T = {'a': 'exact', 'b': 'icontains'}\ndef v(request):\n    op = T.get(request.GET['op'], 'exact')\n    return A.objects.filter(**{f'title__{op}': request.GET['v']})\n"],
    ['a lookup name checked against an allow-list', "def v(request):\n    op = request.GET['op']\n    if op not in ['exact', 'icontains']:\n        return None\n    return A.objects.filter(**{f'title__{op}': request.GET['v']})\n"],
    ['a constant lookup name', "def v(request):\n    op = 'icontains'\n    return A.objects.filter(**{f'title__{op}': request.GET['v']})\n"],
    ['a request value in another lookup', "def v(request):\n    return A.objects.filter(title__regex='^a', author=request.GET['a'])\n"],
    ['the request user, not request input', "def v(request):\n    return A.objects.filter(owner__regex=request.user.username)\n"],
    ['a value from another function', "def a(request):\n    q = request.GET['q']\ndef b(q):\n    return A.objects.filter(title__regex=q)\n"],
  ])('%s: none', (_label, code) => {
    expect(findDjangoRegexLookups(code)).toEqual([]);
  });

  it('resolves a helper imported from another module of the project', () => {
    const files = new Map([
      ['/p/app/views.py', fixture('search/views.py')],
      ['/p/app/filters.py', fixture('search/filters.py')],
    ]);
    const code = files.get('/p/app/views.py')!;
    expect(findDjangoRegexLookups(code)).toEqual([]);
    const found = findDjangoRegexLookups(code, projectHelperResolver('/p/app/views.py', code, files));
    expect(found.map((r) => [r.sinkLine, r.sourceLine])).toEqual([[marked(code, '# FLAG')[0], marked(code, '# SOURCE')[0]]]);
    // `from . import filters` and `import app.filters as filters`, called as `filters.parse_filter(…)`.
    for (const head of ['from . import filters', 'import app.filters as filters']) {
      const alt = code.replace('from .filters import parse_filter', head).replace('= parse_filter(', '= filters.parse_filter(');
      expect(findDjangoRegexLookups(alt, projectHelperResolver('/p/app/views.py', alt, files)).length).toBe(1);
    }
  });
});

describe('Django regex lookups and Python regex injection: analysis', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('views_vulnerable.py: one redos flow per FLAG line, from its source line', async () => {
    const code = fixture('views_vulnerable.py');
    const flows = redosFlows(await analyze(code, 'views.py', 'python'));
    const sinks = marked(code, '# FLAG');
    expect(flows.map(([, sink]) => sink)).toEqual(sinks);
    const sources = marked(code, 'SOURCE');
    expect(flows.map(([source]) => source)).toEqual(sources);
  });

  it('views_safe.py: no redos flow', async () => {
    expect(redosFlows(await analyze(fixture('views_safe.py'), 'views.py', 'python'))).toEqual([]);
  });

  it('re.compile / re.search with a request pattern are flows; re.escape is not', async () => {
    const code = [
      'import re',
      'from flask import request',
      'def a():',
      "    return re.compile(request.args['p'])",
      'def b():',
      "    p = request.args.get('p', '')",
      "    return re.search(p, 'text')",
      'def c():',
      "    return re.search(re.escape(request.args['p']), 'text')",
    ].join('\n');
    expect(redosFlows(await analyze(code, 'app.py', 'python'))).toEqual([[4, 4], [6, 7]]);
  });

  it('a helper in another module: the project step adds the flow (search/), and not for a table with no regex entry (search_safe/)', async () => {
    for (const [dir, expected] of [['search', 1], ['search_safe', 0]] as const) {
      const files = ['views.py', 'filters.py', '__init__.py'].map((f) => ({
        code: fixture(`${dir}/${f}`), filePath: `/p/${dir}/${f}`, language: 'python' as const,
      }));
      const project = await analyzeProject(files);
      const views = project.files.find((f) => f.file.endsWith('views.py'))!.analysis;
      const flows = redosFlows(views);
      expect(flows.length).toBe(expected);
      if (expected) {
        const code = fixture(`${dir}/views.py`);
        expect(flows).toEqual([[marked(code, '# SOURCE')[0], marked(code, '# FLAG')[0]]]);
      }
    }
  });
});
