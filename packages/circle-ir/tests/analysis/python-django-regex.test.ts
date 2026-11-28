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

/**
 * A query-language module (a PLY lex / yacc grammar, after the PLY docs)
 * builds `Q(**{f'{name}__{op}': value})` from the tokens of its input, with an
 * operator table that maps `=~` to `regex`. A view hands request text to a
 * static method of a class in another module, which filters with the parsed
 * `Q`.
 */
describe('Django regex lookups through a query-language module', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const grammarModule = (opts: { regex?: boolean; escape?: boolean } = {}): string => [
    ...(opts.escape ? ['import re'] : []),
    'import ply.lex as lex',
    'import ply.yacc as yacc',
    'from django.db.models import Q',
    '',
    "target_model = 'note'",
    "tokens = ('NAME', 'OP', 'STRING', 'AND')",
    'OPERATORS = {',
    "    '=': 'exact',",
    "    '~': 'icontains',",
    ...(opts.regex === false ? [] : ["    '=~': 'regex',", "    '=~*': 'iregex',"]),
    '}',
    "t_AND = r'&&'",
    "t_ignore = ' \\t'",
    '',
    'def t_OP(t):',
    "    r'=~\\*|=~|=|~'",
    '    t.value = OPERATORS[t.value]',
    '    return t',
    '',
    'def t_NAME(t):',
    "    r'[a-z_]+'",
    '    return t',
    '',
    'def t_STRING(t):',
    '    r\'"[^"]*"\'',
    '    t.value = t.value[1:-1]',
    '    return t',
    '',
    'def p_clause_and(p):',
    "    'clause : clause AND clause'",
    '    p[0] = p[1] & p[3]',
    '',
    'def p_clause_term(p):',
    "    'clause : NAME OP STRING'",
    '    name, op, value = p[1], p[2], p[3]',
    `    p[0] = Q(**{f'{name}__{op}': ${opts.escape ? 're.escape(value)' : 'value'}})`,
    '',
    '_lexer = lex.lex()',
    '_yacc = yacc.yacc()',
    '',
    'def build(text):',
    '    return _yacc.parse(text, lexer=_lexer)',
  ].join('\n');
  const facade = [
    'from . import grammar',                                                                    // 1
    'from .models import Note, Tag',                                                            // 2
    '',                                                                                         // 3
    "models_by_name = {'note': Note, 'tag': Tag}",                                              // 4
    '',                                                                                         // 5
    'class QueryFacade:',                                                                       // 6
    '    @staticmethod',                                                                        // 7
    '    def run(text, limit):',                                                                // 8
    '        cond = grammar.build(text)',                                                       // 9
    '        return models_by_name[grammar.target_model].objects.filter(cond).order_by("id")',  // 10
  ].join('\n');
  const views = (arg: string): string => [
    'import re',                                                           // 1
    'from django.http import JsonResponse',                                // 2
    'from django.views.generic import View',                               // 3
    'from .facade import QueryFacade',                                     // 4
    '',                                                                    // 5
    'class LookupView(View):',                                             // 6
    '    def post(self, request):',                                        // 7
    `        result = QueryFacade.run(${arg}, 50)`,                        // 8
    '        return JsonResponse({"results": [str(r) for r in result]})',  // 9
  ].join('\n');
  const project = (grammar: string, view: string) => analyzeProject([
    { code: view, filePath: '/p/search/views.py', language: 'python' },
    { code: facade, filePath: '/p/search/facade.py', language: 'python' },
    { code: grammar, filePath: '/p/search/grammar.py', language: 'python' },
    { code: '', filePath: '/p/search/__init__.py', language: 'python' },
  ]);
  const redosPaths = (r: Awaited<ReturnType<typeof analyzeProject>>) => r.taint_paths
    .filter((p) => p.sink.type === 'redos')
    .map((p) => [p.source.file.split('/').pop(), p.source.line, p.sink.file.split('/').pop(), p.sink.line, p.sink.cwe]);

  it('the request text reaches .filter(cond) through a static method and the query-language module', async () => {
    const r = await project(grammarModule(), views("request.POST['q']"));
    expect(redosPaths(r)).toEqual([['views.py', 8, 'facade.py', 10, 'CWE-1333']]);
    const front = r.files.find((f) => f.file.endsWith('facade.py'))!.analysis;
    expect(front.taint.flows.filter((f) => f.sink_type === 'redos').map((f) => [f.source_file, f.source_line, f.sink_line]))
      .toEqual([['/p/search/views.py', 8, 10]]);
  });

  it('the query-language module called in the view itself: an in-file flow from the request read', async () => {
    const view = [
      'from django.http import JsonResponse',
      'from . import grammar',
      'from .models import Note',
      'def search(request):',
      "    cond = grammar.build(request.GET.get('q', ''))",
      '    return JsonResponse({"n": Note.objects.filter(cond).count()})',
    ].join('\n');
    const r = await analyzeProject([
      { code: view, filePath: '/p/search/views.py', language: 'python' },
      { code: grammarModule(), filePath: '/p/search/grammar.py', language: 'python' },
      { code: '', filePath: '/p/search/__init__.py', language: 'python' },
    ]);
    expect(redosFlows(r.files.find((f) => f.file.endsWith('views.py'))!.analysis)).toEqual([[5, 6]]);
  });

  it('no flow: an operator table without regex, re.escape on the parsed value, re.escape at the caller', async () => {
    expect(redosPaths(await project(grammarModule({ regex: false }), views("request.POST['q']")))).toEqual([]);
    expect(redosPaths(await project(grammarModule({ escape: true }), views("request.POST['q']")))).toEqual([]);
    expect(redosPaths(await project(grammarModule(), views("re.escape(request.POST['q'])")))).toEqual([]);
  });

  it('no sink when the query-language module is not part of the analysis', async () => {
    const r = await analyze(facade, 'facade.py', 'python');
    expect(r.taint.sinks.filter((s) => s.type === 'redos')).toEqual([]);
  });
});
