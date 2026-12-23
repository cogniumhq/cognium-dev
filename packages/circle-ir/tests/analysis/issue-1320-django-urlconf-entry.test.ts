/**
 * cognium-dev#1320 — Django function-based views.
 *
 * 1. A view wired in a URLconf (`path("lab", views.lab)`) is an HTTP entry
 *    point. Before, a project that also had a decorated view (`@csrf_exempt`)
 *    had Python Tier-1 entry points, so the reachability gate dropped every
 *    finding in an undecorated view as unreachable.
 * 2. `request.COOKIES` (Django) is a cookie source, like Flask's
 *    `request.cookies`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

const VIEWS = [
  'import pickle',
  'from django.views.decorators.csrf import csrf_exempt',
  '',
  'def lab(request):',
  '    token = request.GET.get("token")',
  '    return pickle.loads(token)',
  '',
  '@csrf_exempt',
  'def other(request):',
  '    return 1',
  '',
].join('\n');

const flowsIn = (r: Awaited<ReturnType<typeof analyzeProject>>, file: string, sink: string) =>
  r.files
    .filter((f) => f.file === file)
    .flatMap((f) => f.analysis.taint.flows ?? [])
    .filter((f) => f.sink_type === sink);

describe('#1320 Django URLconf views are entry points', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('keeps a finding in a view named as module.func in urls.py', async () => {
    const urls = [
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      '    path("lab", views.lab, name="lab"),',
      '    path("other", views.other),',
      ']',
    ].join('\n');
    const r = await analyzeProject([
      { code: VIEWS, filePath: 'app/views.py', language: 'python' },
      { code: urls, filePath: 'app/urls.py', language: 'python' },
    ]);
    expect(flowsIn(r, 'app/views.py', 'deserialization')).toHaveLength(1);
  });

  it('keeps a finding in a view imported by name (re_path, absolute import)', async () => {
    const urls = [
      'from django.urls import re_path',
      'from app.views import lab, other',
      'urlpatterns = [re_path(r"^lab$", lab), re_path(r"^o$", other)]',
    ].join('\n');
    const r = await analyzeProject([
      { code: VIEWS, filePath: 'app/views.py', language: 'python' },
      { code: urls, filePath: 'app/urls.py', language: 'python' },
    ]);
    expect(flowsIn(r, 'app/views.py', 'deserialization')).toHaveLength(1);
  });

  it('still drops it when no URLconf routes the function', async () => {
    const urls = [
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [path("other", views.other)]',
    ].join('\n');
    const r = await analyzeProject([
      { code: VIEWS, filePath: 'app/views.py', language: 'python' },
      { code: urls, filePath: 'app/urls.py', language: 'python' },
    ]);
    expect(flowsIn(r, 'app/views.py', 'deserialization')).toHaveLength(0);
  });

  it('ignores a path() call in a file that does not import django.urls', async () => {
    const notUrls = [
      'from . import views',
      'from os import path',
      'x = path("lab", views.lab)',
    ].join('\n');
    const r = await analyzeProject([
      { code: VIEWS, filePath: 'app/views.py', language: 'python' },
      { code: notUrls, filePath: 'app/other.py', language: 'python' },
    ]);
    expect(flowsIn(r, 'app/views.py', 'deserialization')).toHaveLength(0);
  });
});

describe('#1320 Django request.COOKIES is a source', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('request.COOKIES.get reaching pickle.loads is deserialization', async () => {
    const code = [
      'import pickle',
      'def lab(request):',
      '    token = request.COOKIES.get("token")',
      '    return pickle.loads(token)',
    ].join('\n');
    const r = await analyze(code, 'views.py', 'python');
    expect((r.taint.flows ?? []).some((f) => f.sink_type === 'deserialization')).toBe(true);
  });

  it('request.COOKIES[...] concatenated into raw SQL is sql_injection', async () => {
    const code = [
      'def lab(request):',
      '    name = request.COOKIES["name"]',
      '    return User.objects.raw("SELECT * FROM u WHERE n=\'" + name + "\'")',
    ].join('\n');
    const r = await analyze(code, 'views.py', 'python');
    expect((r.taint.flows ?? []).some((f) => f.sink_type === 'sql_injection')).toBe(true);
  });
});
