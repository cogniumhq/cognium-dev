import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'django-view-without-auth';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { djangoViewWithoutAuth: true };
const run = async (code: string, file = 'notes/views.py') => hits(await analyze(code, file, 'python', on));

const HEAD = [
  'from django.contrib.auth.decorators import login_required',
  'from django.views.decorators.http import require_POST, require_http_methods',
  'from .models import Note',
  '',
];

const views = [
  ...HEAD,
  '@login_required',
  'def note_detail(request, pk):',
  '    return render(request, "note.html", {"note": Note.objects.get(pk=pk)})',
  '',
  '@require_POST',
  'def note_delete(request, pk):',
  '    Note.objects.filter(pk=pk).delete()',
  '    return redirect("notes")',
  '',
].join('\n');

describe('DjangoViewWithoutAuthPass (pass 144, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(views, 'notes/views.py', 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(views, 'notes/views.py', 'python', { ...on, disabledPasses: [RULE] });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a @require_POST view beside a @login_required view', async () => {
    const f = await run(views);
    expect(f.map((x) => x.line)).toEqual([10]);
    expect(f[0].cwe).toBe('CWE-306');
    expect(f[0].evidence).toMatchObject({ view: 'note_delete', guardedSibling: 'note_detail' });
  });

  it('reads require_http_methods and a request.method branch, and guards of several kinds', async () => {
    const code = [
      ...HEAD,
      '@permission_required("notes.change_note")',
      'def a(request): ...',
      '@require_http_methods(["GET", "POST"])',
      'def b(request): Note.objects.create(text="x")',
      '@require_http_methods(["GET"])',
      'def c(request): Note.objects.create(text="x")',
      'def d(request, pk):',
      '    if request.method == "POST":',
      '        Note.objects.filter(pk=pk).update(done=True)',
      '    return redirect("notes")',
      '@user_passes_test(lambda u: u.is_staff)',
      '@require_POST',
      'def e(request): Note.objects.all().delete()',
      '',
    ].join('\n');
    expect((await run(code)).map((x) => x.line)).toEqual([8, 11]);
  });

  it('stays quiet when no view is guarded, or only reads lack a guard', async () => {
    expect(await run(views.replace('@login_required\n', ''))).toHaveLength(0);
    const reads = [...HEAD, '@login_required', 'def a(request): ...', 'def b(request): ...', ''].join('\n');
    expect(await run(reads)).toHaveLength(0);
  });

  it('stays quiet when the view checks the caller, reads a password, or has an unknown decorator', async () => {
    for (const check of [
      '    if not request.user.is_authenticated: return redirect("login")',
      '    if not request.user.has_perm("notes.delete_note"): raise PermissionDenied',
      '    return HttpResponseForbidden()',
      '    pw = request.POST["password"]',
    ]) {
      expect(await run(views.replace('    Note.objects.filter(pk=pk).delete()', `${check}\n    Note.objects.filter(pk=pk).delete()`)), check).toHaveLength(0);
    }
    expect(await run(views.replace('@require_POST', '@csrf_exempt\n@require_POST'))).toHaveLength(0);
    expect(await run(views.replace('@require_POST', '@owner_required\n@require_POST'))).toHaveLength(0);
    expect((await run(views.replace('@require_POST', '@never_cache\n@require_POST'))).length).toBe(1);
  });

  it('stays quiet for public names, tests and migrations, and non-Django Python', async () => {
    for (const name of ['signup', 'login_view', 'password_reset', 'stripe_webhook', 'register']) {
      expect(await run(views.replace('def note_delete(', `def ${name}(`)), name).toHaveLength(0);
    }
    expect(await run(views, 'notes/tests/test_views.py')).toHaveLength(0);
    expect(await run(views, 'notes/migrations/0002_x.py')).toHaveLength(0);
    expect(await run(views.replace(/django/g, 'other'))).toHaveLength(0);
  });

  it('takes only whole guard names for a guard', async () => {
    for (const guard of ['@staff_member_required', '@otp_required', '@verified_email_required', '@ajax_login_required', '@require_login', '@superuser_required']) {
      expect((await run(views.replace('@login_required', guard))).map((x) => x.line), guard).toEqual([10]);
    }
    // A name that only shares a word with a guard is an unknown decorator: no guarded sibling, no finding.
    for (const other of ['@verify_signature_format', '@token_refresh', '@permission_classes([AllowAny])', '@cache_admin_page', '@protect_from_spam']) {
      expect(await run(views.replace('@login_required', other)), other).toHaveLength(0);
    }
  });

  it('stays quiet in a file of a project that requires a login by middleware (Django 5.1)', async () => {
    const notRequired = views.replace('@require_POST', '@login_not_required\n@require_POST');
    expect(await run(notRequired)).toHaveLength(0);
    expect(await run(`# MIDDLEWARE has LoginRequiredMiddleware\n${views}`)).toHaveLength(0);
  });

  it('stays quiet for a POST that writes nothing, and for a helper that a view of the file calls', async () => {
    const preview = views.replace('    Note.objects.filter(pk=pk).delete()\n', '    form = PreviewForm(request.POST)\n');
    expect(await run(preview)).toHaveLength(0);
    const context = views.replace('    Note.objects.filter(pk=pk).delete()\n', '    context.update({"form": PreviewForm(request.POST)})\n    context.update(**extra)\n');
    expect(await run(context)).toHaveLength(0);
    const queryset = views.replace('    Note.objects.filter(pk=pk).delete()\n', '    Note.objects.filter(pk=pk).update(done=True)\n');
    expect((await run(queryset)).length).toBe(1);
    const helper = [
      ...HEAD,
      'def note_form(request, note):',
      '    if request.method == "POST":',
      '        note.save()',
      '    return render(request, "form.html")',
      '',
      '@login_required',
      'def note_add(request):',
      '    return note_form(request, Note())',
      '',
    ].join('\n');
    expect(await run(helper)).toHaveLength(0);
  });

  it('ignores methods of classes (only module-level views are read)', async () => {
    const code = views + 'class NoteView(View):\n    def post(self, request):\n        pass\n';
    expect((await run(code)).map((x) => x.line)).toEqual([10]);
  });

  // 900 pairs: the analyzer suppresses a file with more than 1,000 findings (saturated-file).
  it('stays fast on a file of many views', async () => {
    const parts = [...HEAD];
    for (let i = 0; i < 900; i++) {
      parts.push('@login_required', `def show${i}(request, pk):`, '    return render(request, "n.html")', '');
      parts.push('@require_POST', `def drop${i}(request, pk):`, '    Note.objects.filter(pk=pk).delete()', '    return redirect("notes")', '');
    }
    const code = parts.join('\n');
    const t0 = Date.now();
    const f = await run(code);
    const ms = Date.now() - t0;
    expect(f).toHaveLength(900);
    expect(ms).toBeLessThan(30000);
  });
});
