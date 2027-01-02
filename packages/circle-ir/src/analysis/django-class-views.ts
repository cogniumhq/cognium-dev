/**
 * Django class-based views, as `django-view-without-auth` (pass 144, #2077)
 * needs them: which classes of a file are views, which of them change
 * something, which ask for a login, and which cannot be judged from the file.
 *
 * Classes of the Django REST framework are not read: one without
 * `permission_classes` gets `DEFAULT_PERMISSION_CLASSES` of the settings, which
 * the file does not show. Projects that ask for a login there still write
 * `IsAuthenticated` in some views, so a sibling proves nothing.
 */
import type { TypeInfo } from '../types/index.js';

export interface DjangoClassView {
  name: string;
  line: number;
  guarded: boolean;
  changing: boolean;
  /** Something about it is not known: a base of another file, a decorator, a check of its own. */
  unclear: boolean;
}

const READING_VIEWS = [
  'View', 'TemplateView', 'RedirectView', 'DetailView', 'ListView', 'FormView', 'ArchiveIndexView', 'YearArchiveView', 'MonthArchiveView',
  'WeekArchiveView', 'DayArchiveView', 'TodayArchiveView', 'DateDetailView',
];
const WRITING_VIEWS = ['CreateView', 'UpdateView', 'DeleteView'];
const HARMLESS_BASES: ReadonlySet<string> = new Set([
  'object', 'Generic', 'ContextMixin', 'TemplateResponseMixin', 'SingleObjectMixin', 'MultipleObjectMixin', 'SingleObjectTemplateResponseMixin',
  'MultipleObjectTemplateResponseMixin', 'FormMixin', 'ModelFormMixin', 'ProcessFormView', 'DeletionMixin', 'SuccessMessageMixin',
]);
const DJANGO_BASES: ReadonlySet<string> = new Set([...READING_VIEWS, ...WRITING_VIEWS]);
const WRITING_BASES: ReadonlySet<string> = new Set(WRITING_VIEWS);

/** `LoginRequiredMixin`, `PermissionRequiredMixin`, `StaffRequiredMixin`, `UserPassesTestMixin`. */
const GUARD_BASE_RE =
  /^(?:Login|Permission|Permissions|MultiplePermissions|Group|Role|Roles|Staff|StaffUser|Staffuser|Superuser|Admin|Auth|Authentication|Authenticated|User|Otp|OTP)Required(?:Mixin|View)?$|^(?:UserPassesTest|ObjectPermissionRequired|StaffOnly|AdminOnly|SuperuserOnly)Mixin$/;

const CHANGING_METHOD_RE = /^(?:post|put|patch|delete|form_valid)$/;

/** The class decides by itself who may call it. */
const OWN_CHECK_RE =
  /\brequest\.(?:user|auth|session)\b|\bdef\s+(?:dispatch|setup|test_func|has_permission|handle_no_permission)\b|\bPermissionDenied\b|\bHttpResponseForbidden\b|\b(?:HTTP_)?40[13](?:_\w+)?\b|\bHTTP_AUTHORIZATION\b|["']Authorization["']|["'](?:password|passwd|new_password|password1)["']|\bcheck_\w*(?:perm|auth|access)\w*\s*\(/;

const last = (name: string): string => name.split('[')[0]!.split('.').pop()!.trim();

export interface DecoratorJudge {
  isGuard(normalized: string): boolean;
  isHarmless(normalized: string): boolean;
}

const normalized = (name: string): string => last(name).replace(/_/g, '').toLowerCase();

/** The decorators that run around the view: `method_decorator([a, b(x)], name="dispatch")` names `a` and `b`. */
function decoratorNames(annotation: string): string[] {
  const own = /^[\w.]+/.exec(annotation)?.[0] ?? '';
  if (normalized(own) !== 'methoddecorator') return [normalized(own)];
  const names: string[] = [];
  let depth = 0;
  for (const m of annotation.slice(own.length).matchAll(/["'][^"']*["']|[()]|[\w.]+(=?)/g)) {
    if (m[0] === '(') depth++;
    else if (m[0] === ')') depth--;
    // At depth 1 stand the arguments of `method_decorator`; `name=` is no decorator.
    else if (depth === 1 && !m[1] && /^[A-Za-z_]/.test(m[0])) names.push(normalized(m[0]));
  }
  return names.length > 0 ? names : [''];
}

/** The function a call at `end` is given to: `guard` in `guard(` and in `guard("x")(`. */
function calledWith(code: string, end: number): string {
  let i = end - 1;
  while (i >= 0 && /\s/.test(code[i]!)) i--;
  if (code[i] !== '(') return '';
  i--;
  if (code[i] === ')') {
    let depth = 0;
    for (const stop = Math.max(0, i - 200); i > stop; i--) {
      if (code[i] === ')') depth++;
      else if (code[i] === '(' && --depth === 0) break;
    }
    i--;
  }
  const to = i + 1;
  while (i >= 0 && /\w/.test(code[i]!)) i--;
  return code.slice(i + 1, to);
}

export function djangoClassViews(types: readonly TypeInfo[], code: string, writes: RegExp, judge: DecoratorJudge): DjangoClassView[] {
  const lines = code.split('\n');
  const byName = new Map(types.map(t => [t.name, t]));
  const basesOf = (t: TypeInfo): string[] => [t.extends, ...t.implements].filter((b): b is string => !!b && !/=/.test(b)).map(last);
  const isBaseHere = new Set(types.flatMap(basesOf));
  // `path("…", login_required(NoteDelete.as_view()))`
  const wrappers = new Map<string, string[]>();
  for (const m of code.matchAll(/\b(\w+)\.as_view\(/g)) {
    const wrapper = calledWith(code, m.index);
    if (wrapper !== '' && !/^(?:path|re_path|url)$/.test(wrapper)) wrappers.set(m[1]!, [...(wrappers.get(m[1]!) ?? []), normalized(wrapper)]);
  }
  const views: DjangoClassView[] = [];

  for (const type of types) {
    // The class itself and those of its bases that the file holds.
    const chain: TypeInfo[] = [];
    const bases = new Set<string>();
    const open = [type];
    while (open.length > 0) {
      const t = open.pop()!;
      if (chain.includes(t)) continue;
      chain.push(t);
      for (const b of basesOf(t)) {
        const here = byName.get(b);
        if (here && here !== t) open.push(here);
        else bases.add(b);
      }
    }
    const names = [...bases];
    if (!names.some(b => DJANGO_BASES.has(b))) continue;

    const view: DjangoClassView = {
      name: type.name, line: type.start_line, guarded: names.some(b => GUARD_BASE_RE.test(b)),
      changing: names.some(b => WRITING_BASES.has(b)),
      unclear: isBaseHere.has(type.name) || names.some(b => !GUARD_BASE_RE.test(b) && !DJANGO_BASES.has(b) && !HARMLESS_BASES.has(b)),
    };
    for (const t of chain) {
      const text = lines.slice(t.start_line - 1, t.end_line).join('\n');
      if (OWN_CHECK_RE.test(text)) view.unclear = true;
      for (const n of t.annotations.flatMap(decoratorNames)) {
        if (judge.isGuard(n)) view.guarded = true;
        else if (!judge.isHarmless(n)) view.unclear = true;
      }
      for (const m of t.methods) {
        if (!CHANGING_METHOD_RE.test(m.name)) continue;
        if (writes.test(lines.slice(m.start_line - 1, m.end_line).join('\n'))) view.changing = true;
        for (const n of m.annotations.flatMap(decoratorNames)) {
          if (judge.isGuard(n)) view.guarded = true;
          else if (!judge.isHarmless(n)) view.unclear = true;
        }
      }
    }
    for (const wrapper of wrappers.get(type.name) ?? []) {
      if (judge.isGuard(wrapper)) view.guarded = true;
      else view.unclear = true;
    }
    views.push(view);
  }
  return views;
}
