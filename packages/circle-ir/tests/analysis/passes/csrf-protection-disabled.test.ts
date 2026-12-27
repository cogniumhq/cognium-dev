/**
 * Tests for csrf-protection-disabled (CWE-352, category: security).
 *
 * The pass deliberately detects only EXPLICIT disabling, never the absence
 * of CSRF protection — an absence check fires on every handler that is not
 * a form POST. The negative cases here are what keep that boundary honest.
 */
import { describe, it, expect } from 'vitest';
import { CsrfProtectionDisabledPass } from '../../../src/analysis/passes/csrf-protection-disabled-pass.js';
import { makeIR, makeCtx } from './_pass-fixtures.js';

const run = (code: string, language: string) => {
  const file = language === 'java' ? 'Security.java' : 'views.py';
  const ir = makeIR({
    meta: { circle_ir: '3.0', file, language, loc: code.split('\n').length, hash: '' },
  });
  const ctx = makeCtx(ir, code, language);
  new CsrfProtectionDisabledPass().run(ctx);
  return ctx;
};

describe('CsrfProtectionDisabledPass', () => {
  describe('Java / Spring Security', () => {
    it('flags the chained http.csrf().disable() form', () => {
      const ctx = run('protected void configure(HttpSecurity http) {\n  http.csrf().disable();\n}', 'java');
      expect(ctx.findings).toHaveLength(1);
      expect(ctx.findings[0].cwe).toBe('CWE-352');
      expect(ctx.findings[0].severity).toBe('critical');
      expect(ctx.findings[0].line).toBe(2);
    });

    it('flags the lambda DSL form', () => {
      const ctx = run('http.csrf(csrf -> csrf.disable());', 'java');
      expect(ctx.findings).toHaveLength(1);
    });

    it('flags the method-reference form', () => {
      const ctx = run('http.csrf(AbstractHttpConfigurer::disable);', 'java');
      expect(ctx.findings).toHaveLength(1);
    });

    it('flags a null csrfTokenRepository, which neuters the repo', () => {
      const ctx = run('http.csrf().csrfTokenRepository(null);', 'java');
      expect(ctx.findings.length).toBeGreaterThanOrEqual(1);
    });

    it('does not flag CSRF configured but left enabled', () => {
      const ctx = run('http.csrf(csrf -> csrf.csrfTokenRepository(repo));', 'java');
      expect(ctx.findings).toHaveLength(0);
    });

    it('does not flag an unrelated disable() call', () => {
      // `.cors().disable()` is a different control entirely.
      const ctx = run('http.cors().disable();', 'java');
      expect(ctx.findings).toHaveLength(0);
    });
  });

  describe('Python / Django', () => {
    it('flags the @csrf_exempt decorator', () => {
      const ctx = run('@csrf_exempt\ndef transfer(request):\n    pass', 'python');
      expect(ctx.findings).toHaveLength(1);
      expect(ctx.findings[0].line).toBe(1);
    });

    it.each([
      ['request.user', '@csrf_exempt\ndef v(request):\n    pay(request.user)'],
      ['another name for the request', '@csrf_exempt\ndef v(req, pk):\n    req.session["n"] = pk'],
      ['a cookie', '@csrf_exempt\nasync def v(request):\n    x = 1\n\n    return go(request.COOKIES["sid"])'],
      ['a login decorator above', '@login_required\n@csrf_exempt\ndef v(request):\n    pass'],
      ['a login decorator below', '@csrf_exempt\n@require_POST\n@permission_required("a.b")\ndef v(request):\n    pass'],
      ['a method', 'class V(View):\n    @csrf_exempt\n    def post(self, request):\n        pay(self.request.user)'],
      ['a signature over several lines', '@csrf_exempt\ndef v(\n    request: HttpRequest,\n    pk: int,\n) -> HttpResponse:\n    pay(request.user)'],
      ['a text with the user in it', '@csrf_exempt\ndef v(request):\n    return save(f"{request.user.id}")'],
      ['a query text before it', '@csrf_exempt\ndef v(request):\n    q = """\nSELECT 1\n"""\n    return save(q, request.user)'],
      ['a helper in the file', '@csrf_exempt\ndef v(request, pk):\n    return _save(pk, request)\n\ndef _save(pk, req):\n    pay(req.user, pk)'],
      ['a call that reads the user', '@csrf_exempt\ndef v(request):\n    return save(get_user(request))'],
      ['a login of its own', '@csrf_exempt\ndef v(request):\n    login(request, find(request.POST["name"]))'],
      ['a name for the user', '@csrf_exempt\ndef v(request):\n    return save(getattr(request, "user", None))'],
      ['a login decorator of the project', '@csrf_exempt\n@require_login\ndef v(request):\n    pass'],
      ['a helper given the request by name', '@csrf_exempt\ndef v(request, pk):\n    return _save(pk, req=request)\n\ndef _save(pk, req):\n    pay(req.user, pk)'],
      ['a helper called over several lines', '@csrf_exempt\ndef v(request):\n    return _save(\n        max(1, 2),\n        request,\n    )\n\ndef _save(n, req):\n    pay(req.user, n)'],
      ['a class of the file that gets the request', '@csrf_exempt\ndef v(request):\n    return Saver(request).run()\n\nclass Saver:\n    def __init__(self, request):\n        self.user = request.user'],
      ['an admin decorator', '@csrf_exempt\n@admin_only\ndef v(request):\n    pass'],
      ['the cookie header', '@csrf_exempt\ndef v(request):\n    return go(request.META["HTTP_COOKIE"])'],
      ['a decorator above over several lines', '@user_passes_test(\n    lambda u: u.is_staff,\n)\n@csrf_exempt\ndef v(request):\n    pass'],
      ['a comment between decorators', '@login_required\n# why\n@csrf_exempt\ndef v(request):\n    pass'],
      ['another method of a class exempted at dispatch', 'class V(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\n    def post(self, request):\n        pay(request.user)'],
      ['a login mixin', 'class V(LoginRequiredMixin, View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)'],
      ['a base class in the file', 'class Base(View):\n    def save(self):\n        pay(self.request.user)\n\nclass V(Base):\n    @csrf_exempt\n    def post(self, request):\n        self.save()'],
      ['a decorator of the file', 'def guarded(f):\n    def inner(request):\n        if request.user.is_active:\n            return f(request)\n    return inner\n\n@guarded\n@csrf_exempt\ndef v(request):\n    pass'],
      ['a login check in the list of addresses', '@csrf_exempt\ndef v(request):\n    pass\n\nurlpatterns = [path("v", login_required(v))]'],
      ['a login check put around it later', '@csrf_exempt\ndef v(request):\n    pass\n\nv = user_passes_test(is_ok)(v)'],
      ['a helper with brackets in its signature', '@csrf_exempt\ndef v(request):\n    return a(1, request)\n\ndef a(n: Dict[str, int] = (1, 2), r=None):\n    pay(r.user)'],
      ['an object of a class of the file', '@csrf_exempt\ndef v(request):\n    return saver.run(request)\n\nclass Saver:\n    def run(self, r):\n        pay(r.user)\n\nsaver = Saver()'],
      ['a helper given to another call', '@csrf_exempt\ndef v(request):\n    return sync_to_async(_s)(request)\n\ndef _s(r):\n    pay(r.user)'],
      ['the request among other values', '@csrf_exempt\ndef v(request):\n    r, n = request, 1\n    pay(r.user, n)'],
      ['the user on the next row', '@csrf_exempt\ndef v(request):\n    pay(request\n        .user)'],
      ['the cookie header by get', '@csrf_exempt\ndef v(request):\n    go(request.META.get("HTTP_COOKIE"))'],
      ['a helper called in an argument of the same name', '@csrf_exempt\ndef v(request):\n    go(\n        owner=owner(request),\n    )\n\ndef owner(r):\n    return r.user'],
      ['a REST view with SessionAuthentication and IsAuthenticated', "class V(APIView):\n    authentication_classes = [SessionAuthentication]\n    permission_classes = [IsAuthenticated]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with SessionAuthentication only', "class V(APIView):\n    authentication_classes = (authentication.SessionAuthentication,)\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with IsAuthenticated only', "class V(APIView):\n    permission_classes = [IsAuthenticated]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with the default sign-in', "class V(APIView):\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with APIView imported as an alias', "from rest_framework.views import APIView as Base\n\nclass V(Base):\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view that takes a token or the session', "class V(APIView):\n    authentication_classes = [\n        TokenAuthentication,\n        SessionAuthentication,\n    ]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with a token out of a cookie', "class V(APIView):\n    authentication_classes = [JWTCookieAuthentication]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST function view', "@csrf_exempt\n@api_view(['POST'])\ndef v(request):\n    send(request.data)"],
      ['a class built on it', "class Base(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\nclass Pay(Base):\n    def post(self, request):\n        pay(request.user)"],
      ['a class two steps down', "class Base(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\nclass Mid(Base):\n    pass\n\nclass Pay(Mid):\n    def post(self, request):\n        pay(request.user)"],
      ['a class built on it behind a login', "class Base(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\nclass Pay(Base):\n    def post(self, request):\n        pay(request.POST)\n\npay = login_required(Pay.as_view())"],
      ['another name behind a login', "@csrf_exempt\ndef v(request):\n    return save(request)\n\nw = v\nurls = [path('x', login_required(w))]"],
      ['unpack into another name behind a login (#1825)', "@csrf_exempt\ndef v(request):\n    return save(request.body)\n\nw, x = v, 2\nurls = [path('x', login_required(w))]"],
      ['a login put on a class by method_decorator', "class V(View):\n    @csrf_exempt\n    def post(self, request):\n        return save(request)\n\nW = method_decorator(login_required, name='dispatch')(V)"],
      ['a REST view with its bases on several rows', "class V(\n    Mixin,\n    APIView,\n):\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view with a class built on it that takes a token', "class V(APIView):\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)\n\nclass W(V):\n    authentication_classes = [TokenAuthentication]"],
      ['a REST view that names another view with a token', "class V(APIView):\n    @csrf_exempt\n    def post(self, request):\n        return W().post(request)\n\nclass W(APIView):\n    authentication_classes = [TokenAuthentication]"],
      ['a function of the project imported as a login decorator', "from app.auth import need_user as login_required\n\n@login_required\n@csrf_exempt\ndef v(request):\n    return save(request)"],
      ['a class of the project imported as a REST view', "from app.views import Base as APIView\n\nclass V(APIView):\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a login decorator under another name', "from django.contrib.auth.decorators import (\n    login_required as lr,\n)\n\n@lr\n@csrf_exempt\ndef v(request):\n    return save(request)"],
      ['a session sign-in under another name', "class V(APIView):\n    authentication_classes = [Token]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)\n\nfrom rest_framework.authentication import SessionAuthentication as Token"],
      ['a token under another name in one branch, a session in the other', "try:\n    from app.a import SessionAuthentication as Auth\nexcept ImportError:\n    from rest_framework.authentication import TokenAuthentication as Auth\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a token first, a session in the other branch', "try:\n    from rest_framework.authentication import TokenAuthentication as Auth\nexcept ImportError:\n    from app.a import SessionAuthentication as Auth\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a cookie sign-in in the other branch', "if X:\n    from app.a import CookieAuth as Auth\nelse:\n    from rest_framework.authentication import TokenAuthentication as Auth\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a token name that is set again', "from rest_framework.authentication import TokenAuthentication as Auth\nAuth = pick()\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a token name that another function imports', "from app.a import Auth\n\ndef f():\n    from rest_framework.authentication import TokenAuthentication as Auth\n    return Auth\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a token imported as user', "from app.m import Token as user\n\n@csrf_exempt\ndef v(request):\n    return save(getattr(request, \"user\"))"],
      ['a token of the staff under a name that is set again', "from app.a import StaffTokenAuthentication as Auth\nAuth = pick()\n\nclass V(APIView):\n    authentication_classes = [Auth]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a function imported as user', "from app.m import get_user as user\n\n@csrf_exempt\ndef v(request):\n    return save(getattr(request, \"user\"))"],
      ['a name of the REST framework under another name, with a token', "from rest_framework.decorators import api_view, authentication_classes as ac\n\n@csrf_exempt\n@api_view(['POST'])\n@ac([TokenAuthentication])\ndef v(request):\n    send(request.data)"],
      ['a class, which is not read', '@csrf_exempt\nclass V(View):\n    pass'],
    ])('is critical for a view that uses the session: %s', (_name, code) => {
      const [finding] = run(code, 'python').findings;
      expect([finding.severity, finding.level]).toEqual(['critical', 'error']);
    });

    it.each([
      ['an API key', '@csrf_exempt\n@authorize\ndef v(request):\n    return save(request.headers["X-Api-Key"])'],
      ['a webhook', '@csrf_exempt\n@require_POST\ndef v(request):\n    return save(request.body)'],
      ['a helper in the file', '@csrf_exempt\ndef v(request):\n    return _save(request)\n\ndef _save(request):\n    return keep(request.body)'],
      ['a comment about the session', '@csrf_exempt\ndef v(request):\n    # request.user is not set here\n    return save(request.body)'],
      ['a class with nothing of a session', 'class Hook(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\n    def post(self, request):\n        return save(request.body)\n\nclass Page(LoginRequiredMixin, View):\n    def get(self, request):\n        return show(request.user)'],
      ['a local value with the name of another view', '@csrf_exempt\ndef v(request):\n    profile = find(request.body)\n    profile.save()\n\ndef profile(request):\n    return show(request.user)'],
      ['a session in the next view', '@csrf_exempt\ndef v(request):\n    return 1\n\ndef w(request):\n    pay(request.user)'],
      ['a REST view that takes a token only', "class V(APIView):\n    authentication_classes = [authentication.TokenAuthentication]\n    permission_classes = [IsAuthenticated]\n\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST view that inherits its token', "class Base(APIView):\n    authentication_classes = [TokenAuthentication]\n\nclass V(Base):\n    @csrf_exempt\n    def post(self, request):\n        send(request.data)"],
      ['a REST function view without a sign-in', "@csrf_exempt\n@api_view(['POST'])\n@authentication_classes([])\ndef v(request):\n    send(request.data)"],
      ['a class built on it that does not either', "class Base(View):\n    @csrf_exempt\n    def dispatch(self, request):\n        return super().dispatch(request)\n\nclass Hook(Base):\n    def post(self, request):\n        save(request.body)"],
    ])('is medium for a view that does not: %s', (_name, code) => {
      const [finding] = run(code, 'python').findings;
      expect([finding.severity, finding.level]).toEqual(['medium', 'warning']);
    });

    it('does not flag a view with no exemption', () => {
      const ctx = run('@login_required\ndef transfer(request):\n    pass', 'python');
      expect(ctx.findings).toHaveLength(0);
    });
  });

  it('does not attempt absence-detection on Express handlers', () => {
    const ctx = run("app.post('/transfer', (req, res) => { transfer(req.body); });", 'javascript');
    expect(ctx.findings).toHaveLength(0);
  });
});
