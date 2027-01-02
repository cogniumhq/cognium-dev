
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const hits = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'go-route-without-auth');
const on = { goRouteWithoutAuth: true };

const gin = [
  'package main',
  'import "github.com/gin-gonic/gin"',
  'func main() {',
  '  r := gin.Default()',
  '  auth := r.Group("/admin")',
  '  auth.Use(AuthRequired())',
  '  auth.GET("/users/:id", getUser)',
  '  r.DELETE("/admin/users/:id", deleteUser)',
  '  r.POST("/admin/users", createUser)',
  '  r.GET("/login", login)',
  '}',
  '',
].join('\n');

describe('GoRouteWithoutAuthPass (CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(gin, 'main.go', 'go'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(gin, 'main.go', 'go', {
      goRouteWithoutAuth: true,
      disabledPasses: ['go-route-without-auth'],
    });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports gin state-changing routes outside an authenticated group', async () => {
    const r = await analyze(gin, 'main.go', 'go', on);
    expect(hits(r).map((f) => f.line)).toEqual([8, 9]);
    expect(hits(r)[0].cwe).toBe('CWE-306');
  });

  it('reports a net/http handler next to a requireAuth wrapper', async () => {
    const code = [
      'package main',
      'import "net/http"',
      'func main() {',
      '  mux := http.NewServeMux()',
      '  mux.Handle("/profile", requireAuth(http.HandlerFunc(profile)))',
      '  mux.HandleFunc("/admin/delete", deleteAccount)',
      '  mux.HandleFunc("/login", login)',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'main.go', 'go', on);
    expect(hits(r).map((f) => f.line)).toEqual([6]);
  });

  it('reports a chi route outside an authenticated Group', async () => {
    const code = [
      'package main',
      'import "github.com/go-chi/chi/v5"',
      'func setup() {',
      '  r := chi.NewRouter()',
      '  r.Group(func(r chi.Router) {',
      '    r.Use(AuthMiddleware)',
      '    r.Get("/account", account)',
      '  })',
      '  r.Delete("/account/{id}", deleteAccount)',
      '}',
      '',
    ].join('\n');
    const r = await analyze(code, 'main.go', 'go', on);
    expect(hits(r).map((f) => f.line)).toEqual([9]);
  });

  it('quiet when no route in the file is guarded', async () => {
    const code = [
      'package main',
      'func main() {',
      '  r.DELETE("/admin/users/:id", deleteUser)',
      '  r.POST("/admin/users", createUser)',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'main.go', 'go', on))).toHaveLength(0);
  });

  it('quiet for C#', async () => {
    const code = 'public class C { public void M() {} }\n';
    expect(hits(await analyze(code, 'C.cs', 'csharp', on))).toHaveLength(0);
  });

  it('does not treat a handler named Login on an auth controller as middleware', async () => {
    const code = [
      'package main',
      'func main() {',
      '  r.POST("/login", authController.Login)',
      '  r.DELETE("/orders/:id", deleteOrder)',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'main.go', 'go', on))).toHaveLength(0);
  });

  it('treats gin Group middleware arguments and later Use calls as guards', async () => {
    const groupArg = [
      'package main',
      'func main() {',
      '  api := r.Group("/api", AuthRequired())',
      '  api.POST("/items", createItem)',
      '  r.DELETE("/items/:id", deleteItem)',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(groupArg, 'main.go', 'go', on)).map((f) => f.line)).toEqual([5]);
    const multi = [
      'package main',
      'func main() {',
      '  g := r.Group("/admin")',
      '  g.Use(gin.Logger(), AuthRequired())',
      '  g.DELETE("/items/:id", deleteItem)',
      '  r.POST("/items", createItem)',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(multi, 'main.go', 'go', on)).map((f) => f.line)).toEqual([6]);
  });

  it('reports a chi route outside an authenticated Route block', async () => {
    const code = [
      'package main',
      'func setup() {',
      '  r.Route("/admin", func(r chi.Router) {',
      '    r.Use(AuthMiddleware)',
      '    r.Get("/account", account)',
      '  })',
      '  r.Delete("/account/{id}", deleteAccount)',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'main.go', 'go', on)).map((f) => f.line)).toEqual([7]);
  });

  const lines = async (rows: string[], file = 'main.go') =>
    hits(await analyze(rows.join('\n') + '\n', file, 'go', on)).map((f) => f.line);

  it('does not treat Delete or Post calls whose first string is not a path as routes', async () => {
    expect(await lines([
      'package main',
      'func main() {',
      '  auth := r.Group("/admin")',
      '  auth.Use(AuthRequired())',
      '  auth.GET("/users", getUsers)',
      '  session.Delete("user")',
      '  cache.Delete("k")',
      '}',
    ])).toEqual([]);
  });

  it('does not let an inner authenticated chi group guard the outer block', async () => {
    expect(await lines([
      'package main',
      'func setup() {',
      '  r := chi.NewRouter()',
      '  r.Route("/api", func(r chi.Router) {',
      '    r.Group(func(r chi.Router) {',
      '      r.Use(AuthMiddleware)',
      '      r.Get("/me", me)',
      '    })',
      '    r.Post("/items", createItem)',
      '  })',
      '}',
    ])).toEqual([9]);
  });

  it('does not read a chi handler name as auth middleware', async () => {
    expect(await lines([
      'package main',
      'func setup() {',
      '  r.Route("/api", func(r chi.Router) {',
      '    r.Use(middleware.Logger)',
      '    r.Post("/reset", handleRequireAuthReset)',
      '  })',
      '  r.Delete("/x", AuthRequired(del))',
      '}',
    ])).toEqual([5]);
  });

  it('recognises a chained gin Group(...).Use(auth) as guarded', async () => {
    expect(await lines([
      'package main',
      'func main() {',
      '  api := r.Group("/api").Use(AuthRequired())',
      '  api.POST("/items", createItem)',
      '  r.DELETE("/items/:id", deleteItem)',
      '}',
    ])).toEqual([5]);
  });

  it('recognises lowercase auth middleware and chi jwtauth', async () => {
    expect(await lines([
      'package main',
      'func main() {',
      '  a := r.Group("/a")',
      '  a.Use(authMiddleware)',
      '  a.POST("/a", createA)',
      '  b := r.Group("/b")',
      '  b.Use(AuthRequired())',
      '  b.POST("/b", createB)',
      '  r.DELETE("/c", deleteC)',
      '}',
    ])).toEqual([9]);
    expect(await lines([
      'package main',
      'func main() {',
      '  r.Group(func(r chi.Router) {',
      '    r.Use(jwtauth.Verifier(tokenAuth))',
      '    r.Use(jwtauth.Authenticator)',
      '    r.Post("/secure", secure)',
      '  })',
      '  r.Post("/open", open)',
      '}',
    ])).toEqual([8]);
  });

  it('does not treat a handler named HandleAuthentication as a guard', async () => {
    expect(await lines([
      'package main',
      'func main() {',
      '  r.POST("/auth", h.HandleAuthentication)',
      '  r.DELETE("/orders/:id", deleteOrder)',
      '}',
    ])).toEqual([]);
  });

  it('inherits a guard from a parent gin group', async () => {
    expect(await lines([
      'package main',
      'func main() {',
      '  api := r.Group("/api")',
      '  api.Use(AuthRequired())',
      '  v1 := api.Group("/v1")',
      '  v1.POST("/items", createItem)',
      '  r.DELETE("/items/:id", deleteItem)',
      '}',
    ])).toEqual([7]);
  });

  it('reads Go 1.22 method patterns and skips _test.go files', async () => {
    const rows = [
      'package main',
      'func main() {',
      '  mux.Handle("GET /profile", requireAuth(profile))',
      '  mux.Handle("POST /items", createItem)',
      '}',
    ];
    expect(await lines(rows)).toEqual([4]);
    expect(await lines(rows, 'main_test.go')).toEqual([]);
  });

  it('recognizes broader auth middleware names, inline func handlers, and member-chain groups', async () => {
    const code = [
      'package main',
      'func register(r *gin.Engine, s *Server) {',
      '  r.POST("/a", middleware.Auth(), handleA)',
      '  r.POST("/b", Authenticate(), handleB)',
      '  r.POST("/c", VerifyToken(), handleC)',
      '  r.POST("/d", CheckAuth(), handleD)',
      '  r.POST("/e", RequireAdmin(), handleE)',
      '  r.POST("/f", WithAuth(handleF))',
      '  r.POST("/items", authMiddleware, func(c *gin.Context) { c.Status(200) })',
      '  api := s.router.Group("/api", AuthRequired())',
      '  api.POST("/orders", createOrder)',
      '}',
    ].join('\n');
    const res = await analyze(code, 'routes.go', 'go', { goRouteWithoutAuth: true });
    expect(hits(res)).toEqual([]);
  });

  it('stays quiet for public auth, webhook, and public-prefixed paths', async () => {
    const code = [
      'package main',
      'func register(r *gin.Engine) {',
      '  r.POST("/orders", AuthRequired(), createOrder)',
      '  r.POST("/signin", handleSignin)',
      '  r.POST("/sign-up", handleSignUp)',
      '  r.POST("/forgot-password", handleForgot)',
      '  r.POST("/auth/token", handleToken)',
      '  r.POST("/auth/refresh", handleRefresh)',
      '  r.POST("/webhooks/stripe", handleStripe)',
      '  r.POST("/public-feedback", handleFeedback)',
      '}',
    ].join('\n');
    const res = await analyze(code, 'public.go', 'go', { goRouteWithoutAuth: true });
    expect(hits(res)).toEqual([]);
  });
  it('applies a root auth Use only to the same router and routers derived from it', async () => {
    expect(await lines([
      "package main",
      "func main() {",
      "  r := gin.Default()",
      "  r.Use(AuthRequired())",
      "  r.GET(\"/profile\", profile)",
      "  r.POST(\"/items\", createItem)",
      "  s := gin.New()",
      "  s.DELETE(\"/admin/users/:id\", deleteUser)",
      "}",
    ])).toEqual([8]);
    expect(await lines([
      "package main",
      "func main() {",
      "  r := chi.NewRouter()",
      "  r.Use(AuthMiddleware)",
      "  r.Delete(\"/a\", deleteA)",
      "  api := r.Group(\"/api\")",
      "  api.Post(\"/b\", createB)",
      "  alias := r",
      "  alias.Post(\"/c\", createC)",
      "  r.Route(\"/x\", func(sub chi.Router) {",
      "    sub.Post(\"/d\", createD)",
      "  })",
      "  other := chi.NewRouter()",
      "  other.Post(\"/e\", createE)",
      "}",
    ])).toEqual([14]);
  });
});
