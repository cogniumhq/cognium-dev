import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

// The Go debug.Stack() responder shape of info-disclosure-stacktrace (CWE-209), off by default (#2147).
const RULE = 'info-disclosure-stacktrace';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { goStackTraceExposure: true };
const FILE = 'internal/api/handlers.go';
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'go', on));

const IMPORTS = ['package api', '', 'import (', '\t"io"', '\t"log"', '\t"net/http"', '\t"runtime/debug"', '', '\t"github.com/gin-gonic/gin"', ')', ''];
const go = (...body: string[]) => [...IMPORTS, ...body, ''].join('\n');
const recoverWrite = go(
  'func A(w http.ResponseWriter, r *http.Request) {',
  '\tdefer func() {',
  '\t\tif rec := recover(); rec != nil {',
  '\t\t\tw.WriteHeader(500)',
  '\t\t\tw.Write(debug.Stack())',
  '\t\t}',
  '\t}()',
  '}',
);

describe('info-disclosure-stacktrace, Go debug.Stack() responder shape (CWE-209, opt-in)', () => {
  it('emits nothing when the option is omitted, and respects disabledPasses', async () => {
    expect(hits(await analyze(recoverWrite, FILE, 'go'))).toHaveLength(0);
    expect(hits(await analyze(recoverWrite, FILE, 'go', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports debug.Stack() written to the response, at its line', async () => {
    const h = await run(recoverWrite);
    expect(h).toHaveLength(1);
    expect(h[0].cwe).toBe('CWE-209');
    expect(h[0].severity).toBe('medium');
    expect(h[0].line).toBe(16);
    expect(await run(go('func B(w http.ResponseWriter, r *http.Request) {', '\tio.WriteString(w, string(debug.Stack()))', '}'))).toHaveLength(1);
  });

  it('reports gin, echo and fiber responders', async () => {
    expect(await run(go('func C(c *gin.Context) {', '\tc.String(500, string(debug.Stack()))', '}'))).toHaveLength(1);
    expect(await run(go('func D(c *gin.Context) {', '\tc.JSON(500, gin.H{"error": "x", "stack": string(debug.Stack())})', '}'))).toHaveLength(1);
    expect(await run(go('func E(c *gin.Context) {', '\tc.AbortWithStatusJSON(500, gin.H{"stack": string(debug.Stack())})', '}'))).toHaveLength(1);
    expect(await run(go('func F(c echo.Context) error {', '\treturn c.String(500, string(debug.Stack()))', '}'))).toHaveLength(1);
    expect(await run(go('func G(c *fiber.Ctx) error {', '\treturn c.Status(500).SendString(string(debug.Stack()))', '}'))).toHaveLength(1);
  });

  it('follows an alias of runtime/debug', async () => {
    const aliased = ['package api', '', 'import (', '\t"net/http"', '\trd "runtime/debug"', ')', '', 'func A(w http.ResponseWriter, r *http.Request) {', '\tw.Write(rd.Stack())', '}', ''].join('\n');
    expect(await run(aliased)).toHaveLength(1);
  });

  it('is quiet for logs, other writers, another debug package, other values and tests', async () => {
    expect(await run(go('func A(w http.ResponseWriter, r *http.Request) {', '\tlog.Printf("panic: %s", debug.Stack())', '\tw.WriteHeader(500)', '}'))).toHaveLength(0);
    expect(await run(go('func A(f *os.File) {', '\tf.Write(debug.Stack())', '}'))).toHaveLength(0);
    expect(await run(go('func A(w http.ResponseWriter, r *http.Request) {', '\tw.Write([]byte("internal error"))', '}'))).toHaveLength(0);
    expect(await run(go('func A(c *gin.Context) {', '\tc.String(500, "internal error")', '}'))).toHaveLength(0);
    const local = ['package api', '', 'import (', '\t"net/http"', '\t"example.com/app/debug"', ')', '', 'func A(w http.ResponseWriter, r *http.Request) {', '\tw.Write(debug.Stack())', '}', ''].join('\n');
    expect(await run(local)).toHaveLength(0);
    expect(await run(recoverWrite, 'internal/api/handlers_test.go')).toHaveLength(0);
  });

  it('leaves the Go reads that are on by default as they are', async () => {
    const existing = go(
      'func B(w http.ResponseWriter, r *http.Request) {',
      '\tfmt.Fprintf(w, "panic: %s", debug.Stack())',
      '}',
      'func E(w http.ResponseWriter, r *http.Request) {',
      '\thttp.Error(w, string(debug.Stack()), 500)',
      '}',
    );
    const off = hits(await analyze(existing, FILE, 'go'));
    const withIt = await run(existing);
    expect(off).toHaveLength(2);
    expect(withIt.map((f) => f.id)).toEqual(off.map((f) => f.id));
  });

  it('stays fast on a large file', async () => {
    const handlers = Array.from({ length: 400 }, (_, i) => `func H${i}(c *gin.Context) {\n\tc.String(500, string(debug.Stack()))\n}`);
    const t = performance.now();
    expect(await run(go(...handlers))).toHaveLength(400);
    expect(performance.now() - t).toBeLessThan(20000);
  });
});
