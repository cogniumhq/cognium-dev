/**
 * #2118 — Go: a request value read directly in the call of a function of the
 * same file (`start(r.FormValue("c"))`) is followed into the function, as it
 * is through a local variable.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import type { TaintFlowInfo } from '../../src/types/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const IMPORTS = '"database/sql"; "fmt"; "html"; "net/http"; "os"; "os/exec"; "regexp"; "strconv"';
const RUN = 'exec.Command("sh", "-c", c).Run()';

/** A handler with `body`, and the functions below it. */
const file = (body: string, rest: string): string => `package main
import (${IMPORTS})
var ok = regexp.MustCompile("^[a-z]+$")
var db *sql.DB
func Run(w http.ResponseWriter, r *http.Request) {
${body}
}
${rest}
`;

async function flowsIn(code: string): Promise<TaintFlowInfo[]> {
  return (await analyze(code, 'main.go', 'go')).taint.flows ?? [];
}

const types = async (code: string): Promise<string[]> => [...new Set((await flowsIn(code)).map(f => f.sink_type))].sort();

describe('#2118 Go reads in the call of a function of the file', () => {
  it.each([
    ['a form value', 'start(r.FormValue("c"))'],
    ['a query value', 'start(r.URL.Query().Get("c"))'],
    ['a header', 'start(r.Header.Get("c"))'],
    ['part of a text', 'start("ls " + r.FormValue("c"))'],
    ['a trimmed value', 'start(strings.TrimSpace(r.FormValue("c")))'],
    ['a formatted value', 'start(fmt.Sprintf("ls %s", r.FormValue("c")))'],
    ['a call over several lines', 'start(\n\tr.FormValue("c"),\n)'],
    ['a value tested for being empty', 'if r.FormValue("c") == "" {\n\treturn\n}\nstart(r.FormValue("c"))'],
    ['a value with a length limit', 'if len(r.FormValue("c")) > 9 {\n\treturn\n}\nstart(r.FormValue("c"))'],
  ])('follows %s', async (_, body) => {
    expect(await types(file(body, `func start(c string) {\n${RUN}\n}`))).toEqual(['command_injection']);
  });

  it('starts the flow at the read and names the call', async () => {
    const flows = await flowsIn(file('start(r.FormValue("c"))', `func start(c string) {\n${RUN}\n}`));
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({ source_line: 6, source_type: 'http_param', sink_line: 9 });
    expect(flows[0]!.path.map(p => p.variable)).toContain('call to start()');
    expect(flows[0]!.path[0]).toMatchObject({ type: 'source', line: 6 });
  });

  it.each([
    ['gin', 'func G(c *gin.Context) {\n\tstart(c.Query("c"))\n}'],
    ['echo', 'func E(c echo.Context) error {\n\tstart(c.QueryParam("c"))\n\treturn nil\n}'],
    ['chi', 'func C(w http.ResponseWriter, r *http.Request) {\n\tstart(chi.URLParam(r, "c"))\n}'],
  ])('follows a %s value', async (_, handler) => {
    const code = `package main
import ("net/http"; "os/exec"; "github.com/gin-gonic/gin"; "github.com/go-chi/chi/v5"; "github.com/labstack/echo/v4")
${handler}
func start(c string) {
${RUN}
}
`;
    expect(await types(code)).toEqual(['command_injection']);
  });

  it.each([
    ['SQL', 'find(r.FormValue("c"))', 'func find(c string) {\ndb.Query("SELECT 1 WHERE a = \'" + c + "\'")\n}', 'sql_injection'],
    ['a file path', 'read(r.FormValue("c"))', 'func read(c string) {\nos.ReadFile("/data/" + c)\n}', 'path_traversal'],
    ['a redirect', 'back(w, r, r.FormValue("u"))', 'func back(w http.ResponseWriter, r *http.Request, u string) {\nhttp.Redirect(w, r, u, 302)\n}', 'open_redirect'],
    ['an address', 'fetch(r.FormValue("u"))', 'func fetch(u string) {\nhttp.Get(u)\n}', 'ssrf'],
    ['a local of the function', 'start(r.FormValue("c"))', 'func start(c string) {\ncmd := "ls " + c\nexec.Command("sh", "-c", cmd).Run()\n}', 'command_injection'],
    ['the second of two parameters', 'start("a", r.FormValue("c"))', `func start(a, c string) {\n${RUN}\n}`, 'command_injection'],
  ])('reports %s', async (_, body, rest, type) => {
    expect(await types(file(body, rest))).toEqual([type]);
  });

  it('follows a method, on the own receiver and on a local', async () => {
    const start = `func (s *Shell) start(c string) {\n${RUN}\n}`;
    expect(await types(file('s := &Shell{}\ns.start(r.FormValue("c"))', `type Shell struct{}\n${start}`))).toEqual(['command_injection']);
    expect(await types(`package main
import ("net/http"; "os/exec")
type Shell struct{}
func (s *Shell) Run(w http.ResponseWriter, r *http.Request) {
	s.start(r.FormValue("c"))
}
${start}
`)).toEqual(['command_injection']);
  });

  it('follows the value through a second function', async () => {
    const flows = await flowsIn(file('start(r.FormValue("c"))',
      `func start(c string) {\nrun("ls " + c)\n}\nfunc run(c string) {\n${RUN}\n}`));
    expect(flows.map(f => [f.source_line, f.sink_line])).toEqual([[6, 12]]);
    expect(flows[0]!.path.map(p => p.variable)).toEqual(expect.arrayContaining(['call to start()', 'call to run()']));
  });

  it('ends with functions that call each other', async () => {
    expect(await types(file('start(r.FormValue("c"))', `func start(c string) {\nagain(c)\n}\nfunc again(c string) {\nstart(c)\n${RUN}\n}`)))
      .toEqual(['command_injection']);
  });

  it('prefers a request value to another one given to the same parameter', async () => {
    const flows = await flowsIn(file('start(os.Getenv("c"))\nstart(r.FormValue("c"))', `func start(c string) {\n${RUN}\n}`));
    expect(flows.map(f => [f.source_type, f.source_line])).toEqual([['http_param', 7]]);
  });

  it('works in a project scan', async () => {
    const code = file('start(r.FormValue("c"))', `func start(c string) {\n${RUN}\n}`);
    const project = await analyzeProject([{ filePath: 'main.go', language: 'go', code }]);
    expect((project.files[0]!.analysis.taint.flows ?? []).map(f => f.sink_type)).toEqual(['command_injection']);
  });

  it.each([
    ['a length', 'start(len(r.FormValue("c")))', 'func start(c int) {\nexec.Command("sh", "-c", fmt.Sprint(c)).Run()\n}'],
    ['a comparison', 'start(r.FormValue("c") == "1")', 'func start(c bool) {\nexec.Command("sh", "-c", fmt.Sprint(c)).Run()\n}'],
    ['a look-up by the value', 'start(table[r.FormValue("c")])', `var table = map[string]string{}\nfunc start(c string) {\n${RUN}\n}`],
    ['what another function makes of it', 'start(clean(r.FormValue("c")))', `func clean(c string) string {\nreturn "ls"\n}\nfunc start(c string) {\n${RUN}\n}`],
    ['a sink on another parameter', 'start(r.FormValue("a"), "ls")', `func start(a string, c string) {\n${RUN}\n}`],
    ['a parameter that is overwritten', 'start(r.FormValue("c"))', `func start(c string) {\nc = "ls"\n${RUN}\n}`],
    ['a parameter overwritten before it is handed on', 'start(r.FormValue("c"))', `func start(c string) {\nc = "ls"\nrun(c)\n}\nfunc run(c string) {\n${RUN}\n}`],
    ['a value checked by the caller', 'if !ok.MatchString(r.FormValue("c")) {\nreturn\n}\nstart(r.FormValue("c"))', `func start(c string) {\n${RUN}\n}`],
    ['a value checked by the function', 'start(r.FormValue("c"))', `func start(c string) {\nif !ok.MatchString(c) {\nreturn\n}\n${RUN}\n}`],
    ['a value checked on the way', 'start(r.FormValue("c"))', `func start(c string) {\nif !ok.MatchString(c) {\nreturn\n}\nrun(c)\n}\nfunc run(c string) {\n${RUN}\n}`],
    ['a bound query value', 'find(r.FormValue("c"))', 'func find(c string) {\ndb.Query("SELECT 1 WHERE a = ?", c)\n}'],
    ['an escaped text in a page', 'show(w, html.EscapeString(r.FormValue("c")))', 'func show(w http.ResponseWriter, c string) {\nfmt.Fprint(w, "<b>"+c+"</b>")\n}'],
    ['a method of another type with the same name', 'log.start(r.FormValue("c"))', `type Shell struct{}\nfunc (s *Shell) start(c string) {\n${RUN}\n}`],
  ])('is quiet for %s', async (_, body, rest) => {
    expect(await flowsIn(file(body, rest))).toEqual([]);
  });

  it('takes the header of a function below a one-line handler for no part of it', async () => {
    const code = `package main
import ("net/http"; "os/exec")
func E(w http.ResponseWriter, r *http.Request) { c := r.FormValue("c"); use(c) }
func start(c string) {
${RUN}
}
`;
    expect(await flowsIn(code)).toEqual([]);
  });
});
