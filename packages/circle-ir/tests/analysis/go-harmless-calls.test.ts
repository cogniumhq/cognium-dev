import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';

/** Go calls named like a sink that the standard library or what is written at them makes harmless, and near misses. */
describe('Go calls that are harmless as written', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const IMPORTS = 'import (\n\t"encoding/json"\n\t"errors"\n\t"fmt"\n\t"io"\n\t"net/http"\n\t"strconv"\n)\n\n';
  const handler = (...body: string[]): string => `package web\n\n${IMPORTS}func show(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get("q")\n${body.map(l => `\t${l}\n`).join('')}}\n`;
  const sinks = async (code: string): Promise<string[]> => (await analyze(code, 'web/show.go', 'go')).taint.sinks.map(s => s.type);
  /** Sinks of the first file, read together with the others. */
  const inProject = async (...codes: string[]): Promise<string[]> => {
    const files = codes.map((code, i) => ({ code, filePath: `web/f${i}.go`, language: 'go' as const }));
    const r = await analyzeProject(files);
    return r.files.find(f => f.file === 'web/f0.go')!.analysis.taint.sinks.map(s => s.type);
  };

  it.each([
    ['a path with a value in it', 'http.Redirect(w, r, "/items/"+q, http.StatusFound)'],
    ['a path made with Sprintf', 'http.Redirect(w, r, fmt.Sprintf("/items/%s?a=1", q), http.StatusFound)'],
    ['a path on a written host', 'http.Redirect(w, r, "https://shop.example/items/"+q, 302)'],
    ['a path under the address of the settings', 'http.Redirect(w, r, fmt.Sprintf("%s/items?%s", s.config.Server.BasePath, q), 302)'],
    ['a path kept in a name', 'to := "/items"\n\tto += "?q=" + q\n\thttp.Redirect(w, r, to, 302)'],
  ])('redirect to %s', async (_what, line) => {
    expect(await sinks(handler(line))).not.toContain('open_redirect');
  });

  it.each([
    ['a value', 'http.Redirect(w, r, q, 302)'],
    ['a value after one slash', 'http.Redirect(w, r, "/"+q, 302)'],
    ['a value after one slash with Sprintf', 'http.Redirect(w, r, fmt.Sprintf("/%s", q), 302)'],
    ['a value that goes on with the host', 'http.Redirect(w, r, "https://shop.example"+q, 302)'],
    ['a value that goes on with the host of the settings', 'http.Redirect(w, r, s.config.Host+q, 302)'],
    ['a name that is a path in one branch only', 'to := "/items"\n\tif q != "" {\n\t\tto = q\n\t}\n\thttp.Redirect(w, r, to, 302)'],
  ])('stays reported: redirect to %s', async (_what, line) => {
    expect(await sinks(handler(line))).toContain('open_redirect');
  });

  const RUN = 'package web\n\nimport "net/http"\n\nfunc show(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get("q")\n\ttemplates["a"].Execute(w, q)\n}\n';
  const RUN_FIELD = RUN.replace('func show', 'func (s *server) show').replace('templates["a"].Execute(w,', 's.tmpl.ExecuteTemplate(w, "a",');
  const escapes = 'package web\n\nimport "html/template"\n\n';
  const raw = 'package web\n\nimport "text/template"\n\n';
  const none = (found: string[]): void => { expect(found).not.toContain('xss'); expect(found).not.toContain('external_taint_escape'); };
  const some = (found: string[]): void => { expect(found.filter(t => t === 'xss' || t === 'external_taint_escape')).not.toHaveLength(0); };

  it('html/template: declared in another file, in a map or a field', async () => {
    none(await inProject(RUN, `${escapes}var templates map[string]*template.Template\n`));
    none(await inProject(RUN_FIELD, `${escapes}type server struct {\n\ttmpl *template.Template\n}\n`));
    none(await inProject(RUN_FIELD.replace('s.tmpl.', 's.template("a").'), `${escapes}func (s *server) template(name string) *template.Template {\n\treturn template.Must(template.New(name).Parse(""))\n}\n`));
  });

  it('html/template and text/template in one file: the declaration tells', async () => {
    const both = (kind: string): string => `package web\n\nimport (\n\t"net/http"\n\t"html/template"\n\tplain "text/template"\n)\n\nvar templates map[string]*${kind}.Template\nvar mails *plain.Template\n\n${RUN.slice(RUN.indexOf('func show'))}`;
    none(await inProject(both('template')));
    some(await inProject(both('plain')));
  });

  it('stays reported: text/template, or nothing known', async () => {
    some(await inProject(RUN, `${raw}var templates map[string]*template.Template\n`));
    some(await inProject(RUN_FIELD, `${raw}type server struct {\n\ttmpl *template.Template\n}\n`));
    some(await sinks(RUN));
    // Declared where it is not seen, in a project that uses both.
    some(await inProject(RUN_FIELD.replace('s.tmpl.', 's.tmpl.sub.'), `${escapes}var a *template.Template\n`, `${raw}var b *template.Template\n`));
  });

  it('an error of the standard library and a text of the program are no page', async () => {
    expect(await sinks(handler('n, err := strconv.Atoi(q)', 'if err != nil {', '\tw.Write([]byte(err.Error()))', '}', '_ = n'))).not.toContain('xss');
    expect(await sinks(handler('if q != "" {', '\tw.Write([]byte("bad date"))', '}'))).not.toContain('xss');
  });

  it.each([
    ['an error made of the value', ['err := errors.New(q)', 'w.Write([]byte(err.Error()))']],
    ['an error that starts with the value', ['err := fmt.Errorf("%s is missing", q)', 'w.Write([]byte(err.Error()))']],
    ['an error on a page', ['w.Header().Set("Content-Type", "text/html")', '_, err := strconv.Atoi(q)', 'w.Write([]byte(err.Error()))']],
    ['an error after the start of a page', ['w.Write([]byte("<p>"))', '_, err := strconv.Atoi(q)', 'w.Write([]byte(err.Error()))']],
    ['an error of a function that is not seen', ['_, err := load(q)', 'w.Write([]byte(err.Error()))']],
  ])('stays reported: %s', async (_what, body) => {
    expect(await sinks(handler(...body))).toContain('xss');
  });

  it('an error of a function in another file', async () => {
    const page = handler('_, err := load(q)', 'if err != nil {', '\tw.Write([]byte(err.Error()))', '}');
    const maker = (made: string): string => `package web\n\n${IMPORTS}func load(q string) (int, error) {\n\treturn 0, ${made}\n}\n`;
    expect(await inProject(page, maker('fmt.Errorf("no item %q", q)'))).not.toContain('xss');
    expect(await inProject(page, maker('errors.New(q)'))).toContain('xss');
    // Handed on by a function that asks another one.
    const wrap = (made: string): string => `func wrap(q string) error {\n\treturn ${made}\n}\n`;
    expect(await inProject(page, maker('wrap(q)') + wrap('errors.New(q)'))).toContain('xss');
    expect(await inProject(page, maker('wrap(q)') + wrap('errors.New("no item " + q)'))).not.toContain('xss');
    // A type of the program whose text is the value alone, and one with words of its own.
    const type = (text: string): string => `type badName struct{ name string }\n\nfunc (e badName) Error() string {\n\treturn ${text}\n}\n`;
    expect(await inProject(page, maker('badName{q}') + type('e.name'))).toContain('xss');
    expect(await inProject(page, maker('badName{q}') + type('"no item " + e.name'))).not.toContain('xss');
  });

  it('a formatting helper whose callers write the format out', async () => {
    const helper = 'package web\n\nimport (\n\t"fmt"\n\t"os"\n)\n\nfunc debugf(format string, args ...any) {\n\tfmt.Fprintf(os.Stderr, format, args...)\n}\n';
    expect(await inProject(helper, handler('debugf("asked for %s", q)'))).not.toContain('format_string');
    expect(await inProject(helper, handler('debugf("asked for %s", q)', 'debugf(q)'))).toContain('format_string');
    expect(await inProject(helper, handler('debugf("asked for %s", q)', 'use(debugf, q)'))).toContain('format_string');
    expect(await sinks(helper)).toContain('format_string');
  });

  it('JSON is read into what the caller points at, or into a written type', async () => {
    const read = (signature: string, target: string): string => `package web\n\n${IMPORTS}func read(r *http.Request${signature}) error {\n\tb, _ := io.ReadAll(r.Body)\n\t${target}\n}\n`;
    expect(await sinks(read(', out any', 'return json.Unmarshal(b, out)'))).not.toContain('deserialization');
    expect(await sinks(read(', out *Item', 'return json.Unmarshal(b, out)'))).not.toContain('deserialization');
    expect(await sinks(read('', 'm := make(map[string]map[string]string)\n\treturn json.Unmarshal(b, &m)'))).not.toContain('deserialization');
    expect(await sinks(read('', 'm := make(map[string]any)\n\treturn json.Unmarshal(b, &m)'))).toContain('deserialization');
    expect(await sinks(read('', 'return json.Unmarshal(b, out)'))).toContain('deserialization');
  });
});
