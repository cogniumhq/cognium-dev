/**
 * Go, Rust and Python: answers that are data, parsers that fill a declared
 * type, and names that only look like a sink or a secret.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { goAnswersData, goFormatPrintsNumbers } from '../../src/analysis/go-response-evidence.js';

beforeAll(async () => { await initAnalyzer(); });

type Lang = 'go' | 'rust' | 'python';
const NAMES: Record<Lang, string> = { go: 'a.go', rust: 'src/a.rs', python: 'app/a.py' };
async function sinks(code: string, language: Lang, type: string): Promise<number> {
  return (await analyze(code, NAMES[language], language)).taint.sinks.filter(s => s.type === type).length;
}
async function rules(code: string, language: Lang, rule: string): Promise<number> {
  return ((await analyze(code, NAMES[language], language)).findings ?? []).filter(f => f.rule_id === rule).length;
}

describe('Go: the Content-Type set before the write', () => {
  const handler = (before: string, write = 'w.Write(data)'): string =>
    `package a\n\nimport (\n\t"fmt"\n\t"io"\n\t"net/http"\n)\n\nfunc show(w http.ResponseWriter, r *http.Request) {\n\tdata, _ := io.ReadAll(r.Body)\n\tcount := len(data)\n${before}\n\t${write}\n\tfmt.Println(count)\n}\n`;
  it.each([
    ['bytes', '\tw.Header().Set("Content-Type", "application/octet-stream")\n\tw.WriteHeader(200)', 'w.Write(data)'],
    ['text', '\tw.Header().Set("Content-Type", "text/plain; charset=utf-8")', 'fmt.Fprintf(w, "%s", data)'],
    ['a number in a JSON text', '', 'fmt.Fprintf(w, `{"added":%d}`, count)'],
  ])('is quiet on %s', async (_n, before, write) => {
    expect(await sinks(handler(before, write), 'go', 'xss')).toBe(0);
    expect(await rules(handler(before, write), 'go', 'xss')).toBe(0);
  });
  it.each([
    ['HTML', '\tw.Header().Set("Content-Type", "text/html")', 'w.Write(data)'],
    ['SVG', '\tw.Header().Set("Content-Type", "image/svg+xml")', 'w.Write(data)'],
    ['no type', '', 'w.Write(data)'],
    ['a computed type', '\tw.Header().Set("Content-Type", kind(data))', 'w.Write(data)'],
    ['a type set in one branch', '\tif count > 0 {\n\t\tw.Header().Set("Content-Type", "text/plain")\n\t}', 'w.Write(data)'],
    ['HTML set in one branch after the text type', '\tw.Header().Set("Content-Type", "text/plain")\n\tif count > 0 {\n\t\tw.Header().Set("Content-Type", "text/html")\n\t}', 'w.Write(data)'],
    ['a text beside the number', '', 'fmt.Fprintf(w, "%d %s", count, data)'],
  ])('reports %s', async (_n, before, write) => {
    expect(await sinks(handler(before, write), 'go', 'xss')).toBeGreaterThan(0);
  });
  it('does not take the type another function sets', () => {
    const lines = ['func a(w http.ResponseWriter) {', '\tw.Header().Set("Content-Type", "text/plain")', '}', 'func b(w http.ResponseWriter) {', '\tw.Write(x)', '}'];
    expect(goAnswersData(lines, 5, 'w')).toBe(false);
    expect(goFormatPrintsNumbers('"100%%"')).toBe(false);
    expect(goFormatPrintsNumbers('format')).toBe(false);
  });
});

describe('Go: yaml.Unmarshal into a declared type', () => {
  const read = (decl: string): string =>
    `package a\n\nimport (\n\t"io"\n\t"net/http"\n\n\t"gopkg.in/yaml.v3"\n)\n\nfunc load(r *http.Request) error {\n\tdata, _ := io.ReadAll(r.Body)\n\t${decl}\n\treturn yaml.Unmarshal(data, &out)\n}\n`;
  it('is quiet on a struct and reports an open type', async () => {
    expect(await sinks(read('var out Config'), 'go', 'deserialization')).toBe(0);
    expect(await sinks(read('var out interface{}'), 'go', 'deserialization')).toBeGreaterThan(0);
  });
});

describe('Rust: a request is no page', () => {
  it('is quiet on Request::builder() and reports Response::builder()', async () => {
    const code = (kind: string): string => `use axum::http::${kind};\npub fn a(text: String) -> ${kind}<String> {\n    ${kind}::builder().header("x", "y").body(text).unwrap()\n}\n`;
    expect(await sinks(code('Request'), 'rust', 'xss')).toBe(0);
    expect(await sinks(code('Response'), 'rust', 'xss')).toBeGreaterThan(0);
  });
});

describe('Python: names and types', () => {
  it('takes no number for a text', async () => {
    const code = (extra: string): string => `from flask import request\n\ndef show(db):\n    page = request.args.get("page"${extra})\n    db.execute("select * from t limit " + page)\n`;
    const flows = async (c: string): Promise<number> => ((await analyze(c, 'app/a.py', 'python')).taint.flows ?? []).filter(f => f.sink_type === 'sql_injection').length;
    expect(await flows(code(', type=int'))).toBe(0);
    expect(await flows(code(''))).toBeGreaterThan(0);
    expect(await flows(code(', type=str'))).toBeGreaterThan(0);
  });
  it('splats the request form, not a method that starts like it', async () => {
    expect(await rules('def a(self, x):\n    return Row(**self.format_row(x))\n', 'python', 'mass-assignment')).toBe(0);
    expect(await rules('def a(request):\n    return Row(**request.form)\n', 'python', 'mass-assignment')).toBe(1);
  });
  it('unpacks nothing with extract()', async () => {
    expect(await sinks('def a(row, **kwargs):\n    extract = getattr(row, "x", None)\n    kwargs.update(extract())\n', 'python', 'path_traversal')).toBe(0);
    expect(await sinks('def a(archive, name):\n    archive.extract(name)\n', 'python', 'path_traversal')).toBeGreaterThan(0);
  });
  it('picks one of the keys that exist, or makes one', async () => {
    expect(await rules('import random\n\ndef load(api_keys):\n    api_key = random.choice(api_keys)\n    return api_key\n', 'python', 'predictable-secret')).toBe(0);
    expect(await rules('import random, string\n\ndef load():\n    api_key = "".join(random.choice(string.ascii_letters) for _ in range(16))\n    return api_key\n', 'python', 'predictable-secret')).toBe(1);
  });
  it('is no view when it may answer None, and prints no more than a class name', async () => {
    const code = (sig: string, answer: string): string => `from flask import request\n\ndef page()${sig}:\n    q = request.args.get("q")\n    return ${answer}\n`;
    const xss = async (c: string): Promise<number> => ((await analyze(c, 'app/a.py', 'python')).taint.flows ?? []).filter(f => f.sink_type === 'xss').length;
    expect(await xss(code(' -> str | None', 'f"{q}?a"'))).toBe(0);
    expect(await xss(code('', 'f"[{type(q).__name__} not kept]"'))).toBe(0);
    expect(await xss(code(' -> str', 'f"{q}?a"'))).toBeGreaterThan(0);
    expect(await xss(code('', 'f"[{type(q).__name__} {q}]"'))).toBeGreaterThan(0);
  });
});

describe('Constants that name a variable or a slot', () => {
  const code = (decl: string): string => `package a\n\nconst (\n\t${decl}\n)\n`;
  it.each(['EnvClientSecret = "APP_OIDC_CLIENTSECRET1"', 'TokenPrivateKeySlotSecretKey = "TokenPrivateKeySlot"'])('is quiet on %s', async (decl) => {
    expect(await rules(code(decl), 'go', 'hardcoded-credential')).toBe(0);
  });
  it.each(['ClientSecret = "Kj8sLq2ZpW9xTr4V"', 'EnvClientSecret = "Kj8sLq2ZpW9xTr4V"'])('reports %s', async (decl) => {
    expect(await rules(code(decl), 'go', 'hardcoded-credential')).toBe(1);
  });
});
