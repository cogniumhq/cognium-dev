/**
 * cognium-dev#2158: Python: the length of a request value, a test of it or an
 * entry of a fixed map chosen by it holds none of its text.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { PythonToldAbout } from '../../src/analysis/python-told-about.js';

const HEAD = `import hashlib, os, sqlite3
from flask import request
MODES = {"a": "-l", "b": "-a"}
MAP = {"a": "-l"}
cur = sqlite3.connect("x").cursor()
`;
const inHandler = (sink: string): string => `${HEAD}
@app.route("/")
def handler():
    n = request.args.get("n")
    ${sink}
`;
const inHelper = (sink: string): string => `${HEAD}
def helper(n):
    ${sink}

@app.route("/")
def handler():
    helper(request.args.get("n"))
`;
const SHELL = (value: string): string => `os.system("ls " + ${value})`;
const SQL = (value: string): string => `cur.execute("SELECT a FROM t WHERE b = " + ${value})`;

async function types(code: string): Promise<string[]> {
  const result = await analyze(code, 'app.py', 'python');
  return [...new Set((result.taint.flows ?? []).map(f => f.sink_type))].filter(t => t === 'command_injection' || t === 'sql_injection');
}

beforeAll(async () => { await initAnalyzer(); });

describe('#2158: a sink that gets none of the text', () => {
  const QUIET = [
    'str(len(n))', 'str(n == "a")', '("x" if n == "a" else "y")', 'MODES[n]', 'MODES.get(n, "-l")', 'MAP.get(n, "-l")', 'str(n.isdigit())',
    'hashlib.sha256(n.encode()).hexdigest()', 'f"{len(n)}"',
  ];
  it.each(QUIET)('is quiet for %s', async value => {
    for (const code of [inHandler, inHelper]) {
      expect(await types(code(SHELL(value)))).toEqual([]);
      expect(await types(code(SQL(value)))).toEqual([]);
    }
  });

  it.each(['n', 'str(n)', 'f"{n}"', '(n if n == "a" else "b")', 'MODES.get(n, n)', 'str(len(n)) + n'])('reports %s', async value => {
    for (const code of [inHandler, inHelper]) {
      expect(await types(code(SHELL(value)))).toEqual(['command_injection']);
      expect(await types(code(SQL(value)))).toEqual(['sql_injection']);
    }
  });

  it('reports a sink whose own result is measured', async () => {
    expect(await types(inHandler('print(len(os.popen("ls " + n).read()))'))).toEqual(['command_injection']);
    expect(await types(inHandler('print(str(os.system(n) == 0))'))).toEqual(['command_injection']);
  });

  const SINKS: [string, string][] = [
    ['xss', 'return f"<b>{@}</b>"'], ['xss', 'return "<b>" + str(@) + "</b>"'], ['ssrf', 'requests.get("http://h" + str(@))'],
    ['path_traversal', 'open("/x/" + str(@))'], ['open_redirect', 'return redirect(str(@))'], ['code_injection', 'eval(str(@))'],
    ['command_injection', 'c = "ls " + str(@)\n    os.system(c)'], ['command_injection', 'c = "ls "\n    c += str(@)\n    os.system(c)'],
  ];
  it.each(SINKS)('%s: %s', async (type, sink) => {
    const reported = async (value: string): Promise<boolean> => ((await analyze(
      inHandler(sink.replace('@', value)).replace('import request', 'import redirect, request').replace('import ', 'import requests, '), 'app.py', 'python',
    )).taint.flows ?? []).some(f => f.sink_type === type);
    expect(await reported('n')).toBe(true);
    for (const value of ['len(n)', 'n == "a"', 'MODES[n]', 'MODES.get(n, "x")', 'n.isdigit()']) expect(await reported(value), value).toBe(false);
    for (const value of ['len(request.args.get("m"))', 'MODES[request.args.get("m")]', 'MODES.get(request.args["m"], "x")']) {
      expect(await reported(value), value).toBe(false);
    }
  });

  it('reports an element found in a document of the request', async () => {
    const code = 'import os\nimport xml.etree.ElementTree as ET\nfrom flask import request\n@app.route("/")\ndef h():\n    root = ET.fromstring(request.data)\n    os.system("ls " + root.find("name").text)\n';
    expect(await types(code)).toEqual(['command_injection']);
  });

  it('reports another value next to the length', async () => {
    expect(await types(inHandler('c = n.strip()\n    os.system(f"ls {len(n)} {c}")'))).toEqual(['command_injection']);
  });
});

describe('#2158: PythonToldAbout', () => {
  const reader = new PythonToldAbout('PATHS = {"a": "b"}\nOPEN = {}\ndef f(k, v):\n    OPEN[k] = v\n    return MODES[k]\n');

  it.each([
    'len(n)', 'f"{n == "a"}"', 'f"{len(n):>10}"', 'f"{PATHS[n]!r}"', '"x" if n else "y"', 'PATHS[n.lower()]', '{"a": "b"}.get(n, "x")',
    '{"a": "b"}[n]', 'n in PATHS', 'not n', 'n.strip().isdigit()', 'bool(n and n.strip())', 'foo(len(n), x)', 'n == "a" or n == "b"',
    'type(n).__name__', '"%s" % len(n)', '"-l" if n.startswith("a") and ok else ""', 'PATHS[n] + PATHS.get(n, "")', 'f(x=len(n))',
    '"""a\n{}""".format(len(n))  # n', 'MODES[n]', 'settings[len(n)]',
  ])('holds no text: %s', expression => {
    expect(reader.holdsNoText(expression, 'n')).toBe(true);
  });

  it.each([
    'n', 'f"{n:>10}"', 'f"{n!r}"', 'f"{n=}"', 'f"{{{n}}}"', 'f"{len(n)} {n}"', 'f"a in {n}"', 'n[1:]', 'len(n) * n', 'n or "x"', 'n == "a" and n',
    '"b" if ok else n', 'PATHS.get(n, n)', 'PATHS.get("a", n)', '{"a": "b"}.get(x, n)', 'OPEN[n]', 'data[n]', 'requests.get(n)', 'foo(len(n), n)',
    '[x for x in n if x != "a"]', '"".join(c for c in n if c in "abc")', '(lambda x: x)(n)', 'x == "a", n', '{"a": n}["a"]', 'n.index', '"a < b" + n',
    'f"{\'a\' if ok else n}"', 'f"{n"', 'root.find(n)', 'n.find("a")', 'modes[n]', 'globals()[n]',
  ])('may hold the text: %s', expression => {
    expect(reader.holdsNoText(expression, 'n')).toBe(false);
  });

  it('knows the maps that a module fills itself', () => {
    const maps = new PythonToldAbout('a = {\n  "x": "y",\n}\nb: dict[str, str] = {"x": "y"}\nc = dict(x="y")\nd = load()\ne = {}\n\ndef f(k):\n    g = {}\n    e.update(k)\n');
    for (const name of ['a', 'b', 'c']) expect(maps.isFixedMap(name), name).toBe(true);
    for (const name of ['d', 'e', 'g']) expect(maps.isFixedMap(name), name).toBe(false);
  });

  it.each(['f(n=1)', 'user.n', '"n"', 'xn', 'f"n"', ''])('does not read the name: %s', expression => {
    expect(reader.holdsNoText(expression, 'n')).toBe(false);
  });

  it.each([
    ['str(len(n)) + m', 'str(len( )) + m'],
    ['"a" if n.x == "b" else m', '"a" if     == "b" else m'],
    ['MODES[n.strip()]', 'MODES[         ]'],
    ['n + "len(n)"', 'n + "len(n)"'],
    ['plain', 'plain'],
  ])('leaves %s as %s', (expression, kept) => {
    expect(reader.withoutTold(expression)).toBe(kept);
  });

  it('does not read a very long expression', () => {
    expect(reader.holdsNoText(`len(n)${' + 1'.repeat(6000)}`, 'n')).toBe(false);
  });
});
