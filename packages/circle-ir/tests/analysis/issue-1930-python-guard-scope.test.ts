/**
 * cognium-dev#1930: a Python guard counts to the end of its own function, and
 * for a function further below that is only called after such a guard.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { PythonRejectGuards } from '../../src/analysis/python-reject-guards.js';

beforeAll(async () => { await initAnalyzer(); });

const TOP = `import requests
from flask import Flask, request, abort, redirect
app = Flask(__name__)
ALLOWED_HOSTS = load_hosts()
NAMES = ['a', 'b']

`;
const view = (name: string, body: string): string => `@app.get("/${name}")\ndef ${name}():\n    n = request.args.get("n")\n${body}\n`;
const guarded = (name: string, guard: string, result: string): string => view(name, `    ${guard}\n        abort(400)\n    return ${result}`);

async function sinks(code: string): Promise<string[]> {
  const ir = await analyze(TOP + code, 'app.py', 'python');
  const rows = (TOP + code).split('\n');
  const functionOf = (line: number): string => rows.slice(0, line).reverse().map(r => /^\s*def (\w+)/.exec(r)?.[1]).find(Boolean) ?? '';
  return [...new Set((ir.taint.flows ?? []).map(f => `${f.sink_type} in ${functionOf(f.sink_line)}`))].sort();
}

const HOST = 'if n not in ALLOWED_HOSTS:';
const NAME = 'if n not in NAMES:';
const PARENT = 'if ".." in n:';

describe('#1930 a guard counts for its own function', () => {
  it.each<[string, string, string, string]>([
    ['a host list', HOST, 'requests.get("https://" + n).text', 'ssrf'],
    ['a host list', HOST, 'redirect("https://" + n)', 'open_redirect'],
    ['a list of the file', NAME, 'open("/data/" + n).read()', 'path_traversal'],
    ['a parent test', PARENT, 'open("/data/" + n).read()', 'path_traversal'],
    ['a host list, for markup', HOST, '"<b>" + n + "</b>"', 'xss'],
    ['a range', 'if n > 10:', '"<b>" + n + "</b>"', 'xss'],
  ])('%s: `%s` … `%s`', async (_name, guard, result, type) => {
    const alone = await sinks(guarded('one', guard, result));
    expect(alone).not.toContain(`${type} in one`);
    // The view below has no guard of its own.
    const both = await sinks(guarded('one', guard, result) + '\n' + view('two', `    return ${result}`));
    expect(both).toContain(`${type} in two`);
    expect(both).not.toContain(`${type} in one`);
  });

  it('a function inside the guarded one is covered', async () => {
    const body = `    ${HOST}\n        abort(400)\n    def load():\n        return requests.get("https://" + n).text\n    return load()`;
    expect(await sinks(view('one', body))).not.toContain('ssrf in load');
  });
});

describe('#1930 a function below that a guarded one calls', () => {
  const FETCH = 'def fetch(host):\n    return requests.get("https://" + host).text\n';
  const PLAIN = view('two', '    return fetch(n)');

  it('is covered when only guarded views call it', async () => {
    expect(await sinks(guarded('one', HOST, 'fetch(n)') + FETCH)).not.toContain('ssrf in fetch');
    expect(await sinks(guarded('one', HOST, 'fetch(n)') + guarded('two', HOST, 'fetch(n)') + FETCH)).not.toContain('ssrf in fetch');
  });
  it('is reported when another view calls it without a guard', async () => {
    expect(await sinks(guarded('one', HOST, 'fetch(n)') + PLAIN + FETCH)).toContain('ssrf in fetch');
    expect(await sinks(PLAIN + guarded('one', HOST, 'fetch(n)') + FETCH)).toContain('ssrf in fetch');
  });
  it('is reported when it is called in front of the guard', async () => {
    expect(await sinks(view('one', `    fetch(n)\n    ${HOST}\n        abort(400)\n    return "ok"`) + FETCH)).toContain('ssrf in fetch');
  });
  it('is reported when it is a view itself', async () => {
    const own = '@app.get(\n    "/three/<host>",\n)\n' + FETCH.replace('(host):', '(host):\n    host = request.args.get("n")');
    expect(await sinks(guarded('one', HOST, 'fetch(n)') + own)).toContain('ssrf in fetch');
  });
});

describe('#1930 PythonRejectGuards', () => {
  const linesOf = (code: string, helpers?: boolean): number[][] =>
    new PythonRejectGuards(code).linesBelow(text => /^\s*if (\w+):$/.exec(text)?.[1], helpers).map(g => g.lines);

  it('ends with the function, not at a text or a bracket that starts at the margin', () => {
    const code = 'def f(a):\n    if a:\n        return\n    s = """\nx\n"""\n    t = (\n1)\n    return t\n\ndef g(a):\n    return a';
    expect(linesOf(code)).toEqual([[4, 5, 6, 7, 8, 9, 10]]);
  });
  it('goes to the end of the file outside a function', () => {
    expect(linesOf('import sys\nif a:\n    sys.exit(1)\nx = 1\ndef f():\n    return x')).toEqual([[4, 5, 6]]);
  });
  it('needs a block that leaves', () => {
    expect(linesOf('def f(a):\n    if a:\n        print(a)\n    return a')).toEqual([]);
  });
  it('takes in a function below on demand', () => {
    const code = 'def f(a):\n    if a:\n        return\n    g(a)\ndef g(a):\n    return a\ndef h(a):\n    return a';
    expect(linesOf(code)).toEqual([[4, 5, 6]]);
    expect(linesOf(code, false)).toEqual([[4]]);
  });
  it('takes in a function that the one below calls, when nothing else calls either', () => {
    const code = 'def f(a):\n    if a:\n        return\n    h(a)\ndef g(a):\n    return a\ndef h(a):\n    return g(a)';
    expect(linesOf(code)).toEqual([[4, 5, 6, 7, 8]]);
    expect(linesOf(`${code}\ndef other(a):\n    return g(a)`)).toEqual([[4, 7, 8]]);
    expect(linesOf(`${code}\ndef other(a):\n    return h(a)`)).toEqual([[4]]);
    // A function that only calls itself is called from elsewhere, if at all.
    expect(linesOf(`${code}\ndef other(a):\n    g(a)\n    return other(a)`)).toEqual([[4, 7, 8]]);
  });
});

it('#1930 a file with many guarded views is scanned, each guard once per line', async () => {
  const guards = [PARENT, NAME];
  const code = Array.from({ length: 400 }, (_, i) => guarded(`view${i}`, guards[i % 2]!, 'open("/data/" + n).read()')).join('\n');
  const ir = await analyze(TOP + code, 'app.py', 'python');
  expect(ir.taint.sanitizers!.length).toBeLessThan(2000);
  expect((ir.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal')).toEqual([]);
}, 120_000);
