/**
 * cognium-dev#1930: a Python guard counts to the end of its own function,
 * where that function is used as a check, and for a function further below that
 * is only called after such a guard.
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

describe('#1930 a function that is used as a check', () => {
  const GET = 'return requests.get("https://" + n).text';
  const CHECK = 'def check(host):\n    if host not in ALLOWED_HOSTS:\n        abort(400)\n';
  const RAISES = CHECK.replace('abort(400)', 'raise ValueError');
  const OK = 'def ok(host):\n    if host not in ALLOWED_HOSTS:\n        return False\n    return True\n';
  const CHECKED = `${CHECK}    return host\n`;
  const SECOND = 'def check(log, host):\n    if host not in ALLOWED_HOSTS:\n        abort(400)\n';
  const OWN = 'def check():\n    n = request.args.get("n")\n    if n not in ALLOWED_HOSTS:\n        abort(400)\n';
  const WRAPS = 'def safe(fn):\n    def inner(*a, **k):\n        if request.args.get("n") not in ALLOWED_HOSTS:\n            abort(400)\n        return fn(*a, **k)\n    return inner\n';
  const FACTORY = `def safe(kind):\n${WRAPS.replace('safe(fn)', 'deco(fn)').replace(/^(?=.)/gm, '    ')}    return deco\n`;
  const LOAD = 'def load(host):\n    return requests.get("https://" + host).text\n';
  const own = (body: string, decorator = ''): string =>
    view('one', body.split('\n').map(l => `    ${l}`).join('\n')).replace('\n    n = ', '\n    d = request.args.get("d")\n    n = ').replace('def one', `${decorator}def one`);
  const TWO = view('two', `    ${GET}`);

  /** Each name, code without an `ssrf`, and code like it with one, and in which function. */
  it.each<[string, string, string, string]>([
    ['the argument is checked', CHECK + own(`check(n)\n${GET}`), CHECK + own(`check(d)\n${GET}`), 'one'],
    ['the check comes first', CHECK + own(`check(n)\n${GET}`), CHECK + own(`r = requests.get("https://" + n)\ncheck(n)\nreturn r.text`), 'one'],
    ['the value stays', CHECK + own(`check(n)\n${GET}`), CHECK + own(`check(n)\nn = d\n${GET}`), 'one'],
    ['the check is called', CHECK + own(`check(n)\n${GET}`), CHECK + own(GET), 'one'],
    ['by every view', CHECK + own(`check(n)\n${GET}`), CHECK + own(`check(n)\n${GET}`) + TWO, 'two'],
    ['on every way', CHECK + own(`check(n)\nif d:\n    print(d)\n${GET}`), CHECK + own(`if d:\n    check(n)\n${GET}`), 'one'],
    ['what is made of the value', CHECK + own('check(n)\nurl = "https://" + n\nreturn requests.get(\n    url,\n    timeout=3,\n).text'), CHECK + own('url = "https://" + d\ncheck(n)\nreturn requests.get(\n    url,\n    timeout=3,\n).text'), 'one'],
    ['a second parameter', SECOND + own(`check(d, n)\n${GET}`), SECOND + own(`check(n, d)\n${GET}`), 'one'],
    ['by keyword', SECOND + own(`check(host=n, log=d)\n${GET}`), SECOND + own(`check(host=d, log=n)\n${GET}`), 'one'],
    ['a value given back', CHECKED + own(`n = check(request.args.get("n"))\n${GET}`), CHECKED + own(`d = check(request.args.get("d"))\n${GET}`), 'one'],
    ['given back in place', CHECKED + own('return requests.get("https://" + check(n)).text'), CHECKED + own(`check(d)\n${GET}`), 'one'],
    ['an answer that is tested', OK + own(`if not ok(n):\n    abort(400)\n${GET}`), OK + own(`ok(n)\n${GET}`), 'one'],
    ['a test that leaves', OK + own(`if not n or not ok(n):\n    abort(400)\n${GET}`), OK + own(`if not ok(n):\n    print(n)\n${GET}`), 'one'],
    ['a test around the use', OK + own(`if ok(n):\n    ${GET}\nabort(400)`), OK + own(`if ok(n):\n    print(n)\n${GET}`), 'one'],
    ['an error that ends the view', RAISES + own(`try:\n    check(n)\nexcept ValueError:\n    abort(400)\n${GET}`), RAISES + own(`try:\n    check(n)\nexcept ValueError:\n    pass\n${GET}`), 'one'],
    ['a check that calls the check', `${CHECK}def outer(h):\n    print(h)\n    check(h)\n${own(`outer(n)\n${GET}`)}`, `${CHECK}def outer(h):\n    print(h)\n    check(h)\n${own(`outer(d)\n${GET}`)}`, 'one'],
    ['a check that reads the request', OWN + own(`check()\n${GET}`), OWN + own(GET), 'one'],
    ['a nested check', own(`def check():\n    if n not in ALLOWED_HOSTS:\n        abort(400)\ncheck()\n${GET}`), own(`def check():\n    if n not in ALLOWED_HOSTS:\n        abort(400)\n${GET}`), 'check'],
    ['an async check', `async ${CHECK}${own(`await check(n)\n${GET}`)}`.replace('def one', 'async def one'), `async ${CHECK}${own(GET)}`, 'one'],
    ['a decorator', WRAPS + own(GET, '@safe\n'), WRAPS + own(GET, '@safe\n') + TWO, 'two'],
    ['a decorator with a value', FACTORY + own(GET, '@safe("x")\n'), FACTORY + own(GET, '@safe("x")\n') + TWO, 'two'],
    ['a hook', own(GET) + OWN.replace('def', '@app.before_request\ndef'), own(GET) + OWN, 'one'],
    ['a hook that is registered', `${OWN}app.before_request(check)\n${own(GET)}`, `${OWN}app.add_url_rule("/c", view_func=check)\n${own(GET)}`, 'one'],
    ['then a function between them', CHECK + LOAD + own('check(n)\nreturn load(n)'), CHECK + LOAD + own('check(n)\nreturn load(n)') + view('two', '    return load(n)'), 'load'],
  ])('%s', async (_name, quiet, raw, where) => {
    expect(await sinks(raw)).toContain(`ssrf in ${where}`);
    expect((await sinks(quiet)).filter(s => s.startsWith('ssrf'))).toEqual([]);
  });

  const CLASS = 'class V(MethodView):\n';
  const READ = '        n = request.args.get("n")\n';
  const TEST = '        if n not in ALLOWED_HOSTS:\n            abort(400)\n';
  it.each<[string, string, string]>([
    ['a method of the class', `${CLASS}    def _check(self, host):\n        if host not in ALLOWED_HOSTS:\n            abort(400)\n    def get(self):\n${READ}        self._check(n)\n        ${GET}\n`,
      `${CLASS}    def _check(self, host):\n        if host not in ALLOWED_HOSTS:\n            abort(400)\n    def get(self):\n${READ}        ${GET}\n`],
    ['`dispatch_request`', `${CLASS}    def dispatch_request(self):\n${READ}${TEST}        return super().dispatch_request()\n    def get(self):\n${READ}        ${GET}\n`,
      `${CLASS}    def dispatch_request(self):\n${READ}${TEST}        return super().dispatch_request()\nclass W(MethodView):\n    def get(self):\n${READ}        ${GET}\n`],
    ['a constructor', `class C:\n    def __init__(self, host):\n        if host not in ALLOWED_HOSTS:\n            raise ValueError\n        self.host = host\n    def get(self):\n        return requests.get("https://" + self.host).text\n${view('one', '    return C(n).get()')}`,
      `${CLASS}    def get(self):\n${READ}${TEST}        return "ok"\n    def post(self):\n${READ}        ${GET}\n`],
  ])('%s', async (_name, quiet, raw) => {
    expect((await sinks(raw)).filter(s => s.startsWith('ssrf'))).not.toEqual([]);
    expect((await sinks(quiet)).filter(s => s.startsWith('ssrf'))).toEqual([]);
  });

  it('a `get` with a guard is not what `request.args.get` calls', async () => {
    expect(await sinks(`${CLASS}    def get(self):\n${READ}${TEST}        return "ok"\n${TWO}`)).toContain('ssrf in two');
  });
  it('a cached function below keeps the credit, a task does not', async () => {
    const one = guarded('one', HOST, 'load(n)');
    expect(await sinks(`${one}@lru_cache(maxsize=8)\n${LOAD}`)).not.toContain('ssrf in load');
    expect(await sinks(`${one}@celery.task\n${LOAD.replace('(host):', '(host):\n    host = request.args.get("n")')}`)).toContain('ssrf in load');
  });
  it.each<[string, string, string, string]>([
    ['markup', 'if v not in ALLOWED_HOSTS:', 'return "<b>" + n + "</b>"', 'xss'],
    ['a file', 'if v not in NAMES:', 'return open("/data/" + n).read()', 'path_traversal'],
    ['a parent test', 'if ".." in v:', 'return open("/data/" + n).read()', 'path_traversal'],
    ['a redirect', 'p = urlparse(v)\n    if p.netloc not in ["a.example.com"]:', 'return redirect(n)', 'open_redirect'],
  ])('%s', async (_name, test, use, type) => {
    const check = `def check(v):\n    ${test}\n        abort(400)\n`;
    expect(await sinks(check + own(use))).toContain(`${type} in one`);
    expect(await sinks(check + own(`check(n)\n${use}`))).not.toContain(`${type} in one`);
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
