/**
 * #2152 — Python: a parameter that gets request input is followed through
 * locals and f-strings, a flow names the parameter that gets the input, and a
 * list that a function runs without a shell is no command.
 *
 * SAST regression fixture: the handlers that must be found are vulnerable on purpose.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function flowsOf(code: string) {
  const ir = await analyze(code, 'app.py', 'python');
  return (ir.taint.flows ?? []).filter(f => f.sink_type !== 'external_taint_escape');
}

const indented = (body: string): string => body.split('\n').map(l => `    ${l}\n`).join('');
const HEAD = 'import html, os, shlex, subprocess, sys\nfrom flask import request\n\n';
const helper = (body: string, call = 'helper("x", n)', parameters = 'label, name'): string =>
  `${HEAD}def helper(${parameters}):\n${indented(body)}\n@app.route("/")\ndef index():\n    n = request.args.get("n")\n    ${call}\n`;
const route = (path: string, body: string): string => `${HEAD}@app.route("${path}")\ndef user(name):\n${indented(body)}`;

describe('#2152: a Python parameter with request input', () => {
  it.each([
    ['command_injection', 'name = normalize(name)\nos.system("ls " + name)'],
    ['command_injection', 'os.system(f"ls {name}")'],
    ['command_injection', 'c = f"ls {name}"\nos.system(c)'],
    ['command_injection', 'c = "ls " + name\nos.system(c)'],
    ['command_injection', 'c = name.strip()\nos.system(c)'],
    ['command_injection', 'c = "ls {}".format(name)\nos.system(c)'],
    ['command_injection', 'c = "ls %s" % name\nos.system(c)'],
    ['command_injection', 'c = "ls "\nc += name\nos.system(c)'],
    ['command_injection', 'a = name.lower()\nb = f"ls {a}"\nos.system(b)'],
    ['command_injection', 'c = "ls"\nif label:\n    c = "ls " + name\nos.system(c)'],
    ['command_injection', 'c = (\n    "ls "\n    + name\n)\nsubprocess.run(c, shell=True)'],
    ['sql_injection', 'q = f"SELECT * FROM t WHERE a = \'{name}\'"\ncur.execute(q)'],
    ['sql_injection', 'cur.execute(f"SELECT * FROM t WHERE a = \'{name}\'")'],
    ['path_traversal', 'p = "/data/" + name\nopen(p)'],
  ])('is followed to %s: %s', async (type, body) => {
    const flows = await flowsOf(helper(body));
    expect(flows.map(f => [f.source_type, f.source_line, f.sink_type])).toEqual([['interprocedural_param', 4, type]]);
    expect(flows[0]!.path[0]!.variable).toBe('name');
  });

  it.each([
    ['another parameter', helper('c = f"ls {name}"\nos.system(c)', 'helper(n, "x")')],
    ['no call with input', helper('c = f"ls {name}"\nos.system(c)', 'other("x", n)')],
    ['quoted', helper('c = "ls " + shlex.quote(name)\nos.system(c)')],
    ['quoted in the sink', helper('os.system(f"ls {shlex.quote(name)}")')],
    ['a number', helper('c = int(name)\nos.system(f"ls {c}")')],
    ['a length', helper('c = len(name)\nos.system(f"ls {c}")')],
    ['overwritten', helper('c = f"ls {name}"\nc = "ls"\nos.system(c)')],
    ['the parameter overwritten', helper('name = "ls"\nc = f"ls {name}"\nos.system(c)')],
    ['checked', helper('if name not in KNOWN:\n    return\nc = f"ls {name}"\nos.system(c)')],
    ['a bound value', helper('q = "SELECT * FROM t WHERE a = %s"\ncur.execute(q, (name,))')],
    ['a look-up', helper('c = KNOWN[name]\nos.system(c)')],
    ['checked, and next to a +', helper('if name not in ("a", "b"):\n    return\nos.system("ls " + name)')],
    ['a number, and next to a +', helper('name = int(name)\nos.system("ls " + name)')],
    ['quoted, and next to a +', helper('name = shlex.quote(name)\nos.system("ls " + name)')],
    ['below a check', helper('if name in KNOWN:\n    os.system("ls " + name)')],
    ['only the word in a text', helper('c = "ls name"\nos.system(c)')],
  ])('is not reported: %s', async (_what, code) => {
    expect(await flowsOf(code)).toEqual([]);
  });

  it('is not a field or a keyword of the same name', async () => {
    expect(await flowsOf(helper('c = f"id {label.name}"\nos.system(c)'))).toEqual([]);
    expect(await flowsOf(helper('c = "id {name}".format(name=label)\nos.system(c)'))).toEqual([]);
  });

  it('leaves the object and the request to the sources that are read from them', async () => {
    const body = 'c = f"id {request.user.name}"\nos.system(c)';
    expect(await flowsOf(helper(body, 'helper(n, n)', 'request, name'))).toEqual([]);
  });

  it('is followed from the URL of a route', async () => {
    expect(await flowsOf(route('/u/<name>', 'c = f"id {name}"\nos.system(c)'))).toHaveLength(1);
    expect(await flowsOf(route('/u/<path:name>', 'os.system(f"id {name}")'))).toHaveLength(1);
  });

  it.each(['<int:name>', '<float:name>', '<uuid:name>', '<int(min=1):name>'])('is a number in %s', async part => {
    expect(await flowsOf(route(`/u/${part}`, 'os.system("id " + name)'))).toEqual([]);
    expect(await flowsOf(route(`/u/${part}`, 'c = f"id {name}"\nos.system(c)'))).toEqual([]);
  });
});

describe('#2152: two parameters in one sink', () => {
  const python = (call: string): string => helper('cur.execute("SELECT * FROM " + label + " WHERE a = " + name)', call);

  it.each([
    ['helper("t", n)', 'name'],
    ['helper(n, "x")', 'label'],
  ])('%s names the one that gets the input', async (call, name) => {
    const flows = await flowsOf(python(call));
    expect(flows.map(f => f.path.map(step => step.variable))).toEqual([[name, name]]);
  });

  it('leaves out the one that is checked', async () => {
    const code = helper('if name not in KNOWN:\n    return\ncur.execute("SELECT * FROM " + label + " WHERE a = " + name)', 'helper("t", n)');
    expect(await flowsOf(code)).toEqual([]);
  });

  it('says nothing when neither gets input', async () => {
    expect(await flowsOf(python('helper("t", "x")'))).toEqual([]);
  });
});

describe('#2152: an argument list in a local', () => {
  const run = (body: string): string => `${HEAD}@app.route("/")\ndef index(a):\n    n = request.args.get("n")\n${indented(body)}`;

  it.each([
    'c = ["ls", n]\nsubprocess.run(c)',
    'c = ["ls"]\nc += ["-l", n]\nc.append(n)\nsubprocess.check_output(c, text=True)',
    'c = [\n    "git",\n    "log",\n    n,\n]\nlog(c, x=1)\nsubprocess.run(c, shell=False)',
    'c = ["ls", n] + extra\nsubprocess.Popen(c)',
    'if a:\n    c = ["ls", n]\nelse:\n    c = ["cat", n]\nsubprocess.run(c)',
    'c = [sys.executable, "scan.py", n]\nsubprocess.run(c)',
  ])('is no command: %s', async body => {
    expect(await flowsOf(run(body))).toEqual([]);
  });

  it.each([
    'c = [n, "a"]\nsubprocess.run(c)',
    'c = ["sh", "-c", n]\nsubprocess.run(c)',
    'c = ["python", "-c", n]\nsubprocess.run(c)',
    'c = ["python"]\nc += ["-c", n]\nsubprocess.run(c)',
    'c = ["env", n]\nsubprocess.run(c)',
    'c = ["ls", n]\nsubprocess.run(c, shell=True)',
    'c = ["ls", n]\nsubprocess.run(c, **options)',
    'c = ["ls", n]\nc[0] = n\nsubprocess.run(c)',
    'c = ["ls", n]\nc.insert(0, n)\nsubprocess.run(c)',
    'c = ["ls"]\nif a:\n    c = [n]\nsubprocess.run(c)',
    'c = ["ls", n] if a else [n]\nsubprocess.run(c)',
    'c, d = [n], 1\nsubprocess.run(c)',
  ])('stays a command: %s', async body => {
    expect((await flowsOf(run(body))).map(f => f.sink_type)).toContain('command_injection');
  });
});

describe('#2152: a check that may be skipped', () => {
  const found = async (check: string): Promise<number> =>
    (await flowsOf(helper(`${check}\nc = "ls " + name\nos.system(c)`))).filter(f => f.sink_type === 'command_injection').length;

  it.each([
    'if STRICT:\n    if name not in KNOWN:\n        return',
    'if STRICT and name not in KNOWN:\n    return',
    'if STRICT:\n    pass\nelse:\n    if not is_valid(name):\n        return',
  ])('reports the value after %j', async check => {
    expect(await found(check)).toBe(1);
  });

  it.each([
    'if name not in KNOWN:\n    return',
    'if name and name not in KNOWN:\n    return',
    'if name is not None and not is_valid(name):\n    return',
    'if name:\n    if name not in KNOWN:\n        return',
    'with LOCK:\n    if name not in KNOWN:\n        return',
  ])('is quiet after %j', async check => {
    expect(await found(check)).toBe(0);
  });

  it('is quiet when the check and the call stand in one branch', async () => {
    const body = 'if STRICT:\n    if name not in KNOWN:\n        return\n    c = "ls " + name\n    os.system(c)';
    expect((await flowsOf(helper(body))).filter(f => f.sink_type === 'command_injection')).toEqual([]);
  });
});
