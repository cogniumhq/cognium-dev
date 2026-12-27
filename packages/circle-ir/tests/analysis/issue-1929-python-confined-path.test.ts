/**
 * cognium-dev#1929: a Python path value that `safe_join` confines, that is one
 * of the files of a directory, or that is its own `os.path.basename`.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const TOP = `import os
import shutil
from flask import Flask, request, abort, send_file
from werkzeug.utils import safe_join
app = Flask(__name__)
BASE = "/data"
`;

async function reported(body: string, top = TOP): Promise<boolean> {
  const lines = body.split('\n').map(l => `    ${l}\n`).join('');
  const code = `${top}\n@app.get("/f")\ndef f():\n    m = request.args.get("m")\n    d = request.args.get("d")\n${lines}`;
  const ir = await analyze(code, 'app.py', 'python');
  return (ir.taint.flows ?? []).some(f => f.sink_type === 'path_traversal');
}

/** Each name, a body that is quiet, and one like it that is reported. */
type Pair = [name: string, quiet: string, raw: string];
const check = async (_name: string, quiet: string, raw: string): Promise<void> => {
  expect(await reported(raw)).toBe(true);
  expect(await reported(quiet)).toBe(false);
};

describe('#1929 safe_join', () => {
  it.each<Pair>([
    ['in the call', 'return send_file(safe_join("/data", m))', 'return send_file(os.path.join("/data", m))'],
    ['in a local', 'p = safe_join(BASE, m)\nif p is None:\n    abort(404)\nreturn send_file(p)', 'p = safe_join(BASE, m)\nif p is None:\n    abort(404)\nreturn send_file(BASE + m)'],
    ['with open', 'return open(safe_join(BASE, m)).read()', 'return open(safe_join(d, m)).read()'],
    ['the directory', 'return send_file(safe_join(BASE, "x", m))', 'return send_file(safe_join(d, "x", m))'],
    ['a second value', 'return send_file(os.path.join(safe_join(BASE, m), "a.txt"))', 'return send_file(os.path.join(safe_join(BASE, m), d))'],
    ['both below the directory', 'return send_file(safe_join(BASE, d, m))', 'return send_file(safe_join(BASE + d, m))'],
    ['a change of the result', 'return send_file(safe_join(BASE, m) + ".txt")', 'return send_file(safe_join(BASE, m) + d)'],
    ['the value itself is not checked by it', 'p = safe_join(BASE, m)\nreturn send_file(p)', 'p = safe_join(BASE, m)\nreturn send_file(m)'],
    ['on one of two ways', 'p = safe_join(BASE, m) if m else BASE\nreturn send_file(p)', 'p = safe_join(BASE, m) if d else BASE + m\nreturn send_file(p)'],
    ['a decoded result', 'return send_file(safe_join(BASE, unquote(m)))', 'return send_file(unquote(safe_join(BASE, m)))'],
  ])('%s', check);

  it.each<[string, string, boolean]>([
    ['from werkzeug.utils import safe_join', 'safe_join("/data", m)', false],
    ['from werkzeug.security import safe_join', 'safe_join("/data", m)', false],
    ['from flask import safe_join', 'safe_join("/data", m)', false],
    ['from django.utils._os import safe_join', 'safe_join("/data", m)', false],
    ['import werkzeug.utils', 'werkzeug.utils.safe_join("/data", m)', false],
    ['from tools import safe_join', 'safe_join("/data", m)', true],
    ['def safe_join(a, b):\n    return a + "/" + b', 'safe_join("/data", m)', true],
    ['import tools', 'tools.safe_join("/data", m)', true],
  ])('%s: %s', async (origin, call, want) => {
    const top = `import os\nfrom flask import Flask, request, abort, send_file\n${origin}\napp = Flask(__name__)\n`;
    expect(await reported(`return send_file(${call})`, top)).toBe(want);
  });
});

describe('#1929 one of the files of a directory', () => {
  const OPEN = '\nreturn send_file(os.path.join(BASE, m))';
  it.each<Pair>([
    ['in the condition', `if m not in os.listdir(BASE):\n    abort(404)${OPEN}`, `if m in os.listdir(BASE):\n    abort(404)${OPEN}`],
    ['in a local', `names = os.listdir(BASE)\nif m not in names:\n    abort(404)${OPEN}`, `names = os.listdir(BASE)\nif d not in names:\n    abort(404)${OPEN}`],
    ['the list stays one', `names = os.listdir(BASE)\nif m not in names:\n    abort(404)${OPEN}`, `names = os.listdir(BASE)\nnames.append(d)\nif m not in names:\n    abort(404)${OPEN}`],
    ['the list is one on every way', `names = os.listdir(BASE)\nif m not in names:\n    abort(404)${OPEN}`, `names = os.listdir(BASE)\nif d:\n    names = d.split(",")\nif m not in names:\n    abort(404)${OPEN}`],
    ['some of the files', `names = [n for n in os.listdir(BASE) if n.endswith(".txt")]\nif m not in names:\n    abort(404)${OPEN}`, `names = ["../" + n for n in os.listdir(BASE)]\nif m not in names:\n    abort(404)${OPEN}`],
    ['sorted', `if m not in sorted(os.listdir(BASE)):\n    abort(404)${OPEN}`, `if m not in sorted(d.split(",")):\n    abort(404)${OPEN}`],
    ['inside the condition', 'if m in os.listdir(BASE):\n    return send_file(os.path.join(BASE, m))', 'if m not in os.listdir(BASE):\n    return send_file(os.path.join(BASE, m))'],
    ['a removed directory', 'if m not in os.listdir(BASE):\n    abort(404)\nshutil.rmtree(os.path.join(BASE, m))', 'shutil.rmtree(os.path.join(BASE, m))'],
    ['the directory out of the request', `if m not in os.listdir(BASE):\n    abort(404)${OPEN}`, 'if m not in os.listdir(d):\n    abort(404)\nreturn send_file(os.path.join(d, m))'],
    ['a new value after it', `if m not in os.listdir(BASE):\n    abort(404)${OPEN}`, `if m not in os.listdir(BASE):\n    abort(404)\nm = request.args.get("z")${OPEN}`],
  ])('%s', check);
});

describe('#1929 its own basename', () => {
  const TEST = 'if m != os.path.basename(m):\n    abort(400)\n';
  const LOCAL = 'name = os.path.basename(m)\nif name != m:\n    abort(400)\n';
  it.each<Pair>([
    ['a file is opened', `${TEST}return open(os.path.join(BASE, m)).read()`, `${TEST}return open(os.path.join(BASE, d)).read()`],
    ['a file is sent', `${TEST}return send_file(BASE + "/" + m)`, `if m == os.path.basename(m):\n    abort(400)\nreturn send_file(BASE + "/" + m)`],
    ['the basename in a local', `${LOCAL}return send_file(os.path.join(BASE, m))`, `name = os.path.normpath(m)\nif name != m:\n    abort(400)\nreturn send_file(os.path.join(BASE, m))`],
    ['the local is one on every way', `${LOCAL}return send_file(os.path.join(BASE, m))`, `name = os.path.basename(m)\nif d:\n    name = m\nif name != m:\n    abort(400)\nreturn send_file(os.path.join(BASE, m))`],
    ['the local is not set in another way', `${LOCAL}return send_file(os.path.join(BASE, m))`, `name = os.path.basename(m)\nname += d\nif name != m:\n    abort(400)\nreturn send_file(os.path.join(BASE, m))`],
    ['the local is not set beside another', `${LOCAL}return send_file(os.path.join(BASE, m))`, `name = os.path.basename(m)\nname, x = m, 1\nif name != m:\n    abort(400)\nreturn send_file(os.path.join(BASE, m))`],
    ['another value', `${TEST}return open(os.path.join(BASE, m)).read()`, `if d != os.path.basename(m):\n    abort(400)\nreturn open(os.path.join(BASE, m)).read()`],
    ['a decoded value', `${TEST}return open(os.path.join(BASE, m)).read()`, `${TEST}return open(os.path.join(BASE, unquote(m))).read()`],
    ['one fixed name', 'if os.path.basename(m) != "a.txt":\n    abort(400)\nreturn open(os.path.join(BASE, os.path.basename(m))).read()', 'if os.path.basename(m) != "a.txt":\n    abort(400)\nreturn open(os.path.join(BASE, m)).read()'],
    ['an ending', `${TEST}return send_file(os.path.join(BASE, m + ".txt"))`, `${TEST}return send_file(os.path.join(BASE, m, "a.txt"))`],
    ['what follows in the path', `${TEST}return send_file(f"{BASE}/{m}")`, `${TEST}return send_file(f"{BASE}/{m}/a.txt")`],
    ['a path in a local', `${TEST}p = os.path.join(BASE, m)\nreturn send_file(p)`, `${TEST}p = os.path.join(BASE, m)\nreturn send_file(p + "/a.txt")`],
    ['a directory is removed', `${TEST}return open(os.path.join(BASE, m)).read()`, `${TEST}shutil.rmtree(os.path.join(BASE, m))`],
    ['a message with the value', `if m != os.path.basename(m):\n    abort(400, f"bad name {m}!")\nreturn send_file(os.path.join(BASE, m))`, `print(os.path.basename(m))\nreturn send_file(os.path.join(BASE, m))`],
  ])('%s', check);
});

describe('#1929 whose function it is', () => {
  it.each<[string, string, boolean]>([
    ['from os import listdir', 'm not in listdir(BASE)', false],
    ['def listdir(p):\n    return request.args.getlist("x")', 'm not in listdir(BASE)', true],
    ['from os.path import basename', 'm != basename(m)', false],
    ['def basename(p):\n    return p', 'm != basename(m)', true],
    ['import tools', 'm not in tools.listdir(BASE)', true],
    ['import tools', 'm != tools.basename(m)', true],
  ])('%s: %s', async (origin, test, want) => {
    const top = `import os\nfrom flask import Flask, request, abort, send_file\n${origin}\napp = Flask(__name__)\nBASE = "/data"\n`;
    expect(await reported(`if ${test}:\n    abort(404)\nreturn send_file(os.path.join(BASE, m))`, top)).toBe(want);
  });
});

describe('#1929 only what can be read is a proof', () => {
  const NAME = 'if m != os.path.basename(m):\n    abort(400)\n';
  const LIST = 'if m not in os.listdir(BASE):\n    abort(404)\n';
  const IN_FILES = 'if m not in files:\n    abort(404)\n';
  const OPEN = 'return send_file(os.path.join(BASE, m))';
  const top = `${TOP}import contextlib\nfrom pathlib import Path, PurePosixPath\nTABLE = str.maketrans("_", "/")\n`;
  type One = [name: string, body: string];

  it.each<One>([
    ['sep.join', `${NAME}return send_file(os.sep.join([BASE, m, "a.txt"]))`],
    ['a path object', `${NAME}return send_file(PurePosixPath(BASE, m, "a.txt"))`],
    ['a list spread out', `${NAME}return send_file(os.path.join(*[BASE, m, "a.txt"]))`],
    ['the rest spread out', `${NAME}return send_file(os.path.join(BASE, *[m, "a.txt"]))`],
    ['a list that is joined later', `${NAME}parts = [BASE, m, "a.txt"]\nreturn send_file("/".join(parts))`],
    ['a list that is spread out later', `${NAME}parts = [BASE, m, "a.txt"]\nreturn send_file(os.path.join(*parts))`],
    ['a path operator', `${NAME}return send_file(Path(BASE) / m / "a.txt")`],
    ['joinpath', `${NAME}return send_file(Path(BASE).joinpath(m, "a.txt"))`],
    ['format', `${NAME}return send_file("{}/{}/a.txt".format(BASE, m))`],
    ['the name two times', `${NAME}return send_file(os.path.join(BASE, m, m))`],
  ])('a base name in front of another part: %s', async (_name, body) => { expect(await reported(body, top)).toBe(true); });

  it.each<One>([
    ['another name for it', 'more = files\nmore.append(d)'],
    ['a function gets it', 'fill(files, d)'],
    ['a dictionary holds it', 'ctx = {"files": files}\nctx["files"].append(d)'],
    ['__setitem__', 'files.__setitem__(0, d)'],
    ['__iadd__', 'files.__iadd__([d])'],
    ['an index', 'files[0] = d'],
    ['a slice', 'files[:] = [d]'],
    ['+=', 'files += [d]'],
    ['a method kept', 'add = files.append\nadd(d)'],
    ['a function inside', 'def fill():\n    files.append(d)\nfill()'],
  ])('a file list that something else can fill: %s', async (_name, change) => {
    expect(await reported(`files = os.listdir(BASE)\n${change}\n${IN_FILES}${OPEN}`, top)).toBe(true);
  });

  it.each<One>([
    ['its length', 'print(len(files))'],
    ['a loop', 'for f in files:\n    print(f)'],
    ['a sorted copy', 'names = sorted(files)'],
    ['another test', 'if d in files:\n    print("d")'],
  ])('a file list that is only read: %s', async (_name, use) => {
    expect(await reported(`files = os.listdir(BASE)\n${use}\n${IN_FILES}${OPEN}`, top)).toBe(false);
  });

  it.each<One>([
    ['replace', 'm = m.replace("_", "/")'],
    ['expanduser', 'm = os.path.expanduser(m)'],
    ['expandvars', 'm = os.path.expandvars(m)'],
    ['translate', 'm = m.translate(TABLE)'],
    ['text behind it', 'm += "/../.."'],
    ['on one way', 'if d:\n    m = m.replace("_", "/")'],
    ['with another name', 'm, x = m.replace("_", "/"), 1'],
    ['in an expression', 'print(m := m.replace("_", "/"))'],
  ])('a listed name that changes after the check: %s', async (_name, change) => {
    expect(await reported(`${LIST}${change}\n${OPEN}`, top)).toBe(true);
  });

  it.each<One>([
    ['strip', 'if m.strip("./") not in os.listdir(BASE):\n    abort(404)'],
    ['lower', 'if m.lower() not in os.listdir(BASE):\n    abort(404)'],
    ['the changed value is opened', 'if m not in os.listdir(BASE):\n    abort(404)\nn = m.replace("_", "/")\nreturn send_file(os.path.join(BASE, n))'],
  ])('another value than the one that is checked: %s', async (_name, body) => { expect(await reported(`${body}\n${OPEN}`, top)).toBe(true); });

  it.each<One>([
    ['the next round of a loop', 'for x in [1]:\n    if m not in os.listdir(BASE):\n        continue'],
    ['the end of a loop', 'while d:\n    if m not in os.listdir(BASE):\n        break'],
    ['a loop that may not run', 'for x in d:\n    if m not in os.listdir(BASE):\n        abort(404)'],
    ['an error that is caught', 'try:\n    if m not in os.listdir(BASE):\n        abort(404)\nexcept Exception:\n    pass'],
    ['an error that is suppressed', 'with contextlib.suppress(Exception):\n    if m not in os.listdir(BASE):\n        abort(404)'],
    ['a log line', 'if m not in os.listdir(BASE):\n    print("no")'],
  ])('a failed check that goes on: %s', async (_name, test) => { expect(await reported(`${test}\n${OPEN}`, top)).toBe(true); });

  it.each<One>([
    ['the same round of a loop', 'for x in [1]:\n    if m not in os.listdir(BASE):\n        continue\n    return send_file(os.path.join(BASE, m))'],
    ['the same try', 'try:\n    if m not in os.listdir(BASE):\n        abort(404)\n    return send_file(os.path.join(BASE, m))\nexcept OSError:\n    abort(404)'],
    ['a raise', `if m not in os.listdir(BASE):\n    raise ValueError(m)\n${OPEN}`],
    ['a path object', `${NAME}return send_file(Path(BASE) / m)`],
    ['read_text', `${LIST}return Path(BASE).joinpath(m).read_text()`],
  ])('a check that holds at the access: %s', async (_name, body) => { expect(await reported(body, top)).toBe(false); });

  it.each<[string, string, boolean]>([
    ['nothing', 'safe_join(BASE, m)', false],
    ['an ending', 'safe_join(BASE, m) + ".txt"', false],
    ['..', 'safe_join(BASE, m) + "/../.."', true],
    ['a part ..', 'os.path.join(safe_join(BASE, m), "..", "x")', true],
    ['a file name', 'os.path.join(safe_join(BASE, m), "x")', false],
  ])('added to a result of safe_join: %s', async (_name, path, want) => {
    expect(await reported(`return send_file(${path})`, top)).toBe(want);
    expect(await reported(`p = ${path}\nreturn send_file(p)`, top)).toBe(want);
  });
});
