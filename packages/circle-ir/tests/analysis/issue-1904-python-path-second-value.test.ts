/**
 * cognium-dev#1904: a check of one value vouches for that value only, not for
 * the other ones in the same Python file path.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const SETUP = `import os, re
from pathlib import Path
from flask import Flask, abort, request, send_file
from .settings import allowed_names
app = Flask(__name__)
ALLOWED = ['a', 'b']
`;

const indent = (body: string): string => body.split('\n').map((l) => `    ${l}`).join('\n');

/** The names whose request read is reported for a path: `n`, `m`. */
async function reported(body: string, before = ''): Promise<string> {
  const code = `${SETUP}${before}
@app.route('/x')
def x():
    n = request.args.get('n')
    m = request.args.get('m')
${indent(body)}
    return 'ok'
`;
  const lines = code.split('\n');
  const ir = await analyze(code, 'app.py', 'python');
  const names = (ir.taint.flows ?? []).filter((f) => f.sink_type === 'path_traversal')
    .map((f) => /^\s*(\w+) = request/.exec(lines[f.source_line - 1] ?? '')?.[1] ?? `line ${f.source_line}`);
  return [...new Set(names)].sort().join();
}

const unless = (test: string): string => `if ${test}:\n    return 'bad'\n`;
const PARENT = unless("'..' in n");
const LISTED = unless('n not in ALLOWED');
const BOTH = "open('/data/' + n + '/' + m)";

describe('#1904 Python: the value that nothing checked is reported', () => {
  it.each([
    ['`..` looked for in `n`', PARENT + BOTH],
    ['in an f-string', `${PARENT}open(f'/data/{n}/{m}')`],
    ['joined', `${PARENT}open(os.path.join('/data', n, m))`],
    ['`%`', `${PARENT}open('/data/%s/%s' % (n, m))`],
    ['`format`', `${PARENT}open('/data/{}/{}'.format(n, m))`],
    ['`Path`', `${PARENT}open(Path('/data') / n / m)`],
    ['only the other value is read', `${PARENT}open('/data/' + m)`],
    ['`../` looked for', unless("'../' in n") + BOTH],
    ['one of a list', LISTED + BOTH],
    ['one of an imported list', unless('n not in allowed_names') + BOTH],
    ['two tests of `n`', unless("not n or '..' in n") + BOTH],
    ['`..` and an absolute path', unless("'..' in n or n.startswith('/')") + BOTH],
    ['path in a local', `${PARENT}p = '/data/' + n + '/' + m\nopen(p)`],
    ['path in two steps', `${PARENT}p = os.path.join('/data', n)\np = os.path.join(p, m)\nopen(p)`],
    ['`with`', `${PARENT}with open('/data/' + n + '/' + m) as f:\n    return f.read()`],
    ['`send_file`', `${PARENT}return send_file('/data/' + n + '/' + m)`],
    ['`os.remove`', `${PARENT}os.remove('/data/' + n + '/' + m)`],
    ['inside the block of the check', `if '..' not in n:\n    ${BOTH}`],
    ['a check that raises', `try:\n    if '..' in n:\n        raise ValueError()\n    ${BOTH}\nexcept ValueError:\n    pass`],
    ['a check in a loop', `for k in [m]:\n    if '..' in n:\n        continue\n    open('/data/' + n + '/' + k)`],
    ['the checked name gets the other value', `${PARENT}n = m\nopen('/data/' + n)`],
    ['a test of the other one that rejects nothing', `${PARENT}if m == 'a':\n    print(m)\n${BOTH}`],
    ['the first part of a split', `${PARENT}open('/data/' + n + os.path.splitext(m)[0])`],
    ['a canonical start', `p = os.path.realpath('/data/' + n)\n${unless("not p.startswith('/data/')")}open(p + '/' + m)`],
    ['a pattern that lets the separator through', `${PARENT}${unless("not re.fullmatch(r'[\\w./]+', m)")}${BOTH}`],
    ['the list has the extension only', `${PARENT}${unless("os.path.splitext(m)[1] not in ALLOWED")}${BOTH}`],
  ])('%s', async (_name, body) => {
    expect(await reported(body)).toBe('m');
  });

  it('a check in another function', async () => {
    const other = `@app.route('/y')\ndef y():\n    n = request.args.get('n')\n${indent(PARENT.trimEnd())}\n    return open('/data/' + n).read()\n`;
    expect(await reported("open('/data/' + n)", other)).toBe('n');
  });

  it('nothing is checked', async () => {
    expect(await reported(BOTH)).toBe('n');
  });

  it('a list of extensions says nothing about the name', async () => {
    expect(await reported(`${unless("n.split('.')[-1] not in ALLOWED")}open('/data/' + n)`)).toBe('n');
  });
});

describe('#1904 Python: a path of checked values is not reported', () => {
  const EITHER = unless("'..' in n or '..' in m");
  it.each([
    ['both in one test', EITHER + BOTH],
    ['both in one test, f-string', `${EITHER}open(f'/data/{n}/{m}')`],
    ['both in one test, path in a local', `${EITHER}p = '/data/' + n + '/' + m\nopen(p)`],
    ['both in one test, inside the block', `if '..' not in n and '..' not in m:\n    ${BOTH}`],
    ['one after the other', PARENT + unless("'..' in m") + BOTH],
    ['one looked at, one listed', PARENT + unless('m not in ALLOWED') + BOTH],
    ['both listed', unless('n not in ALLOWED or m not in ALLOWED') + BOTH],
    ['a loop over both', unless("any('..' in v for v in (n, m))") + BOTH],
    ['parts of the path', unless("'..' in n.split('/') or '..' in m.split('/')") + BOTH],
    ['no absolute path either, joined', `${unless("'..' in n or '..' in m or n.startswith('/') or m.startswith('/')")}open(os.path.join('/data', n, m))`],
    ['no absolute path either, `isabs`', `${unless("'..' in n or os.path.isabs(n)")}open(os.path.join('/data', n))`],
    ['no separator either', `${unless("'..' in n or '/' in n")}open(os.path.join('/data', n))`],
    ['`%`', `${unless("'..' in n or len(n) > 9")}open('/data/%s' % n)`],
    ['one value', `${PARENT}open('/data/' + n)`],
    ['one value, listed', `${LISTED}open('/data/' + n)`],
    ['one value of an imported list', `${unless('n not in allowed_names')}open('/data/' + n)`],
    ['the other value is a number', `${PARENT}open('/data/' + n + '/' + str(int(m)))`],
    ['the last part of the other value', `${PARENT}open('/data/' + n + '/' + os.path.basename(m))`],
    ['the other value is the mode', `${PARENT}open('/data/' + n, m)`],
    ['the other value is written', `${PARENT}with open('/data/' + n, 'w') as f:\n    f.write(m)`],
    ['the other value selects a text', `${PARENT}k = 'a' if m else 'b'\nopen('/data/' + n + '/' + k)`],
    ['the other value is one text', `${PARENT}if m != 'a':\n    abort(400)\n${BOTH}`],
    ['the extension of the other value', `${PARENT}open('/data/' + n + os.path.splitext(m)[1])`],
    ['the extension, in a local', `${LISTED}root, ext = os.path.splitext(m)\nopen('/data/x' + ext)`],
    ['the suffix of a path', `${PARENT}open('/data/' + n + Path(m).suffix)`],
    ['a canonical path', `p = os.path.realpath('/data/' + n + '/' + m)\n${unless("not p.startswith('/data/')")}open(p)`],
  ])('%s', async (_name, body) => {
    expect(await reported(body)).toBe('');
  });
});

describe('#1904 Python: a value without `..` can still be an absolute path', () => {
  const SHORT = unless("'..' in n or len(n) > 9");
  it.each([
    ['joined', `${SHORT}open(os.path.join('/data', n))`],
    ['alone', `${SHORT}open(n)`],
    ['at the start of an f-string', `${SHORT}open(f'{n}/x')`],
    ['at the start of a format', `${SHORT}open('{}/x'.format(n))`],
    ['in a local', `${SHORT}p = os.path.join('/data', n)\nopen(p)`],
    ['on one way to the call', `${SHORT}p = '/data/' + n\nif m:\n    p = n\nopen(p)`],
    ['tested, but not rejected', `if n.startswith('/'):\n    print('x')\n${SHORT}open(n)`],
    ['a dot in the class, and more below', `${unless("'..' in m or not re.fullmatch(r'[\\w.]+', n)")}open('/data/' + n + '/' + m)`],
  ])('%s', async (_name, body) => {
    expect(await reported(body)).toBe('n');
  });

  it('two values of one test, joined', async () => {
    expect(await reported(`${unless("'..' in n or '..' in m")}open(os.path.join('/data', n, m))`)).not.toBe('');
  });
});

describe('#1904 Python: a checked value that is the whole path', () => {
  // Neither `..` nor an absolute path: any file below the working directory is left.
  const NEITHER = unless("'..' in n or n.startswith('/')");
  it.each([
    ['`open`', 'open(n)'],
    ['a copy', 'p = n\nopen(p)'],
    ['`Path`', 'Path(n).read_text()'],
    ['`Path` in a local', 'p = Path(n)\nopen(p)'],
    ['`send_file`', 'return send_file(n)'],
    ['`os.remove`', 'os.remove(n)'],
    ['by keyword', 'open(file=n)'],
    ['joined to nothing', "open(os.path.join('', n))"],
    ['joined to `.`', "open(os.path.join('.', n))"],
    ['joined to the working directory', 'open(os.path.join(os.getcwd(), n))'],
    ['after `./`', "open('./' + n)"],
    ['after `/`', "open('/' + n)"],
    ['after `./` in an f-string', "open(f'./{n}')"],
    ['an f-string', "open(f'{n}')"],
    ['with an extension', "open(n + '.txt')"],
    ['`%`', "open('%s' % n)"],
    ['`format`', "open('{}'.format(n))"],
    ['`%` after `./`', "open('./%s' % n)"],
    ['first of a list', "open('/'.join([n, 'a']) + '/'.join([]))"],
    ['or a default', "open(n or 'a.txt')"],
    ['added to an empty text', "p = ''\np += n\nopen(p)"],
    ['stripped', 'open(n.strip())'],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported(NEITHER + body)).toBe('n');
  });

  it('is reported: a text joined from a call, deeply nested', async () => {
    expect(await reported(`${NEITHER}open(${"'/'.join(".repeat(40)}n.split('/')${')'.repeat(40)})`)).toBe('n');
  });

  it('is reported: checked with `isabs`, or for a separator', async () => {
    expect(await reported(`${unless("'..' in n or os.path.isabs(n)")}open(n)`)).toBe('n');
    expect(await reported(`${unless("'..' in n or '/' in n")}open(n)`)).toBe('n');
    expect(await reported("if '..' not in n and not n.startswith('/'):\n    open(n)")).toBe('n');
  });

  it.each([
    ['after a directory', "open('/data/' + n)"],
    ['after a directory below the working directory', "open('./data/' + n)"],
    ['joined', "open(os.path.join('/data', n))"],
    ['joined to a name', 'open(os.path.join(ROOT, n))'],
    ['joined, in a local', "p = os.path.join('/data', n)\nq = p\nopen(q)"],
    ['joined, with a name for the download', "return send_file(os.path.join('/data', n), download_name=n)"],
    ['`%` after a name', "open('%s/%s' % (ROOT, n))"],
    ['`format` after a name', "open('{}/{}'.format(ROOT, n))"],
    ['an f-string after a name', "open(f'{ROOT}/{n}')"],
    ['`joinpath`', "open(Path('/data').joinpath(n))"],
    ['second of a list', "parts = [ROOT, n]\nopen('/'.join(parts))"],
    ['a resolved path', "open((Path('/data') / n).resolve())"],
    ['added to a directory', "p = '/data/'\np += n\nopen(p)"],
    ['one of two paths', "open('/data/' + n if m else '/data/a')"],
    ['a function that builds the path', 'open(build(n))'],
  ])('is quiet: %s', async (_name, body) => {
    expect(await reported(NEITHER + body, 'def build(v):\n    return os.path.join(ROOT, v)\n')).toBe('');
  });
});

describe('#1904 Python: a change after the check', () => {
  const NEITHER = unless("'..' in n or n.startswith('/')");
  const NAMES = unless("'..' in n.split('/') or n.startswith('/')");
  const PLAIN = unless("'..' in n or '/' in n");
  const BOTH_CHECKED = unless("'..' in n or '..' in m or n.startswith('/') or m.startswith('/')");
  const JOINED = "open(os.path.join('/data', n))";
  const AFTER = "open('/data/' + n)";
  const HELPERS = `from .paths import other
def low(v):
    return v.lower()
def dots(v):
    v = v.replace('_', '.')
    return v
def cut(v):
    return v.strip()
`;

  it.each([
    ['a space cut off, joined', `${NEITHER}n = n.strip()\n${JOINED}`],
    ['a space cut off in the call', `${NEITHER}open(os.path.join('/data', n.strip()))`],
    ['a space cut off, `Path`', `${NEITHER}open(Path('/data') / n.strip())`],
    ['a space cut off into another name', `${NEITHER}k = n.strip()\nopen(os.path.join('/data', k))`],
    ['two steps', `${NEITHER}n = n.strip().lower()\n${JOINED}`],
    ['inside the block of the check', "if '..' not in n and not n.startswith('/'):\n    k = n.strip()\n    open(os.path.join('/data', k))"],
    ['a space cut off a name that is `..`', `${NAMES}n = n.strip()\n${AFTER}`],
    ['dots cut off', `${NEITHER}n = n.lstrip('.')\n${JOINED}`],
    ['dots cut off on both sides', `${NEITHER}n = n.strip('.')\n${JOINED}`],
    ['the first characters cut off', `${NEITHER}open(os.path.join('/data', n[1:]))`],
    ['turned round', `${NEITHER}n = n[::-1]\n${AFTER}`],
    ['other separators', `${NEITHER}n = n.replace('\\\\', '/')\n${JOINED}`],
    ['other separators in the call', `${NEITHER}open(os.path.join('/data', n.replace('\\\\', '/')))`],
    ['new separators', `${PLAIN}n = n.replace('_', '/')\n${JOINED}`],
    ['new dots', `${NEITHER}n = n.replace('_', '.')\n${AFTER}`],
    ['decoded dots', `${NEITHER}n = n.replace('%2e', '.')\n${AFTER}`],
    ['characters taken out', `${NEITHER}n = n.replace(' ', '')\n${AFTER}`],
    ['`../` taken out of `....//`', `${NAMES}n = n.replace('../', '')\n${AFTER}`],
    ['new dots by pattern', `${NEITHER}n = re.sub(r'_', '.', n)\n${AFTER}`],
    ['characters taken out by pattern', `${NEITHER}n = re.sub(r'\\s', '', n)\n${AFTER}`],
    ['`translate`', `${NEITHER}n = n.translate(str.maketrans('_', '.'))\n${AFTER}`],
    ['`format` of the value', `${NEITHER}n = n.format(d='..')\n${AFTER}`],
    ['`%` of the value', `${NEITHER}n = n % ()\n${AFTER}`],
    ['`expandvars`', `${NEITHER}n = os.path.expandvars(n)\n${JOINED}`],
    ['`expanduser`', `${NEITHER}n = os.path.expanduser(n)\n${JOINED}`],
    ['the parts of a list', `${NEITHER}open(os.path.join('/data', *n.split(',')))`],
    ['each part of a list', `${NEITHER}for k in n.split(','):\n    open(os.path.join('/data', k))`],
    ['joined again with a dot', `${NEITHER}n = '.'.join(n.split('_'))\n${AFTER}`],
    ['some characters only', `${NEITHER}n = ''.join(c for c in n if c != '_')\n${AFTER}`],
    ['a matched name with new dots', `${unless("'..' in m or not re.fullmatch(r'\\w+', n)")}open('/data/' + n.replace('_', '.') + '/' + m)`],
    ['a function that replaces', `${NEITHER}open('/data/' + dots(n))`],
    ['a function that cuts', `${NEITHER}open(os.path.join('/data', cut(n)))`],
    ['a function of another module', `${NEITHER}open('/data/' + other(n))`],
    ['a function that gives the name back', `${NEITHER}open(low(n))`],
    ['changed where the check fails', `if '..' in n or n.startswith('/'):\n    n = n.replace('..', '')\n${JOINED}`],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported(body, HELPERS)).toBe('n');
  });

  it.each([
    ['`+`', "open('/data/' + n + m)"],
    ['an f-string', "open(f'/data/{n}{m}')"],
    ['an f-string with a dot', "open(f'/data/{n}.{m}')"],
    ['`%`', "open('/data/%s%s' % (n, m))"],
    ['`format`', "open('/data/{}{}'.format(n, m))"],
    ['`join`', "open('/data/' + ''.join([n, m]))"],
    ['`+=`', "p = '/data/' + n\np += m\nopen(p)"],
  ])('is reported: two values side by side can be `.` and `./x`, %s', async (_name, body) => {
    expect(await reported(BOTH_CHECKED + body)).not.toBe('');
  });

  it.each([
    ['lower case', `${NEITHER}n = n.lower()\n${JOINED}`],
    ['a space cut off after a directory', `${NEITHER}n = n.strip()\n${AFTER}`],
    ['a space cut off a text without separators', `${PLAIN}n = n.strip()\n${JOINED}`],
    ['cut off at the end', `${NEITHER}n = n.rstrip('/')\n${JOINED}`],
    ['the first characters', `${NEITHER}n = n[:20]\n${JOINED}`],
    ['the first characters cut off after a directory', `${NEITHER}open('/data/' + n[1:])`],
    ['separators cut off', `${NEITHER}n = n.lstrip('/')\n${JOINED}`],
    ['separators cut off by pattern', `${NEITHER}n = re.sub(r'^/+', '', n)\n${JOINED}`],
    ['other separators after a directory', `${NEITHER}n = n.replace('\\\\', '/')\n${AFTER}`],
    ['`_` for a space', `${NEITHER}n = n.replace(' ', '_')\n${JOINED}`],
    ['`_` for spaces by pattern', `${NEITHER}n = re.sub(r'\\s+', '_', n)\n${JOINED}`],
    ['`..` taken out', `${NEITHER}n = n.replace('..', '')\n${AFTER}`],
    ['the last part', `${NEITHER}open(os.path.join('/data', n.split('/')[-1]))`],
    ['the parts of the path', `${NEITHER}open(os.path.join('/data', *n.split('/')))`],
    ['changed before the check', `n = n.replace('\\\\', '/').strip()\n${NEITHER}${JOINED}`],
    ['checked again after the change', `${NEITHER}n = n.replace('_', '.')\n${NEITHER}${JOINED}`],
    ['the changed text is checked', `${unless("'..' in n.strip() or n.strip().startswith('/')")}open(os.path.join('/data', n.strip()))`],
    ['one of a list, changed', `${unless("n not in ALLOWED or '..' in m")}open('/data/' + n.replace('_', '.') + '/' + m)`],
    ['one of a list beside a checked value', `${unless("n not in ALLOWED or '..' in m")}open('/data/' + n + m)`],
    ['text between two values', `${BOTH_CHECKED}open('/data/' + n + '-' + m)`],
    ['a separator between two values, `+=`', `${BOTH_CHECKED}p = '/data/' + n\np += '/' + m\nopen(p)`],
    ['below the home directory', `${NEITHER}open(os.path.expanduser('~/' + n))`],
    ['a function that keeps the text', `${NEITHER}open('/data/' + low(n))`],
    ['one way with the value', "k = n if '..' not in n and not n.startswith('/') else 'a'\nopen(os.path.join('/data', k))"],
  ])('is quiet: %s', async (_name, body) => {
    expect(await reported(body, HELPERS)).toBe('');
  });
});

describe('#1904 Python: a dot of the program beside a checked value', () => {
  // `./etc/passwd` has no `..`, `.` + `./etc/passwd` has.
  const NEITHER = unless("'..' in n or n.startswith('/')");
  const TWO = unless("'..' in n or '..' in m or n.startswith('/') or m.startswith('/')");
  const NAMES = "DOT = '.'\nHIDDEN = '/data/.'\nBASE = '/srv/'\nEXT = '.png'\ndef hide(v):\n    return '.' + v\n";
  it.each([
    ['`+`', "open('/data/.' + n)"],
    ['an f-string', "open(f'/data/.{n}')"],
    ['`%`', "open('/data/.%s' % n)"],
    ['`%` by name', "open('/data/%(a)s/.%(b)s' % {'a': 'x', 'b': n})"],
    ['`format`', "open('/data/.{}'.format(n))"],
    ['`format` by name', "open('/data/.{name}'.format(name=n))"],
    ['joined', "open(os.path.join('/data', '.' + n))"],
    ['joined, in an f-string', "open(os.path.join('/data', f'.{n}', 'x'))"],
    ['`Path`', "open(Path('/data') / ('.' + n))"],
    ['a list', "open('/data/' + '.'.join(['', n]))"],
    ['`%` in `%`', "open('/data/%s' % ('.' + n))"],
    ['a dot in a local', "p = '.'\nopen('/data/' + p + n)"],
    ['a dot in one of two locals', "p, k = '.', n\nk = p + n\nopen('/data/' + k)"],
    ['a dot on one way', "p = '.' if m else ''\nopen('/data/' + p + n)"],
    ['a dot in a loop', "for d in ('.', 'a'):\n    open('/data/' + d + n)"],
    ['a dot in a constant', "open('/data/' + DOT + n)"],
    ['a constant that ends in a dot', 'open(HIDDEN + n)'],
    ['the same name', "n = '.' + n\nopen('/data/' + n)"],
    ['the same name, joined', "n = f'.{n}'\nopen(os.path.join('/data', n))"],
    ['another name', "k = '.%s' % n\nopen('/data/' + k)"],
    ['added', "p = '/data/.'\np += n\nopen(p)"],
    ['a function', "open('/data/' + hide(n))"],
    ['`./` after it', "open('/data/' + n + './x')"],
    ['`./` after it, in the name', "n = n + './x'\nopen('/data/' + n)"],
    ['`./` added', "p = '/data/' + n\np += './x'\nopen(p)"],
    ['a dot, then a separator', "n = n + '.'\nopen('/data/' + n + '/x')"],
  ])('is reported: %s', async (_name, body) => {
    expect(await reported(NEITHER + body, NAMES)).toBe('n');
  });

  it.each([
    ['an extension', `${NEITHER}open('/data/' + n + '.txt')`],
    ['two extensions', `${NEITHER}open(f'/data/{n}.tar.gz')`],
    ['an extension in a constant', `${NEITHER}open('/data/img_' + n + EXT)`],
    ['an extension from `%`', `${NEITHER}open('/data/%s.%s' % (n, 'txt'))`],
    ['an extension added', `${NEITHER}p = '/data/' + n\np += '.txt'\nopen(p)`],
    ['a list with an extension', `${NEITHER}open('/data/' + '.'.join((n, 'txt')))`],
    ['a dot at the end', `${NEITHER}open('/data/' + n + '.')`],
    ['a name that ends in a dot', `${NEITHER}open('/data/v1.' + n)`],
    ['a directory in a constant', `${NEITHER}open(BASE + n)`],
    ['two values with a separator in a local', `${TWO}p = '/data/' + n + '/'\nopen(p + m)`],
    ['two values with a separator, added', `${TWO}p = '/data/' + n + '/'\np += m\nopen(p)`],
    ['two values, `Path`', `${TWO}p = Path('/data') / n\np /= m\nopen(p)`],
    ['one of a list', `${unless("n not in ALLOWED or '..' in m")}open('/data/.' + n + '/' + m)`],
    ['a word', `${unless("not re.fullmatch(r'\\w+', n) or '..' in m")}open('/data/.' + n + '/' + m)`],
  ])('is quiet: %s', async (_name, body) => {
    expect(await reported(body, NAMES)).toBe('');
  });

  it('is reported: only the separator in front', async () => {
    expect(await reported(`${NEITHER}open(os.sep + n)`)).toBe('n');
  });
});
