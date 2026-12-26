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
    ['no separator either', `${unless("'..' in n or '/' in n")}open(n)`],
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
