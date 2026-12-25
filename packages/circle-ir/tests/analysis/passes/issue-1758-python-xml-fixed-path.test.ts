/**
 * cognium-dev#1758 — `xml-entity-expansion` on a Python parse whose input is
 * fixed when the application ships.
 *
 * Not reported: a path built only from string literals, `__file__` and pure
 * path helpers, directly or through names bound once in the file. Everything
 * else reports as before, at high severity.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

const LIBRARIES = [
  { name: 'xml.etree.ElementTree', importLine: 'import xml.etree.ElementTree as ET', parser: 'ET', cwe: 'CWE-776' },
  { name: 'lxml.etree', importLine: 'from lxml import etree', parser: 'etree', cwe: 'CWE-611' },
];

const IMPORTS = 'import os\nimport shutil\nfrom pathlib import Path\nfrom flask import request\n';

/** `X` stands for the parser module in the cases below. */
async function reported(body: string, library: (typeof LIBRARIES)[number], imports = IMPORTS) {
  const code = `${imports}${library.importLine}\n\n${body.replace(/\bX\./g, `${library.parser}.`)}\n`;
  const ir = await analyze(code, 'app/loader.py', 'python');
  return (ir.findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion');
}

const FIXED: Array<[string, string]> = [
  ['the issue reproduction', `
@app.route('/employees')
def employees():
    path = os.path.join(os.path.dirname(__file__), 'data', 'employees.xml')
    root = X.parse(path).getroot()
    return str(len(root))`],
  ['a string literal', `def load():\n    return X.parse('data/menu.xml')`],
  ['helpers written in the call', `
def load():
    return X.parse(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'menu.xml')
    )`],
  ['module constants assigned once', `
BASE = os.path.dirname(os.path.realpath(__file__))
MENU = os.path.join(BASE, 'menu.xml')

def load():
    return X.parse(MENU)`],
  ['pathlib', `
HERE = Path(__file__).resolve().parent

def load():
    return X.parse(str(HERE / 'data' / 'menu.xml'))`],
  ['pathlib parents and joinpath', `
def load():
    return X.parse(Path(__file__).parents[1].joinpath('menu.xml'))`],
  ['concatenation and an f-string of fixed parts', `
BASE = os.path.dirname(__file__)

def load():
    folder = BASE + '/data'
    return X.parse(f'{folder}/menu.xml')`],
  ['a constant of the enclosing function', `
def init(app):
    path = os.path.join(os.path.dirname(__file__), 'menu.xml')

    @app.route('/menu')
    def menu():
        return str(X.parse(path))`],
  ['a module that writes a different file', `
def load(rows):
    with open('export.csv', 'w') as out:
        out.write(rows)
    return X.parse('data/menu.xml')`],
  ['a file object opened on a literal path', `def load():\n    return X.parse(open('menu.xml', 'rb'))`],
  ['a handle in a variable', `
def load():
    path = os.path.join(os.path.dirname(__file__), 'menu.xml')
    f = open(path, 'rb')
    return X.parse(f)`],
  ['a with statement', `
MENU = Path(__file__).parent / 'menu.xml'

def load():
    with open(MENU, mode='r', encoding='utf-8') as f:
        return X.parse(f)`],
  ['a literal document', `def load():\n    return X.fromstring('<menu><item/></menu>')`],
];

const REPORTED: Array<[string, string]> = [
  ['a function parameter', `def load(path):\n    return X.parse(path)`],
  ['a parameter with a literal default', `def load(path='menu.xml'):\n    return X.parse(path)`],
  ['a parameter that shadows a module constant', `
path = 'menu.xml'

def load(path):
    return X.parse(path)`],
  ['a parameter as one part of the path', `
def load(name):
    path = os.path.join(os.path.dirname(__file__), 'data', name)
    return X.parse(path)`],
  ['a value between two literals', `def load(name):\n    return X.parse('data/' + name + '.xml')`],
  ['an f-string with an unknown part', `def load(name):\n    return X.parse(f'data/{name}.xml')`],
  ['an environment variable', `def load():\n    return X.parse(os.environ['MENU_XML'])`],
  ['an environment variable with a literal fallback', `
def load():
    path = os.getenv('MENU_XML', 'menu.xml')
    return X.parse(path)`],
  ['a path expanded from the environment', `def load():\n    return X.parse(os.path.expandvars('$HOME/menu.xml'))`],
  ['a request value', `def load():\n    return X.parse(request.args.get('file'))`],
  ['an upload', `def load():\n    return X.parse(request.files['menu'])`],
  ['a config value', `
def load(app):
    path = os.path.join(os.path.dirname(__file__), app.config['MENU'])
    return X.parse(path)`],
  ['a name imported from another module', `
from settings import MENU

def load():
    return X.parse(MENU)`],
  ['a reassigned variable', `
def load():
    path = 'menu.xml'
    path = request.args.get('file')
    return X.parse(path)`],
  ['a variable reassigned in one branch', `
def load():
    path = request.args.get('file')
    if not path:
        path = 'menu.xml'
    return X.parse(path)`],
  ['a variable extended with +=', `
def load(name):
    path = 'data/'
    path += name
    return X.parse(path)`],
  ['a module constant rebound through global', `
MENU = 'menu.xml'

def configure(path):
    global MENU
    MENU = path

def load():
    return X.parse(MENU)`],
  ['a loop variable that reuses a constant name', `
def load(paths):
    path = 'menu.xml'
    for path in paths:
        X.parse(path)`],
  ['a comprehension variable that reuses a constant name', `
path = 'menu.xml'

def load(paths):
    return [X.parse(path) for path in paths]`],
  ['a same-named constant of another function', `
def other():
    path = 'menu.xml'
    return path

def load():
    return X.parse(path)`],
  ['an attribute', `
class Loader:
    path = 'menu.xml'

    def load(self):
        return X.parse(self.path)`],
  ['a file object opened on a parameter', `def load(path):\n    return X.parse(open(path, 'rb'))`],
  ['a handle opened on a request value', `
def load():
    with open(os.path.join('data', request.args['file'])) as f:
        return X.parse(f)`],
  ['a handle rebound before the parse', `
def load(path):
    f = open('menu.xml')
    f = open(path)
    return X.parse(f)`],
  ['a handle rebound by a second with statement', `
def load(path):
    with open('menu.xml') as f:
        f.read()
    with open(path) as f:
        return X.parse(f)`],
  ['a handle that is a parameter', `def load(f):\n    return X.parse(f)`],
  ['a handle opened for update', `
def load(body):
    with open('menu.xml', 'r+') as f:
        f.write(body)
        f.seek(0)
        return X.parse(f)`],
  ['a handle opened in an unknown mode', `def load(mode):\n    return X.parse(open('menu.xml', mode))`],
  ['a handle from a custom opener', `def load(pick):\n    return X.parse(open('menu.xml', opener=pick))`],
  ['a handle from an open the file defines', `
def open(path):
    return request.files[path]

def load():
    return X.parse(open('menu.xml'))`],
  ['a handle on a file the module writes', `
def load(body):
    with open('menu.xml', 'wb') as out:
        out.write(body)
    with open('menu.xml', 'rb') as f:
        return X.parse(f)`],
  ['the target of another context manager', `
def load(fetch):
    with fetch('menu.xml') as f:
        return X.parse(f)`],
  ['a path helper the file redefines', `
def dirname(path):
    return request.args.get('dir')

def load():
    return X.parse(os.path.join(dirname(__file__), 'menu.xml'))`],
  ['unpacked arguments', `def load(parts):\n    return X.parse(os.path.join('data', *parts))`],
  ['a literal URL', `def load():\n    return X.parse('http://example.com/menu.xml')`],
  ['a shared temporary directory', `def load():\n    return X.parse(os.path.join('/tmp', 'menu.xml'))`],
  ['a fixed path the module saves an upload to', `
def load():
    request.files['menu'].save('uploads/menu.xml')
    return X.parse('uploads/menu.xml')`],
  ['a fixed path the module writes under another spelling', `
MENU = os.path.join(os.path.dirname(__file__), 'menu.xml')

def store(body):
    with open('./menu.xml', 'wb') as out:
        out.write(body)

def load():
    return X.parse(MENU)`],
  ['a fixed path written through pathlib', `
MENU = Path(__file__).parent / 'menu.xml'

def store(body):
    MENU.write_bytes(body)

def load():
    return X.parse(MENU)`],
  ['a fixed path in a directory the module copies to', `
def load(source):
    shutil.copy(source, 'data')
    return X.parse('data/menu.xml')`],
  ['fromstring on request data', `def load():\n    return X.fromstring(request.data)`],
  ['fromstring on a parameter', `def load(text):\n    return X.fromstring(text)`],
  ['fromstring on an f-string', `def load(name):\n    return X.fromstring(f'<menu>{name}</menu>')`],
  ['fromstring on a name bound to a literal', `
def load():
    text = '<menu/>'
    return X.fromstring(text)`],
  ['fromstring on a fixed path', `def load():\n    return X.fromstring(__file__)`],
  ['fromstring on a literal that declares a DTD', `
def load():
    return X.fromstring('<!DOCTYPE m SYSTEM "http://example.com/m.dtd"><m/>')`],
];

describe.each(LIBRARIES)('xml-entity-expansion on fixed Python input — $name (#1758)', library => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it.each(FIXED)('does not report %s', async (_name, body) => {
    expect(await reported(body, library)).toEqual([]);
  });

  it.each(REPORTED)('reports %s', async (_name, body) => {
    const findings = await reported(body, library);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: 'high', level: 'error', cwe: library.cwe });
  });

  it('follows import aliases of the path helpers', async () => {
    const imports = 'from os.path import join, dirname as folder\nimport os.path as osp\n';
    const body = `def load():\n    return X.parse(osp.abspath(join(folder(__file__), 'menu.xml')))`;
    expect(await reported(body, library, imports)).toEqual([]);
  });

  it('reports when a star import may rebind the path', async () => {
    const body = `MENU = 'menu.xml'\n\ndef load():\n    return X.parse(MENU)`;
    expect(await reported(body, library, 'from settings import *\n')).toHaveLength(1);
  });

  it('reports only the unknown input when a file has both', async () => {
    const findings = await reported(`
def load(path):
    X.parse('menu.xml')
    return X.parse(path)`, library);
    expect(findings).toHaveLength(1);
  });
});
