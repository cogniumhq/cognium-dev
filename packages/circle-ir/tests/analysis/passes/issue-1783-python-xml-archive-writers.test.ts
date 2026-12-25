/**
 * cognium-dev#1783 — who writes a fixed XML path another file parses: an
 * archive unpacked into its folder and an XML library that saves a document
 * do; a test file does not.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../../src/analyzer.js';

type Files = Record<string, string>;

/** A module whose `summary()` parses `path`. */
const reader = (path: string, before = ''): string => `import os
from pathlib import Path
import xml.etree.ElementTree as ET
from flask import Flask
import conf

app = Flask(__name__)

@app.route('/summary')
def summary(upload=None, value=None):
    ${before || 'pass'}
    return ET.parse(${path}).getroot().tag
`;

const writer = (imports: string, body: string): string => `import os
from pathlib import Path
${imports}

def receive(upload, value, tree, frame):
${body.split('\n').map(line => `    ${line}`).join('\n')}
`;

const CONF = `DATA = 'data'\nSPOOL = 'spool'\n`;

async function reported(files: Files, file = 'app/summary.py'): Promise<number> {
  const all: Files = { 'conf.py': CONF, ...files };
  const project = await analyzeProject(
    Object.entries(all).map(([filePath, code]) => ({ filePath, code, language: 'python' as const })),
  );
  const found = project.files.find(f => f.file === file);
  expect(found).toBeDefined();
  return (found?.analysis.findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion').length;
}

const LITERAL = reader(`'data/stock.xml'`);
const written = (imports: string, body: string, parse = LITERAL): Promise<number> =>
  reported({ 'app/summary.py': parse, 'app/receive.py': writer(imports, body) });

beforeAll(async () => {
  await initAnalyzer();
});

type Case = [name: string, imports: string, body: string];

describe('an archive unpacked over a fixed XML path (#1783)', () => {
  it.each<Case>([
    ['zipfile extractall', 'import zipfile', `zipfile.ZipFile(upload).extractall('data')`],
    ['zipfile extractall by keyword', 'import zipfile', `zipfile.ZipFile(upload).extractall(path='data', pwd=value)`],
    ['zipfile in a with block', 'from zipfile import ZipFile', `with ZipFile(upload) as z:\n    z.extractall('data')`],
    ['an archive passed in', '', `upload.extractall('data')`],
    ['zipfile extract of an unknown member', 'import zipfile', `z = zipfile.ZipFile(upload)\nfor m in z.namelist():\n    z.extract(m, 'data')`],
    ['zipfile extract of the member', 'import zipfile', `zipfile.ZipFile(upload).extract('stock.xml', path='data')`],
    ['tarfile extractall', 'import tarfile', `with tarfile.open(fileobj=upload) as t:\n    t.extractall('data', filter='data')`],
    ['tarfile extract', 'import tarfile', `t = tarfile.open(upload)\nt.extract(t.next(), 'data')`],
    ['unpack_archive', 'import shutil', `shutil.unpack_archive(value, 'data')`],
    ['unpack_archive by keyword', 'from shutil import unpack_archive', `unpack_archive(value, extract_dir='data')`],
    ['another spelling of the folder', 'import zipfile', `zipfile.ZipFile(upload).extractall('./spool/../data/')`],
    ['a pathlib folder', 'import zipfile', `zipfile.ZipFile(upload).extractall(Path('data'))`],
    ['a folder of a constant', 'import zipfile\nimport conf', `zipfile.ZipFile(upload).extractall(conf.DATA)`],
    ['an unknown folder that ends the same', 'import zipfile', `zipfile.ZipFile(upload).extractall(os.path.join(value, 'data'))`],
    ['an absolute folder that ends the same', 'import zipfile', `zipfile.ZipFile(upload).extractall('/srv/app/data')`],
    ['the working directory by default', 'import zipfile', `zipfile.ZipFile(upload).extractall()`],
    ['the working directory by None', 'import zipfile', `zipfile.ZipFile(upload).extractall(None)`],
    ['the working directory as a dot', 'import zipfile', `zipfile.ZipFile(upload).extractall('.')`],
    ['the folder above the working directory', 'import zipfile', `zipfile.ZipFile(upload).extractall('..')`],
    ['unpack_archive without a folder', 'import shutil', `shutil.unpack_archive(value)`],
    ['extract without a folder', 'import zipfile', `zipfile.ZipFile(upload).extract(value)`],
    ['the folder of the code', 'import zipfile', `zipfile.ZipFile(upload).extractall(os.path.dirname(__file__))`],
    ['the folder above the code', 'import zipfile', `zipfile.ZipFile(upload).extractall(Path(__file__).resolve().parent.parent)`],
  ])('reports: %s', async (_name, imports, body) => {
    expect(await written(imports, body)).toBe(1);
  });

  it.each<Case>([
    ['another folder', 'import zipfile', `zipfile.ZipFile(upload).extractall('spool')`],
    ['another folder with tarfile', 'import tarfile', `tarfile.open(upload).extractall(path='spool')`],
    ['another folder with unpack_archive', 'import shutil', `shutil.unpack_archive(value, 'spool')`],
    ['another folder of a constant', 'import zipfile\nimport conf', `zipfile.ZipFile(upload).extractall(conf.SPOOL)`],
    ['a folder below', 'import zipfile', `zipfile.ZipFile(upload).extractall('data/spool')`],
    ['an unknown folder below', 'import zipfile', `zipfile.ZipFile(upload).extractall(f'data/{value}')`],
    ['another folder whose name is partly known', 'import zipfile', `zipfile.ZipFile(upload).extractall(f'spool-{value}')`],
    ['another folder whose end is known', 'import zipfile', `zipfile.ZipFile(upload).extractall(value + '-spool')`],
    ['an unknown folder that ends differently', 'import zipfile', `zipfile.ZipFile(upload).extractall(os.path.join(value, 'spool'))`],
    ['a folder nothing is known of', 'import zipfile', `zipfile.ZipFile(upload).extractall(value)`],
    ['an unknown folder in the working directory', 'import zipfile', `zipfile.ZipFile(upload).extractall(f'./{value}')`],
    ['another absolute folder', 'import zipfile', `zipfile.ZipFile(upload).extractall('/srv/spool')`],
    ['another folder beside the code', 'import zipfile', `zipfile.ZipFile(upload).extractall(os.path.join(os.path.dirname(__file__), 'spool'))`],
    ['one member with another name', 'import zipfile', `zipfile.ZipFile(upload).extract('notes.xml', 'data')`],
    ['a text search in a column', 'import pandas as pd', `return frame.name.str.extractall('(a+)'), frame.name.str.extractall(pat='(b+)')`],
    ['an element taken out of a document', '', `return tree.extract(), tree.extract(value)`],
    ['a function that is called extract', 'from features import extractall', `return extractall()`],
    ['an archive that is only read', 'import zipfile', `return zipfile.ZipFile('data/stock.xml').namelist()`],
  ])('does not report: %s', async (_name, imports, body) => {
    expect(await written(imports, body)).toBe(0);
  });

  it('reaches the folders below the one it is unpacked into', async () => {
    const deep = reader(`'data/2024/may/stock.xml'`);
    const unpack = (folder: string): Promise<number> => written('import zipfile', `zipfile.ZipFile(upload).extractall(${folder})`, deep);
    expect(await unpack(`'data'`)).toBe(1);
    expect(await unpack(`'data/2024'`)).toBe(1);
    expect(await unpack(`f'data/{value}'`)).toBe(1);
    expect(await unpack(`f'data/20{value}'`)).toBe(1);
    expect(await unpack(`f'data/old-{value}'`)).toBe(0);
    expect(await unpack(`'data/2023'`)).toBe(0);
    expect(await unpack(`'may'`)).toBe(0);
  });

  it('compares a path found from a module', async () => {
    const own = reader(`os.path.join(os.path.dirname(__file__), 'data', 'stock.xml')`); // app/data/stock.xml
    const unpack = (folder: string): Promise<number> => written('import zipfile', `zipfile.ZipFile(upload).extractall(${folder})`, own);
    expect(await unpack(`Path(__file__).parent / 'data'`)).toBe(1);
    expect(await unpack(`Path(__file__).parent`)).toBe(1);
    expect(await unpack(`Path(__file__).parent.parent`)).toBe(1);
    expect(await unpack(`Path(__file__).parent.parent / 'app'`)).toBe(1);
    expect(await unpack(`'app/data'`)).toBe(1);
    expect(await unpack(`Path(__file__).parent.parent / 'data'`)).toBe(0);
    expect(await unpack(`Path(__file__).parent / 'spool'`)).toBe(0);
  });

  it('leaves a path above the working directory alone unless it unpacks there', async () => {
    const above = reader(`'../stock.xml'`);
    expect(await written('import zipfile', `zipfile.ZipFile(upload).extractall()`, above)).toBe(0);
    expect(await written('import zipfile', `zipfile.ZipFile(upload).extractall('..')`, above)).toBe(1);
  });
});

describe('an XML library that saves a document (#1783)', () => {
  const ET = 'import xml.etree.ElementTree as ET';

  it.each<Case>([
    ['a tree that was parsed', ET, `doc = ET.parse(upload)\ndoc.write('data/stock.xml')`],
    ['a tree that was built', ET, `ET.ElementTree(value).write('data/stock.xml', encoding='utf-8')`],
    ['a tree by keyword', ET, `ET.ElementTree(value).write(file_or_filename='data/stock.xml')`],
    ['a tree from the class imported by name', 'from xml.etree.ElementTree import ElementTree', `ElementTree(value).write('data/stock.xml')`],
    ['an lxml tree', 'from lxml import etree', `etree.ElementTree(value).write('data/stock.xml', pretty_print=True)`],
    ['the tree of an element', 'from lxml import etree', `value.getroottree().write('data/stock.xml')`],
    ['a known tree into an unknown name', ET, `ET.ElementTree(value).write(os.path.join('data', upload.filename))`],
    ['a tree passed in', '', `tree.write('data/stock.xml')`],
    ['a tree passed in, with a folder that is not known', '', `tree.write(os.path.join(value, 'stock.xml'))`],
    ['to_xml', 'import pandas as pd', `pd.read_csv(upload).to_xml('data/stock.xml')`],
    ['to_xml by keyword', '', `frame.to_xml(path_or_buffer='data/stock.xml', index=False)`],
    ['to_xml into an unknown name', '', `frame.to_xml(os.path.join('data', value))`],
  ])('reports: %s', async (_name, imports, body) => {
    expect(await written(imports, body)).toBe(1);
  });

  it.each<Case>([
    ['a tree saved elsewhere', ET, `ET.ElementTree(value).write('data/other.xml')`],
    ['a tree saved in another folder', ET, `ET.ElementTree(value).write('spool/stock.xml')`],
    ['a tree written to a response', ET, `ET.ElementTree(value).write(upload)`],
    ['text written to a file', ET, `with open('spool/list.txt', 'w') as out:\n    out.write('data/stock.xml')`],
    ['text that mentions the path', '', `tree.write('see data/stock.xml')\ntree.write('<a>data/stock.xml')`],
    ['a folder name written to an unknown object', ET, `tree.write('data/' + value)`],
    ['a file put into an archive', 'import zipfile', `with zipfile.ZipFile(upload, 'w') as z:\n    z.write('data/stock.xml')`],
    ['to_xml elsewhere', 'import pandas as pd', `frame.to_xml('spool/stock.xml')`],
    ['to_xml that returns text', 'import pandas as pd', `return frame.to_xml()`],
  ])('does not report: %s', async (_name, imports, body) => {
    expect(await written(imports, body)).toBe(0);
  });

  describe('in the file that parses it', () => {
    const own = (before: string, imports = ''): Promise<number> =>
      reported({ 'app/summary.py': imports + reader(`'data/stock.xml'`, before) });

    it('reports', async () => {
      expect(await own(`ET.ElementTree(value).write('data/stock.xml')`)).toBe(1);
      expect(await own(`value.to_xml('data/stock.xml')`)).toBe(1);
      expect(await own(`value.to_xml(upload)`, 'import pandas as pd\n')).toBe(1);
    });

    it('does not report', async () => {
      expect(await own(`ET.ElementTree(value).write('data/result.xml')`)).toBe(0);
      expect(await own(`import sys; ET.ElementTree(value).write(sys.stdout)`)).toBe(0);
      expect(await own(`import io; out = io.BytesIO(); ET.ElementTree(value).write(out)`)).toBe(0);
      // A method that builds an element.
      expect(await own(`value.to_xml(upload)`)).toBe(0);
    });
  });
});

describe('a write in a test file (#1783)', () => {
  const save = writer('', `(value / 'stock.xml').write_text('<stock/>')`);

  it.each([
    'tests/helpers.py',
    'app/tests/unit/helpers.py',
    'test/helpers.py',
    'app/test_summary.py',
    'app/summary_test.py',
    'app/tests.py',
    'conftest.py',
  ])('does not count for another file: %s', async file => {
    expect(await reported({ 'app/summary.py': LITERAL, [file]: save })).toBe(0);
  });

  it.each([
    'app/receive.py',
    'app/latest/receive.py',
    'app/contest.py',
    'app/testing/receive.py',
    'app/spec/receive.py',
  ])('counts in a file that is no test: %s', async file => {
    expect(await reported({ 'app/summary.py': LITERAL, [file]: save })).toBe(1);
  });

  it('counts when the whole project lies in a test folder', async () => {
    const files = { 'work/tests/shop/conf.py': CONF, 'work/tests/shop/app/summary.py': LITERAL, 'work/tests/shop/app/receive.py': save };
    const project = await analyzeProject(
      Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const })),
    );
    const findings = project.files.find(f => f.file.endsWith('summary.py'))?.analysis.findings ?? [];
    expect(findings.filter(f => f.rule_id === 'xml-entity-expansion')).toHaveLength(1);
  });

  it('does not make the folder of a constant one that is filled at run time', async () => {
    const parse = reader(`os.path.join(conf.DATA, 'stock.xml')`);
    const write = writer('import conf', `open(os.path.join(conf.DATA, 'other.xml'), 'w').write('<a/>')`);
    expect(await reported({ 'app/summary.py': parse, 'tests/test_summary.py': write })).toBe(0);
    expect(await reported({ 'app/summary.py': parse, 'app/receive.py': write })).toBe(1);
  });

  it.each([
    ['by position', `upload.save('data/stock.xml')`],
    ['by keyword', `upload.save(dst='data/stock.xml')`],
    ['through a constant', `upload.save(dst=conf.DATA + '/stock.xml')`],
    ['from an archive', `value.extractall('data')`],
  ])('counts for the test file itself: %s', async (_name, write) => {
    const file = 'tests/test_summary.py';
    expect(await reported({ [file]: reader(`'data/stock.xml'`, write), 'app/receive.py': CONF }, file)).toBe(1);
  });

  it('still compares a test file with what the application writes', async () => {
    const file = 'tests/test_summary.py';
    const write = writer('', `upload.save('data/stock.xml')`);
    expect(await reported({ [file]: LITERAL, 'app/receive.py': write }, file)).toBe(1);
  });
});
