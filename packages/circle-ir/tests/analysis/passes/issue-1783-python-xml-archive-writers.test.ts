/**
 * cognium-dev#1783 — who writes a fixed XML path another file parses: an
 * archive unpacked into its folder and an XML library that saves a document
 * do; a test file, told by its path and its code, does not.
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
    ['unpack_archive under another name', 'from shutil import unpack_archive as unpack', `unpack(value, 'data')`],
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

describe('an archive unpacked where the program runs (#1783)', () => {
  const absolute = reader(`'/etc/app/stock.xml'`);

  it.each([
    [`zipfile.ZipFile(upload).extractall()`, 0],
    [`zipfile.ZipFile(upload).extractall('.')`, 0],
    [`zipfile.ZipFile(upload).extractall('..')`, 0],
    [`zipfile.ZipFile(upload).extract(value)`, 0],
    [`zipfile.ZipFile(upload).extractall('/')`, 1],
    [`zipfile.ZipFile(upload).extractall('/etc')`, 1],
    [`zipfile.ZipFile(upload).extractall('app')`, 1],
  ])('against an absolute path: %s', async (body, count) => {
    expect(await written('import zipfile', body, absolute)).toBe(count);
  });

  it('counts in the same file under another name', async () => {
    const own = `from shutil import unpack_archive as unpack\n${reader(`'data/stock.xml'`, `unpack(value, 'data')`)}`;
    expect(await reported({ 'app/summary.py': own })).toBe(1);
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
  const put = `open('data/stock.xml', 'w').write('<stock/>')`;
  const count = (file: string, code: string): Promise<number> => reported({ 'app/summary.py': LITERAL, [file]: code });

  it.each([
    'tests/helpers.py',
    'app/tests/unit/helpers.py',
    'test/helpers.py',
    'app/test_summary.py',
    'app/summary_test.py',
    'app/tests.py',
  ])('does not count for another file: %s', async file => {
    expect(await count(file, `import pytest\n${save}`)).toBe(0);
  });

  it.each([
    ['pytest', `import pytest\n\n@pytest.fixture\ndef stock():\n    ${put}\n`],
    ['pytest by name', `from pytest import fixture\n\n@fixture\ndef stock():\n    ${put}\n`],
    ['unittest', `import unittest\n\nclass StockTest(unittest.TestCase):\n    def setUp(self):\n        ${put}\n`],
    ['unittest.mock', `from unittest.mock import patch\n\ndef prepare():\n    ${put}\n`],
    ['django.test', `from django.test import TestCase\n\nclass StockTest(TestCase):\n    def test_sum(self):\n        ${put}\n`],
    ['django.test as a member', `from django import test\n\ndef prepare():\n    ${put}\n`],
    ['a test case of the project', `from .base import ApiTestCase\n\nclass StockTest(ApiTestCase):\n    def test_sum(self):\n        ${put}\n`],
    ['a pytest argument', `def test_sum(tmp_path: object):\n    (tmp_path / 'stock.xml').write_text('<stock/>')\n`],
    ['a pytest argument beside a helper', `def helper():\n    ${put}\n\ndef test_sum(monkeypatch):\n    helper()\n`],
    ['nothing but tests that assert', `def test_sum():\n    ${put}\n    assert total() == 0\n\nclass TestStock:\n    def test_name(self):\n        assert name()\n`],
  ])('does not count in a test file told by %s', async (_name, code) => {
    expect(await count('tests/test_stock.py', code)).toBe(0);
  });

  it('does not count in a conftest.py, whatever it holds', async () => {
    expect(await count('conftest.py', `def stock():\n    ${put}\n`)).toBe(0);
    expect(await count('app/conftest.py', `def stock():\n    ${put}\n`)).toBe(0);
  });

  it('does not count in a Django tests.py with a test case', async () => {
    expect(await count('app/tests.py', `from django.test import TestCase\n\nclass StockTest(TestCase):\n    def test_sum(self):\n        ${put}\n`)).toBe(0);
  });

  describe('counts in an application file that lies where tests do', () => {
    const handler = (before = ''): string => `from flask import request\n${before}\ndef receive():\n    request.files['f'].save('data/stock.xml')\n`;

    it.each([
      'labs/tests/views.py',
      'tests/upload.py',
      'lims/test_results.py',
      'features/ab_test.py',
      'net/speed_test.py',
      'exam/test/submit.py',
      'exam/tests.py',
    ])('%s', async file => {
      expect(await count(file, handler())).toBe(1);
    });

    it.each([
      ['a model called Test…', `from django.db import models\n\nclass TestResult(models.Model):\n    name = models.TextField()\n`],
      ['a model with a method called test_…', `from django.db import models\n\nclass TestResult(models.Model):\n    def test_name(self):\n        return self.name\n`],
      ['a model called …TestCase', `from django.db import models\n\nclass ManualTestCase(models.Model):\n    def run(self):\n        pass\n`],
      ['a function called test_…', `def test_connection():\n    return True\n`],
      ['a function called test_… that asserts', `def test_connection(host):\n    assert ping(host)\n`],
      ['a view called test_…', `def test_detail(request, pk):\n    return pk\n`],
      ['a comment about tests', `# import pytest\n# def test_sum(tmp_path):\n`],
      ['a string about tests', `HELP = """\nimport pytest\nfrom django.test import TestCase\ndef test_sum(tmp_path):\n    assert 1\n"""\n`],
      ['a module with a similar name', `import pytest_runner_ui\nfrom unittests import registry\n`],
    ])('with %s', async (_name, before) => {
      expect(await count('lims/test_results.py', handler(before))).toBe(1);
    });

    it('for the folder of a constant', async () => {
      const parse = reader(`os.path.join(conf.DATA, 'stock.xml')`);
      const write = writer('import conf', `open(value + conf.DATA, 'w').write('<a/>')`);
      expect(await reported({ 'app/summary.py': parse, 'labs/tests/views.py': write })).toBe(1);
      expect(await reported({ 'app/summary.py': parse, 'labs/tests/views.py': `import pytest\n${write}` })).toBe(0);
    });
  });

  it.each([
    'app/receive.py',
    'app/latest/receive.py',
    'app/contest.py',
    'app/testing/receive.py',
    'app/spec/receive.py',
  ])('counts in a file that does not lie where tests do: %s', async file => {
    expect(await count(file, `import pytest\n${save}`)).toBe(1);
  });

  it('counts when the whole project lies in a test folder', async () => {
    const files = { 'work/tests/shop/conf.py': CONF, 'work/tests/shop/app/summary.py': LITERAL, 'work/tests/shop/app/receive.py': `import pytest\n${save}` };
    const project = await analyzeProject(
      Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const })),
    );
    const findings = project.files.find(f => f.file.endsWith('summary.py'))?.analysis.findings ?? [];
    expect(findings.filter(f => f.rule_id === 'xml-entity-expansion')).toHaveLength(1);
  });

  it('does not make the folder of a constant one that is filled at run time', async () => {
    const parse = reader(`os.path.join(conf.DATA, 'stock.xml')`);
    const write = writer('import conf\nimport pytest', `open(os.path.join(conf.DATA, 'other.xml'), 'w').write('<a/>')`);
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
    const code = `import pytest\n${reader(`'data/stock.xml'`, write)}`;
    expect(await reported({ [file]: code, 'app/receive.py': CONF }, file)).toBe(1);
  });

  it('still compares a test file with what the application writes', async () => {
    const file = 'tests/test_summary.py';
    const write = writer('', `upload.save('data/stock.xml')`);
    expect(await reported({ [file]: LITERAL, 'app/receive.py': write }, file)).toBe(1);
  });
});
