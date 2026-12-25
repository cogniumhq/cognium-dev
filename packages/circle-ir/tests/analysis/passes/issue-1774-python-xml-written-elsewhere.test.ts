/**
 * cognium-dev#1774 — `xml-entity-expansion` on a fixed path that another file
 * of the project writes: the parse then reads what that file stored, such as
 * an upload.
 *
 * Paths are compared in full when both resolve. Only a path that is partly
 * unknown is compared by the part that is known.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../../src/analyzer.js';
import { pythonFixedImports } from '../../../src/analysis/python-project-constants.js';

type Files = Record<string, string>;

/** `app/report.py`, a route that parses `path`. */
const report = (path: string, imports = ''): string => `import os
import xml.etree.ElementTree as ET
from flask import Flask
${imports}
app = Flask(__name__)

@app.route('/report')
def report():
    return str(ET.parse(${path}).getroot())
`;

/** `app/intake.py`, whose function runs `body`. */
const intake = (body: string, imports = ''): string => `import os
import shutil
from pathlib import Path
${imports}

def store(upload, body, name):
${body.split('\n').map(line => `    ${line}`).join('\n')}
`;

const CONF = `import os\n\nDATA = './data'\nOTHER = './other'\nHERE = os.path.join(os.path.dirname(__file__), 'data')\n`;

const asProject = (files: Files) =>
  Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const }));

async function reported(files: Files, file = 'app/report.py'): Promise<number> {
  const project = await analyzeProject(asProject(files));
  const findings = project.files.find(f => f.file === file)?.analysis.findings ?? [];
  return findings.filter(f => f.rule_id === 'xml-entity-expansion').length;
}

const LITERAL = report(`'data/menu.xml'`);
const CONSTANT = report(`os.path.join(conf.DATA, 'menu.xml')`, 'import conf');

beforeAll(async () => {
  await initAnalyzer();
});

describe('a fixed path that another project file writes (#1774)', () => {
  // The parsed file is `data/menu.xml` in both forms.
  const FORMS: Array<[string, Files]> = [
    ['a literal', { 'app/report.py': LITERAL }],
    ['an imported constant', { 'app/report.py': CONSTANT, 'conf.py': CONF }],
  ];

  const WRITERS: Array<[string, string, string?]> = [
    ['upload.save', `upload.save('data/menu.xml')`],
    ['upload.save by keyword', `upload.save(dst='data/menu.xml')`],
    ['open for writing', `with open('data/menu.xml', 'w') as out:\n    out.write(body)`],
    ['open for writing bytes', `open('data/menu.xml', 'wb').write(body)`],
    ['open for appending', `open('data/menu.xml', mode='a').write(body)`],
    ['open for exclusive creation', `open('data/menu.xml', 'x').write(body)`],
    ['Path.write_text', `Path('data/menu.xml').write_text(body)`],
    ['Path.write_bytes', `(Path('data') / 'menu.xml').write_bytes(body)`],
    ['Path.open', `Path('data/menu.xml').open('wb').write(body)`],
    ['shutil.copy', `shutil.copy(name, 'data/menu.xml')`],
    ['shutil.copyfile', `shutil.copyfile(src=name, dst='data/menu.xml')`],
    ['shutil.move', `shutil.move(name, 'data/menu.xml')`],
    ['a copy into the folder', `shutil.copy('incoming/menu.xml', 'data')`],
    ['a copy of an unknown file into the folder', `shutil.copy(name, 'data')`],
    ['os.rename', `os.rename(name, 'data/menu.xml')`],
    ['os.replace', `os.replace(name, 'data/menu.xml')`],
    ['Path.replace', `Path(name).replace('data/menu.xml')`],
    ['copyfile imported by name', `copyfile(name, 'data/menu.xml')`, 'from shutil import copyfile'],
    ['another spelling of the path', `upload.save('./data/../data//menu.xml')`],
    ['an absolute spelling', `upload.save(os.path.abspath('data/menu.xml'))`],
    ['a path under an absolute folder', `upload.save('/srv/app/data/menu.xml')`],
    ['a folder that is not known', `upload.save(os.path.join(name, 'menu.xml'))`],
    ['a file name that is not known', `upload.save(os.path.join('data', upload.filename))`],
    ['a file name that is partly known', `upload.save(f'data/{name}.xml')`],
  ];

  describe.each(FORMS)('parsed by %s', (_form, files) => {
    it.each(WRITERS)('reports: %s', async (_name, body, imports) => {
      expect(await reported({ ...files, 'app/intake.py': intake(body, imports) })).toBe(1);
    });

    it.each<[string, string, string?]>([
      ['nothing writes', 'return upload, body, name'],
      ['the write is to another file of the folder', `upload.save('data/other.xml')`],
      ['the write is to the same name in another folder', `upload.save('incoming/menu.xml')`],
      ['the write is to the same name in a folder below', `upload.save('data/incoming/menu.xml')`],
      ['the write is to another folder with an unknown name', `upload.save(os.path.join('incoming', upload.filename))`],
      ['the unknown name has another extension', `upload.save(f'data/{name}.csv')`],
      ['the folder is unknown and the name is another', `upload.save(os.path.join(name, 'other.xml'))`],
      ['the folder is unknown and ends differently', `upload.save(name + '/incoming/menu.xml')`],
      ['the file is only read', `return open('data/menu.xml', 'rb').read()`],
      ['the file is copied elsewhere', `shutil.copy('data/menu.xml', name)\nshutil.copy('data/menu.xml', 'backup')`],
      ['nothing is known of the target', `upload.save(name)\nopen(name, 'wb').write(body)`],
      ['a string is replaced', `return name.replace('data/menu.xml', ''), name.replace(body, 'data/menu.xml')`],
    ])('does not report when %s', async (_name, body, imports) => {
      expect(await reported({ ...files, 'app/intake.py': intake(body, imports) })).toBe(0);
    });
  });

  it('reports a write in a file with a syntax error', async () => {
    const broken = `${intake(`upload.save('data/menu.xml')`)}\ndef broken(:\n    pass\n`;
    expect(await reported({ 'app/report.py': LITERAL, 'app/intake.py': broken })).toBe(1);
  });

  it('reports a handle on the written file', async () => {
    const code = report(`open('data/menu.xml', 'rb')`);
    expect(await reported({ 'app/report.py': code, 'app/intake.py': intake(`upload.save('data/menu.xml')`) })).toBe(1);
  });

  it('reports with lxml', async () => {
    const code = LITERAL.replace('import xml.etree.ElementTree as ET', 'from lxml import etree').replace('ET.parse', 'etree.parse');
    expect(await reported({ 'app/report.py': code, 'app/intake.py': intake(`upload.save('data/menu.xml')`) })).toBe(1);
  });

  describe('a write through an imported constant', () => {
    const write = (path: string): string => intake(`upload.save(${path})`, 'import conf');

    it('reports when it resolves to the parsed file', async () => {
      const files = { 'app/report.py': LITERAL, 'conf.py': CONF };
      expect(await reported({ ...files, 'app/intake.py': write(`conf.DATA + '/menu.xml'`) })).toBe(1);
      expect(await reported({ ...files, 'app/intake.py': write(`os.path.join(conf.DATA, upload.filename)`) })).toBe(1);
    });

    it('does not report when it resolves to the same name in another folder', async () => {
      const files = { 'app/report.py': LITERAL, 'conf.py': CONF };
      expect(await reported({ ...files, 'app/intake.py': write(`conf.OTHER + '/menu.xml'`) })).toBe(0);
    });

    it('reports by file name when the constant is not certain', async () => {
      const conf = `import os\n\nOTHER = os.environ['OTHER']\n`;
      const files = { 'app/report.py': LITERAL, 'conf.py': conf };
      expect(await reported({ ...files, 'app/intake.py': write(`conf.OTHER + '/menu.xml'`) })).toBe(1);
    });
  });

  describe('paths found from a module', () => {
    const own = (up: string, rest: string): string => `os.path.join(${up}, ${rest})`;
    const HERE = 'os.path.dirname(os.path.abspath(__file__))';
    const parsed = report(own(HERE, `'data', 'menu.xml'`)); // app/data/menu.xml
    const save = (path: string): string => intake(`upload.save(${path})`);

    it.each<[string, string, string, number]>([
      ['the same folder from a sibling', 'app/intake.py', own(HERE, `'data', 'menu.xml'`), 1],
      ['the same folder from another package', 'jobs/intake.py', own(`os.path.dirname(${HERE})`, `'app', 'data', 'menu.xml'`), 1],
      ['the same folder through ..', 'jobs/intake.py', own(HERE, `'..', 'app', 'data', 'menu.xml'`), 1],
      ['the same folder through pathlib', 'jobs/run/intake.py', `Path(__file__).resolve().parents[2] / 'app' / 'data' / 'menu.xml'`, 1],
      ['a path relative to the working directory', 'jobs/intake.py', `'app/data/menu.xml'`, 1],
      ['the working directory inside the package', 'jobs/intake.py', `'data/menu.xml'`, 1],
      ['the same text in another package', 'jobs/intake.py', own(HERE, `'data', 'menu.xml'`), 0],
      ['a folder one level up', 'app/intake.py', own(`os.path.dirname(${HERE})`, `'data', 'menu.xml'`), 0],
      ['another relative folder', 'jobs/intake.py', `'jobs/menu.xml'`, 0],
    ])('%s', async (_name, file, path, count) => {
      expect(await reported({ 'app/report.py': parsed, [file]: save(path) })).toBe(count);
    });

    it('follows a constant to the folder of the module that defines it', async () => {
      const files = { 'app/report.py': report(`os.path.join(conf.HERE, 'menu.xml')`, 'from shared import conf'), 'shared/conf.py': CONF };
      const at = (file: string): Files => ({ ...files, [file]: save(own(HERE, `'data', 'menu.xml'`)) });
      expect(await reported(at('shared/intake.py'))).toBe(1);
      expect(await reported(at('app/intake.py'))).toBe(0);
    });

    it('does not take the folder the project lies in for a run-time folder', async () => {
      const conf = 'srv/uploads/app/conf.py';
      const file = 'srv/uploads/app/report.py';
      expect(await reported({ [file]: report(`os.path.join(conf.HERE, 'menu.xml')`, 'import conf'), [conf]: CONF }, file)).toBe(0);
    });
  });

  it('is not seen by per-file analysis without the project facts', async () => {
    const files = asProject({ 'app/report.py': LITERAL, 'app/intake.py': intake(`upload.save('data/menu.xml')`) });
    const count = async (options = {}): Promise<number> =>
      ((await analyze(LITERAL, 'app/report.py', 'python', options)).findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion').length;
    expect(await count()).toBe(0);
    // The facts survive being sent to a worker.
    const facts = structuredClone(await pythonFixedImports(files));
    expect([...facts.keys()]).toEqual(['app/report.py']);
    expect(await count({ pythonFixedImports: facts })).toBe(1);
  });

  it('reads nothing in a project without an XML parse', async () => {
    const facts = await pythonFixedImports(asProject({ 'app/intake.py': intake(`upload.save('data/menu.xml')`), 'conf.py': CONF }));
    expect(facts.size).toBe(0);
  });
});
