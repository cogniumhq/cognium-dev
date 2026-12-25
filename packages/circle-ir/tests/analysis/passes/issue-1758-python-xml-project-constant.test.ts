/**
 * cognium-dev#1758 — `xml-entity-expansion` on a Python parse whose path is
 * built from a constant of another project module.
 *
 * Only a project scan can prove such a constant. Per-file `analyze()`, and any
 * doubt about which module is meant or who may set the name, still reports.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../../src/analyzer.js';
import { pythonFixedImports } from '../../../src/analysis/python-project-constants.js';

type Files = Record<string, string>;

const PATHS = `DATA = './shared/data'\nLIMIT = 10\n`;

/** A route in `web/menu.py`; its body parses with `ET` and may use `request`. */
function route(imports: string, body: string): string {
  return `import xml.etree.ElementTree as ET
from flask import Flask, request
${imports}
app = Flask(__name__)

@app.route('/menu')
def menu():
${body.split('\n').map(line => `    ${line}`).join('\n')}
`;
}

const PARSE = `return str(ET.parse(f'{shared.paths.DATA}/menu.xml').getroot())`;
const APP = route('import shared.paths', PARSE);

const asProject = (files: Files) =>
  Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const }));

async function reported(files: Files, app = 'web/menu.py') {
  const project = await analyzeProject(asProject(files));
  const analysis = project.files.find(f => f.file === app)?.analysis;
  return (analysis?.findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion');
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('a constant of another project module (#1758)', () => {
  const NOT_REPORTED: Array<[string, string]> = [
    ['import of the module', APP],
    ['import under an alias', route('import shared.paths as p', `return ET.parse(p.DATA + '/menu.xml')`)],
    ['the module from its package', route('from shared import paths', `return ET.parse(paths.DATA + '/menu.xml')`)],
    ['the constant itself', route('from shared.paths import DATA', `return ET.parse(DATA + '/menu.xml')`)],
    ['the constant under an alias, in a list', route('from shared.paths import (\n    LIMIT,\n    DATA as FOLDER,\n)', `return ET.parse(FOLDER + '/menu.xml')`)],
    ['a relative import', route('from ..shared.paths import DATA', `return ET.parse(DATA + '/menu.xml')`)],
    ['an import inside the function', route('', `import shared.paths\n${PARSE}`)],
    ['a local built from the constant', route('import os\nimport shared.paths', `path = os.path.join(shared.paths.DATA, 'menu.xml')\nreturn ET.parse(path)`)],
    ['a handle in a variable', route('import shared.paths', `f = open(f'{shared.paths.DATA}/menu.xml', 'rb')\nreturn ET.parse(f)`)],
    ['a with statement', route('import shared.paths', `with open(f'{shared.paths.DATA}/menu.xml', 'rb') as f:\n    return ET.parse(f)`)],
  ];

  it.each(NOT_REPORTED)('does not report: %s', async (_name, code) => {
    expect(await reported({ 'web/menu.py': code, 'shared/paths.py': PATHS })).toEqual([]);
  });

  it('does not report a constant built from the module location', async () => {
    const paths = `import os\n\nHERE = os.path.dirname(os.path.abspath(__file__))\nDATA = os.path.join(HERE, 'data')\n`;
    expect(await reported({ 'web/menu.py': APP, 'shared/paths.py': paths })).toEqual([]);
  });

  // The module is imported all over the project, but only to read names from it.
  const HARMLESS: Array<[string, string]> = [
    ['reads other names of the module', `import shared.paths\n\ndef limit(rows):\n    return rows[:shared.paths.LIMIT]\n`],
    ['sets computed names on another object', `import shared.paths\n\ndef fill(row, values):\n    for key in values:\n        setattr(row, key, values[key][:shared.paths.LIMIT])\n`],
    ['imports a module of the same name from elsewhere', `from vendor.kit import paths\n\ndef fill(values):\n    vars(paths).update(values)\n`],
    ['loads plugins by a computed name', `import importlib\n\ndef plugin(name):\n    return importlib.import_module(name)\n`],
    ['writes files without naming the constant', `def export(rows):\n    with open('rows.csv', 'w') as out:\n        out.write(rows)\n`],
  ];

  it.each(HARMLESS)('does not report when another file %s', async (_name, other) => {
    expect(await reported({ 'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/other.py': other })).toEqual([]);
  });

  it('does not take TEMPLATES for a temporary folder', async () => {
    const code = route('import shared.paths', `return ET.parse(shared.paths.TEMPLATES + '/menu.xml')`);
    expect(await reported({ 'web/menu.py': code, 'shared/paths.py': `TEMPLATES = './shared/templates'\n` })).toEqual([]);
  });

  it('does not report with lxml, an absolute scan root and package files', async () => {
    const code = APP.replace('import xml.etree.ElementTree as ET', 'from lxml import etree').replace('ET.parse', 'etree.parse');
    const files = { '/srv/app/web/menu.py': code, '/srv/app/shared/__init__.py': '', '/srv/app/shared/paths.py': PATHS };
    expect(await reported(files, '/srv/app/web/menu.py')).toEqual([]);
  });

  const REPORTED: Array<[string, Files]> = [
    ['the module is not in the project', { 'web/menu.py': APP }],
    ['two project modules match the import', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'legacy/shared/paths.py': PATHS,
    }],
    ['the import is a module and a package at once', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'shared/paths/__init__.py': PATHS,
    }],
    ['the only match is outside the directories of the importing file', {
      'web/menu.py': APP, 'examples/shared/paths.py': PATHS,
    }],
    ['the package binds the module name itself', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'shared/__init__.py': 'from vendor import paths\n',
    }],
    ['the constant is bound twice', { 'web/menu.py': APP, 'shared/paths.py': `${PATHS}DATA = './other'\n` }],
    ['the constant has a fallback binding', {
      'web/menu.py': APP,
      'shared/paths.py': `try:\n    from local import DATA\nexcept ImportError:\n    DATA = './shared/data'\n`,
    }],
    ['a function of its module rebinds it', {
      'web/menu.py': APP, 'shared/paths.py': `${PATHS}\ndef use(folder):\n    global DATA\n    DATA = folder\n`,
    }],
    ['its module sets names by a computed key', {
      'web/menu.py': APP, 'shared/paths.py': `${PATHS}\ndef load(values):\n    globals().update(values)\n`,
    }],
    ['its module has a star import', { 'web/menu.py': APP, 'shared/paths.py': `${PATHS}from local import *\n` }],
    ['the constant comes from the environment', {
      'web/menu.py': APP, 'shared/paths.py': `import os\n\nDATA = os.environ.get('DATA', './shared/data')\n`,
    }],
    ['the constant comes from a third module', {
      'web/menu.py': APP, 'shared/paths.py': 'from shared.base import DATA\n', 'shared/base.py': PATHS,
    }],
    ['the constant is a shared temporary directory', { 'web/menu.py': APP, 'shared/paths.py': `DATA = '/tmp/data'\n` }],
    ['another file assigns it', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/setup.py': `import shared.paths\n\ndef setup(folder):\n    shared.paths.DATA = folder\n`,
    }],
    ['another file assigns it among other targets', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/setup.py': `from shared import paths as p\n\ndef setup(pair):\n    p.DATA, rest = pair\n`,
    }],
    ['another file sets it by name', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/setup.py': `import shared.paths\n\ndef setup(folder):\n    setattr(shared.paths, 'DATA', folder)\n`,
    }],
    ['the handler assigns it from the request', {
      'web/menu.py': route('import shared.paths', `shared.paths.DATA = request.args['dir']\n${PARSE}`), 'shared/paths.py': PATHS,
    }],
    ['another file that names it writes files', {
      'web/menu.py': APP,
      'shared/paths.py': PATHS,
      'web/upload.py': `from shared.paths import DATA\n\ndef store(upload):\n    target = f'{DATA}/menu.xml'\n    upload.save(target)\n`,
    }],
    ['another file writes through a second name of the folder', {
      'web/menu.py': APP,
      'shared/paths.py': `${PATHS}INBOX = DATA\n`,
      'web/receive.py': `import shared.paths\n\ndef store(upload):\n    upload.save(shared.paths.INBOX + '/' + upload.filename)\n`,
    }],
    ['another file writes through a constant below the folder', {
      'web/menu.py': APP,
      'shared/paths.py': `${PATHS}INBOX = DATA + '/inbox'\n`,
      'web/receive.py': `from shared.paths import INBOX\n\ndef store(upload):\n    upload.save(INBOX + '/' + upload.filename)\n`,
    }],
    ['a file that names it has a syntax error', {
      'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/setup.py': `import shared.paths\n\ndef setup(:\n    shared.paths.DATA\n`,
    }],
    ['the request chooses the file name', {
      'web/menu.py': route('import shared.paths', `return ET.parse(f"{shared.paths.DATA}/{request.args['file']}")`),
      'shared/paths.py': PATHS,
    }],
    ['the request chooses the file a handle is opened on', {
      'web/menu.py': route('import shared.paths', `name = request.args['file']\nwith open(f'{shared.paths.DATA}/{name}') as f:\n    return ET.parse(f)`),
      'shared/paths.py': PATHS,
    }],
    ['the handle is rebound to an upload', {
      'web/menu.py': route('import shared.paths', `f = open(f'{shared.paths.DATA}/menu.xml')\nif 'menu' in request.files:\n    f = request.files['menu']\nreturn ET.parse(f)`),
      'shared/paths.py': PATHS,
    }],
    ['a local name shadows the module', {
      'web/menu.py': route('import shared.paths', `shared = request.args\n${PARSE}`), 'shared/paths.py': PATHS,
    }],
    ['the constant is imported with a star', {
      'web/menu.py': route('from shared.paths import *', `return ET.parse(DATA + '/menu.xml')`), 'shared/paths.py': PATHS,
    }],
    ['the name is not a constant of the module', {
      'web/menu.py': APP, 'shared/paths.py': `def folder():\n    DATA = './shared/data'\n    return DATA\n`,
    }],
    ['a relative import points elsewhere', {
      'web/menu.py': route('from .shared.paths import DATA', `return ET.parse(DATA + '/menu.xml')`), 'shared/paths.py': PATHS,
    }],
  ];

  // The constant's name is never spelled in these files.
  const SET_ALL = (target: string) => `def configure(values):\n    for key, value in values.items():\n        setattr(${target}, key, value)\n`;
  const SETS_ANY_NAME: Array<[string, string]> = [
    ['setattr with a computed key', `import shared.paths\n\n${SET_ALL('shared.paths')}`],
    ['vars().update', `import shared.paths\nfrom flask import request\n\ndef configure():\n    vars(shared.paths).update(request.args)\n`],
    ['__dict__.update', `import shared.paths\nfrom flask import request\n\ndef configure():\n    shared.paths.__dict__.update(request.args)\n`],
    ['an aliased import', `import shared.paths as conf\n\n${SET_ALL('conf')}`],
    ['a from-import', `from shared import paths\n\n${SET_ALL('paths')}`],
    ['an aliased from-import over several lines', `from shared import (  # the folders (all)\n    other,\n    paths as conf,\n)\n\n${SET_ALL('conf')}`],
    ['a from-import continued with a backslash', `from shared import \\\n    paths as conf\n\n${SET_ALL('conf')}`],
    ['a relative import', `from ..shared import paths as conf\n\n${SET_ALL('conf')}`],
    ['an import after a colon', `try: import shared.paths as conf\nexcept ImportError: conf = None\n\n${SET_ALL('conf')}`],
    ['the package', `import shared as s\n\n${SET_ALL('s.paths')}`],
    ['an import of a sibling module', `import shared.other\n\n${SET_ALL('shared.paths')}`],
    ['a star import of the package', `from shared import *\n\n${SET_ALL('paths')}`],
    ['the name of a package above the scan root', `import project.shared.paths as conf\n\n${SET_ALL('conf')}`],
    ['sys.modules', `import sys\n\n${SET_ALL(`sys.modules['shared.paths']`)}`],
    ['sys.modules with a computed name', `from sys import modules\n\ndef configure(name, values):\n    vars(modules[name]).update(values)\n`],
    ['importlib', `import importlib\n\n${SET_ALL(`importlib.import_module('shared.paths')`)}`],
    ['import_module with a computed name', `from importlib import import_module\n\ndef configure(name, values):\n    import_module(name).__dict__.update(values)\n`],
    ['a variable that holds the module', `import shared.paths\n\nconf = shared.paths\n${SET_ALL('conf')}`],
    ['a helper that gets the module', `import shared.paths\nfrom web.config import apply\n\ndef configure(values):\n    apply(shared.paths, values)\n`],
  ];

  it.each(SETS_ANY_NAME)('reports when another file sets module names through %s', async (_name, other) => {
    expect(await reported({ 'web/menu.py': APP, 'shared/paths.py': PATHS, 'web/setup.py': other })).toHaveLength(1);
  });

  it('reports when the module updates its own names through sys.modules', async () => {
    const paths = `import sys\n${PATHS}\ndef load(values):\n    sys.modules[__name__].__dict__.update(values)\n`;
    expect(await reported({ 'web/menu.py': APP, 'shared/paths.py': paths })).toHaveLength(1);
  });

  // Folders filled at run time; nothing in the project shows the write.
  it.each([
    ['MEDIA_ROOT', './files'],
    ['UPLOAD_DIR', './files'],
    ['uploadFolder', './files'],
    ['TMP_DIR', './files'],
    ['TEMP', './files'],
    ['CACHE_DIR', './files'],
    ['FILES', './media'],
    ['FILES', './user_uploads/xml'],
    ['FILES', './var/cache'],
    ['FILES', './tmp'],
  ])('reports when the constant is a run-time folder: %s = %s', async (name, value) => {
    const code = route('import os\nimport shared.paths', `return ET.parse(os.path.join(shared.paths.${name}, 'imports', 'latest.xml'))`);
    expect(await reported({ 'web/menu.py': code, 'shared/paths.py': `${name} = '${value}'\n` })).toHaveLength(1);
  });

  it('reports a run-time folder below the constant', async () => {
    const code = route('import shared.paths', `return ET.parse(shared.paths.DATA + '/media/latest.xml')`);
    expect(await reported({ 'web/menu.py': code, 'shared/paths.py': PATHS })).toHaveLength(1);
  });

  it('reports a Django media folder that a FileField fills', async () => {
    expect(await reported({
      'web/menu.py': route('import os\nimport settings', `return ET.parse(os.path.join(settings.MEDIA_ROOT, 'imports', 'latest.xml'))`),
      'settings.py': `import os\n\nBASE_DIR = os.path.dirname(os.path.abspath(__file__))\nMEDIA_ROOT = os.path.join(BASE_DIR, 'media')\n`,
      'web/models.py': `from django.db import models\n\nclass Import(models.Model):\n    data = models.FileField(upload_to='imports/')\n`,
    })).toHaveLength(1);
  });

  it.each(REPORTED)('reports when %s', async (_name, files) => {
    const findings = await reported(files);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: 'high', cwe: 'CWE-776' });
  });

  it('reports in per-file analysis, where the other module is not visible', async () => {
    const ir = await analyze(APP, 'web/menu.py', 'python');
    expect((ir.findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion')).toHaveLength(1);
  });

  it('gives a per-file caller the same answer through pythonFixedImports', async () => {
    const files = asProject({ 'web/menu.py': APP, 'shared/paths.py': PATHS });
    const fixed = await pythonFixedImports(files);
    expect([...fixed.keys()]).toEqual(['web/menu.py']);
    const ir = await analyze(APP, 'web/menu.py', 'python', { pythonFixedImports: fixed });
    expect((ir.findings ?? []).filter(f => f.rule_id === 'xml-entity-expansion')).toEqual([]);
  });

  it('looks at no project without an XML parse', async () => {
    expect((await pythonFixedImports(asProject({ 'a.py': 'import shared.paths\n', 'shared/paths.py': PATHS }))).size).toBe(0);
  });
});
