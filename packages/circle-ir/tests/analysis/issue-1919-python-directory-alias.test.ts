/**
 * cognium-dev#1919: `send_from_directory(FILES, name)` where `FILES` is another
 * name for the root of the disk or of the program.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const SETUP = `import os
from pathlib import Path
from typing import Final
from flask import Flask, current_app, request, send_from_directory
app = Flask(__name__)
`;
const indent = (text: string): string => text.split('\n').map((l) => `    ${l}`).join('\n');

const route = (top: string, directory: string, before = 'pass', params = ''): string => `${SETUP}${top}
@app.route('/files')
def download(${params}):
    name = request.args.get('name')
${indent(before)}
    return send_from_directory(${directory}, name)
`;

const inClass = (body: string, directory: string, after = ''): string => `${SETUP}class Files:
${indent(body)}

    def fetch(self):
        name = request.args.get('name')
        return send_from_directory(${directory}, name)
${after}`;

async function reported(code: string): Promise<boolean> {
  const ir = await analyze(code, 'app.py', 'python');
  return (ir.taint.flows ?? []).some((f) => f.sink_type === 'path_traversal');
}

describe('#1919 a file name of the request below the whole disk or program', () => {
  it.each([
    ['a typed name', route('ROOT: str = "/"', 'ROOT')],
    ['`Final`', route('ROOT: Final = "/"', 'ROOT')],
    ['`Final[str]`', route('ROOT: Final[str] = "/"', 'ROOT')],
    ['a typed working directory', route('ROOT: str = os.getcwd()', 'ROOT')],
    ['by keyword', route('ROOT: str = "/"', 'path="a.txt", directory=ROOT, mimetype=None').replace(', name)', ')').replace('"a.txt"', 'name')],
    ['typed in the function', route('', 'root', 'root: str = "/"')],
    ['no type', route('ROOT = "/"', 'ROOT')],
    ['in brackets', route('ROOT = ("/")', 'ROOT')],
    ['`Path`', route('', 'Path("/")')],
    ['a typed `Path`', route('ROOT: Path = Path("/").resolve()', 'ROOT')],
    ['replaced on one way only', route('ROOT: str = "/"\nif os.name == "nt":\n    ROOT = "C:/srv"', 'ROOT')],
    ['set by another function', route('ROOT = None\ndef setup():\n    global ROOT\n    ROOT = "/"', 'ROOT')],
    ['the default of a parameter', route('', 'root', 'pass', 'root: str = "/"')],
  ])('%s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });

  it.each([
    ['one step', route('ROOT = "/"\nFILES = ROOT', 'FILES')],
    ['two steps', route('ROOT = "/"\nBASE = ROOT\nFILES = BASE', 'FILES')],
    ['typed', route('ROOT: str = "/"\nFILES: Final = ROOT', 'FILES')],
    ['in the function', route('ROOT = "/"', 'files', 'files = ROOT')],
    ['through `Path`', route('ROOT = "/"\nFILES = Path(ROOT)', 'FILES')],
    ['the directory of the program', route('HERE = os.path.dirname(os.path.abspath(__file__))\nFILES: str = HERE', 'FILES')],
    ['two names at once', route('FILES = ROOT = "/"', 'FILES')],
  ])('an alias: %s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });

  it.each([
    ['a class attribute', inClass('root = "/"', 'self.root')],
    ['a typed class attribute', inClass('root: str = "/"', 'self.root')],
    ['set in `__init__`', inClass('def __init__(self):\n    self.root: str = "/"', 'self.root')],
    ['an attribute that is an alias', inClass('root = ROOT', 'self.root', 'ROOT = "/"\n')],
    ['of another class', route('class Config:\n    ROOT = "/"', 'Config.ROOT')],
    ['of an object', route('app.files = "/"', 'app.files')],
    ['`app.config[…]`', route('app.config["FILES"] = "/"', "current_app.config['FILES']")],
    ['`app.config[…]` from a name', route('ROOT = "/"\napp.config["FILES"] = ROOT', 'app.config["FILES"]')],
    ['`config.get`', route('app.config["FILES"] = "/"', 'app.config.get("FILES")')],
    ['`config.update`', route('app.config.update(DEBUG=True, FILES="/")', 'app.config["FILES"]')],
    ['`config.from_mapping`', route('app.config.from_mapping({"FILES": "/"})', 'app.config["FILES"]')],
    ['`config.from_object`', route('class Config:\n    FILES = "/"\napp.config.from_object(Config)', 'app.config["FILES"]')],
  ])('an attribute or a setting: %s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });
});

describe('#1919 a file name of the request below a real directory is quiet', () => {
  it.each([
    ['typed', route('ROOT: str = "/srv/files"', 'ROOT')],
    ['alias', route('ROOT = "/srv/files"\nFILES: str = ROOT', 'FILES')],
    ['joined to the root', route('ROOT = "/"\nFILES = os.path.join(ROOT, "srv")', 'FILES')],
    ['added to the root', route('ROOT = "/"\nFILES = ROOT + "srv"', 'FILES')],
    ['`Path` below the root', route('ROOT = Path("/")\nFILES = ROOT / "srv"', 'FILES')],
    ['`Path` of two parts', route('', 'Path("/", "srv")')],
    ['in an f-string', route('ROOT: str = os.getcwd()\nFILES = f"{ROOT}/files"', 'FILES')],
    ['a class attribute', inClass('root: str = "/srv"', 'self.root', 'class Other:\n    root = "/"\n')],
    ['a setting', route('app.config["OTHER"] = "/"\napp.config["FILES"] = "/srv"', 'app.config["FILES"]')],
    ['the name was the root before', route('ROOT = "/"\nROOT = os.path.join(ROOT, "srv")\nFILES = ROOT', 'FILES')],
    ['the root in another function', route('def other():\n    root = "/"\n    return root', 'files', 'root = "/srv"\nfiles = root')],
    ['the function has its own', route('ROOT = "/"', 'files', 'ROOT = "/srv"\nfiles = ROOT')],
    ['the root in a text', route('"""\nROOT = "/"\n"""\nROOT = "/srv"\nFILES = ROOT', 'FILES')],
    ['names of each other', route('A = B\nB = A', 'A')],
    ['a name of another module', route('from settings import ROOT', 'ROOT')],
  ])('%s', async (_name, code) => {
    expect(await reported(code)).toBe(false);
  });

  it('a parameter hides the name of the module', async () => {
    const code = `${SETUP}ROOT = "/"
def files(ROOT):
    name = request.args.get('name')
    base = ROOT
    return send_from_directory(base, name)
`;
    expect(await reported(code)).toBe(false);
  });

  it('a directory of the request is still reported', async () => {
    expect(await reported(route('', "request.args.get('d')"))).toBe(true);
  });
});
