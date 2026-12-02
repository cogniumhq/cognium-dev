/**
 * Express handlers that live in a controllers module and are registered from
 * another file (`app.get('/go', pages.go)`), reading the request through a
 * destructuring declaration (`const { dest } = req.query`) and handing it to
 * a helper in a third module. Also the Express file-sending sinks
 * (`res.sendFile`, `res.download`), the `fs/promises` API, and Node `path`
 * calls that do not confine a path.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';

type File = [path: string, code: string];

const lang = (p: string) => (p.endsWith('.ts') ? 'typescript' : 'javascript') as 'typescript' | 'javascript';

/** `source file:line -> sink file:line` of every cross-file path of `type`. */
async function paths(files: File[], type: string): Promise<string[]> {
  const r = await analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language: lang(filePath) })));
  return (r.taint_paths ?? [])
    .filter(p => p.sink.type === type)
    .map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`)
    .sort();
}

/** `source->sink` lines of the single-file flows of `type`. */
async function flows(code: string, type: string, file = 'src/app.js'): Promise<string[]> {
  const ir = await analyze(code, file, lang(file));
  return ir.taint.flows.filter(f => f.sink_type === type).map(f => `${f.source_line}->${f.sink_line}`).sort();
}

const app = (lines: string): File => ['src/app.js', `const express = require('express');
const pages = require('./controllers/pages');
const app = express();
${lines}
module.exports = app;
`];

const NAV: File = ['src/lib/nav.js', 'exports.sendTo = (res, dest) => res.redirect(dest);\n'];
const FILES: File = ['src/lib/files.js', `const path = require('node:path');

exports.send = (res, name, next) => {
  const full = path.join(__dirname, '..', 'public', name);
  res.download(full, (err) => {
    if (err) next(err);
  });
};
`];

describe('Express handlers in a controllers module', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const pages = (guard: boolean): File => ['src/controllers/pages.js', `const nav = require('../lib/nav');
const files = require('../lib/files');

exports.go = (req, res) => {
  const { dest } = req.query;${guard ? "\n  if (!dest) return res.status(400).send('missing');" : ''}
  return nav.sendTo(res, dest);
};

exports.file = (req, res, next) => {
  const name = String(req.query.name || '');${guard ? "\n  if (!name) return res.status(400).send('missing');" : ''}
  return files.send(res, name, next);
};
`];

  it('a destructured query value reaches the redirect and the download in helper modules', async () => {
    const files = [app("app.get('/go', pages.go);\napp.get('/file', pages.file);"), pages(false), NAV, FILES];
    expect(await paths(files, 'open_redirect')).toEqual(['src/controllers/pages.js:5->src/lib/nav.js:1']);
    expect(await paths(files, 'path_traversal')).toEqual(['src/controllers/pages.js:10->src/lib/files.js:5']);
    expect(await paths(files, 'external_taint_escape')).toEqual([]);
  });

  it('an early-return guard on a missing value does not clear the taint', async () => {
    const files = [app("app.get('/health', (req, res) => res.send('ok'));\napp.get('/go', pages.go);\napp.get('/file', pages.file);"), pages(true), NAV, FILES];
    expect(await paths(files, 'open_redirect')).toEqual(['src/controllers/pages.js:5->src/lib/nav.js:1']);
    expect(await paths(files, 'path_traversal')).toEqual(['src/controllers/pages.js:11->src/lib/files.js:5']);
    expect(await flows("const express = require('express');\nconst app = express();\napp.get('/back', (req, res) => {\n  const { to } = req.query;\n  if (!to) return res.status(400).send('missing');\n  return res.redirect(to);\n});\n", 'open_redirect'))
      .toEqual(['4->6']);
  });

  it('a router module with a named handler export (`module.exports = { go }`)', async () => {
    expect(await paths([
      ['src/routes.js', "const express = require('express');\nconst { go } = require('./controllers/pages');\nconst router = express.Router();\nrouter.get('/go', go);\nmodule.exports = router;\n"],
      ['src/controllers/pages.js', "const nav = require('../lib/nav');\nfunction go(req, res) {\n  const { next: target = '/' } = req.query;\n  nav.sendTo(res, target);\n}\nmodule.exports = { go };\n"],
      NAV,
    ], 'open_redirect')).toEqual(['src/controllers/pages.js:3->src/lib/nav.js:1']);
  });

  it('NEGATIVE: the helper redirects to a constant, or the handler passes a constant', async () => {
    expect(await paths([
      app("app.get('/go', pages.go);"),
      ['src/controllers/pages.js', "const nav = require('../lib/nav');\nexports.go = (req, res) => {\n  const { dest } = req.query;\n  return nav.sendTo(res, dest);\n};\n"],
      ['src/lib/nav.js', "exports.sendTo = (res, dest) => res.redirect('/home');\n"],
    ], 'open_redirect')).toEqual([]);
    expect(await paths([
      app("app.get('/go', pages.go);"),
      ['src/controllers/pages.js', "const nav = require('../lib/nav');\nexports.go = (req, res) => {\n  const { dest } = req.query;\n  return nav.sendTo(res, '/home');\n};\n"],
      NAV,
    ], 'open_redirect')).toEqual([]);
  });
});

describe('destructured request reads', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('renamed, defaulted, nested and multi-line patterns in any function', async () => {
    const code = `exports.a = (req, res) => {
  const { dest: d = '/' } = req.query;
  res.redirect(d);
};
exports.b = async (req, res) => {
  const {
    page,
    target,
  } = await req.body;
  res.redirect(target);
};
exports.c = (req, res) => {
  const { filter: { url } } = req.query;
  res.redirect(url);
};
`;
    expect(await flows(code, 'open_redirect')).toEqual(['13->14', '2->3', '8->10']);
  });

  it('NEGATIVE: a destructured local of another function, or of an object that is not request input', async () => {
    const code = `exports.a = (req, res) => {
  const { dest } = req.query;
  res.json({ dest });
};
exports.b = (req, res) => {
  const dest = '/home';
  res.redirect(dest);
};
exports.c = (req, res) => {
  const { home } = settings.links;
  res.redirect(home);
};
`;
    expect(await flows(code, 'open_redirect')).toEqual([]);
  });
});

describe('file reads and sends', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const route = (body: string, head = ''): string => `const express = require('express');
const path = require('path');
${head}const app = express();
app.get('/f', async (req, res) => {
  const name = req.query.name;
${body}
});
`;

  it('res.sendFile and res.download read the file at their path argument', async () => {
    expect(await flows(route('  res.sendFile(path.join(__dirname, name));'), 'path_traversal')).toEqual(['5->6']);
    expect(await flows(route("  res.download(path.join(__dirname, 'files', name), 'report.pdf');"), 'path_traversal')).toEqual(['5->6']);
  });

  it('NEGATIVE: a root option confines res.sendFile / res.download; a basename has no directory', async () => {
    expect(await flows(route("  res.sendFile(name, { root: path.join(__dirname, 'public') });"), 'path_traversal')).toEqual([]);
    expect(await flows(route("  res.download(name, 'report.pdf', { root: 'files' });"), 'path_traversal')).toEqual([]);
    expect(await flows(route('  res.sendFile(path.join(__dirname, path.basename(name)));'), 'path_traversal')).toEqual([]);
    expect(await flows(route("  res.sendFile(path.join(__dirname, 'index.html'));"), 'path_traversal')).toEqual([]);
  });

  it('NEGATIVE: the options object bound to a name in the handler (the Express documentation example)', async () => {
    const docs = route([
      '  const options = {',
      "    root: path.join(__dirname, 'public'),",
      "    dotfiles: 'deny',",
      "    headers: { 'x-sent': true },",
      '  };',
      '  res.sendFile(name, options, (err) => { if (err) res.status(404).end(); });',
    ].join('\n'));
    expect(await flows(docs, 'path_traversal')).toEqual([]);
    // A one-line handler: the handler's own source spans the whole line.
    const oneLine = "const express = require('express');\nconst path = require('path');\nconst ROOT = path.join(__dirname, 'public');\nconst app = express();\napp.get('/f/:n', (req, res) => res.sendFile(req.params.n, { root: ROOT }));\n";
    expect(await flows(oneLine, 'path_traversal')).toEqual([]);
    // Module-level options, and `res.download(name, filename, options)`.
    expect(await flows(route("  res.download(name, 'report.pdf', FILES);", "const FILES = { root: path.join(__dirname, 'files') };\n"), 'path_traversal')).toEqual([]);
  });

  it('a root taken from the request confines nothing: inline, through a local, or set on the options later', async () => {
    expect(await flows(route('  res.sendFile(name, { root: req.query.base });'), 'path_traversal')).toContain('5->6');
    expect(await flows(route('  const base = req.query.base;\n  res.sendFile(name, { root: base });'), 'path_traversal')).toEqual(['5->7']);
    const mutated = route([
      "  const options = { root: path.join(__dirname, 'public') };",
      '  options.root = req.query.base;',
      '  res.sendFile(name, options);',
    ].join('\n'));
    expect(await flows(mutated, 'path_traversal')).toEqual(['5->8']);
    // A spread of request input may set `root` itself.
    expect(await flows(route("  res.sendFile(name, { root: path.join(__dirname, 'public'), ...req.query });"), 'path_traversal')).toContain('5->6');
  });

  it('an options name that is not an object literal with a root is not credited', async () => {
    expect(await flows(route('  const options = makeOptions();\n  res.sendFile(name, options);'), 'path_traversal')).toEqual(['5->7']);
    expect(await flows(route("  const options = { dotfiles: 'deny' };\n  res.sendFile(name, options);"), 'path_traversal')).toEqual(['5->7']);
  });

  it('fs/promises reads through a named import, a default import and a CommonJS require', async () => {
    const es = (imp: string, call: string): string => `${imp}
import express from 'express';
const app = express();
app.get('/f', async (req, res) => {
  const name = req.query.name as string;
  res.end(await ${call}(name));
});
`;
    expect(await flows(es("import { readFile } from 'fs/promises';", 'readFile'), 'path_traversal', 'src/a.ts')).toEqual(['5->6']);
    expect(await flows(es("import fsp from 'node:fs/promises';", 'fsp.readFile'), 'path_traversal', 'src/a.ts')).toEqual(['5->6']);
    expect(await flows(es("import * as fsp from 'fs/promises';", 'fsp.readFile'), 'path_traversal', 'src/a.ts')).toEqual(['5->6']);
    expect(await flows(route('  res.end(await readFile(name));', "const { readFile } = require('node:fs/promises');\n"), 'path_traversal')).toEqual(['6->7']);
    expect(await flows(route('  res.end(await fsp.readFile(name));', "const fsp = require('fs').promises;\n"), 'path_traversal')).toEqual(['6->7']);
  });

  it('NEGATIVE: a fixed file read through fs/promises and sent back is neither a traversal nor xss', async () => {
    const code = `import { readFile } from 'fs/promises';
import express from 'express';
const app = express();
app.get('/', async (req, res) => {
  const html = await readFile('views/index.html', 'utf8');
  res.send(html);
});
`;
    expect(await flows(code, 'path_traversal', 'src/a.ts')).toEqual([]);
    expect(await flows(code, 'xss', 'src/a.ts')).toEqual([]);
  });

  it('path.normalize and path.resolve do not confine a path; a containment check does', async () => {
    const fs = "const fs = require('fs');\n";
    expect(await flows(route("  res.end(fs.readFileSync(path.join('files', path.normalize(name))));", fs), 'path_traversal')).toEqual(['6->7']);
    expect(await flows(route("  res.end(fs.readFileSync(path.resolve('files', name)));", fs), 'path_traversal')).toEqual(['6->7']);
    // NEGATIVE: resolved under a base and checked to stay in it.
    expect(await flows(route(`  const base = path.resolve('files');
  const full = path.resolve(base, name);
  if (!full.startsWith(base + path.sep)) return res.status(400).end();
  res.end(fs.readFileSync(full));`, fs), 'path_traversal')).toEqual([]);
  });
});
