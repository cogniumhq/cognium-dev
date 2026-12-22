/**
 * The route phase as a whole: which files it reads, the trees it reuses,
 * its size budget, and inline scripts of pages.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../../src/analyzer.js';
import { parse, disposeTree, type Tree } from '../../../src/core/parser.js';
import { analyzeCrossService, crossServiceTreeFiles, inlineScripts } from '../../../src/analysis/cross-service/index.js';
import type { CircleIR } from '../../../src/types/index.js';
import { lines, projectFiles } from './helpers.js';

const files = projectFiles({
  'server/app.js': lines(
    "const express = require('express');",
    'const app = express();',
    "app.get('/api/user', (req, res) => res.json({ bio: req.query.bio }));",
    'module.exports = app;',
  ),
  'server/types.ts': "import type { Request } from 'express';\nexport type Req = Request;",
  'web/api.js': "export const getUser = () => fetch('/api/user').then(r => r.json());",
  'web/view.js': lines(
    "import { getUser } from './api';",
    'export function show(el) { getUser().then(u => { el.innerHTML = u.bio; }); }',
    '// The longest file of the project, for the size budget below: a line of commentary that runs on for a while.',
  ),
  'web/util.js': 'export const pad = (n) => String(n).padStart(2, "0");',
});

async function analyses(): Promise<Array<{ file: string; analysis: CircleIR }>> {
  const out: Array<{ file: string; analysis: CircleIR }> = [];
  for (const f of files) out.push({ file: f.filePath, analysis: await analyze(f.code, f.filePath, f.language) });
  return out;
}

const pathsOf = (r: { taintPaths: Array<{ source: { file: string; line: number }; sink: { file: string; line: number } }> }): string[] =>
  r.taintPaths.map(t => `${t.source.file}:${t.source.line} -> ${t.sink.file}:${t.sink.line}`).sort();

beforeAll(async () => {
  await initAnalyzer();
});

describe('the HTTP-route phase', () => {
  it('starts from the backend, the front end and the modules that import it', () => {
    expect([...crossServiceTreeFiles(files)].sort()).toEqual(['server/app.js', 'web/api.js', 'web/view.js']);
    // No backend route, nothing to read.
    expect([...crossServiceTreeFiles(files.filter(f => !f.filePath.startsWith('server/')))]).toEqual([]);
  });

  it('reads the trees the caller kept, and leaves them to the caller', async () => {
    const a = await analyses();
    const plain = await analyzeCrossService({ files, analyses: a });
    const trees = new Map<string, Tree>();
    for (const f of files) if (crossServiceTreeFiles(files).has(f.filePath)) trees.set(f.filePath, await parse(f.code, f.language));
    try {
      const reused = await analyzeCrossService({ files, analyses: a, trees });
      expect(pathsOf(reused)).toEqual(pathsOf(plain));
      expect(pathsOf(reused)).toEqual(['server/app.js:3 -> web/view.js:2']);
      expect([...trees.values()].every(t => t.rootNode.type === 'program')).toBe(true);
    } finally {
      for (const t of trees.values()) disposeTree(t);
    }
  });

  it('skips a file past its size budget and names it', async () => {
    const a = await analyses();
    const view = files.find(f => f.filePath === 'web/view.js')!;
    const perFile = await analyzeCrossService({ files, analyses: a, maxFileChars: view.code.length - 1 });
    expect(pathsOf(perFile)).toEqual([]);
    expect(perFile.skipped.map(s => s.file)).toEqual(expect.arrayContaining(['web/view.js']));
    expect(perFile.skipped[0]?.reason).toMatch(/characters/);
    const total = await analyzeCrossService({ files, analyses: a, maxTotalChars: 200 });
    expect(total.skipped.length).toBeGreaterThan(0);
    expect(pathsOf(await analyzeCrossService({ files, analyses: a }))).toEqual(['server/app.js:3 -> web/view.js:2']);
  });

  it('analyzeProject names the files the phase skipped', async () => {
    const big = lines(
      "export const getUser = () => fetch('/api/user').then(r => r.json());",
      // Cross-service budgets source characters, so one comment is enough.
      `/*${' '.repeat(512 * 1024)}*/`,
    );
    expect(big.length).toBeGreaterThan(512 * 1024);
    const p = await analyzeProject([...files.filter(f => f.filePath !== 'web/api.js'), { code: big, filePath: 'web/api.js', language: 'javascript' }]);
    expect(p.cross_service_skipped?.map(s => s.file)).toEqual(['web/api.js']);
    const q = await analyzeProject(files);
    expect(q.cross_service_skipped).toBeUndefined();
  });

  it('finds the inline scripts of a page with their lines, closing tags in any case', () => {
    const html = lines(
      '<html><body>',
      '<script src="/app.js"></script>',
      '<SCRIPT>',
      'var a = 1;',
      '</SCRIPT>',
      '<p>text</p>',
      '<script type="module">',
      'go();',
      '</script>',
      '<script type="text/x-template"><b>tpl</b></script>',
      '</body></html>',
    );
    const scripts = inlineScripts(html);
    expect(scripts.map(s => s.lineOffset)).toEqual([2, 6]);
    expect(scripts.map(s => s.code.trim())).toEqual(['var a = 1;', 'go();']);
  });
});
