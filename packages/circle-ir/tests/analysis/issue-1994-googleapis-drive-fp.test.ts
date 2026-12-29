/**
 * cognium-dev#1994 — `drive.files.list` and similar googleapis calls are HTTP
 * requests. Path rules for Java's `java.nio.file.Files` and Rust's `File` must
 * not match a JS receiver that merely ends in `files`.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';

const HEAD = [
  "import express from 'express';",
  "import fs from 'node:fs';",
  "import { google } from 'googleapis';",
  'const app = express();',
  "const drive = google.drive('v3');",
  "const gmail = google.gmail('v1');",
  "const { files } = google.drive('v3');",
  "app.get('/search', async (req, res) => {",
  '  const q = String(req.query.q);',
];
const LINE = HEAD.length + 1;

/** Kinds of path or SQL flow that reach the marked line, alone and in a project. */
async function kinds(call: string, language: 'javascript' | 'typescript'): Promise<string[]> {
  const code = [...HEAD, `  const out = await ${call};`, '  res.json(out);', '});', ''].join('\n');
  const file = language === 'typescript' ? 'drive.ts' : 'drive.js';
  const one = (await analyze(code, file, language)).taint.flows ?? [];
  const project = await analyzeProject([{ filePath: file, language, code }]);
  return [...new Set([
    ...one.filter(f => f.sink_line === LINE).map(f => f.sink_type),
    ...(project.files[0].analysis.taint.flows ?? []).filter(f => f.sink_line === LINE).map(f => f.sink_type),
    ...project.taint_paths.filter(p => p.sink.line === LINE).map(p => p.sink.type),
  ])].filter(t => t === 'path_traversal' || t === 'sql_injection');
}

describe('#1994 googleapis clients', () => {
  beforeAll(async () => { await initAnalyzer(); });

  describe.each(['javascript', 'typescript'] as const)('%s', language => {
    it.each([
      "drive.files.list({ q: `fullText contains '${q}'`, pageSize: 10 })",
      'drive.files.get({ fileId: q })',
      'drive.files.create({ requestBody: { name: q } })',
      'drive.files.copy({ fileId: q })',
      'drive.files.delete({ fileId: q })',
      'files.copy({ fileId: q })',
      "gmail.users.messages.list({ userId: 'me', q })",
    ])('a remote call: %s', async call => {
      expect(await kinds(call, language)).toEqual([]);
    });

    it.each(["fs.readFileSync(q, 'utf8')", 'fs.promises.readFile(q)', 'fs.promises.writeFile(q, "x")'])('a local file: %s', async call => {
      expect(await kinds(call, language)).toEqual(['path_traversal']);
    });
  });

  it('a client wrapped in a class of another file', async () => {
    const r = await analyzeProject([
      {
        filePath: 'store.ts', language: 'typescript',
        code: [
          "import { google } from 'googleapis';",
          'export class DriveStore {',
          "  private drive = google.drive('v3');",
          '  async find(name: string) { return this.drive.files.list({ q: name }); }',
          '  async add(name: string) { return this.drive.files.create({ requestBody: { name } }); }',
          '}',
        ].join('\n'),
      },
      {
        filePath: 'routes.ts', language: 'typescript',
        code: [
          "import express from 'express';",
          "import { DriveStore } from './store';",
          'const app = express();',
          'const store = new DriveStore();',
          "app.get('/a', async (req, res) => { res.json(await store.find(String(req.query.q))); });",
          "app.post('/a', async (req, res) => { res.json(await store.add(String(req.body.name))); });",
        ].join('\n'),
      },
    ]);
    expect(r.taint_paths.filter(p => p.sink.type === 'path_traversal')).toEqual([]);
    expect(r.files.flatMap(f => f.analysis.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal')).toEqual([]);
  });

  it('Java `Files` and Rust `File` keep their rules', async () => {
    const java = await analyze([
      'import java.nio.file.*; import javax.servlet.http.*;',
      'public class A extends HttpServlet {',
      '  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {',
      '    String p = req.getParameter("p");',
      '    Files.readAllBytes(Paths.get(p));',
      '    Files.delete(Path.of(p));',
      '  }',
      '}',
    ].join('\n'), 'A.java', 'java');
    expect(new Set((java.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal').map(f => f.sink_line))).toEqual(new Set([5, 6]));
    const rust = await analyze([
      'use std::fs::File;',
      'fn main() {',
      '    let p = std::env::args().nth(1).unwrap();',
      '    let a = File::open(&p).unwrap();',
      '    let b = File::create(&p).unwrap();',
      '}',
    ].join('\n'), 'main.rs', 'rust');
    expect(new Set((rust.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal').map(f => f.sink_line))).toEqual(new Set([4, 5]));
  });
});
