/**
 * `scan --include-speculative` also turns on the opt-in shape of the Express
 * untyped-query rule (CWE-1287): a `req.query` value cast `as string` and then
 * used as a string. Without the flag only the default shape (a string-check
 * helper deciding on the value) is reported. The handler is registered from
 * another file, which a directory scan reads, also on the worker pool.
 */
import { test, expect, describe, beforeAll, afterAll } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const CLI = resolve(import.meta.dir, '../src/cli.ts');

const CONTROLLER = [
  "import { Request, Response } from 'express';",                       // 1
  '',                                                                   // 2
  "const BLOCKED = ['..', '/'];",                                       // 3
  'function isSafe(name: string): boolean {',                           // 4
  '  return !BLOCKED.some((b) => name.includes(b));',                   // 5
  '}',                                                                  // 6
  '',                                                                   // 7
  'export class SearchController {',                                    // 8
  '  search = async (req: Request, res: Response) => {',                // 9
  '    const term = req.query.term as string;',                         // 10
  '    res.json({ term: term.toLowerCase() });',                        // 11
  '  };',                                                               // 12
  '',                                                                   // 13
  '  file = async (req: Request, res: Response) => {',                  // 14
  '    if (!isSafe(req.query.name as string)) return res.status(400).end();', // 15
  '    res.json({ name: req.query.name });',                            // 16
  '  };',                                                               // 17
  '}',                                                                  // 18
  '',                                                                   // 19
  'export const searchController = new SearchController();',            // 20
  '',
].join('\n');

const ROUTES = [
  "import { Router } from 'express';",
  "import { searchController } from '../controllers/search';",
  'export const searchRouter = Router();',
  "searchRouter.get('/search', searchController.search);",
  "searchRouter.get('/file', searchController.file);",
  '',
].join('\n');

let root: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'cog-speculative-query-'));
  mkdirSync(join(root, 'src', 'controllers'), { recursive: true });
  mkdirSync(join(root, 'src', 'routes'), { recursive: true });
  writeFileSync(join(root, 'src', 'controllers', 'search.ts'), CONTROLLER);
  writeFileSync(join(root, 'src', 'routes', 'search.ts'), ROUTES);
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

type Report = {
  results: Array<{ file: string; vulnerabilities: Array<{ type: string; line: number; cwe?: string; source?: { line: number }; tags?: string[] }> }>;
};

async function untypedQueryFindings(...extra: string[]) {
  const out = join(root, `report-${extra.join('_') || 'default'}.json`);
  const proc = Bun.spawn(['bun', 'run', CLI, 'scan', root, '-f', 'json', '--category', 'security', '-q', '-o', out, ...extra], {
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, NO_COLOR: '1' },
    cwd: root,
  });
  await proc.exited;
  const report = JSON.parse(await Bun.file(out).text()) as Report;
  return report.results
    .flatMap(r => r.vulnerabilities.filter(v => v.cwe === 'CWE-1287').map(v => ({ file: r.file, ...v })))
    .sort((a, b) => a.line - b.line);
}

describe('scan --include-speculative: untyped Express query values', () => {
  test('without the flag, only the string-check helper shape', async () => {
    const found = await untypedQueryFindings();
    expect(found.map(f => [f.file.endsWith('controllers/search.ts'), f.source?.line, f.line])).toEqual([[true, 15, 5]]);
    expect(found[0]!.tags ?? []).not.toContain('speculative');
  }, 60_000);

  for (const threads of ['1', '4']) {
    test(`with the flag (${threads} thread(s)), the cast shape too, tagged speculative`, async () => {
      const found = await untypedQueryFindings('--threads', threads, '--include-speculative');
      expect(found.map(f => [f.file.endsWith('controllers/search.ts'), f.source?.line, f.line])).toEqual([[true, 15, 5], [true, 10, 11]]);
      expect(found.find(f => f.line === 11)!.tags).toContain('speculative');
    }, 60_000);
  }
});
