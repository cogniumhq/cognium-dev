/**
 * require-entry-path: a handler exported as the module itself and registered
 * under the name it was imported by (cognium-dev#1985).
 *
 * `routes/t.js` has a second function, so the "only function of the file"
 * fallback cannot find the handler, and `app.js` registers a function of its
 * own, so the gate is on.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

const app = (load: string, more = "function index(req, res) { res.json({}); }\napp.get('/x', index);") => `const express = require('express');
${load}
const app = express();
app.get('/t', t);
${more}
app.listen(3000);
`;
const REQUIRE = "const t = require('./routes/t');";
const QUERY = `db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'", (e, r) => res.json(r));`;
const track = (exported: string) => `const db = require('mysql').createConnection({});
function other(req, res) { res.end(); }
function track(req, res) {
  ${QUERY}
}
${exported}
`;

async function scan(files: Array<[path: string, code: string]>, disabledPasses?: string[]) {
  const result = await analyzeProject(
    files.map(([filePath, code]) => ({ filePath, code, language: filePath.endsWith('.ts') ? 'typescript' as const : 'javascript' as const })),
    disabledPasses ? { disabledPasses } : {},
  );
  return {
    dropped: result.entry_path_dropped ?? 0,
    sql: result.files.flatMap(f => (f.analysis.taint.flows ?? []).filter(x => x.sink_type === 'sql_injection').map(() => f.file)),
  };
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('require-entry-path: a handler that is its module (#1985)', () => {
  it.each([
    ['module.exports = track', track('module.exports = track;')],
    ['exports = module.exports = track', track('exports = module.exports = track;')],
    ['module.exports = wrap(track)', track('module.exports = asyncHandler(track);')],
    ['module.exports = utils.wrap(track, options)', track('module.exports = utils.wrap(track, {});')],
    ['a value on the next line', track('module.exports =\n  track;')],
    ['a named function expression', `const db = require('mysql').createConnection({});
function other(req, res) { res.end(); }
module.exports = function track(req, res) {
  ${QUERY}
};
`],
    ['an anonymous function', `const db = require('mysql').createConnection({});
function other(req, res) { res.end(); }
module.exports = async function (req, res) {
  ${QUERY}
};
`],
    ['an arrow function', `const db = require('mysql').createConnection({});
function other(req, res) { res.end(); }
module.exports = async (req, res) => {
  ${QUERY}
};
`],
  ])('keeps the flow with %s', async (_name, code) => {
    const { sql, dropped } = await scan([['app.js', app(REQUIRE)], ['routes/t.js', code]]);
    expect(sql).toEqual(['routes/t.js']);
    expect(dropped).toBe(0);
  });

  it('keeps the flow of an ES default export bound to another name', async () => {
    const { sql } = await scan([
      ['app.ts', app("import t from './routes/t'")],
      ['routes/t.ts', track('export default track')],
    ]);
    expect(sql).toEqual(['routes/t.ts']);
  });

  it('keeps the flow of an arrow function with a parameter on each row', async () => {
    const { sql } = await scan([
      ['app.ts', app("import t from './routes/t'")],
      ['routes/t.ts', `import mysql from 'mysql';
import { type NextFunction, type Request, type Response } from 'express';
const db = mysql.createConnection({});
export function other(req: Request, res: Response) { res.end(); }
export default async (
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'");
};
`],
    ]);
    expect(sql).toEqual(['routes/t.ts']);
  });

  it.each([
    ['another function is exported', 'module.exports = other;'],
    ['the export is only in a comment', '// module.exports = track;\nmodule.exports = other;'],
    ['the export is only in a block comment', 'module.exports = other;\n/*\nmodule.exports = track;\n*/'],
    ['the export is only in a template', 'module.exports = other;\nother.help = `\nmodule.exports = track;\n`;'],
    ['only the local `exports` is assigned', 'exports = track;'],
    ['an object is exported', 'module.exports = { other };'],
  ])('still drops the flow when %s', async (_name, exported) => {
    const files: Array<[string, string]> = [['app.js', app(REQUIRE)], ['routes/t.js', track(exported)]];
    expect((await scan(files, ['require-entry-path'])).sql).toEqual(['routes/t.js']);
    const { sql, dropped } = await scan(files);
    expect(sql).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  it('does not switch the gate on', async () => {
    const { dropped } = await scan([
      ['app.js', app(REQUIRE, '')],
      ['routes/t.js', track('module.exports = track;')],
      ['tools/clean.js', "const { execSync } = require('child_process');\nfunction clean() { execSync('rm -rf ' + process.env.TARGET); }\nclean.run = 1;\n"],
    ]);
    expect(dropped).toBe(0);
  });
});
