/**
 * cognium-dev#1787: #1773 takes `.length` for a number when the code built the
 * array or string itself. Four unusual shapes passed that check while the
 * value could still hold a client object, so their `.length` was not reported:
 *
 * 1. a comment between a value and the index on the next line;
 * 2. a call passing no data on a receiver of unknown kind, then one passing
 *    data (`lib.map(String).concat(req.body.q)`);
 * 3. Koa's `ctx.body`, the response body, taken for a request value;
 * 4. a call on a local that may hold a library object (`m.map()` after
 *    `const m = mapper.for(req.body)`).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const lib = require('lib');
const mapper = require('mapper');
const app = express();
app.post('/r', (req, res) => {
${body}
});
`;

const reports = async (code: string, sinkType = 'xss'): Promise<boolean> => {
  const ir = await analyze(code, 'r.js', 'javascript');
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

const SINK = "  res.send('<p>' + v.length + '</p>');";

describe('#1787: the length of a value that may hold a client object is reported', () => {
  const shapes: Array<[string, string]> = [
    ['a trailing comment before a next-line index', '  const v = [req.body.q, 1] // pair\n    [0];'],
    ['a comment line before a next-line index', '  const v = [req.body.q, 1]\n    // pair\n    [0];'],
    ['a block comment before a next-line index', '  const v = [req.body.q, 1]\n    /* pair */ [0];'],
    ['a no-data call on an import, then a call with data', '  const v = lib.map(String).concat(req.body.q);'],
    ['a no-data call on a global, then a call with data', '  const v = _.map(String).concat(req.body.q);'],
    ['Koa ctx.body', '  const v = ctx.body.helper.map(req.body.q);'],
    ['a wrapper built on its own line', '  const m = mapper.for(req.body);\n  const v = m.map();'],
    ['a wrapper split on its own line', "  const m = mapper.for(req.body);\n  const v = m.split(',');"],
  ];
  for (const [label, decl] of shapes) {
    it(`reports ${label}`, async () => {
      expect(await reports(handler(`${decl}\n${SINK}`))).toBe(true);
    });
  }

  it('reports the length of a call on the wrapper at the sink', async () => {
    expect(await reports(handler("  const m = mapper.for(req.body);\n  res.send('<p>' + m.map().length + '</p>');"))).toBe(true);
  });
});

describe('#1787: counts the code built itself stay clean', () => {
  const clean: Array<[string, string]> = [
    ['a split request read', "  const q = req.query.q;\n  const ids = q.split(',');\n  res.send('<p>' + ids.length + '</p>');"],
    ['a split request read with a fallback', "  const q = req.query.q || '';\n  const ids = q.split(',');\n  res.send('<p>' + ids.length + '</p>');"],
    ['a split at the sink', "  const q = req.query.q;\n  res.send('<p>' + q.split(',').length + '</p>');"],
    ['String() of a request read', "  const q = req.query.q;\n  const s = String(q);\n  res.send('<p>' + s.length + '</p>');"],
    ['a split request member', "  const ids = req.query.ids.split(',');\n  res.send('<p>' + ids.length + '</p>');"],
    ['an index on the next line after a statement end', "  const v = [req.body.q, 1];\n  [0].forEach(() => {});\n  res.send('<p>' + v.length + '</p>');"],
  ];
  for (const [label, body] of clean) {
    it(`does not report ${label}`, async () => {
      expect(await reports(handler(body))).toBe(false);
    });
  }

  it('does not report a placeholder list', async () => {
    const code = handler(`  const ids = req.query.ids.split(',');
  const sql = 'SELECT * FROM t WHERE id IN (' + ids.map(() => '?').join(',') + ')';
  db.query(sql, ids);`);
    expect(await reports(code, 'sql_injection')).toBe(false);
  });
});
