/**
 * cognium-dev#1818: `Number()`, `parseFloat()` and `BigInt()` of a request
 * value were reported as xss, while `parseInt()` was clean. A number holds no
 * HTML; the sanitizer rows of the first three did not list xss.
 *
 * Inline in `res.send('<p>' + Number(req.query.n))` there was also a second
 * row, sourced from the handler line: since #1770 each operand of a `+` at
 * the sink is checked through its own definition, and the `req` read inside
 * the call reached back to the handler's `req` parameter, with no sanitizer
 * on the sink line that covered xss.
 *
 * The new rows are scoped to JS/TS: the existing rows have no class, so they
 * also match a same-named method of another language's API.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
app.get('/y', (req, res) => {
${body}
});
`;

const flowsOf = async (body: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(handler(body), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return ir.taint.flows ?? [];
};

beforeAll(async () => {
  await initAnalyzer();
});

const CONVERSIONS: Array<[string, string]> = [
  ['Number()', 'Number(req.query.n)'],
  ['parseFloat()', 'parseFloat(req.query.n)'],
  ['BigInt()', 'BigInt(req.query.n)'],
  ['parseInt()', 'parseInt(req.query.n, 10)'],
  ['Number.parseFloat()', 'Number.parseFloat(req.query.n)'],
];

describe('#1818: a numeric conversion cleans xss', () => {
  for (const [name, call] of CONVERSIONS) {
    it(`keeps ${name} in a local clean`, async () => {
      expect(await flowsOf(`  const n = ${call};\n  res.send('<p>' + n);`)).toEqual([]);
    });
    it(`keeps ${name} inline in the sink clean, with no row from the handler line`, async () => {
      expect(await flowsOf(`  res.send('<p>' + ${call});`)).toEqual([]);
    });
    it(`keeps ${name} clean in TypeScript`, async () => {
      expect(await flowsOf(`  const n = ${call};\n  res.send('<p>' + n);`, 'typescript')).toEqual([]);
    });
    it(`reports a raw value beside ${name}`, async () => {
      const flows = await flowsOf(`  const n = ${call};\n  res.send('<p>' + n + req.query.b);`);
      expect(flows.some((f) => f.sink_type === 'xss')).toBe(true);
    });
    it(`reports a raw value beside ${name} inline`, async () => {
      const flows = await flowsOf(`  res.send('<p>' + ${call} + req.query.b);`);
      expect(flows.some((f) => f.sink_type === 'xss')).toBe(true);
    });
  }

  it('keeps Number() into SQL clean, as before', async () => {
    expect(await flowsOf("  const n = Number(req.query.n);\n  db.query('SELECT * FROM t WHERE id = ' + n);")).toEqual([]);
  });
});

describe('#1818: a same-named method of another language is not affected', () => {
  it('Java Float.parseFloat does not gain xss', async () => {
    const code = `import javax.servlet.http.*;
public class S extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    float f = Float.parseFloat(request.getParameter("n"));
    response.getWriter().print("<p>" + f);
  }
}
`;
    const ir = await analyze(code, 'S.java', 'java');
    const sans = (ir.taint.sanitizers ?? []).filter((s) => s.method?.includes('parseFloat'));
    expect(sans.length).toBeGreaterThan(0);
    expect(sans.some((s) => s.sanitizes.includes('xss'))).toBe(false);
  });

  it('a Python call named Number does not gain xss', async () => {
    const code = `from flask import request
from numbers import Number

def view():
    n = Number(request.args.get('n'))
    return '<p>' + str(n)
`;
    const ir = await analyze(code, 'v.py', 'python');
    const sans = (ir.taint.sanitizers ?? []).filter((s) => s.method?.startsWith('Number'));
    expect(sans.some((s) => s.sanitizes.includes('xss'))).toBe(false);
  });
});
