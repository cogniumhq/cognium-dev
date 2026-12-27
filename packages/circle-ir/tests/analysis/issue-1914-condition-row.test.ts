import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

/** A handler that reads `q` (raw) and `id` (a number), then builds `sql` with `body`. */
const handler = (body: string, sink = 'db.query(sql)') => `app.get('/x', (req, res) => {
  const q = req.query.q;
  const id = parseInt(req.query.id, 10);
  let sql = 'SELECT 1';
  ${body}
  ${sink};
  res.end();
});
`;
const ELSE = " else {\n    sql += ' AND 1 = 1';\n  }";

async function reported(code: string, language: 'javascript' | 'typescript', type = 'sql_injection'): Promise<boolean> {
  const r = await analyze(code, language === 'javascript' ? 'app.js' : 'app.ts', language);
  return (r.taint.flows ?? []).some((f) => f.sink_type === type && !f.sanitized);
}

describe('issue #1914: a branch on the line of its condition', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  for (const language of ['javascript', 'typescript'] as const) {
    describe(language, () => {
      it.each([
        ['the reported handler', `if (!req.query.long) { sql = 'SELECT ' + id; } else {\n    sql += ' AND c0 = ' + id;\n  }`],
        ['a raw local in the condition', `if (q) { sql = 'SELECT ' + id; }${ELSE}`],
        ['fixed text in the branch', `if (q === 'a') { sql = 'SELECT 2'; }${ELSE}`],
        ['no braces', `if (req.query.long) sql = 'SELECT ' + id;\n  else { sql += ' AND 1 = 1'; }`],
        ['a word of the text named like the condition', `if (q) { sql = 'SELECT q'; }${ELSE}`],
      ])('is quiet: %s', async (_name, body) => {
        expect(await reported(handler(body), language)).toBe(false);
      });

      it.each([
        ['the value of the condition', `if (q) { sql = 'SELECT ' + q; }${ELSE}`],
        ['a request read', `if (!req.query.long) { sql = 'SELECT ' + req.query.id; }${ELSE}`],
        ['a template', `if (q) { sql = \`SELECT \${q}\`; }${ELSE}`],
        ['a spread', `if (q) { sql = ['SELECT', ...q].join(' '); }${ELSE}`],
        ['a second statement', `if (q) { sql = 'SELECT ' + id; sql += q; }${ELSE}`],
        ['a local of the branch', `if (q) { const s = q; sql = 'SELECT ' + s; }${ELSE}`],
        ['a value that goes on below', `if (q) { sql = 'SELECT ' +\n    q; }${ELSE}`],
        ['a pattern with a bracket', `if (q) { sql = 'a }'.replace(/}/g, q); }${ELSE}`],
        ['the else branch on the same line', `if (q) { sql = 'SELECT ' + id; } else { sql = 'SELECT ' + q; }`],
        ['an else branch below', `if (q) { sql = 'SELECT ' + id; } else {\n    sql += req.query.d;\n  }`],
      ])('is reported: %s', async (_name, body) => {
        expect(await reported(handler(body), language)).toBe(true);
      });

      it('gives the same answers for xss', async () => {
        expect(await reported(handler(`if (q) { sql = '<b>' + id; }${ELSE}`, 'res.send(sql)'), language, 'xss')).toBe(false);
        expect(await reported(handler(`if (q) { sql = '<b>' + q; }${ELSE}`, 'res.send(sql)'), language, 'xss')).toBe(true);
      });
    });
  }
});
