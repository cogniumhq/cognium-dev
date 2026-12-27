import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

/** A handler with a loop that runs `first`, then `rest` on `count` rows. */
const handler = (count: number, first: string, rest: string) => `app.get('/x', (req, res) => {
  const raw = req.query.id;
  let sql = 'SELECT ';
  let i = 0;
  while (i < 3) {
    ${first}
${`    ${rest}\n`.repeat(count)}    i++;
  }
  db.query(sql);
  res.end();
});
`;

async function reports(code: string): Promise<number> {
  const r = await analyze(code, 'app.js', 'javascript');
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection' && !f.sanitized).length;
}

describe('issue #1913: a variable assigned many times in a loop', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it.each([240, 260, 700])('reports the raw value with %i more assignments', async (count) => {
    expect(await reports(handler(count, 'sql = sql + raw;', "sql = sql + ' AND c0 = 0';"))).toBe(1);
  }, 60_000);

  it('is quiet when the loop adds a converted number', async () => {
    expect(await reports(handler(260, 'sql = sql + Number(raw);', "sql = sql + ' AND c0 = 0';"))).toBe(0);
  }, 60_000);

  it('is quiet when the loop adds fixed text only', async () => {
    expect(await reports(handler(260, "sql = sql + ' AND c1 = 1';", "sql = sql + ' AND c0 = 0';"))).toBe(0);
  }, 60_000);
});
