/**
 * cognium-dev#1784: `Number(name)` and `parseInt(name, 10)` were clean, but
 * their operator forms were not: `+name` (a number), `name | 0` (a number)
 * and `name > 10` (a boolean) were still reported, whether written as
 * `const v = EXPR`, `let v; v = EXPR`, or read straight from the request.
 *
 * An operand converted whole by a prefix `+`, `-`, `~` or `!`, or forming a
 * whole side of `|`, `&`, `^`, a shift or a comparison, no longer carries its
 * text. A binary `+` stays concatenation, and a conversion that covers more
 * than the operand (`'a' + name | 0`) or only a test (`x > 1 ? x : y`) is
 * judged as before.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { jsValueIsConverted } from '../../src/analysis/js-operand-text.js';

const handler = (body: string): string => `const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
app.get('/r', (req, res) => {
${body}
});
`;

const reports = async (body: string, sinkType = 'sql_injection'): Promise<boolean> => {
  const ir = await analyze(handler(body), 'r.js', 'javascript');
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

const SQL = "  db.query('SELECT * FROM t LIMIT ' + v);";
const NAME = '  const name = req.query.limit;';

describe('#1784: operator conversions are clean', () => {
  for (const expr of ['+name', 'name | 0', 'name > 10', '-name', '~name', '!name', 'name === 1', 'name >>> 0', "'a' + +name", 'name.length > 3']) {
    it(`const v = ${expr}`, async () => {
      expect(await reports(`${NAME}\n  const v = ${expr};\n${SQL}`)).toBe(false);
    });
    it(`let v; v = ${expr}`, async () => {
      expect(await reports(`${NAME}\n  let v;\n  v = ${expr};\n${SQL}`)).toBe(false);
    });
  }

  for (const expr of ['+req.query.limit', 'req.query.limit | 0', 'req.query.limit > 10', '!req.query.admin']) {
    it(`const v = ${expr} (read from the request)`, async () => {
      expect(await reports(`  const v = ${expr};\n${SQL}`)).toBe(false);
    });
    it(`let v; v = ${expr} (read from the request)`, async () => {
      expect(await reports(`  let v;\n  v = ${expr};\n${SQL}`)).toBe(false);
    });
  }

  it('a converted operand at the sink', async () => {
    expect(await reports(`${NAME}\n  db.query('SELECT * FROM t LIMIT ' + +name);`)).toBe(false);
    expect(await reports(`${NAME}\n  res.send('<p>' + +name + '</p>');`, 'xss')).toBe(false);
  });
});

describe('#1784: what stays reported', () => {
  const raw: Array<[string, string]> = [
    ['concatenation', `${NAME}\n  const v = 'a' + name;\n${SQL}`],
    ['a + b', `${NAME}\n  const b = 1;\n  const v = name + b;\n${SQL}`],
    ['a comparison that is only the test', `${NAME}\n  const v = name > 1 ? name : 5;\n${SQL}`],
    ['a fallback', `${NAME}\n  const v = name || 0;\n${SQL}`],
    ['a comparison beside the raw value', `${NAME}\n  const v = name > 1 && name;\n${SQL}`],
    ['a conversion over a concatenation', `${NAME}\n  const v = 'a' + name | 0;\n${SQL}`],
    ['a converted and a raw read', `  const v = +req.query.a + req.query.b;\n${SQL}`],
    ['a raw second declarator', "  const v = req.query.a | 0, w = req.query.b;\n  db.query('SELECT * FROM t LIMIT ' + w);"],
    ['a conversion on one branch only', `  let v = req.query.limit;\n  if (req.query.n) {\n    v = +v;\n  }\n${SQL}`],
    ['a converted copy beside the raw value', `${NAME}\n  const n = +name;\n  const v = name + n;\n${SQL}`],
  ];
  for (const [label, body] of raw) {
    it(`reports ${label}`, async () => {
      expect(await reports(body)).toBe(true);
    });
  }
});

describe('jsValueIsConverted', () => {
  it('accepts values made only of converted operands', () => {
    for (const t of ['+q', 'q | 0', 'q > 10', '!q', '!!q', '~q', '-q', '+q.a.b', '+q.trim()', 'q.n | 0', '+q || 10', 'q === 1', '1 < q', '(+q)', 'q >> 1;']) {
      expect(jsValueIsConverted(t), t).toBe(true);
    }
  });

  it('rejects everything else', () => {
    for (const t of ['q', 'a + q', '+a + q', 'q || 0', "'a' + q | 0", 'q ? 1 : 0', '(q) | 0', 'q / 2', 'parseInt(q)', 'q => q > 1', '(a, +q)', 'a = q', 'q; x', '1', '', "'open", 'q |= 1', 'q || r']) {
      expect(jsValueIsConverted(t), t).toBe(false);
    }
  });
});
