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
import { jsAssignedValueText, jsOperandVerdict, jsValueIsConverted } from '../../src/analysis/js-operand-text.js';

const handler = (body: string): string => `const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
app.get('/r', (req, res) => {
${body}
});
`;

const reports = async (body: string, sinkType = 'sql_injection', lang: 'javascript' | 'typescript' = 'javascript'): Promise<boolean> => {
  const ir = await analyze(handler(body), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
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

  // `+` binds tighter than `|`: the whole concatenation is turned into a number (#2159).
  it('but not a conversion over a whole concatenation', async () => {
    expect(await reports(`${NAME}\n  const v = 'a' + name | 0;\n${SQL}`)).toBe(false);
  });
});

describe('#1784 review: a + or - that is not provably a prefix stays concatenation', () => {
  const XSS: Array<[string, string, ('javascript' | 'typescript')?]> = [
    ['a postfix ++ before a binary +', "  let i = 0;\n  res.send('<li>' + i++ + name + '</li>');"],
    ['a spaced postfix ++ before a binary +', "  let i = 0;\n  res.send('<li>' + i ++ + name + '</li>');"],
    ['a postfix -- before a binary +', "  let i = 0;\n  res.send('<li>' + i-- + name + '</li>');"],
    ['a non-null ! before a binary +', "  const cfg = { title: 'a' };\n  res.send(cfg.title! + name);", 'typescript'],
    ['a non-null ! before a spaced binary +', "  const cfg = { title: 'a' };\n  res.send('<p>' + cfg.title! +name);", 'typescript'],
    ['a block comment before a binary +', "  res.send('<p>' /* sep */ + name);"],
    ['a union cast', "  res.send('<p>' + <string | number>name);", 'typescript'],
    ['a generic cast', "  res.send('<p>' + <Array<string>>name);", 'typescript'],
    ['an object type cast', "  res.send('<p>' + <{ html: string }>name);", 'typescript'],
    ['an as-cast before a binary +', "  const n = 1;\n  res.send('<p>' + (n as number) + name);", 'typescript'],
    ['as without parentheses before a binary +', "  const n = 1;\n  res.send('<p>' + n as unknown as string + name);", 'typescript'],
    ['an object literal before a binary +', "  res.send({ toString() { return '<p>'; } } + name);"],
    ['a regex literal before a binary +', '  res.send(/x/ + name);'],
    ['a division before a + prefix', "  const i = 4;\n  res.send(i /2/ +name);"],
    ['a template before a binary +', '  res.send(`<p>` + name);'],
    ['this before a binary +', '  res.send(this + name);'],
    ['a call before a binary +', "  res.send(String('<p>') + name);"],
    ['a parenthesized operand before a binary +', "  res.send(('<p>') + name);"],
    ['an index before a binary +', "  const parts = ['<p>'];\n  res.send(parts[0] + name);"],
  ];
  for (const [label, body, lang] of XSS) {
    it(`reports ${label}`, async () => {
      expect(await reports(`${NAME}\n${body}`, 'xss', lang)).toBe(true);
    });
  }

  // A `+` that starts a line after an operand or a comment, and `super`, are
  // not reported on main either (the value is not followed across those
  // lines, or the flow is interprocedural), so the rule is checked directly.
  it('does not take a + that starts a line, or follows super, for a prefix', () => {
    const scope = { binds: () => true, definesFunction: () => false, isCounted: () => false, isRequestRead: () => false, mayHoldObject: () => false };
    for (const t of ["'<p>' + other\n  + name", "'<p>' // sep\n  + name", "'<p>' /* sep */\n  + name", 'super.x + name', 'super.x\n  + name']) {
      expect(jsOperandVerdict(t, 'name', scope).kind, t).toBe('raw');
      expect(jsValueIsConverted(t), t).toBe(false);
    }
    expect(jsOperandVerdict("'<p>' + other +\n  +name", 'name', scope).kind).toBe('none');
  });

  it('a ternary else branch is a prefix position', async () => {
    expect(await reports(`${NAME}\n  const ok = true;\n  const v = ok ? 1 : +name;\n${SQL}`)).toBe(false);
  });
});

describe('#1784 re-review: a value over several lines is judged whole', () => {
  const XSS: Array<[string, string]> = [
    ['a test on the first line, the branches below (const)', "  const v = req.query.a == null ?\n    '' : req.query.b;"],
    ['a test on the first line, the branches below (let)', "  let v;\n  v = req.query.a == null ?\n    '' : req.query.b;"],
    ['a test whose branch repeats the source', "  let v;\n  v = req.query.a !== undefined ?\n    req.query.a : 'none';"],
    ['a strict-equality test, then a request branch', "  let v;\n  v = req.query.dir === 'up' ?\n    req.query.col : 'id';"],
    ['a test, then && on the next line', "  let v;\n  v = req.query.debug === 'true' &&\n    req.query.payload;"],
    ['a negation, then || on the next line', "  let v;\n  v = !req.query.a ||\n    req.query.b;"],
    ['a test, then ? and : each on its own line', "  let v;\n  v = req.query.a == null\n    ? ''\n    : req.query.b;"],
    ['a test with a comment line before the ?', "  let v;\n  v = req.query.a == null\n    // empty when missing\n    ? ''\n    : req.query.b;"],
    ['the parenthesised form', "  let v;\n  v = (req.query.a == null ?\n    '' : req.query.b);"],
    ['a property target', "  const o = {};\n  o.v = req.query.a == null ?\n    '' : req.query.b;\n  const v = o.v;"],
    ['a comparison operator ending the first line', "  const v = req.query.a >\n    1 ? req.query.b : req.query.c;"],
    ['== ending the first line', "  let v;\n  v = req.query.a ==\n    null ? '' : req.query.b;"],
  ];
  for (const [label, body] of XSS) {
    it(`reports ${label}`, async () => {
      expect(await reports(`${body}\n  res.send('<p>' + v + '</p>');`, 'xss')).toBe(true);
    });
  }

  it('still drops a converted value split over lines', async () => {
    expect(await reports("  const v = +req.query.limit ||\n    10;\n" + SQL)).toBe(false);
  });

  it('jsAssignedValueText gives no value whose end is not certain', () => {
    const at = (code: string) => {
      const lines = code.split('\n');
      return jsAssignedValueText({ variable: 'v', line: 1, column: lines[0]!.indexOf('v') }, n => lines[n - 1]);
    };
    expect(at('v = a > 1\n// c\n? b : c')).toBeUndefined();
    expect(at('v = a >\n1 ? b : c')).toBeUndefined();
    expect(at('v = a instanceof\nB')).toBeUndefined();
    expect(at('v = a | 0;')?.trim()).toBe('a | 0');
  });
});

describe('#1784 re-review: names and type brackets', () => {
  const XSS: Array<[string, string, ('javascript' | 'typescript')?]> = [
    ['of as a variable name', "  const of = '<p>';\n  res.send(of + name);"],
    ['a private field named like a keyword', "  res.send(this.#case + name);"],
    ['a private field named of', "  res.send(this.#of + name);"],
    ['>> closing nested type arguments after as', "  let i = 0;\n  res.send(i as unknown as Array<Array<string>> + name);", 'typescript'],
    ['a union type after as', "  let i = 0;\n  res.send((i as string | name));", 'typescript'],
  ];
  for (const [label, body, lang] of XSS) {
    it(`reports ${label}`, async () => {
      expect(await reports(`${NAME}\n${body}`, 'xss', lang)).toBe(true);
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
    for (const t of ['of + q', 'this.#case + q', 'a as unknown as Array<Array<string>> + q', '(a as string | q)', 'a satisfies T | q', 'i++ + q', 'i-- + q', 'a! + q', "'a' /* c */ + q", '<string | number>q', '<Array<string>>q', '<{ html: string }>q', '<T>q > 1', 'f<T>(q) | 0', 'x => q > 1', 'this + q', 'super.x + q', 'a as number + q', '/x/ + q', '`a` + q', '} + q', ') + q', 'q', 'a + q', '+a + q', 'q || 0', "'a' + q | 0", 'q ? 1 : 0', '(q) | 0', 'q / 2', 'parseInt(q)', 'q => q > 1', '(a, +q)', 'a = q', 'q; x', '1', '', "'open", 'q |= 1', 'q || r']) {
      expect(jsValueIsConverted(t), t).toBe(false);
    }
  });
});
