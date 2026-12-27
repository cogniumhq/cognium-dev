/**
 * cognium-dev#1840: an assignment in a braceless `if` / `else` / loop body may
 * not run, so the value from above it still reaches a later use, as with braces.
 * Values the skipped path was checked for stay quiet, and so does an earlier
 * value that no path carries on.
 * cognium-dev#1841: the same shape with `mysql.escape` and a SQL sink.
 *
 * SAST regression fixtures — the handlers are deliberately vulnerable.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const LANGUAGES = ['javascript', 'typescript'] as const;
type Language = (typeof LANGUAGES)[number];

/** A handler where `v` starts as the raw query value and `body` runs before the sinks. */
const handler = (body: string, start = 'req.query.name'): string => `
const express = require('express');
const mysql = require('mysql');
const escapeHtml = require('escape-html');
const db = mysql.createConnection({});
const app = express();
const ALLOWED = ['id', 'name'];
const COLUMNS = { id: 't.id', name: 't.name' };
app.get('/x', (req, res) => {
  const flag = req.query.flag;
  let v = ${start};
  ${body}
  db.query('SELECT * FROM t WHERE n = ' + v);
  res.send('<p>' + v + '</p>');
});
`;

async function types(code: string, language: Language): Promise<string[]> {
  const file = language === 'typescript' ? 'app.ts' : 'app.js';
  const { taint } = await analyze(code, file, language);
  return [...new Set((taint.flows ?? []).map((f) => f.sink_type))].filter((t) => t === 'xss' || t === 'sql_injection').sort();
}

const both = ['sql_injection', 'xss'];

describe.each(LANGUAGES)('#1840 assignment in a braceless body (%s)', (language) => {
  it.each([
    ['escapeHtml', 'if (flag) v = escapeHtml(v);', ['sql_injection', 'xss']],
    ['mysql.escape', 'if (flag) v = mysql.escape(v);', both],
    ['Number', 'if (flag) v = Number(v);', both],
    ['on the next line', 'if (flag)\n    v = Number(v);', both],
    ['in the else', 'if (flag) console.log(1);\n  else v = Number(v);', both],
    ['in an else-if chain without a last else', "if (flag === '1') v = 'a';\n  else if (flag === '2') v = 'b';", both],
    ['in a nested if', "if (flag) {\n    if (req.query.b) v = 'a';\n  } else v = 'b';", both],
    ['a second braceless if', "if (flag) v = 'a';\n  if (req.query.b) v = 'b';", both],
    ['a while body', "while (more()) v = 'a';", both],
    ['a for body', "for (let i = 0; i < flag; i++) v = 'a';", both],
  ])('reports the raw value that skips it: %s', async (_name, body, expected) => {
    expect(await types(handler(body), language)).toEqual(expected);
  });

  it.each([
    ['empty', "if (!v) v = 'id';"],
    ['undefined', "if (v === undefined) v = 'id';"],
    ['not a string', "if (typeof v !== 'string') v = 'id';"],
    ['one of two tests', "if (flag && !ALLOWED.includes(v)) v = 'id';"],
    ['another value checked', "if (!ALLOWED.includes(flag)) v = 'id';"],
    ['too long', "if (v.length > 20) v = 'id';"],
  ])('reports a value that is only checked for being %s', async (_name, body) => {
    expect(await types(handler(body), language)).toEqual(both);
  });

  it.each([
    ['set in the then arm', "if (flag) v = req.query.name;\n  else v = 'a';"],
    ['set in the else arm', "if (flag) v = 'a';\n  else v = req.query.name;"],
    ['set before an arm that returns', "if (flag) v = req.query.name;\n  else return;"],
    ['set with var', 'if (flag) var w = req.query.name;\n  v = w;'],
    ['set in a loop', 'for (const k of ALLOWED) v = req.query[k];'],
    ['set in the else arm of a chain', "if (flag === '1') v = 'a';\n  else if (flag === '2') v = req.query.name;\n  else v = 'b';"],
  ])('reports a raw value %s', async (_name, body) => {
    expect(await types(handler(body, "'x'"), language)).toEqual(both);
  });

  it.each([
    ['a list', "if (!ALLOWED.includes(v)) v = 'id';"],
    ['a list and another reason', "if (!v || !ALLOWED.includes(v)) v = 'id';"],
    ['indexOf', "if (ALLOWED.indexOf(v) === -1) v = 'id';"],
    ['the keys of a table', "if (!(v in COLUMNS)) v = 'id';"],
    ['a pattern', "if (!/^[a-z]+$/.test(v)) v = 'id';"],
    ['fixed values', "if (v !== 'asc' && v !== 'desc') v = 'asc';"],
  ])('stays quiet when the skipped path was checked against %s', async (_name, body) => {
    expect(await types(handler(body), language)).toEqual([]);
  });

  it('stays quiet for a list check in an if / else', async () => {
    const body = "const name = v;\n  v = 'x';\n  if (ALLOWED.includes(name)) v = name;\n  else v = 'id';";
    expect(await types(handler(body), language)).toEqual([]);
  });

  it.each([
    ['both arms assign, braceless', "if (flag) v = 'a';\n  else v = 'b';"],
    ['both arms assign, braces', "if (flag) {\n    v = 'a';\n  } else {\n    v = 'b';\n  }"],
    ['every arm of a chain assigns', "if (flag === '1') {\n    v = 'a';\n  } else if (flag === '2') {\n    v = 'b';\n  } else {\n    v = 'c';\n  }"],
    ['the other arm returns', "if (flag) {\n    v = 'a';\n  } else {\n    return;\n  }"],
    ['the other arm throws', "if (!flag) throw new Error('x');\n  else v = 'a';"],
    ['it is assigned after the if', "if (flag) v = 'a';\n  v = 'b';"],
    ['the body of do / while', "do v = 'a'; while (more());"],
    ['the other arm goes to the next round', "for (const k of ALLOWED) {\n    if (flag) v = k;\n    else continue;\n    res.send('<p>' + v + '</p>');\n  }\n  v = 'x';"],
  ])('stays quiet when no path keeps the raw value: %s', async (_name, body) => {
    expect(await types(handler(body), language)).toEqual([]);
  });

  it('reports the raw value where an arm that ends early is left by another way', async () => {
    const thrown = "try {\n    if (flag) {\n      v = 'a';\n    } else {\n      throw new Error('x');\n    }\n  } catch (e) {\n    console.log(e);\n  }";
    const next = "for (const k of ALLOWED) {\n    if (flag) {\n      v = 'a';\n    } else {\n      continue;\n    }\n  }";
    const assignedThenLeft = "if (flag) {\n    v = 'a';\n    return;\n  }";
    for (const body of [thrown, next, assignedThenLeft]) expect(await types(handler(body), language)).toEqual(both);
  });
});

describe.each(LANGUAGES)('#1841 mysql.escape in one arm (%s)', (language) => {
  const route = (arm: string): string => `
const express = require('express');
const mysql = require('mysql');
const db = mysql.createConnection({});
const app = express();
app.get('/x', (req, res) => {
  const name = req.query.name;
  let v = name;
  ${arm}
  db.query('SELECT * FROM t WHERE n = ' + v);
});
`;

  it.each(['if (req.query.safe) { v = mysql.escape(name); }', 'if (req.query.safe) v = mysql.escape(name);'])(
    'reports the value that skips it: %s', async (arm) => {
      expect(await types(route(arm), language)).toEqual(['sql_injection']);
    });

  it('stays quiet when it always runs', async () => {
    expect(await types(route('v = mysql.escape(name);'), language)).toEqual([]);
  });
});
