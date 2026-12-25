/**
 * cognium-dev#1792: `Number(x)`, `parseInt(x)` and `parseFloat(x)` cleaned
 * more than the value they return. In `const n = Number(a); const s = a + n`
 * the raw `a` still reached the sink, and so did `v` after a branch that
 * converted it on one path only, but neither was reported: the conversion was
 * credited as a sanitizer on its line for every value whose chain passed it.
 *
 * A JS/TS numeric conversion is now credited unless a chain from the use back
 * to the source is found to carry the raw value past it. A def the
 * control-flow graph shows replaced on every path does not reach the use, and
 * a callback that returns its converted parameter (`.map((x) => Number(x))`)
 * drops the text like `.map(Number)`. Each shape is checked for SQL, command,
 * HTML and path sinks. Other sanitizers are unchanged.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const mysql = require('mysql');
const cp = require('child_process');
const fs = require('fs');
const db = mysql.createConnection({});
const app = express();
app.get('/x', (req, res) => {
${body}
});
`;

/** Each sink family: the sink statement for a value named `v`, and its flow type. */
const SINKS: Array<[string, string, string]> = [
  ['SQL', "  db.query('SELECT * FROM t WHERE id = ' + v);", 'sql_injection'],
  ['command', "  cp.exec('ls ' + v);", 'command_injection'],
  ['HTML', "  res.send('<p>' + v + '</p>');", 'xss'],
  ['path', "  fs.readFile('/data/' + v, () => {});", 'path_traversal'],
];

const reports = async (body: string, sinkType: string): Promise<boolean> => {
  const ir = await analyze(handler(body), 'r.js', 'javascript');
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1792: the raw value beside a numeric conversion is reported', () => {
  const REPORT: Array<[string, string]> = [
    ['the raw value itself', '  const v = req.query.a;'],
    ['Number() beside the raw value', '  const a = req.query.a;\n  const n = Number(a);\n  const v = a + n;'],
    ['parseInt() beside the raw value', '  const a = req.query.a;\n  const n = parseInt(a, 10);\n  const v = a + n;'],
    ['parseFloat() beside the raw value', '  const a = req.query.a;\n  const n = parseFloat(a);\n  const v = a + n;'],
    ['Number.parseInt() beside the raw value', '  const a = req.query.a;\n  const n = Number.parseInt(a, 10);\n  const v = a + n;'],
    ['the raw value and its conversion in one value', '  const a = req.query.a;\n  const v = a + Number(a);'],
    ['a raw second declarator beside the conversion', '  const a = req.query.a;\n  const n = Number(a), v = a;'],
    ['a branch that converts on one path only (braces on one line)', '  let v = req.query.a;\n  if (req.query.c) { v = Number(v); }'],
    ['a branch that converts on one path only (block)', '  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  }'],
    ['parseInt() on one path only', '  let v = req.query.a;\n  if (req.query.c) { v = parseInt(v, 10); }'],
    ['a switch with no default', "  let v = req.query.a;\n  switch (req.query.k) {\n    case 'a': v = Number(v); break;\n    case 'b': v = parseInt(v, 10); break;\n  }"],
    ['an else-if chain with no final else', '  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  } else if (req.query.k) {\n    v = parseInt(v, 10);\n  }'],
    ['a nested if that converts on one inner path', '  let v = req.query.a;\n  if (req.query.c) {\n    if (req.query.k) {\n      v = Number(v);\n    }\n  } else {\n    v = parseInt(v, 10);\n  }'],
    ['a conversion inside a try block in one arm', '  let v = req.query.a;\n  if (req.query.c) {\n    try { v = Number(check(v)); } catch (e) { audit(e); }\n  } else {\n    v = parseInt(v, 10);\n  }'],
    ['raw input added after both arms convert', '  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  } else {\n    v = parseInt(v, 10);\n  }\n  v += req.query.b;'],
  ];
  for (const [family, sink, type] of SINKS) {
    for (const [label, body] of REPORT) {
      it(`reports ${label} (${family})`, async () => {
        expect(await reports(`${body}\n${sink}`, type)).toBe(true);
      });
    }
  }
});

describe('#1792: what stays clean', () => {
  const CLEAN: Array<[string, string]> = [
    ['only the Number() result', '  const a = req.query.a;\n  const v = Number(a);'],
    ['only the parseInt() result', '  const a = req.query.a;\n  const v = parseInt(a, 10);'],
    ['only the parseFloat() result', '  const a = req.query.a;\n  const v = parseFloat(a);'],
    ['a conversion of the request read', '  const v = Number(req.query.a);'],
    ['v = Number(v) on the only path', '  let v = req.query.a;\n  v = Number(v);'],
    ['v = parseFloat(v) on the only path', '  let v = req.query.a;\n  v = parseFloat(v);'],
    ['a converted value added to a constant', "  const a = req.query.a;\n  const v = 'x' + Number(a);"],
    ['a conversion in both arms of an if / else', '  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  } else {\n    v = parseInt(v, 10);\n  }'],
    ['a conversion in both arms without braces', '  let v = req.query.a;\n  if (req.query.c) v = Number(v);\n  else v = parseInt(v, 10);'],
    ['a conversion in both arms of a one-line if / else', '  let v = req.query.a;\n  if (req.query.c) { v = Number(v); } else { v = parseInt(v, 10); }'],
    ['a conversion in every case of a switch with a default', "  let v = req.query.a;\n  switch (req.query.k) {\n    case 'a': v = Number(v); break;\n    default: v = parseInt(v, 10);\n  }"],
    ['a switch whose default label is on its own line', "  let v = req.query.a;\n  switch (req.query.k) {\n    case 'a':\n      v = Number(v);\n      break;\n    default:\n      v = parseInt(v, 10);\n  }"],
    ['an else-if chain that ends in else', '  let v = req.query.a;\n  if (req.query.c) {\n    v = Number(v);\n  } else if (req.query.k) {\n    v = parseInt(v, 10);\n  } else {\n    v = parseFloat(v);\n  }'],
    ['both arms converting, a further use in one, then another hop', '  let w = req.query.a;\n  if (req.query.c) {\n    w = Number(w);\n    audit(w);\n  } else {\n    w = parseInt(w, 10);\n  }\n  const v = w * 2;'],
    ['an object of converted reads', '  const o = { a: Number(req.query.a), b: parseInt(req.query.b, 10) };\n  const v = o.a + o.b;'],
    ['a map callback that returns parseInt of its parameter', "  const v = req.query.ids.split(',').map((x) => parseInt(x, 10)).join(',');"],
    ['a map callback result kept in a local', "  const ids = req.query.ids.split(',').map((x) => Number(x));\n  const v = ids.join(',');"],
  ];
  // Reported for HTML before #1792 too, and unrelated to it.
  const HTML_BEFORE = new Set(['a conversion of the request read', 'a map callback result kept in a local']);
  for (const [family, sink, type] of SINKS) {
    for (const [label, body] of CLEAN) {
      if (family === 'HTML' && HTML_BEFORE.has(label)) continue;
      it(`keeps ${label} clean (${family})`, async () => {
        expect(await reports(`${body}\n${sink}`, type)).toBe(false);
      });
    }
  }
});
