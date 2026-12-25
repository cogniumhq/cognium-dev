/**
 * JS/TS: an array filled with `push` / `unshift` carries taint to a later
 * `join` (cognium-dev#1742, #1749). `+=` is covered by
 * compound-assignment-taint.test.ts; the loop shape is repeated here because
 * both gate rows are loops.
 *
 * Before 4.30.0 these loop shapes reported only because the handler line
 * seeded the first local of the body by adjacency; #1305 E2 removed that, and
 * the DFG had no def for an array append, so the request value stopped at the
 * loop.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { CodeGraph } from '../../src/graph/index.js';
import { ScopeGraph } from '../../src/graph/scope-graph.js';

const run = (code: string, file: string) =>
  analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript');

const flowsOf = async (code: string, file: string, sink: string) =>
  ((await run(code, file)).taint.flows ?? []).filter((f) => f.sink_type === sink);

const listRoute = (body: string) => `
const express = require('express');
const escapeHtml = require('escape-html');
const app = express();
app.get('/list', (req, res) => {
  const parts = [];
  for (const x of String(req.query.items || '').split(',')) {
${body}
  }
  res.send(parts.join(''));
});
`;

describe('JS/TS array appends carry taint', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a string grown with += in a one-line for-of reaches res.send', async () => {
    const got = await flowsOf(`
const express = require('express');
const app = express();
app.get('/tags', (req, res) => {
  let html = '';
  for (const tag of String(req.query.tags || '').split(';')) html += '<li>' + tag + '</li>';
  res.send(html);
});
`, 'tags.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([7]);
  });

  it('an array filled with push in a loop and joined reaches an xpath query', async () => {
    const got = await flowsOf(`
import express, { Request, Response } from 'express';
import * as xpath from 'xpath';
import { DOMParser } from '@xmldom/xmldom';

const doc = new DOMParser().parseFromString('<books/>', 'text/xml');
const app = express();
app.get('/find', (req: Request, res: Response) => {
  const pieces: string[] = [];
  const title = String(req.query.title ?? '');
  for (const piece of title.split(' ')) pieces.push(piece);
  const wanted = pieces.join(' ');
  xpath.select("//book[title='" + wanted + "']", doc);
  res.end('done');
});
export default app;
`, 'find.ts', 'xpath_injection');
    expect(got.map((f) => [f.source_line, f.sink_line])).toEqual([[10, 13]]);
  });

  it('unshift carries taint like push', async () => {
    const got = await flowsOf(listRoute('    parts.unshift(x);'), 'unshift.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([10]);
  });

  it('a raw push followed by an escaped push still reports', async () => {
    const got = await flowsOf(listRoute('    parts.push(x);\n    parts.push(escapeHtml(x));'), 'mixed.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([11]);
  });

  it('an escaped push followed by a raw push still reports', async () => {
    const got = await flowsOf(listRoute('    parts.push(escapeHtml(x));\n    parts.push(x);'), 'mixed2.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([11]);
  });

  it('pushing only escaped values stays clean', async () => {
    expect(await flowsOf(listRoute('    parts.push(escapeHtml(x));'), 'escaped.js', 'xss')).toEqual([]);
  });

  // One-line loops: the request is read in the loop header, on the push's own
  // line. Only the call's arguments are what the line adds to the array.
  const oneLine = (init: string, update: string, read: string) => `
const express = require('express');
const escapeHtml = require('escape-html');
const DOMPurify = require('dompurify');
const app = express();
app.get('/one', (req, res) => {
  ${init}
  for (const p of String(req.query.q).split(',')) ${update};
  res.send(${read});
});
`;

  it.each([
    ['escapeHtml(p)'],
    ['DOMPurify.sanitize(p)'],
    ['parseInt(p, 10)'],
  ])('a one-line loop that pushes %s stays clean, like its += twin', async (value) => {
    expect(await flowsOf(oneLine('const parts = [];', `parts.push(${value})`, "parts.join('')"), 'one-push.js', 'xss'))
      .toEqual([]);
    expect(await flowsOf(oneLine("let parts = '';", `parts += ${value}`, 'parts'), 'one-plus.js', 'xss'))
      .toEqual([]);
  });

  it('a one-line loop that pushes the raw value reports', async () => {
    const got = await flowsOf(oneLine('const parts = [];', 'parts.push(p)', "parts.join('')"), 'one-raw.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([9]);
  });

  it('a push with a number and the raw value reports', async () => {
    const got = await flowsOf(oneLine('const parts = [];', 'parts.push(p.length, p)', "parts.join('')"), 'one-mixed.js', 'xss');
    expect(got.map((f) => f.sink_line)).toEqual([9]);
  });

  const lengths = (init: string, update: string, read: string) => `
const express = require('express');
const db = require('./db');
const app = express();
app.get('/lens', (req, res) => {
  ${init}
  for (const p of String(req.query.q).split(',')) {
    ${update};
  }
  db.query('SELECT * FROM t LIMIT ' + ${read});
  res.end();
});
`;

  it('pushing only numbers stays clean, like its += twin', async () => {
    expect(await flowsOf(lengths('const lens = [];', 'lens.push(p.length)', "lens.join(',')"), 'lens-push.js', 'sql_injection'))
      .toEqual([]);
    expect(await flowsOf(lengths("let lens = '';", 'lens += p.length', 'lens'), 'lens-plus.js', 'sql_injection'))
      .toEqual([]);
  });

  it('pushing a number next to the raw value reports', async () => {
    const got = await flowsOf(lengths('const lens = [];', 'lens.push(p.length, p)', "lens.join(',')"), 'lens-mixed.js', 'sql_injection');
    expect(got.map((f) => f.sink_line)).toEqual([10]);
  });

  it('constant loop data stays clean', async () => {
    const xp = await flowsOf(`
import express, { Request, Response } from 'express';
import * as xpath from 'xpath';
import { DOMParser } from '@xmldom/xmldom';

const doc = new DOMParser().parseFromString('<books/>', 'text/xml');
const app = express();
app.get('/fixed', (req: Request, res: Response) => {
  const pieces: string[] = [];
  for (const piece of ['a', 'b']) pieces.push(piece);
  const wanted = pieces.join(' ');
  xpath.select("//book[title='" + wanted + "']", doc);
  res.end(String(req.query.x ?? '').length > 0 ? 'y' : 'n');
});
export default app;
`, 'fixed.ts', 'xpath_injection');
    expect(xp).toEqual([]);
  });

  it('history.push on a router object does not add a finding', async () => {
    const ir = await run(`
import { useHistory } from 'react-router-dom';
export function Go() {
  const history = useHistory();
  return () => {
    const next = new URLSearchParams(window.location.search).get('next');
    history.push('/a/' + next);
  };
}
`, 'go.js');
    expect(ir.taint.flows ?? []).toEqual([]);
    expect(ir.findings ?? []).toEqual([]);
  });

  it('the DFG records push as a def at the receiver that reads the array and the argument', async () => {
    const ir = await run(`
function build(items) {
  const acc = [];
  for (const it of items) {
    acc.push(it);
  }
  return acc;
}
`, 'build.js');
    const pushDef = ir.dfg.defs.find((d) => d.variable === 'acc' && d.line === 5);
    expect(pushDef?.column).toBe(4);
    const into = ir.dfg.chains.filter((c) => c.to_def === pushDef?.id).map((c) => c.via).sort();
    expect(into).toEqual(['acc', 'it']);
  });

  it('push and += are not judged as declarations or dead stores', async () => {
    const ir = await run(`
function add(list, v) {
  list.push(v);
}
function count(items) {
  let total = 0;
  for (const it of items) total += it.size;
  return total;
}
module.exports = { add, count };
`, 'util.js');
    const rules = (ir.findings ?? []).map((f) => f.rule_id);
    expect(rules).not.toContain('unused-variable');
    expect(rules).not.toContain('leaked-global');
    expect(rules).not.toContain('variable-shadowing');
  });

  it('a declaration on the same line as an update of that name stays visible', async () => {
    const code = `
function f(items) {
  let label = 'x'; label += items.length ? 'y' : 'z';
  for (let step = 0; step < items.length; step += 2) console.log(items[step]);
  const row = []; row.push(label);
  return row;
}
module.exports = { f };
`;
    const ir = await run(code, 'same-line.js');
    const scope = new ScopeGraph(new CodeGraph(ir), code, 'javascript');
    const declared = scope.entries.filter((e) => e.hasDeclKeyword).map((e) => `${e.def.variable}@${e.def.line}`);
    expect(declared).toEqual(expect.arrayContaining(['label@3', 'row@5']));
    // The updates themselves are not entries.
    expect(scope.entries.filter((e) => e.def.variable === 'row').map((e) => e.def.column)).toEqual([8]);
  });

  it('unused-variable still reports a declaration overwritten before it is read', async () => {
    const ir = await run(`
function g(a) {
  const out = [];
  let note = 'x';
  note = a;
  out.push(note);
  return out;
}
module.exports = { g };
`, 'overwrite.js');
    const unused = (ir.findings ?? []).filter((f) => f.rule_id === 'unused-variable').map((f) => f.line);
    expect(unused).toEqual([4]);
  });
});
