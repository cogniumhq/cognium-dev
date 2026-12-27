/**
 * #1924 — an argument written on a row below its call (as code formatters put
 * it) reaches the sink like the same argument on the call's row.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { laterArgumentRows } from '../../src/analysis/argument-rows.js';
import type { CallInfo } from '../../src/types/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function sinkTypes(code: string, language: 'javascript' | 'typescript' | 'go' = 'javascript'): Promise<string[]> {
  const file = { javascript: 'a.js', typescript: 'a.ts', go: 'a.go' }[language];
  const r = await analyze(code, file, language, {});
  // Not the row for a call into code the scan does not see (`foo(q)`).
  const flows = (r.taint.flows ?? []).filter((f) => !f.sanitized && f.sink_type !== 'external_taint_escape');
  return [...new Set(flows.map((f) => f.sink_type))].sort();
}

const page = (body: string): string => `const params = new URLSearchParams(location.search);
const next = params.get("next");
const el = document.getElementById("link");
${body}
`;

const server = (body: string): string => `const { exec } = require("child_process");
const esc = require("escape-html");
app.get("/", (req, res) => {
  const id = req.query.id;
  const q = "select " + id;
${body}
});
`;

const goHandler = (body: string): string => `package main

import (
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"strconv"
)

func h(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := "select " + id
	n, _ := strconv.Atoi(id)
${body}
}
`;

describe('#1924 page scripts', () => {
  it.each([
    ['innerHTML', 'el.innerHTML =\n  next;'],
    ['innerHTML, joined text', 'el.innerHTML =\n  "<b>" + next + "</b>";'],
    ['innerHTML, the value on a later row', 'el.innerHTML = "<b>" +\n  next +\n  "</b>";'],
    ['innerHTML, a template', 'el.innerHTML = `\n  <b>${next}</b>\n`;'],
    ['outerHTML', 'el.outerHTML =\n  next;'],
    ['document.write', 'document.write(\n  next\n);'],
    ['document.write, joined text', 'document.write("<b>" +\n  next);'],
    ['insertAdjacentHTML', 'el.insertAdjacentHTML(\n  "beforeend",\n  next\n);'],
    ['jQuery html()', '$("#a").html(\n  next\n);'],
    ['raw beside a sanitized one', 'el.innerHTML =\n  DOMPurify.sanitize(next) + next;'],
  ])('reports %s', async (_name, body) => {
    expect(await sinkTypes(page(body))).toEqual(['xss']);
  });

  it.each([
    ['a sanitized value', 'el.innerHTML =\n  DOMPurify.sanitize(next);'],
    ['an encoded value', 'document.write(\n  encodeURIComponent(next)\n);'],
    ['fixed text', 'el.innerHTML =\n  "<b>next</b>";'],
    ['another value', 'el.innerHTML =\n  other;\nfoo(next);'],
  ])('does not report %s', async (_name, body) => {
    expect(await sinkTypes(page(body))).not.toContain('xss');
  });
});

describe('#1924 server code', () => {
  it.each([
    ['a query', '  db.query(\n    q\n  );', 'sql_injection'],
    ['a query, joined text', '  db.query(\n    "/* a */" +\n      q\n  );', 'sql_injection'],
    ['a query on a chain', '  db\n    .pool("a")\n    .query(\n      q\n    );', 'sql_injection'],
    ['a command', '  exec(\n    q\n  );', 'command_injection'],
    ['eval', '  eval(\n    q\n  );', 'code_injection'],
    ['a response', '  res.send(\n    "<b>" + q\n  );', 'xss'],
    ['a response, raw beside an escaped one', '  res.send(\n    esc(q) + q\n  );', 'xss'],
    ['a response, raw beside escapeHtml', '  res.send(\n    escapeHtml(id) + q\n  );', 'xss'],
    ['a raw part of a list', '  const list = [q];\n  res.send(\n    list.map((r) => `<li>${escapeHtml(r)}${r}</li>`).join("")\n  );', 'xss'],
    ['a raw choice', '  res.send(\n    id ? escapeHtml(id) : q\n  );', 'xss'],
    ['a raw value in the first of two calls on the row', '  res.write(q); res.write(\n    escapeHtml(id)\n  );', 'xss'],
    ['a raw arm in a list', '  res.send(\n    [escapeHtml(id), ok ? q : ""].join("")\n  );', 'xss'],
    ['the host of a request', '  http.request(\n    {\n      hostname: q,\n      headers: { a: q },\n    },\n    done\n  );', 'ssrf'],
  ])('reports %s', async (_name, body, type) => {
    expect(await sinkTypes(server(body))).toContain(type);
    expect(await sinkTypes(server(body), 'typescript')).toContain(type);
  });

  it.each([
    ['a bound value', '  db.query(\n    "select ?",\n    [q]\n  );'],
    ['a value read in the callback', '  exec(\n    "ls",\n    function (err) {\n      foo(q);\n    }\n  );'],
    ['an option of the command', '  exec(\n    "ls",\n    { cwd: q }\n  );'],
    ['a converted value', '  db.query(\n    "select " + Number(q)\n  );'],
    ['an escaped value', '  res.send(\n    esc(q)\n  );'],
    ['escapeHtml', '  res.send(\n    escapeHtml(q)\n  );'],
    ['escapeHtml in joined text', '  res.send(\n    "<b>" + escapeHtml(q) + "</b>"\n  );'],
    ['escapeHtml in a template', '  res.send(\n    `<b>${escapeHtml(q)}</b>`\n  );'],
    ['escapeHtml over three rows', '  res.send(\n    escapeHtml(\n      q\n    )\n  );'],
    ['escapeHtml in a property', '  res.render(\n    "view",\n    { q: escapeHtml(q) }\n  );'],
    ['escapeHtml after status()', '  res.status(200).send(\n    escapeHtml(q)\n  );'],
    ['escapeHtml under a condition', '  res.send(\n    q ? escapeHtml(q) : ""\n  );'],
    ['escapeHtml in a list', '  const list = [q];\n  res.send(\n    list.map((r) => `<li>${escapeHtml(r)}</li>`).join("")\n  );'],
    ['the headers and the body of a request', '  http.request(\n    {\n      hostname: "a.example",\n      headers: { a: q },\n      body: q,\n    },\n    done\n  );'],
    ['the headers of a request on one row', '  http.request({ hostname: "a.example", headers: { a: q } }, done);'],
    // A value of word characters is checked as an argument; as the whole command it could still name a program (#1848).
    ['a checked value', '  if (!/^\\w+$/.test(q)) return;\n  exec(\n    "ls " + q\n  );'],
    ['the name in a string', '  db.query(\n    "select q"\n  );'],
    ['a value on the row below the call', '  db.query("select 1");\n  foo(q);'],
  ])('does not report %s', async (_name, body) => {
    expect(await sinkTypes(server(body))).toEqual([]);
  });
});

describe('#1924 Go', () => {
  it.each([
    ['a query', '\tdb.Query(\n\t\tq,\n\t)', 'sql_injection'],
    ['a query made in place', '\tdb.Query(\n\t\tfmt.Sprintf(\n\t\t\t"%s",\n\t\t\tq,\n\t\t),\n\t)', 'sql_injection'],
    ['a response', '\tfmt.Fprintf(\n\t\tw,\n\t\t"<b>%s</b>",\n\t\tq,\n\t)', 'xss'],
    ['a request', '\thttp.Get(\n\t\tq,\n\t)', 'ssrf'],
  ])('reports %s', async (_name, body, type) => {
    expect(await sinkTypes(goHandler(body), 'go')).toContain(type);
  });

  it.each([
    ['a bound value', '\tdb.Query(\n\t\t"select ?",\n\t\tq,\n\t)'],
    ['a number', '\tdb.Query(\n\t\t"select " + strconv.Itoa(n),\n\t)'],
    ['an escaped value', '\tfmt.Fprintf(\n\t\tw,\n\t\t"<b>%s</b>",\n\t\thtml.EscapeString(q),\n\t)'],
  ])('does not report %s', async (_name, body) => {
    expect(await sinkTypes(goHandler(body), 'go')).toEqual([]);
  });
});

describe('#1946 an argument named like the method or the receiver', () => {
  it.each([
    ['query', 'sql_injection', '  const query = "select " + id;\n  db.query(\n    query\n  );'],
    ['query and a callback', 'sql_injection', '  const query = "select " + id;\n  db.query(\n    query,\n    cb,\n  );'],
    ['send', 'xss', '  const send = "<b>" + id;\n  res.send(\n    send\n  );'],
    ['the receiver', 'sql_injection', '  const sql = "select " + id;\n  sql.query(\n    sql\n  );'],
  ])('reports %s', async (_name, type, body) => {
    expect(await sinkTypes(server(body))).toEqual([type]);
  });
  it('reports innerHTML', async () => {
    expect(await sinkTypes(page('const innerHTML = next;\nel.innerHTML =\n  innerHTML;'))).toEqual(['xss']);
  });
  it('reports Query in Go', async () => {
    expect(await sinkTypes(goHandler('\tQuery := "select " + id\n\tdb.Query(\n\t\tQuery,\n\t)'), 'go')).toEqual(['sql_injection']);
  });
  it('does not report a constant query', async () => {
    expect(await sinkTypes(server('  const query = "select ?";\n  db.query(\n    query,\n    [id],\n  );'))).toEqual([]);
  });
});

describe('laterArgumentRows', () => {
  const call = (column: number, ...expressions: string[]): CallInfo => ({
    method_name: 'run',
    receiver: null,
    arguments: expressions.map((expression, position) => ({ position, expression, variable: null, literal: null })),
    location: { line: 2, column },
  }) as CallInfo;
  const rows = (code: string, c: CallInfo): Array<[number, number[]]> => [...laterArgumentRows(c, code.split('\n'))];

  it('has no entry for an argument on the call row', () => {
    expect(rows('\nrun(a, b);', call(0, 'a', 'b'))).toEqual([]);
  });
  it('gives each argument its own rows', () => {
    expect(rows('\nrun(\n  a,\n  b +\n    c,\n);', call(0, 'a', 'b +\n    c'))).toEqual([[0, [3]], [1, [4, 5]]]);
  });
  it('leaves out the call row of an argument that starts there', () => {
    expect(rows('\nrun(a +\n  b);', call(0, 'a +\n  b'))).toEqual([[0, [3]]]);
  });
  it('takes a name as a whole word, after the argument before it', () => {
    expect(rows('\nrun(\n  ab,\n  a,\n  a,\n);', call(0, 'ab', 'a', 'a'))).toEqual([[0, [3]], [1, [4]], [2, [5]]]);
  });
  it('does not take the name of the call or its receiver for an argument (#1946)', () => {
    expect(rows('\nrun(\n  run\n);', call(0, 'run'))).toEqual([[0, [3]]]);
    expect(rows('\na.run(\n  a\n);', { ...call(0, 'a'), receiver: 'a' })).toEqual([[0, [3]]]);
    expect(rows('\nrun.run(\n  run,\n);', { ...call(0, 'run'), receiver: 'run' })).toEqual([[0, [3]]]);
    expect(rows('\na\n  .run(\n    run\n  );', { ...call(0, 'run'), receiver: 'a' })).toEqual([[0, [4]]]);
  });
  it('finds a name given twice, on the call row and below it', () => {
    expect(rows('\nrun(a,\n  a\n);', call(0, 'a', 'a'))).toEqual([[1, [3]]]);
  });
  it('leaves out a function with a body', () => {
    expect(rows('\nrun(\n  a,\n  (x) => {\n    b(x);\n  });', call(0, 'a', '(x) => {\n    b(x);\n  }'))).toEqual([[0, [3]]]);
  });
  it('gives nothing for a call outside the file or text that is not there', () => {
    expect(rows('', call(0, 'a'))).toEqual([]);
    expect(rows('\nrun(\n  a\n);', call(0, 'zz'))).toEqual([]);
  });
});
