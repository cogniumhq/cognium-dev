/**
 * cognium-dev#1778: a sanitizer on an assignment stopped the taint for every
 * sink type, not only the ones it covers, so a sanitizer for one sink type hid
 * flows to other sink types once its result went through a local:
 *
 *   const v = encodeURIComponent(req.query.name);
 *   db.query("SELECT * FROM t WHERE n = '" + v + "'");   // missed
 *
 * In JS/TS the taint now goes through a sanitizer that returns the value it
 * was given (an encoder, an escaper, a `replace`, a same-file wrapper of one),
 * and the call is recorded so the sink check credits it only for the sink
 * types its row covers. Sanitizers that remove the value (numeric and boolean
 * conversions, hashes, `Math.*`, `is*` checks) still stop it. For a sink type
 * whose coverage the rows do not describe (not in the known list, such as
 * `open_redirect` or `nosql_injection`), any sanitizer still counts, as before.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const route = (body: string, lang: 'javascript' | 'typescript' = 'javascript') => `const express = require('express');
const mysql = require('mysql');
const escapeHtml = require('escape-html');
const db = mysql.createConnection({});
const app = express();
app.get('/x', (req, res) => {
  const name = req.query.name;
${body}
});
${lang === 'typescript' ? 'export {};\n' : ''}`;

const flows = async (body: string, type: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(route(body, lang), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).filter((f) => f.sink_type === type);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1778: a sanitizer for another sink type does not hide the flow', () => {
  const REPORT: Array<[string, string, string, ('javascript' | 'typescript')?]> = [
    ['encodeURIComponent into SQL (the issue)', "  const v = encodeURIComponent(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection'],
    ['a line-break replace into SQL (the issue)', "  const v = name.replace(/[\\r\\n]/g, '');\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection'],
    ['escapeHtml into SQL', "  const v = escapeHtml(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection'],
    ['two sanitizers in a row, neither for SQL', "  const v = escapeHtml(encodeURIComponent(name));\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection'],
    ['two locals, neither sanitizer for SQL', "  const a = encodeURIComponent(name);\n  const b = escapeHtml(a);\n  db.query(\"SELECT * FROM t WHERE n = '\" + b + \"'\");", 'sql_injection'],
    ['encodeURIComponent into a command', "  const v = encodeURIComponent(name);\n  require('child_process').exec('curl https://x/?q=' + v);", 'command_injection'],
    ['a project wrapper of encodeURIComponent into SQL', "  const v = clean(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");\n});\nfunction clean(s) {\n  return encodeURIComponent(s);\n}\napp.get('/y', (req, res) => {", 'sql_injection'],
    ['an escaped value beside the raw one', "  const v = escapeHtml(name) + name;\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['a sanitizer in one branch only', "  let v;\n  if (req.query.safe) v = escapeHtml(name); else v = name;\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['a raw push beside an escaped push', "  const parts = [];\n  for (const p of String(name).split(',')) { parts.push(p); parts.push(escapeHtml(p)); }\n  res.send(parts.join(''));", 'xss'],
    ['a replace with a callback that keeps the text', "  const v = name.replace(/\\d+/g, (m) => Number(m));\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['TypeScript', "  const v: string = encodeURIComponent(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection', 'typescript'],
  ];
  for (const [label, body, type, lang] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flows(body, type, lang)).length).toBeGreaterThan(0);
    });
  }
});

describe('#1778: a sanitizer still cleans the sink types it covers', () => {
  const CLEAN: Array<[string, string, string]> = [
    ['encodeURIComponent into HTML', "  const v = encodeURIComponent(name);\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['a line-break replace on its receiver into a log', "  const logger = require('winston').createLogger({});\n  const v = name.replace(/[\\r\\n]/g, '');\n  const w = v;\n  logger.info('user ' + w);", 'log_injection'],
    ['escapeHtml into HTML', "  const v = escapeHtml(name);\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['two sanitizers in a row into HTML', "  const v = escapeHtml(encodeURIComponent(name));\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['the wrong sanitizer, then the right one (HTML)', "  const a = encodeURIComponent(name);\n  const b = escapeHtml(a);\n  res.send('<p>' + b + '</p>');", 'xss'],
    ['the wrong sanitizer, then the right one (SQL)', "  const a = escapeHtml(name);\n  const b = mysql.escape(a);\n  db.query('SELECT * FROM t WHERE n = ' + b);", 'sql_injection'],
    ['the right sanitizer, then the wrong one (SQL)', "  const a = mysql.escape(name);\n  const b = escapeHtml(a);\n  db.query('SELECT * FROM t WHERE n = ' + b);", 'sql_injection'],
    ['a project wrapper of escapeHtml into HTML', "  const v = clean(name);\n  res.send('<p>' + v + '</p>');\n});\nfunction clean(s) {\n  return escapeHtml(s);\n}\napp.get('/y', (req, res) => {", 'xss'],
    ['both branches escaped', "  let v;\n  if (req.query.safe) v = escapeHtml(name); else v = escapeHtml(name.trim());\n  res.send('<p>' + v + '</p>');", 'xss'],
    ['an escaped local pushed on a one-line loop', "  const parts = [];\n  for (const p of String(name).split(',')) { const s = escapeHtml(p); parts.push(s); }\n  res.send(parts.join(''));", 'xss'],
    ['each element escaped in a map callback', "  const cells = name.split(',').map((c) => escapeHtml(c));\n  res.send(cells.join(''));", 'xss'],
  ];
  for (const [label, body, type] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flows(body, type)).toEqual([]);
    });
  }
});

describe('#1778: a sanitizer that removes the value stops it for every sink type', () => {
  const CLEAN: Array<[string, string, string]> = [
    ['parseInt', "  const v = parseInt(name, 10);\n  db.query('SELECT * FROM t WHERE n = ' + v);", 'sql_injection'],
    ['Number', "  const v = Number(name);\n  db.query('SELECT * FROM t WHERE n = ' + v);", 'sql_injection'],
    ['a hash', "  const v = require('crypto').createHash('sha256').update(name).digest('hex');\n  db.query(\"SELECT * FROM t WHERE h = '\" + v + \"'\");", 'sql_injection'],
    ['Math.min', "  let v;\n  v = Math.min(100, name * 1);\n  db.query('SELECT * FROM t LIMIT ' + v);", 'sql_injection'],
  ];
  for (const [label, body, type] of CLEAN) {
    it(`does not report a value made by ${label}`, async () => {
      expect(await flows(body, type)).toEqual([]);
    });
  }
});

describe('#1778: a sink type whose coverage is unknown credits any sanitizer, as before', () => {
  // `open_redirect` and `nosql_injection` are not in the list of sink types
  // whose coverage the rows describe. `encodeURIComponent`'s row names neither,
  // yet a value that went through it is not reported, as on main.
  it('does not report open_redirect through a local after encodeURIComponent', async () => {
    expect(await flows("  const v = encodeURIComponent(name);\n  const w = v;\n  res.redirect(w);", 'open_redirect')).toEqual([]);
  });
  it('does not report nosql_injection through a local after a replace', async () => {
    const body = "  const v = name.replace(/[\\r\\n]/g, '');\n  const w = v;\n  require('mongodb').MongoClient.connect('x').db('a').collection('u').find({ $where: w });";
    expect(await flows(body, 'nosql_injection')).toEqual([]);
  });
  it('still reports a known sink type through the same sanitizer and local', async () => {
    expect((await flows("  const v = encodeURIComponent(name);\n  const w = v;\n  db.query('SELECT * FROM t WHERE n = ' + w);", 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('does not apply the one-branch rule to a sink type whose coverage is unknown', async () => {
    expect(await flows("  let v;\n  v = '/go?to=' + encodeURIComponent(name);\n  res.redirect(v);", 'open_redirect')).toEqual([]);
  });
});

describe('#1778: DOMPurify.sanitize cleans HTML, not SQL', () => {
  // The class-less `sanitize` row also listed sql_injection, so it credited
  // `DOMPurify.sanitize` for SQL. In JS/TS it now lists xss and nosql only;
  // the `DOMPurify` row lists xss.
  const purify = (body: string) => `const DOMPurify = require('dompurify');\n${body}`;
  it('reports DOMPurify.sanitize into SQL through a local', async () => {
    expect((await flows(purify("  const v = DOMPurify.sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");"), 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('reports DOMPurify.sanitize into SQL at the sink', async () => {
    expect((await flows(purify("  db.query(\"SELECT * FROM t WHERE n = '\" + DOMPurify.sanitize(name) + \"'\");"), 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('does not report DOMPurify.sanitize into HTML', async () => {
    expect(await flows(purify("  const v = DOMPurify.sanitize(name);\n  res.send('<p>' + v + '</p>');"), 'xss')).toEqual([]);
  });
  it('does not report DOMPurify.sanitize into HTML at the sink', async () => {
    expect(await flows(purify("  res.send('<p>' + DOMPurify.sanitize(name) + '</p>');"), 'xss')).toEqual([]);
  });
});
