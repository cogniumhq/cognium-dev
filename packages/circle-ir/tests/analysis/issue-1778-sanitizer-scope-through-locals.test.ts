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

describe('#1778: DOMPurify and other HTML-only libraries clean HTML, not SQL', () => {
  // The class-less `sanitize` row lists sql_injection, which credited
  // `DOMPurify.sanitize` for SQL. A `sanitize` called on (or imported from)
  // DOMPurify or another HTML-only library now keeps only its xss credit. Any
  // other `sanitize`, such as a project helper, keeps the row as it is.
  const purify = (body: string) => `const DOMPurify = require('dompurify');\n${body}`;
  it('reports DOMPurify.sanitize into SQL through a local', async () => {
    expect((await flows(purify("  const v = DOMPurify.sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");"), 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('reports DOMPurify.sanitize into SQL at the sink', async () => {
    expect((await flows(purify("  db.query(\"SELECT * FROM t WHERE n = '\" + DOMPurify.sanitize(name) + \"'\");"), 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('reports a DOMPurify instance into SQL', async () => {
    const body = "  const purifier = DOMPurify(window);\n  const v = purifier.sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");";
    expect((await flows(purify(body), 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('reports sanitize imported from isomorphic-dompurify into SQL', async () => {
    const body = "  const v = sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");";
    expect((await flows(`const { sanitize } = require('isomorphic-dompurify');\n${body}`, 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('reports DOMPurify required over two lines into SQL', async () => {
    const body = "  const v = clean.sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");";
    expect((await flows(`const clean =\n  require('dompurify');\n${body}`, 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('does not report DOMPurify.sanitize into HTML', async () => {
    expect(await flows(purify("  const v = DOMPurify.sanitize(name);\n  res.send('<p>' + v + '</p>');"), 'xss')).toEqual([]);
  });
  it('does not report DOMPurify.sanitize into HTML at the sink', async () => {
    expect(await flows(purify("  res.send('<p>' + DOMPurify.sanitize(name) + '</p>');"), 'xss')).toEqual([]);
  });
  it('does not report a sanitize imported from a project module into SQL', async () => {
    const body = "  const v = sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");";
    expect(await flows(`const { sanitize } = require('./sql-util');\n${body}`, 'sql_injection')).toEqual([]);
  });
  it('does not report a same-file sanitize into SQL', async () => {
    const body = "  const v = sanitize(name);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");\n});\nfunction sanitize(s) { return String(s).replace(/[^a-zA-Z0-9 ]/g, ''); }\napp.get('/y', (req, res) => {";
    expect(await flows(body, 'sql_injection')).toEqual([]);
  });
});

describe('#1778: a replace that strips to a safe set cleans the sink types that set is safe for', () => {
  const sql = (v: string) => `  db.query("SELECT * FROM t WHERE n = '" + ${v} + "'");`;
  const CLEAN: Array<[string, string, string]> = [
    ['digits only into SQL', `  const id = name.replace(/\\D/g, '');\n${sql('id')}`, 'sql_injection'],
    ['a word strip into SQL', `  const v = name.replace(/[^a-zA-Z0-9_]/g, '');\n${sql('v')}`, 'sql_injection'],
    ['a replaceAll word strip into SQL', `  const v = name.replaceAll(/[^a-z0-9]/gi, '');\n${sql('v')}`, 'sql_injection'],
    ['an i-flag letter strip into SQL', `  const v = req.query.v.replace(/[^a-z]/gi, '');\n${sql('v')}`, 'sql_injection'],
    ['a strip that keeps only dots into SQL', `  const v = name.replace(/[^.]/g, '');\n${sql('v')}`, 'sql_injection'],
    ['a strip into SQL in the sink call', sql("name.replace(/\\D/g, '')"), 'sql_injection'],
    ['a strip into a file read', "  const v = name.replace(/[^a-z0-9]/gi, '');\n  res.send(require('fs').readFileSync('/srv/' + v + '.txt', 'utf8'));", 'path_traversal'],
    ['a slug into HTML', "  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-');\n  res.send('<a href=\"/p/' + slug + '\">x</a>');", 'xss'],
    ['a CR and LF strip into a header', "  const v = name.replace(/[\\r\\n]/g, '');\n  res.setHeader('X-Name', v);", 'crlf'],
    ['a word strip into a header', "  const v = name.replace(/[^a-z-]/gi, '');\n  res.setHeader('Content-Language', v);", 'crlf'],
    ['encodeURIComponent into a log', "  const v = encodeURIComponent(name);\n  console.log('user ' + v);", 'log_injection'],
  ];
  for (const [label, body, type] of CLEAN) {
    it(`does not report ${label}`, async () => {
      expect(await flows(body, type)).toEqual([]);
    });
  }
  const REPORT: Array<[string, string, string]> = [
    ['a strip without the g flag into SQL', `  const v = name.replace(/[^a-z0-9]/, '');\n${sql('v')}`, 'sql_injection'],
    ['a strip that keeps a quote into SQL', `  const v = name.replace(/[^a-z']/g, '');\n${sql('v')}`, 'sql_injection'],
    ['a strip that keeps dots and slashes into a file read', "  const v = name.replace(/[^a-z0-9./]/g, '');\n  res.send(require('fs').readFileSync('/srv/' + v, 'utf8'));", 'path_traversal'],
    ['a strip that keeps a dash into a command', "  const v = name.replace(/[^a-z0-9-]/g, '');\n  require('child_process').exec('ls ' + v);", 'command_injection'],
    ['a strip with a function replacement into SQL', `  const v = name.replace(/[^a-z]/g, (c) => c);\n${sql('v')}`, 'sql_injection'],
    ['a strip with a non-literal pattern into SQL', `  const re = new RegExp(req.query.re, 'g');\n  const v = name.replace(re, '');\n${sql('v')}`, 'sql_injection'],
    ['an LF-only strip into a header', "  const v = name.replace(/\\n/g, '');\n  res.setHeader('X-Name', v);", 'crlf'],
    // A value written unquoted keeps `1 OR 1` and `1--`: space and `-` are not safe for SQL.
    ['a strip that keeps spaces into unquoted SQL', "  const v = req.query.v.replace(/[^\\w ]/g, '');\n  db.query('SELECT * FROM t WHERE id = ' + v);", 'sql_injection'],
    ['a strip that keeps spaces into unquoted SQL over two locals', "  const v = req.query.v.replace(/[^\\w ]/g, '');\n  const w = v;\n  db.query('SELECT * FROM t WHERE id = ' + w);", 'sql_injection'],
    ['a strip that keeps a dash into unquoted SQL', "  const v = req.query.v.replace(/[^0-9-]/g, '');\n  db.query('SELECT * FROM t WHERE id = ' + v);", 'sql_injection'],
    // A sticky regex stops at the first character it does not match.
    ['a sticky strip into SQL', `  const v = req.query.v.replace(/[^a-z]/gy, '');\n${sql('v')}`, 'sql_injection'],
    // A URL decode turns `%0d%0a` back into CR LF and undoes an encode.
    ['a CR and LF strip inside a decode into a header', "  const u = decodeURIComponent(req.query.u.replace(/[\\r\\n]/g, ''));\n  res.setHeader('X-U', u);", 'crlf'],
    ['an encode inside a decode into a log', "  const u = decodeURIComponent(encodeURIComponent(req.query.u));\n  console.log('user ' + u);", 'log_injection'],
  ];
  for (const [label, body, type] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flows(body, type)).length).toBeGreaterThan(0);
    });
  }
});

describe('#1778: a strip on one operand does not clean the others', () => {
  const sql = (v: string) => `  db.query("SELECT * FROM t WHERE n = '" + ${v} + "'");`;
  const REPORT: Array<[string, string]> = [
    ['a raw request read beside a stripped one', `  const v = req.body.prefix + req.body.name.replace(/[^a-z]/g, '');\n${sql('v')}`],
    ['a raw request read in a template beside a stripped one', "  const where = `n = '${req.query.n.replace(/[^a-z]/gi, '')}' AND m = '${req.query.m}'`;\n  db.query('SELECT * FROM t WHERE ' + where);"],
    ['a raw local beside a stripped read', "  const m = req.query.m;\n  const where = \"n = '\" + req.query.n.replace(/\\W/g, '') + \"' AND m = '\" + m + \"'\";\n  db.query('SELECT * FROM t WHERE ' + where);"],
    ['a raw operand beside a stripped one', `  const v = req.query.a.replace(/[^a-z]/g, '') + req.query.b;\n${sql('v')}`],
    ['a stripped local beside a raw one', `  const a = req.query.a.replace(/[^a-z]/g, '');\n  const v = a + req.query.b;\n${sql('v')}`],
  ];
  for (const [label, body] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flows(body, 'sql_injection')).length).toBeGreaterThan(0);
    });
  }
  it('does not report two stripped operands', async () => {
    expect(await flows(`  const v = req.query.a.replace(/[^a-z]/g, '') + req.query.b.replace(/\\D/g, '');\n${sql('v')}`, 'sql_injection')).toEqual([]);
  });
});

describe('#1778: sanitize-filename cleans a file name, not SQL', () => {
  it('reports its sanitize into SQL', async () => {
    const body = "  const sanitize = require('sanitize-filename');\n  const n = sanitize(req.query.n);\n  db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\");";
    expect((await flows(body, 'sql_injection')).length).toBeGreaterThan(0);
  });
  it('keeps its HTML credit: a file it names, sent back, is not reported as xss', async () => {
    const body = "  const sanitize = require('sanitize-filename');\n  const n = sanitize(req.query.n);\n  res.send(require('fs').readFileSync('/srv/' + n, 'utf8'));";
    expect(await flows(body, 'xss')).toEqual([]);
  });
});

describe('#1778: a sanitized local is reported from its own line', () => {
  it('reports encodeURIComponent of a request value into SQL once, from the assignment', async () => {
    const found = await flows("  const v = encodeURIComponent(req.query.n);\n  db.query(\"SELECT * FROM t WHERE n = '\" + v + \"'\");", 'sql_injection');
    expect(found.map((f) => f.source_line)).toEqual([8]);
  });
  it('does not report an escaped local pushed on a one-line loop that reads the request', async () => {
    const body = "  const parts = [];\n  for (const p of String(req.query.q).split(',')) { const s = escapeHtml(p); parts.push(s); }\n  res.send(parts.join(''));";
    expect(await flows(body, 'xss')).toEqual([]);
  });
});
