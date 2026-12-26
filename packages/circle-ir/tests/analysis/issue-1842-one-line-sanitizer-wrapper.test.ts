/**
 * cognium-dev#1842: a function of the file that only returns what a sanitizer
 * returns cleans what that sanitizer cleans, however its body is laid out.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = `const express = require('express');
const { exec } = require('child_process');
const escapeHtml = require('escape-html');
const mysql = require('mysql');
const he = require('he');
const db = mysql.createConnection({});
const app = express();
`;
const handler = (value: string, use: string): string => `app.get('/x', async (req, res) => {
  const name = req.query.name;
  const id = req.query.id;
  const v = ${value};
  ${use}
});
`;
const HTML = "res.send('<p>' + v + '</p>');";
const SQL = `db.query("SELECT * FROM t WHERE n = " + v);`;
const SHELL = "exec('ls ' + v);";

type Language = 'javascript' | 'typescript';

async function sinks(code: string, language: Language): Promise<string[]> {
  const ir = await analyze(HEAD + code, language === 'typescript' ? 'src/a.ts' : 'src/a.js', language);
  const found = (ir.taint.flows ?? []).map((f) => f.sink_type).filter((t) => t !== 'external_taint_escape');
  return [...new Set(found)].sort();
}

describe.each<[Language]>([['javascript'], ['typescript']])('#1842 %s: a short wrapper of a sanitizer', (language) => {
  it.each<[string, string, string?, string?]>([
    ['one line', 'function clean(s) { return escapeHtml(s); }'],
    ['one line without a semicolon', 'function clean(s) { return escapeHtml(s) }'],
    ['two lines', 'function clean(s) {\n  return escapeHtml(s); }'],
    ['three lines', 'function clean(s) {\n  return escapeHtml(s);\n}'],
    ['arrow function', 'const clean = (s) => escapeHtml(s);'],
    ['arrow function without parentheses', 'const clean = s => escapeHtml(s);'],
    ['arrow function with a block', 'const clean = (s) => { return escapeHtml(s); };'],
    ['function expression', 'const clean = function (s) { return escapeHtml(s); };'],
    ['async function', 'async function clean(s) { return escapeHtml(s); }', 'await clean(name)'],
    ['default parameter', "const clean = (s = '') => escapeHtml(s);"],
    ['the argument is made a text', 'function clean(s) { return escapeHtml(String(s)); }'],
    ['the result is trimmed', 'function clean(s) { return escapeHtml(s).trim(); }'],
    ['a member of a library', 'function clean(s) { return he.encode(s); }'],
    ['fixed text for nothing', "const clean = (s) => (s ? escapeHtml(s) : '');"],
    ['early return of a fixed text', "function clean(s) { if (!s) return ''; return escapeHtml(s); }"],
    ['two sanitizers', 'const clean = (s, all) => (all ? he.encode(s) : escapeHtml(s));'],
    ['another function on the line', 'function clean(s) { return escapeHtml(s); } function other(s) { return s; }'],
    ['through a second wrapper', 'const enc = (s) => escapeHtml(s);\nfunction clean(s) { return enc(s); }'],
    ['method of an object', 'const u = { clean(s) { return escapeHtml(s); } };', 'u.clean(name)'],
    ['function in an object', 'const u = { clean: (s) => escapeHtml(s) };', 'u.clean(name)'],
    ['method of a class', 'class U { clean(s) { return escapeHtml(s); } }\nconst u = new U();', 'u.clean(name)'],
    ['static method', 'class U { static clean(s) { return escapeHtml(s); } }', 'U.clean(name)'],
    ['method of a base class', 'class A { clean(s) { return escapeHtml(s); } }\nclass B extends A {}\nconst u = new B();', 'u.clean(name)'],
    ['method of an object made in a function', 'function make() { return { clean(s) { return escapeHtml(s); } }; }\nconst u = make();', 'u.clean(name)'],
    ['method of a frozen object', 'const u = Object.freeze({ clean: (s) => escapeHtml(s) });', 'u.clean(name)'],
    ['method of an object in an object', 'const u = { text: { clean: (s) => escapeHtml(s) } };', 'u.text.clean(name)'],
    ['function put into an object', 'function clean(s) { return escapeHtml(s); }\nconst u = { clean };', 'u.clean(name)'],
    ['function set on the exports', 'exports.clean = (s) => escapeHtml(s);', 'exports.clean(name)'],
    ['function set on the app', 'app.locals.clean = (s) => escapeHtml(s);', 'req.app.locals.clean(name)'],
    ['method of an object set on the request', 'const u = { clean: (s) => escapeHtml(s) };\napp.use((req, res, next) => { req.helpers = u; next(); });', 'req.helpers.clean(name)'],
    ['method of an object given to a function', 'const o = { clean: (s) => escapeHtml(s) };\nfunction use(u, x) { return u.clean(x); }', 'use(o, name)'],
    ['method of the right one of two classes', 'class A { clean(s) { return escapeHtml(s); } }\nclass B { clean(s) { return s; } }\nconst u = new A();', 'u.clean(name)'],
    ['number', 'const clean = (s) => Number(s);', 'clean(name)', `${HTML}\n  ${SQL}`],
    ['only listed characters', "const clean = (s) => s.replace(/[^a-z0-9]/g, '');", 'clean(name)', `${HTML}\n  ${SQL}`],
    ['escape of the MySQL driver in a query', 'const clean = (s) => mysql.escape(s);', 'clean(name)', SQL],
    ['escape of a connection in a query', 'const clean = (s) => db.escape(s);', 'clean(name)', SQL],
  ])('is recognised: %s', async (_name, defs, value = 'clean(name)', use = HTML) => {
    expect(await sinks(`${defs}\n${handler(value, use)}`, language)).toEqual([]);
  });

  it.each<[string, string, string?]>([
    ['an early return of the value', 'function clean(s) { if (s.length < 3) return s; return escapeHtml(s); }'],
    ['an early return of the value, three lines', 'function clean(s) { if (s.length < 3) return s;\n  return escapeHtml(s);\n}'],
    ['one arm returns the value', 'const clean = (s) => (s.length > 3 ? escapeHtml(s) : s);'],
    ['the value stands beside it', 'function clean(s) { return escapeHtml(s) + s; }'],
    ['the other parameter is returned', 'function clean(s, t) { return t || escapeHtml(s); }', 'clean(id, name)'],
    ['the result is dropped', 'function clean(s) { escapeHtml(s); return s; }'],
    ['only an inner function returns it', 'function clean(s) { const f = () => { return escapeHtml(s); }; return s; }'],
    ['it is unescaped again', 'function clean(s) { return unescape(escapeHtml(s)); }'],
    ['a call of something unknown', 'function clean(s) { return change(s); }'],
    ['only another function on the line has it', 'function clean(s) { return s; } function other(s) { return escapeHtml(s); }'],
    ['the name of the sanitizer is another function in it', 'function clean(s) { const escapeHtml = (x) => x; return escapeHtml(s); }'],
    ['the function is replaced', 'let clean = (s) => escapeHtml(s);\nclean = (s) => s;'],
    ['another class has a method of the name', 'class A { clean(s) { return escapeHtml(s); } }\nclass B { clean(s) { return s; } }\nconst u = new B();', 'u.clean(name)'],
    ['another module has a function of the name', "const u = require('./u');\nconst clean = (s) => escapeHtml(s);", 'u.clean(name)'],
    ['a member of the app, beside a function', 'function clean(s) { return escapeHtml(s); }', 'req.app.locals.clean(name)'],
    ['a member of the app, beside a function of three lines', 'function clean(s) {\n  return escapeHtml(s);\n}', 'req.app.locals.clean(name)'],
    ['a member of the request, beside an object', 'const o = { clean(s) { return escapeHtml(s); } };', 'req.helpers.clean(name)'],
    ['a member of the request, beside an object of three lines', 'const o = { clean(s) {\n  return escapeHtml(s);\n} };', 'req.helpers.clean(name)'],
    ['a member of a request value', 'function clean(s) { return escapeHtml(s); }', 'name.clean(name)'],
    ['a member of a request value, beside an object', 'const o = { clean(s) { return escapeHtml(s); } };', 'name.clean(name)'],
    ['a member of the request, beside a class', 'class U { clean(s) { return escapeHtml(s); } }', 'req.clean(name)'],
    ['a member of a parameter, beside an object', 'const o = { clean(s) { return escapeHtml(s); } };\nconst use = (u, x) => u.clean(x);', 'use(other, name)'],
    ['a member of the parameter of a callback', 'const o = { clean(s) { return escapeHtml(s); } };', 'await load((u) => u.clean(name))'],
    ['another object has a member of the name', 'const o = { clean(s) { return escapeHtml(s); } };\nconst u = { clean: (s) => s };', 'u.clean(name)'],
    ['two functions that only call each other', 'const clean = (s) => again(s);\nconst again = (s) => clean(s);'],
    ['a raw value beside the call', 'const clean = (s) => escapeHtml(s);', 'clean(name) + id'],
    ['escape of the MySQL driver', 'const clean = (s) => mysql.escape(s);'],
    ['escape of the MySQL driver, three lines', 'function clean(s) {\n  return mysql.escape(s);\n}'],
    ['escape of the MySQL driver without a wrapper', '', 'mysql.escape(name)'],
  ])('is still reported in HTML: %s', async (_name, defs, value = 'clean(name)') => {
    expect(await sinks(`${defs}\n${handler(value, HTML)}`, language)).toEqual(['xss']);
  });

  it.each<[string, string, string, string]>([
    ['HTML escape in a query', 'const clean = (s) => escapeHtml(s);', SQL, 'sql_injection'],
    ['HTML escape in a command', 'const clean = (s) => escapeHtml(s);', SHELL, 'command_injection'],
    ['HTML escape or SQL escape in a query', 'const clean = (s, q) => (q ? mysql.escape(s) : escapeHtml(s));', SQL, 'sql_injection'],
    ['SQL escape in a command', 'const clean = (s) => mysql.escape(s);', SHELL, 'command_injection'],
  ])('cleans only what the sanitizer is for: %s', async (_name, defs, use, want) => {
    expect(await sinks(`${defs}\n${handler('clean(name)', use)}`, language)).toEqual([want]);
  });
});

it('#1842 the wrapper is listed like one with a line for its return', async () => {
  const listed = async (defs: string): Promise<unknown[]> => {
    const ir = await analyze(`${HEAD}${defs}\n${handler('clean(name)', HTML)}`, 'src/a.js', 'javascript');
    return ir.taint.sanitizers.filter((s) => s.method === 'clean()').map(({ type, sanitizes }) => ({ type, sanitizes }));
  };
  const short = await listed('function clean(s) { return escapeHtml(s); }');
  expect(short).toHaveLength(1);
  expect(short).toEqual(await listed('function clean(s) {\n  return escapeHtml(s);\n}'));
});

describe('#1842 a handler on one line', () => {
  const REDACT = "function redact(s) { return String(s).replace(/[\\r\\n\\t]/g, '_'); }\n";
  const LINES = "function redact(s) {\n  return String(s).replace(/[\\r\\n\\t]/g, '_');\n}\n";
  const CLEAN = 'function clean(s) { return escapeHtml(s); }\n';
  const route = (body: string): string => `app.get('/x', (req, res) => { ${body} });\n`;

  it.each<[string, string]>([
    ['one line', `${REDACT}${route("console.log('user=%s', redact(req.query.user)); res.end('ok');")}`],
    ['three lines', `${LINES}${route("console.log('user=%s', redact(req.query.user)); res.end('ok');")}`],
    ['function expression', `${REDACT}app.get('/x', function (req, res) { console.log('user=%s', redact(req.query.user)); res.end('ok'); });\n`],
    ['async handler', `${REDACT}app.get('/x', async (req, res) => { console.log('user=%s', redact(req.query.user)); await save(1); res.end('ok'); });\n`],
    ['another call reads the request', `${REDACT}${route("console.log('user=%s', redact(req.query.user)); count(req.query.id);")}`],
    ['the test of an if reads the request', `${REDACT}${route("if (req.query.user) { console.log('user=%s', redact(req.query.user)); }")}`],
    ['a local reads the request', `${REDACT}${route("const id = req.query.id; console.log('user=%s', redact(req.query.user)); count(id);")}`],
    ['HTML', `${CLEAN}${route("res.send('<p>' + clean(req.query.user));")}`],
    ['HTML without a wrapper', route("res.send('<p>' + escapeHtml(req.query.user));")],
    ['a number that picks from a table', `const T = { 0: 'a', 1: 'b' };\n${route('res.send(String(T[Number(req.query.x)] ?? 0));')}`],
    ['HTML from a local', `${CLEAN}${route("const u = req.query.user; res.send('<p>' + clean(u));")}`],
  ])('is quiet: %s', async (_name, code) => {
    expect(await sinks(code, 'javascript')).toEqual([]);
  });

  describe.each<[string, string, string]>([['with a wrapper', CLEAN, 'clean'], ['without a wrapper', '', 'escapeHtml']])('%s', (_kind, defs, clean) => {
    it.each<[string, string]>([
      ['a later statement writes the raw value', `const u = req.query.user; res.write(${clean}(u)); res.write(u); res.end();`],
      ['the raw value stands beside a cleaned local', `const u = req.query.user; const v = ${clean}(u); res.send('<p>' + v + u);`],
      ['the cleaned local is written first', `const u = req.query.user; const v = ${clean}(u); res.send('<p>' + v); res.write(u);`],
      ['the value from a pattern', `const { a } = req.query; res.write(${clean}(a)); res.write(a); res.end();`],
    ])('is reported: %s', async (_name, body) => {
      expect(await sinks(`${defs}${route(body)}`, 'javascript')).toEqual(['xss']);
    });

    it.each<[string, string]>([
      ['the test of an if', `const u = req.query.a; if (res.write(u)) res.end(${clean}(u));`],
      ['a part of the test of an if', `const u = req.query.a; if (u && res.send('<p>' + u)) return; res.end(${clean}(u));`],
      ['the test of an else if', `const u = req.query.a; if (!u) { res.end(); } else if (res.write(u)) { res.end(${clean}(u)); }`],
      ['the test of a while', `const u = req.query.a; while (res.write(u)) { res.write(${clean}(u)); }`],
      ['the test of a for', `const u = req.query.a; for (let i = 0; res.write(u); i++) { res.write(${clean}(u)); }`],
      ['the value of a switch', `const u = req.query.a; switch (res.write(u)) { case true: res.end(${clean}(u)); }`],
      ['the test of a conditional value', `const u = req.query.a; const ok = res.write(u) ? 1 : 2; res.end(${clean}(u));`],
    ])('is reported with the sink in %s', async (_name, body) => {
      expect(await sinks(`${defs}${route(body)}`, 'javascript')).toEqual(['xss']);
    });

    it.each<[string, string]>([
      ['a later statement writes the raw value', `const u = req.query.user;\n  res.write(${clean}(u)); res.write(u);\n  res.end();`],
    ])('is reported on one line of a longer handler: %s', async (_name, body) => {
      expect(await sinks(`${defs}${route(body)}`, 'javascript')).toEqual(['xss']);
    });

    it('is reported: an async handler', async () => {
      const code = `${defs}app.post('/x', async function (req, res) { const u = req.body.user; await db.save(${clean}(u)); res.send('<b>' + u + '</b>'); });\n`;
      expect(await sinks(code, 'javascript')).toEqual(['xss']);
    });

    it('is reported: another kind of sink', async () => {
      expect(await sinks(`${defs}${route(`res.write(${clean}(req.query.a)); exec('ls ' + req.query.a); res.end();`)}`, 'javascript')).toEqual(['command_injection']);
    });
  });

  // The request is read in the sink call itself. Without a wrapper the name
  // `escapeHtml` on the line is enough to drop the sink, as before.
  it.each<[string, string]>([
    ['an earlier statement writes the raw value', `res.write('<p>' + req.query.user); res.end(clean(req.query.user));`],
    ['after a loop', `for (let i = 0; i < 2; i++) { res.write(clean(req.query.a)); } res.end(req.query.a);`],
    ['in the other branch', `if (req.query.x) { res.write(clean(req.query.a)); } else { res.write(req.query.a); }`],
    ['through a list', `const rows = []; rows.push(req.query.a); res.write(clean(req.query.a)); res.write(rows.join(''));`],
    ['the raw value beside the call', `res.send(clean(req.query.a) + req.query.b);`],
  ])('is reported with a wrapper, from the request itself: %s', async (_name, body) => {
    expect(await sinks(`${CLEAN}${route(body)}`, 'javascript')).toEqual(['xss']);
  });

  it.each<[string, string]>([
    ['the file is looked up', "const u = req.query.f; if (!fs.existsSync('/data/' + u)) return res.status(404).end(); fs.createReadStream('/data/' + path.basename(u)).pipe(res);"],
    ['the file is read', "const u = req.query.f; if (fs.readFileSync('/data/' + u, 'utf8').length > 0) res.download('/data/' + path.basename(u));"],
  ])('is reported for a path in a test: %s', async (_name, body) => {
    expect(await sinks(`const fs = require('fs');\nconst path = require('path');\n${route(body)}`, 'javascript')).toEqual(['path_traversal']);
  });

  it.each<[string, string]>([
    ['the raw value beside the call', "console.log('user=%s', redact(req.query.user) + req.query.id);"],
    ['the raw value in another argument', "console.log('user=%s', redact(req.query.user), req.query.id);"],
    ['the raw value in a later statement', "console.log('user=%s', redact(req.query.user)); console.log('raw=' + req.query.user);"],
  ])('is reported in a log: %s', async (_name, body) => {
    expect(await sinks(`${REDACT}${route(body)}`, 'javascript')).toEqual(['log_injection']);
  });
});

it.each<[string, string]>([
  ['as an escape', '\\n'],
  ['as itself', '\n'],
])('#1842 a wrapper that strips only line feeds does not clean a log line: written %s', async (_name, lf) => {
  const code = `const strip = (v) => String(v || '').replace(/${lf}/g, '');\n${handler('strip(name)', "console.warn('user=' + v);")}`;
  expect(await sinks(code, 'javascript')).toEqual(['log_injection']);
});
