/**
 * cognium-dev#1793: a JS/TS block local or callback parameter that shadows a
 * request value of the same name was treated as the request value.
 *
 * The rule is narrow. A flow is cleared only when every identifier its sink
 * call reads, over the call's whole span, is proven clean: a `const` with a
 * primitive literal value; the only, plain parameter of an anonymous element
 * callback over an inline array of primitive literals, or the plain `const` /
 * `let` variable of a `for…of` over one, never declared or assigned again in
 * the body; or the receiver of a called method when that receiver is a global,
 * an import, a `require` or a route-handler parameter. Everything else keeps
 * the report, since the name match is also what joins a closure's parameter to
 * its call argument (`const run = (file) => exec('cat ' + file); run(file)`).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string): string => `const express = require('express');
const db = require('./db');
const app = express();
app.post('/x', async (req, res) => {
  const name = req.query.name;
${body}
});
`;

const flowsOf = async (body: string, type: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(handler(body), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).filter((f) => f.sink_type === type);
};

beforeAll(async () => {
  await initAnalyzer();
});

describe('#1793: a binding proven free of request data is not the request value', () => {
  const CLEAN: Array<[string, string, ('javascript' | 'typescript')?]> = [
    ['a callback over a literal array (the issue)', "  ['a', 'b'].forEach((name) => { db.query('SELECT ' + name); });"],
    ['a block const with a literal value (the issue)', "  {\n    const name = 'fixed';\n    db.query('SELECT ' + name);\n  }"],
    ['a block const with a template without holes', "  {\n    const name = `fixed`;\n    db.query('SELECT ' + name);\n  }"],
    ['a for-of over a literal array', "  for (const name of ['a', 'b']) { db.query('SELECT ' + name); }"],
    ['a sink call spread over two lines in a for-of', "  for (const name of ['users']) {\n    db.query('SELECT * FROM ' + name +\n      ' LIMIT ' + 5);\n  }"],
    ['an expression-body callback over a literal array', "  ['a', 'b'].map((name) => db.query('SELECT ' + name));"],
    ['an anonymous function expression callback', "  ['a'].forEach(function (name) { db.query('SELECT ' + name); });"],
    ['a typed callback over a literal array', "  ['a'].forEach((name: string) => { db.query('SELECT ' + name); });", 'typescript'],
    ['a chained method of a route-handler parameter', "  ['a'].forEach((name) => { res.status(200).send(name); });"],
    // #2159: the whole query is written in the file.
    ['a block let with a literal value', "  if (req.query.k) {\n    let name = 'fixed';\n    db.query('SELECT ' + name);\n  }"],
    ['a closure only called with literals', "  const show = (name) => { db.query('SELECT ' + name); };\n  show('a');\n  show('b');"],
    ['a function declaration only called with literals', "  function show(name) { db.query('SELECT ' + name); }\n  show('a');"],
    ['a for-of with a destructured variable', "  for (const [name] of [['a']]) { db.query('SELECT ' + name); }"],
    ['a for-in over a literal array', "  for (const name in ['a']) { db.query('SELECT ' + name); }"],
    ['a global function called in the sink', "  ['a'].forEach((name) => { db.query('SELECT ' + name + String(1)); });"],
    ['a receiver that is a local connection', "  const conn = require('mysql').createConnection({});\n  ['a'].forEach((name) => { conn.query('SELECT ' + name); });"],
  ];
  for (const [label, body, lang] of CLEAN) {
    it(`clears ${label}`, async () => {
      expect(await flowsOf(body, 'sql_injection', lang)).toEqual([]);
    });
  }
});

describe('#1793: every other shadowing binding keeps the report', () => {
  const REPORT: Array<[string, string, string?, ('javascript' | 'typescript')?]> = [
    // Binding kinds that are not cleared.
    ['a catch binding', "  try { risky(); } catch (name) { db.query('SELECT ' + name.code); }"],
    ['a catch binding holding an error built from the request value', "  try { throw new Error('bad ' + name); } catch (name) { db.query('SELECT ' + name); }"],
    ['a rest parameter', "  const show = (...name) => { db.query('SELECT ' + name); };\n  show('x', name);"],
    ['a rest parameter after another', "  const show = (a, ...name) => { db.query('SELECT ' + name); };\n  show('x', 'y', name);"],
    ['a callback with a second parameter', "  ['a'].forEach((name, i) => { db.query('SELECT ' + name + i); });"],
    ['a named function expression callback', "  const other = name;\n  ['a'].forEach(function again(name, i) { db.query('SELECT ' + name); if (i === 0) again(other, 1); });"],
    ['a callback whose body redeclares the name with var', "  const raw = name;\n  ['a'].forEach((name) => { if (raw) { var name = raw; } db.query('SELECT ' + name); });"],
    // Receivers and calls.
    ['a local receiver built from the request value', "  const q = db.where(\"n = '\" + name + \"'\");\n  ['a', 'b'].forEach((name) => { q.query('SELECT * FROM ' + name); });"],
    ['a receiver returned by a local function', "  const conn = () => db.where(name);\n  for (const name of ['users']) { conn().query('SELECT * FROM ' + name); }"],
    ['an undeclared function called in the sink', "  ['a'].forEach((name) => { db.query('SELECT ' + name + getParam('q')); });"],
    // Another sink of the type on the line.
    ['an assignment sink beside the examined call', "  const html = '<b>' + name + '</b>';\n  ['a'].forEach((name) => { res.write(name); document.body.innerHTML = html; });", 'xss'],
    // A binding that holds request data.
    ['a callback over the request value', "  [req.query.name].forEach((name) => { db.query('SELECT ' + name); });"],
    ['a callback over the tainted local', "  [name].forEach((name) => { db.query('SELECT ' + name); });"],
    ['a callback whose receiver is on the line above', "  req.body.items\n    .forEach((name) => { db.query('SELECT ' + name); });"],
    ['a callback over a list derived from the source', "  const parts = name.split(',');\n  parts.forEach((name) => { db.query('SELECT ' + name); });"],
    ['the second parameter of reduce', "  req.body.items.reduce((acc, name) => { db.query('SELECT ' + name); return acc; }, 0);"],
    ['a request event callback', "  req.on('data', (name) => { db.query('SELECT ' + name); });"],
    ['a local read from an item of request data', "  req.body.items.forEach((item) => {\n    const name = item.name;\n    db.query('SELECT ' + name);\n  });"],
    ['a block local that holds other request data', "  {\n    const name = req.query.other;\n    db.query('SELECT ' + name);\n  }"],
    // A closure parameter joined to its call argument only by the name.
    ['a closure called with the request value', "  const show = (name) => { db.query('SELECT ' + name); };\n  show(name);"],
    ['an expression-body closure', "  const q = (name) => db.query('SELECT ' + name);\n  q(name);"],
    ['a named function expression', "  const show = function show(name) { db.query('SELECT ' + name); };\n  show(name);"],
    ['a curried closure', "  const show = (prefix) => (name) => { db.query(prefix + name); };\n  show('SELECT ')(name);"],
    ['a destructured parameter called with { name }', "  const show = ({ name }) => { db.query('SELECT ' + name); };\n  show({ name });"],
    ['an object method', "  const view = { render(name) { db.query('SELECT ' + name); } };\n  view.render(name);"],
    ['a typed TypeScript closure', "  const show = (name: string): void => { db.query('SELECT ' + name); };\n  show(name);", 'sql_injection', 'typescript'],
    ['a closure called through call()', "  function show(name) { db.query('SELECT ' + name); }\n  show.call(null, name);"],
    ['a helper nested in a callback', "  setTimeout(() => {\n    const inner = (name) => { db.query('SELECT ' + name); };\n    inner(name);\n  }, 0);"],
    ['a helper called with another request value', "  const show = (name) => { db.query('SELECT ' + name); };\n  show(req.query.other);"],
    ['a closure called with a literal and with the request value', "  const show = (name) => { db.query('SELECT ' + name); };\n  show('a');\n  show(name);"],
    ['a helper inside new Promise', "  const fetchIt = (name) => new Promise((resolve) => {\n    require('http').get(name, resolve);\n  });\n  await fetchIt(name);", 'ssrf'],
    ['an XSS closure', "  const render = (name) => res.send('<h1>' + name + '</h1>');\n  render(name);", 'xss'],
    ['a command closure', "  const run = (name) => { require('child_process').exec('cat ' + name); };\n  run(name);", 'command_injection'],
    // The proven binding does not cover what else the sink reads.
    ['a literal-array callback beside a value derived from the source', "  const q = name.trim();\n  ['a'].forEach((name) => { db.query('SELECT ' + q + name); });"],
    ['a literal-array callback whose parameter is assigned request data', "  ['a'].forEach((name) => { name = req.query.x; db.query('SELECT ' + name); });"],
    ['a let with a literal value assigned request data later', "  {\n    let name = 'a';\n    name = req.query.x;\n    db.query('SELECT ' + name);\n  }"],
    // The outer binding itself.
    ['the outer name after a shadowing block', "  {\n    const name = 'fixed';\n    audit(name);\n  }\n  db.query('SELECT ' + name);"],
    ['the outer name beside a shadowing callback', "  ['a'].forEach((name) => audit(name)); db.query('SELECT ' + name);"],
    ['the outer name after a catch of the same name', "  try { risky(); } catch (name) { audit(name); }\n  db.query('SELECT ' + name);"],
    ['a var in a block, which does not shadow', "  var v = req.query.v;\n  if (req.query.c) {\n    var v = v.trim();\n  }\n  db.query('SELECT ' + v);"],
    // Another parameter of the same helper carries the value.
    ['a second parameter given the request value', "  const show = (name, extra) => { db.query('SELECT ' + name + extra); };\n  show('x', name);"],
    ['a second parameter of a function declaration', "  function show(name, extra) { db.query('SELECT ' + name + extra); }\n  show('x', name);"],
    ['a callback argument that returns the request value', "  const run = (name, cb) => { db.query('SELECT ' + name + cb()); };\n  run('x', () => name);"],
    ['a typed optional second parameter', "  const show = (name: string, extra?: string): void => { db.query('SELECT ' + name + extra); };\n  show('x', name);", 'sql_injection', 'typescript'],
    // A tainted read on a continuation line of the sink call.
    ['a raw value on the next line of the sink call', "  const copy = name;\n  ['a'].forEach((name) => {\n    db.query('SELECT ' + name +\n      copy);\n  });"],
    ['a raw value on the next line of a sink call in a block', "  const copy = name;\n  {\n    const name = 'fixed';\n    db.query('SELECT ' + name +\n      copy);\n  }"],
    // A literal array or object can be changed after it is written.
    ['a literal array that is pushed to', "  {\n    const name = ['a'];\n    name.push(req.query.x);\n    db.query('SELECT ' + name);\n  }"],
    ['a named literal array that is iterated after a push', "  const list = ['a'];\n  list.push(req.query.x);\n  for (const name of list) { db.query('SELECT ' + name); }"],
    ['a literal object whose property is set', "  {\n    const name = { v: 'a' };\n    name.v = req.query.x;\n    db.query('SELECT ' + name.v);\n  }"],
    ['a callback row over literal objects that is changed', "  [{ v: 'a' }].forEach((name) => { name.v = req.query.x; db.query('SELECT ' + name.v); });"],
    // An enclosing function that reads `arguments`, or a file with `eval`.
    ['a function that changes arguments', "  function show(name) { arguments[0] = req.query.other; db.query('SELECT ' + name); }\n  show('x');"],
    ['a file with eval', "  ['a'].forEach((name) => { eval('name = req.query.x'); db.query('SELECT ' + name); });"],
    ['a block function declaration called after its block', "  if (req.query.k) {\n    function show(name) { db.query('SELECT ' + name); }\n    show('x');\n  }\n  show(name);"],
  ];
  for (const [label, body, type, lang] of REPORT) {
    it(`reports ${label}`, async () => {
      expect((await flowsOf(body, type ?? 'sql_injection', lang)).length).toBeGreaterThan(0);
    });
  }
});

describe('#1793: a default value is part of the binding', () => {
  it('keeps the row from the outer name for a literal-array callback parameter with a request default', async () => {
    const flows = await flowsOf("  [undefined].forEach((name = req.query.other) => { db.query('SELECT ' + name); });", 'sql_injection');
    expect(flows.some((f) => f.source_line === 5 && f.sink_line === 6)).toBe(true);
  });
});
