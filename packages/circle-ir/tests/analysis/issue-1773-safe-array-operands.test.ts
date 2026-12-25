/**
 * cognium-dev#1773: a request value used only through an operation that keeps
 * none of its text was reported: a placeholder list
 * (`ids.map(() => '?').join(',')`), `ids.map(Number)`, `ids.length`, and
 * `ids.map(escapeHtml)` for the sinks `escapeHtml` cleans.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { jsCallbackMayStore, jsOperandVerdict, jsValueIsCounted, maskJsLiterals } from '../../src/analysis/js-operand-text.js';
import { defValueSpan } from '../../src/analysis/dfg-walk.js';
import type { DFGDef } from '../../src/types/index.js';

const route = (body: string, pre = ''): string => `const express = require('express');
const escapeHtml = require('escape-html');
const db = require('./db');
${pre}const app = express();
app.get('/r', async (req, res) => {
  const q = req.query.q;
  const ids = q.split(',');
  const table = 'users';
${body}
  res.end();
});
`;

const reports = async (code: string, sinkType: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(code, lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

type Sink = 'sql_injection' | 'xss';
const sinkLine = (sink: Sink, value: string, local: boolean): string =>
  sink === 'sql_injection'
    ? `  db.query('SELECT * FROM t WHERE id IN (' + ${value} + ')'${local ? " + ' FROM ' + table" : ''}, ids);`
    : `  res.send('<ul>' + ${value}${local ? ' + table' : ''});`;

/** The value inline at the sink, and through a local `v`; each with and without a bare local beside it. */
const forms = (value: string, sink: Sink, pre = ''): Array<[string, string]> => {
  const out: Array<[string, string]> = [];
  for (const local of [false, true]) {
    const beside = local ? ' beside a local' : '';
    out.push([`inline${beside}`, route(sinkLine(sink, value, local), pre)]);
    out.push([`through a local${beside}`, route(`  const v = ${value};\n${sinkLine(sink, 'v', local)}`, pre)]);
  }
  return out;
};

const CLEAN: Array<[string, Sink]> = [
  ["ids.map(() => '?').join(',')", 'sql_injection'],
  ["ids.map(() => '<li></li>').join('')", 'xss'],
  ["ids.map((_, i) => '$' + (i + 1)).join(',')", 'sql_injection'],
  ['ids.map((_, i) => `$${i + 1}`).join(\',\')', 'sql_injection'],
  ["ids.map(function () { return '?'; }).join(',')", 'sql_injection'],
  ["ids.map(() => { return '?'; }).join(',')", 'sql_injection'],
  ["ids?.map(() => '?').join(',')", 'sql_injection'],
  ["ids.map(Number).join(',')", 'sql_injection'],
  ["ids.map(parseInt).join(',')", 'sql_injection'],
  ["ids.map(parseFloat).join(',')", 'sql_injection'],
  ["q.split(',').map(Number).join(',')", 'sql_injection'],
  ["ids.map(escapeHtml).join('')", 'xss'],
  ['ids.length', 'xss'],
  ["q.split(',').length", 'sql_injection'],
  ["ids.fill('?').join(',')", 'sql_injection'],
  ["new Array(ids.length).fill('?').join(',')", 'sql_injection'],
  ["'?,'.repeat(ids.length).slice(0, -1)", 'sql_injection'],
];

/** Shapes that keep the request text; checked without a bare local beside them. */
const RAW: Array<[string, Sink, string?, boolean?]> = [
  ["ids.join(',')", 'sql_injection'],
  // Through a local this shape is already missed on main, for another reason.
  [`ids.map((x) => "'" + x + "'").join(',')`, 'sql_injection', undefined, true],
  ["ids.map((x) => x.trim()).join(',')", 'sql_injection'],
  ["ids.map((x) => x).join(',')", 'sql_injection'],
  ["ids.map(function (x) { return x; }).join(',')", 'sql_injection'],
  ["ids.map(({ id }) => id).join(',')", 'sql_injection'],
  ["ids.map((x, i) => x + i).join(',')", 'sql_injection'],
  ["ids.map(() => q).join(',')", 'sql_injection'],
  ["ids.map((_, i) => ids[i]).join(',')", 'sql_injection'],
  ["ids.map(someUnknownHelper).join(',')", 'sql_injection'],
  ["ids.map(String).join(',')", 'sql_injection'],
  ["ids.map(() => '?').join(',') + ') OR name = ' + q", 'sql_injection'],
  ["ids.map(() => '?').concat(ids).join(',')", 'sql_injection'],
  ["ids.map(escapeHtml).join(',')", 'sql_injection'],
  ["ids.map(escapeHtml).map(decodeURIComponent).join('')", 'xss'],
  ['ids.length + q', 'sql_injection'],
  ["ids.length + ids.join(',')", 'sql_injection'],
  ["ids.fill('?', 1).join(',')", 'sql_injection'],
  ["ids.fill(q).join(',')", 'sql_injection'],
  ["ids.map(Number).join(',')", 'sql_injection', 'const Number = (x) => x;\n'],
  ["ids.map(Number).join(',')", 'sql_injection', 'function Number(x) { return x; }\n'],
  ["ids.map(Number).join(',')", 'sql_injection', "const { Number } = require('./num');\n"],
  ["ids.map(parseInt).join(',')", 'sql_injection', "const parseInt = require('./p');\n"],
  ["ids.map(escapeHtml2).join('')", 'xss', 'function escapeHtml2(s) { return s; }\n'],
];

describe('#1773 an operand used only through a safe operation is not raw', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('stays clean', () => {
    for (const [value, sink] of CLEAN) {
      for (const [form, code] of forms(value, sink)) {
        it(`${value} (${sink}), ${form}`, async () => {
          expect(await reports(code, sink)).toBe(false);
        });
      }
    }

    it('the issue example', async () => {
      expect(await reports(route("  db.query('SELECT * FROM users WHERE id IN (' + ids.map(() => '?').join(',') + ')', ids);"), 'sql_injection')).toBe(false);
    });

    it('typescript, typed local', async () => {
      const code = route("  const marks: string = ids.map((_x: string, i: number) => '$' + i).join(',');\n  db.query('SELECT * FROM t WHERE id IN (' + marks + ')', ids);");
      expect(await reports(code, 'sql_injection', 'typescript')).toBe(false);
    });
  });

  describe('keeps reporting', () => {
    for (const [value, sink, pre, inlineOnly] of RAW) {
      for (const [form, code] of forms(value, sink, pre).filter(([f]) => !inlineOnly || f.startsWith('inline'))) {
        it(`${value} (${sink})${pre ? ` with ${pre.trim()}` : ''}, ${form}`, async () => {
          expect(await reports(code, sink)).toBe(true);
        });
      }
    }

    it('a callback parameter named Number', async () => {
      const code = `const express = require('express');
const db = require('./db');
const app = express();
const h = (Number) => app.get('/r', async (req, res) => {
  const ids = req.query.q.split(',');
  db.query('SELECT * FROM t WHERE id IN (' + ids.map(Number).join(',') + ')');
  res.end();
});
h((x) => x);
`;
      expect(await reports(code, 'sql_injection')).toBe(true);
    });
  });
});

describe('#1773 review: the whole value is read, and a property bag is not counted', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const handler = (body: string): string => `const express = require('express');
const { exec } = require('child_process');
const db = require('./db');
const app = express();
app.post('/r', async (req, res) => {
${body}
});
`;
  const ids = "  const ids = String(req.query.ids).split(',');\n";

  describe('a value over several lines keeps reporting', () => {
    const cases: Array<[string, string, string]> = [
      ['+ continued on the next line', 'xss', ids + "  const html = '<p>' + ids.length + ' items: ' +\n    ids.join(', ') + '</p>';\n  res.send(html);"],
      ['+ continued by a leading operator', 'xss', ids + "  const html = '<p>' + ids.length\n    + ids.join(', ');\n  res.send(html);"],
      ['a call whose raw argument is on the next line', 'xss', ids + "  const html = wrap(ids.length,\n    ids.join(', '));\n  res.send(html);"],
      ['a SQL string over two lines', 'sql_injection', ids + "  const sql = 'SELECT ' + ids.length + ' AS n, * FROM t WHERE id IN (' +\n    ids.join(',') + ')';\n  db.query(sql); res.end();"],
      ['a placeholder list, then a raw operand on the next line', 'sql_injection', ids + "  const sql = 'SELECT * FROM t WHERE a IN (' + ids.map(() => '?').join(',') + ') OR b = ' +\n    ids[0];\n  db.query(sql, ids); res.end();"],
      ['an array literal over two lines', 'xss', ids + "  const cells = [ids.length,\n    ids[0]];\n  res.send(cells.join(''));"],
      ['a ternary over three lines', 'xss', ids + "  const out = ids.length > 1\n    ? ids.join('<br>')\n    : ids[0];\n  res.send(out);"],
      ['a template over two lines', 'xss', ids + "  const html = `<p>${ids.length}\n${ids.join(', ')}</p>`;\n  res.send(html);"],
      ['a regex literal with a ; inside the value', 'xss', ids + "  const html = ids.length + /;/.source + ids.join(', ');\n  res.send(html);"],
      ['a regex literal with a quote inside the value', 'xss', ids + "  const html = ids.length + String(/'/) + ids.join(', ');\n  res.send(html);"],
      ['a callback that stores the element, then .length', 'xss', ids + "  const seen = [];\n  const marks = ids.map((x) => (seen.push(x), '?'));\n  res.send(seen.join('') + marks.length);"],
      ['a callback that stores the element, inline', 'xss', ids + "  const seen = [];\n  res.send(seen.join('') + ids.map((x) => (seen.push(x), '?')).length);"],
      ['a sink argument over two lines', 'xss', ids + "  res.send('<p>' + ids.length + ' items: ' +\n    ids.join(', ') + '</p>');"],
    ];
    for (const [name, sink, body] of cases) {
      it(name, async () => {
        expect(await reports(handler(body), sink)).toBe(true);
      });
    }

    it('a placeholder chain over several lines stays clean', async () => {
      const body = ids + "  const marks = ids\n    .map(() => '?')\n    .join(',');\n  db.query('SELECT * FROM t WHERE id IN (' + marks + ')', ids); res.end();";
      expect(await reports(handler(body), 'sql_injection')).toBe(false);
    });
  });

  // `?q[length]=x` and `{"items":{"length":"x"}}` make the field an object
  // whose `length` is client text.
  describe('.length of a request field or its copy keeps reporting', () => {
    const limit = (read: string) => `  db.query('SELECT * FROM t LIMIT ' + ${read}.length); res.end();`;
    const cases: Array<[string, string]> = [
      ['a local copy of a field', '  const q = req.query.q;\n' + limit('q')],
      ['the field itself', limit('req.query.q')],
      ['a nested body field', limit('req.body.items')],
      ['a field with a default', "  const q = req.query.q || '';\n" + limit('q')],
      ['a copy of a copy', '  const a = req.query;\n  const b = a;\n' + limit('b')],
      ['a spread copy of the bag', '  const b = { ...req.query };\n' + limit('b')],
      ['a destructured field', '  const { q } = req.query;\n' + limit('q')],
      ['split only on one path', "  let ids = req.query.ids;\n  if (typeof ids === 'string') ids = ids.split(',');\n" + limit('ids')],
      ['replaced by ||=', '  let ids = [];\n  ids ||= req.query.ids;\n  ids = [];\n  ids ||= req.query.ids;\n' + limit('ids')],
      ['a library method given the bag', "  const v = mapper.map(req.body);\n" + limit('v')],
      ['a library method given a field', "  const v = R.filter(Boolean, req.body.q);\n" + limit('v')],
      ['a member of this given a field', "  const v = this.repo.filter(req.query.q);\n" + limit('v')],
      ['a library string method given a field', "  const v = sanitizer.trim(req.query.q);\n" + limit('v')],
      ['a library wrapper given the bag first', "  const v = lib.wrap(req.body).trim();\n" + limit('v')],
      ['an assignment in a condition', "  let v = '';\n  if ((v = req.query.q) !== undefined) {\n" + limit('v') + '\n  }'],
      ['a value indexed on the next line', '  const v = [req.body.q, req.body.p]\n    [0];\n' + limit('v')],
      ['the same name destructured elsewhere', '  const { ids } = req.query;\n' + limit('ids') + "\n});\napp.get('/two', (req, res) => {\n  const ids = req.query.ids.split(',');\n  res.json(ids);"],
    ];
    for (const [name, body] of cases) {
      it(name, async () => {
        expect(await reports(handler(body), 'sql_injection')).toBe(true);
      });
    }

    const counted: Array<[string, string]> = [
      ['a split local', "  const ids = (req.query.ids || '').split(',');\n" + limit('ids')],
      ['a split with a default list', "  const ids = req.query.ids?.split(',') || [];\n" + limit('ids')],
      ['a request field split by a variable', "  const ids = req.query.ids.split(sep);\n" + limit('ids')],
      ['a slice of a split local', "  const ids = String(req.query.ids).split(',');\n  const up = ids.slice(from);\n" + limit('up')],
      ['Array.from', '  const ids = Array.from(req.query.ids);\n' + limit('ids')],
      ['String(…)', '  const s = String(req.query.q);\n' + limit('s')],
      ['a string built with +', "  const s = '<p>' + req.query.q + '</p>';\n" + limit('s')],
      ['a template', '  const s = `<p>${req.query.q}</p>`;\n' + limit('s')],
      ['a list filled by push', '  const parts = [];\n  parts.push(req.query.q);\n' + limit('parts')],
    ];
    for (const [name, body] of counted) {
      it(`${name} is a count`, async () => {
        expect(await reports(handler(body), 'sql_injection')).toBe(false);
      });
    }
  });

  describe('.length of a request property bag keeps reporting', () => {
    const cases: Array<[string, string, string]> = [
      ['req.query.length in SQL', 'sql_injection', "  db.query('SELECT * FROM t LIMIT ' + req.query.length); res.end();"],
      ['req.query.length in HTML', 'xss', "  res.send('<p>' + req.query.length + '</p>');"],
      ['req.headers.length', 'xss', "  res.send('<p>' + req.headers.length + '</p>');"],
      ['req.cookies.length', 'sql_injection', "  db.query('SELECT * FROM t LIMIT ' + req.cookies.length); res.end();"],
      ['an alias of req.body', 'sql_injection', "  const b = req.body;\n  db.query('SELECT * FROM t LIMIT ' + b.length); res.end();"],
      ['an alias of req.body with a default', 'sql_injection', "  const b = req.body || {};\n  db.query('SELECT * FROM t LIMIT ' + b.length); res.end();"],
      ['an alias of req.params', 'command_injection', "  const p = req.params;\n  exec('head -n ' + p.length + ' /var/log/app.log', () => res.end());"],
      ['a local holding the bag field', 'sql_injection', "  const n = req.query.length;\n  db.query('SELECT * FROM t LIMIT ' + n); res.end();"],
    ];
    for (const [name, sink, body] of cases) {
      it(name, async () => {
        expect(await reports(handler(body), sink)).toBe(true);
      });
    }

    // `const { body } = req` is not a source on main even when `body` is sent
    // raw, so the destructured bags are checked as handler parameters.
    for (const [pattern, read] of [['{ body }', 'body'], ['{ query: qs }', 'qs']]) {
      it(`a destructured parameter ${pattern}`, async () => {
        const code = handler("  db.query('SELECT * FROM t LIMIT ' + READ.length); res.end();".replace('READ', read))
          .replace('async (req, res)', `async (${pattern}, res)`);
        expect(await reports(code, 'sql_injection')).toBe(true);
      });
    }
  });
});

describe('jsValueIsCounted', () => {
  it('accepts arrays and strings by construction', () => {
    for (const t of ["[a, b]", "'x'", '`x`', "q.split(',')", "(a || '').split(',')", "q?.split(',') ?? []", 'Array.from(q)',
      'Object.keys(req.body)', 'String(q).trim()', "q.split(',').map((x) => x.id).filter(Boolean)", 'rows[0].name.trim()', 'req.body.ids.map((x) => x.id)', 'q.slice(0, 10)',
      "'<p>' + q + '</p>'", "q + ''", '`<p>${q.a[`x`]}</p>`', "('a' + q)", "1 + q + 'x'", "'a' + q || 'b'"]) {
      expect(jsValueIsCounted(t, { isRequestRead: (n) => n === 'q' }), t).toBe(true);
    }
  });

  it('does not chain a call that passes data onto a receiver of unknown kind (#1787)', () => {
    expect(jsValueIsCounted("q.split(',').map((x) => x.id)")).toBe(false);
    expect(jsValueIsCounted('lib.map(String).concat(q)')).toBe(false);
    expect(jsValueIsCounted("q.split(',').map((x) => x.id)", { isRequestRead: (n) => n === 'q' })).toBe(true);
    expect(jsValueIsCounted("q.split(',')")).toBe(true);
    expect(jsValueIsCounted("m.split(',')", { mayHoldObject: (n) => n === 'm' })).toBe(false);
    expect(jsValueIsCounted("m.split(',')", { mayHoldObject: (n) => n === 'm', isRequestRead: (n) => n === 'm' })).toBe(true);
  });

  it('rejects everything else', () => {
    for (const t of ['q', 'req.query.q', "req.query.q || ''", '{ ...req.query }', 'q.split(\',\')[0]', 'q.find(Boolean)', 'getIds(q)',
      'split(q)', 'mapper.map(q)', 'R.map(clean, q)', 'this.repo.filter(q)', 'lib.map?.(q)', 'lib.wrap(q).trim()', 'ctx.mapper.map(q)', '`${q}`[0]', 'JSON.parse(q)', 'await load(q)', 'a ? [] : q', '[] || q', 'a + b', '1 + 2', "'a' + b || c", "'a' + b - 1", "'a' + b ? q : c", "'a' === b", '(q)', "(x) => 'a'", '`${q', "-'a'", "q.split(',').length", '', "'open"]) {
      expect(jsValueIsCounted(t, { isRequestRead: (n) => n === 'q' }), t).toBe(false);
    }
  });
});

describe('jsOperandVerdict', () => {
  const scope = {
    binds: (n: string) => n === 'bound',
    definesFunction: (n: string) => n === 'helper',
    isCounted: (n: string) => n === 'ids',
    isRequestRead: () => false,
    mayHoldObject: (n: string) => n === 'm',
  };
  const kind = (text: string, name = 'ids') => jsOperandVerdict(text, name, scope).kind;

  it('drops constants, numbers and lengths', () => {
    expect(kind("ids.map(() => '?').join(',')")).toBe('none');
    expect(kind('ids.map(() => `${1}`)')).toBe('none');
    expect(kind('ids.length')).toBe('none');
    expect(kind('ids?.length')).toBe('none');
    expect(kind("q.split(',').length", 'q')).toBe('none');
    expect(kind('q.trim()?.length', 'q')).toBe('none');
    expect(kind("ids.filter(Boolean).map(Number)")).toBe('none');
    expect(kind("ids.fill(null)")).toBe('none');
    expect(kind("ids.fill(0)")).toBe('none');
    expect(kind("`${ids.length}`")).toBe('none');
    expect(kind("x.ids + ids.length")).toBe('none');
  });

  it('keeps the length of anything that may be a request object', () => {
    expect(kind('q.length', 'q')).toBe('raw');
    expect(kind('ids[0].length')).toBe('raw');
    expect(kind('ids.items.length')).toBe('raw');
    expect(kind('ids.find(Boolean).length')).toBe('raw');
    expect(kind('req.body.items.length', 'req')).toBe('raw');
    expect(kind('req.query[0].length', 'req')).toBe('raw');
    expect(kind('req.query.length', 'req')).toBe('raw');
    expect(kind('req?.body?.length', 'req')).toBe('raw');
    expect(kind('ctx.request.body.length', 'ctx')).toBe('raw');
    expect(kind('bag.length', 'bag')).toBe('raw');
    expect(kind('headers.length', 'headers')).toBe('raw');
    // #1787: a local that may hold a library object.
    expect(kind("m.split(',').length", 'm')).toBe('raw');
    expect(kind('m.map().length', 'm')).toBe('raw');
  });

  it('keeps text', () => {
    expect(kind('ids')).toBe('raw');
    expect(kind('ids.length()')).toBe('raw');
    expect(kind('ids.map((x) => x)')).toBe('raw');
    expect(kind('ids.map(async () => 1)')).toBe('raw');
    expect(kind("ids.map(() => '?', this)")).toBe('raw');
    expect(kind('ids.map(bound)')).toBe('mapped');
    expect(kind('ids.map(Number)', 'ids')).toBe('none');
    expect(kind('ids.map(helper)')).toBe('raw');
    expect(kind("ids.map(() => { foo(); return '?'; })")).toBe('raw');
    expect(kind("ids.map(function () { foo(); })")).toBe('raw');
    expect(kind("ids.map(function () '?')")).toBe('raw');
    expect(kind("ids.map(he.encode).map(x => x)")).toBe('raw');
    expect(kind("ids.map(he.encode)[0]")).toBe('raw');
    expect(kind("'ids'")).toBe('raw');
    expect(kind("ids.map(() => '?'")).toBe('raw');
    expect(kind("ids.")).toBe('raw');
    expect(kind('a.b', 'a.b')).toBe('raw');
    expect(jsOperandVerdict('x'.repeat(5000), 'ids', scope).kind).toBe('raw');
  });

  it('names the functions passed by name', () => {
    expect(jsOperandVerdict("ids.map(he.encode).join('')", 'ids', scope)).toEqual({ kind: 'mapped', callees: ['he.encode'] });
  });

  it('binds a shadowed coercion', () => {
    const shadow = { binds: () => true, definesFunction: () => false, isCounted: () => false, isRequestRead: () => false, mayHoldObject: () => false };
    expect(jsOperandVerdict('ids.map(Number)', 'ids', shadow).kind).toBe('raw');
  });
});

describe('jsCallbackMayStore', () => {
  it('finds a callback that stores what it is given', () => {
    expect(jsCallbackMayStore("ids.map((x) => (seen.push(x), '?'))")).toBe(true);
    expect(jsCallbackMayStore('ids.map(function (x) { out[x] = 1; return 1; })')).toBe(true);
    expect(jsCallbackMayStore('ids.forEach((x) => m.set(x, 1))')).toBe(true);
    expect(jsCallbackMayStore(undefined)).toBe(true);
    expect(jsCallbackMayStore("'open")).toBe(true);
  });

  it('passes a callback that only computes', () => {
    expect(jsCallbackMayStore("ids.map(() => '?').join(',')")).toBe(false);
    expect(jsCallbackMayStore('ids.filter((x) => x === y || x >= 2 || x != z)')).toBe(false);
    expect(jsCallbackMayStore('a = b')).toBe(false);
    expect(jsCallbackMayStore("ids.push('x')")).toBe(false);
  });
});

describe('maskJsLiterals and defValueSpan', () => {
  it('masks literal text and keeps template code', () => {
    expect(maskJsLiterals("a + 'b;c' + `x${y}z`")).toBe("a + '   ' + ` ${y} `");
    expect(maskJsLiterals("'open")).toBeUndefined();
    expect(maskJsLiterals('`open')).toBeUndefined();
    expect(maskJsLiterals('"a\\"b"')).toBe('"    "');
  });

  const def = { id: 1, variable: 'v', line: 1, column: 6, kind: 'local' } as DFGDef;
  const span = (lines: string[]) => defValueSpan(def, (n) => lines[n - 1]);

  it('reads the whole value, and says when its end is not found', () => {
    expect(span(['const v = a +', '  b;'])).toMatchObject({ text: ' a +\n  b', endLine: 2 });
    expect(span(['const v = a;'])?.open).toBeUndefined();
    expect(span(['const v = a'])?.open).toBeUndefined();
    expect(span(['const v = a +'])?.open).toBe(true);
    expect(span(['const v = f(a,'])?.open).toBe(true);
    expect(span(['const v = [', ...Array.from({ length: 70 }, () => '  a,')])?.open).toBe(true);
  });
});
