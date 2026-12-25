/**
 * cognium-dev#1773: a request value used only through an operation that keeps
 * none of its text was reported: a placeholder list
 * (`ids.map(() => '?').join(',')`), `ids.map(Number)`, `ids.length`, and
 * `ids.map(escapeHtml)` for the sinks `escapeHtml` cleans.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { jsAssignedValue, jsOperandVerdict, maskJsLiterals } from '../../src/analysis/js-operand-text.js';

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
  ['q.length', 'sql_injection'],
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
      for (const [form, code] of forms(value, sink, pre).filter(([f]) => f === 'inline' || (!inlineOnly && f === 'through a local'))) {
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

describe('jsOperandVerdict', () => {
  const scope = { binds: (n: string) => n === 'bound', definesFunction: (n: string) => n === 'helper' };
  const kind = (text: string, name = 'ids') => jsOperandVerdict(text, name, scope).kind;

  it('drops constants, numbers and lengths', () => {
    expect(kind("ids.map(() => '?').join(',')")).toBe('none');
    expect(kind('ids.map(() => `${1}`)')).toBe('none');
    expect(kind('ids.length')).toBe('none');
    expect(kind('ids?.length')).toBe('none');
    expect(kind('ids[0].length')).toBe('none');
    expect(kind("ids.filter(Boolean).map(Number)")).toBe('none');
    expect(kind("ids.fill(null)")).toBe('none');
    expect(kind("ids.fill(0)")).toBe('none');
    expect(kind("`${ids.length}`")).toBe('none');
    expect(kind("x.ids + ids.length")).toBe('none');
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
    const shadow = { binds: () => true, definesFunction: () => false };
    expect(jsOperandVerdict('ids.map(Number)', 'ids', shadow).kind).toBe('raw');
  });
});

describe('maskJsLiterals and jsAssignedValue', () => {
  it('masks literal text and keeps template code', () => {
    expect(maskJsLiterals("a + 'b;c' + `x${y}z`")).toBe("a + '   ' + ` ${y} `");
    expect(maskJsLiterals("'open")).toBeUndefined();
    expect(maskJsLiterals('`open')).toBeUndefined();
    expect(maskJsLiterals('"a\\"b"')).toBe('"    "');
  });

  it('reads a single assignment', () => {
    expect(jsAssignedValue("  const v = ids.map(() => '?');", 'v')).toBe("ids.map(() => '?')");
    expect(jsAssignedValue('let v: string[] = a;', 'v')).toBe('a');
    expect(jsAssignedValue('v = a', 'v')).toBe('a');
    expect(jsAssignedValue('v += a;', 'v')).toBeUndefined();
    expect(jsAssignedValue('v == a;', 'v')).toBeUndefined();
    expect(jsAssignedValue('const v = a, w = b;', 'v')).toBeUndefined();
    expect(jsAssignedValue('const v = a; f();', 'v')).toBeUndefined();
    expect(jsAssignedValue('const vv = a;', 'v')).toBeUndefined();
    expect(jsAssignedValue('const w = a;', 'v')).toBeUndefined();
    expect(jsAssignedValue('const v: T;', 'v')).toBeUndefined();
    expect(jsAssignedValue("const v = 'x", 'v')).toBeUndefined();
  });
});
