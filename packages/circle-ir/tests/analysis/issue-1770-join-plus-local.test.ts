/**
 * cognium-dev#1770: a JS/TS `+` argument named only its first bare identifier
 * operand. In `res.send(parts.join('') + tail)` that is `tail`, so the tainted
 * `parts` was never checked at the sink. `'<ul>' + parts.join('')` named
 * `parts` (no bare identifier beside it) and reported.
 *
 * Every operand of a `+` argument is now checked, as for Java (#627) and for
 * templates with more than one interpolation (#563).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const route = (body: string): string => `const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const escapeHtml = require('escape-html');
const app = express();
app.get('/r', (req, res) => {
${body}
});
`;

const reports = async (body: string, sinkType = 'xss', lang: 'javascript' | 'typescript' = 'javascript') => {
  const ir = await analyze(route(body), lang === 'javascript' ? 'r.js' : 'r.ts', lang);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === sinkType);
};

const RAW = 'req.query.q';
const ESCAPED = 'escapeHtml(req.query.q)';

/** A filled array, then a sink line that reads it beside locals. */
const joined = (pushed: string, decls: string, sink: string, init = 'const parts = [];') =>
  `  ${init}\n${decls}\n  parts.push(${pushed});\n  ${sink}`;

const XSS_SHAPES: Array<[string, string, string]> = [
  ['a local after the join', "  const tail = '</ul>';", "res.send(parts.join('') + tail);"],
  ['a local before the join', "  const head = '<ul>';", "res.send(head + parts.join(''));"],
  ['locals on both sides', "  const head = '<ul>';\n  const tail = '</ul>';", "res.send(head + parts.join('') + tail);"],
  ['two locals after the join', "  const a = '<b>';\n  const b = '</b>';", "res.send(parts.join('') + a + b);"],
  ['a template with a local after', "  const tail = '</ul>';", "res.send(`${parts.join('')}${tail}`);"],
  ['a template with a local before', "  const head = '<ul>';", "res.send(`${head}${parts.join('')}`);"],
  ['a local built with +=', "  let h = '<p>';\n  h += 'x';", "res.send(parts.join('') + h);"],
  ['a local built with += before', "  let h = '<p>';\n  h += 'x';", "res.send(h + parts.join(''));"],
  ['res.write', "  const tail = '</ul>';", "res.write(parts.join('') + tail);\n  res.end();"],
  ['res.end', "  const tail = '</ul>';", "res.end(parts.join('') + tail);"],
];

describe('#1770 every operand of a + argument reaches the sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('a raw value in the array reports', () => {
    for (const [name, decls, sink] of XSS_SHAPES) {
      it(name, async () => {
        expect(await reports(joined(RAW, decls, sink))).toBe(true);
      });
    }

    it('the local declared after the push', async () => {
      expect(await reports(`  const parts = [];\n  parts.push(${RAW});\n  const tail = '</ul>';\n  res.send(parts.join('') + tail);`)).toBe(true);
    });

    it('let, unshift, a non-empty array, a value inside a string', async () => {
      const tail = "  const tail = '</ul>';";
      const sink = "res.send(parts.join('') + tail);";
      expect(await reports(joined(RAW, tail, sink, 'let parts = [];'))).toBe(true);
      expect(await reports(joined(RAW, tail, sink).replace('parts.push(', 'parts.unshift('))).toBe(true);
      expect(await reports(joined(RAW, tail, sink, "const parts = ['<ul>'];"))).toBe(true);
      expect(await reports(joined(`'<li>' + ${RAW} + '</li>'`, tail, sink))).toBe(true);
    });

    it('typescript', async () => {
      expect(await reports(joined(RAW, "  const tail: string = '</ul>';", "res.send(parts.join('') + tail);", 'const parts: string[] = [];'), 'xss', 'typescript')).toBe(true);
    });

    it('a call result beside a local, not only an array', async () => {
      expect(await reports(`  const tail = '</ul>';\n  const q = ${RAW};\n  res.send(q.trim() + tail);`)).toBe(true);
      expect(await reports(`  const tail = '</ul>';\n  const q = ${RAW};\n  res.send(escapeHtml(tail) + q);`)).toBe(true);
    });
  });

  describe('other sinks', () => {
    const cases: Array<[string, string, string]> = [
      ['command_injection', "  const tail = ' -l';", "exec(parts.join(' ') + tail);"],
      ['code_injection', "  const tail = ';';", "eval(parts.join('') + tail);"],
      ['open_redirect', "  const tail = '/home';", "res.redirect(parts.join('') + tail);"],
      ['path_traversal', "  const tail = '.txt';", "fs.readFileSync(parts.join('/') + tail);"],
    ];
    for (const [type, decls, sink] of cases) {
      it(`${type} reports`, async () => {
        expect(await reports(joined(RAW, decls, sink), type)).toBe(true);
      });
    }
  });

  describe('an array of literals, numbers or escaped values stays clean', () => {
    for (const pushed of ["'<li>a</li>'", '42', 'parseInt(req.query.n, 10)', ESCAPED]) {
      for (const [name, decls, sink] of XSS_SHAPES) {
        it(`${pushed}: ${name}`, async () => {
          expect(await reports(joined(pushed, decls, sink))).toBe(false);
        });
      }
    }

    it('an escaped value pushed through a local', async () => {
      expect(await reports(`  const parts = [];\n  const tail = '</ul>';\n  const q = ${ESCAPED};\n  parts.push(q);\n  res.send(parts.join('') + tail);`)).toBe(false);
    });

    it('a constant array that is never changed', async () => {
      expect(await reports("  const parts = ['<li>a</li>', '<li>b</li>'];\n  const tail = '</ul>';\n  res.send(parts.join('') + tail);")).toBe(false);
    });
  });

  describe('an operand escaped on the sink line stays clean', () => {
    for (const sink of ['res.send(escapeHtml(q) + tail);', 'res.send(tail + escapeHtml(q));', 'res.send(`${escapeHtml(q)}${tail}`);']) {
      it(sink, async () => {
        expect(await reports(`  const tail = '</ul>';\n  const q = ${RAW};\n  ${sink}`)).toBe(false);
      });
    }
  });
});
