/**
 * cognium-dev#1765: a request value read into a local, pushed into an array
 * and sent as the joined string was not reported.
 *
 * The JS/TS xss sink filter keeps a sink only when its line names a local
 * the file derives from a request value (`buildJavaScriptTaintedVars`). That
 * scan followed `x = …` and `x += …` but not `parts.push(q)`, nor a loop
 * variable over a derived array, so `res.send(parts.join(''))` lost its sink
 * before the flow was looked for. With the value pushed straight from the
 * request no local is derived at all, and the sink was kept.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const handler = (body: string) => `const express = require('express');
const escapeHtml = require('escape-html');
const fs = require('fs');
const { exec } = require('child_process');
const app = express();
app.get('/x', (req, res) => {
${body}
});
`;

const flowsOf = async (code: string, sinkType: string, file = 'x.js') =>
  ((await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript')).taint.flows ?? [])
    .filter((f) => f.sink_type === sinkType);

const reports = async (body: string, sinkType = 'xss') => (await flowsOf(handler(body), sinkType)).length > 0;

describe('#1765 a request value pushed through a local reaches the joined sink', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('reports', () => {
    const shapes: Array<[string, string]> = [
      ['const local, push', "  const parts = [];\n  const q = req.query.q;\n  parts.push(q);\n  res.send(parts.join(''));"],
      ['let local, push', "  const parts = [];\n  let q = req.query.q;\n  parts.push(q);\n  res.send(parts.join(''));"],
      ['unshift', "  const parts = [];\n  const q = req.query.q;\n  parts.unshift(q);\n  res.send(parts.join(''));"],
      ['let array', "  let parts = [];\n  const q = req.query.q;\n  parts.push(q);\n  res.send(parts.join(''));"],
      ['an array that starts non-empty', "  const parts = ['<ul>'];\n  const q = req.query.q;\n  parts.push(q);\n  res.send(parts.join(''));"],
      ['the value inside a string', "  const parts = [];\n  const q = req.query.q;\n  parts.push('<li>' + q + '</li>');\n  res.send(parts.join(''));"],
      ['the value in a template literal', "  const parts = [];\n  const q = req.query.q;\n  parts.push(`<li>${q}</li>`);\n  res.send(parts.join(''));"],
      ['a push in a one-line loop', "  const parts = [];\n  const q = req.query.q;\n  for (let i = 0; i < 3; i++) parts.push(q);\n  res.send(parts.join(''));"],
      ['a loop variable over a derived array', "  const parts = [];\n  const items = String(req.query.q).split(',');\n  for (const p of items) {\n    parts.push(p);\n  }\n  res.send(parts.join(''));"],
      ['the joined text in a local', "  const parts = [];\n  const q = req.query.q;\n  parts.push(q);\n  const html = parts.join('');\n  res.send(html);"],
      ['the joined text inside markup', "  const parts = [];\n  const q = req.query.q;\n  parts.push(q);\n  res.send('<p>' + parts.join(', ') + '</p>');"],
      ['res.write', "  const parts = [];\n  const q = req.query.q;\n  parts.push(q);\n  res.write(parts.join(''));\n  res.end();"],
    ];
    for (const [label, body] of shapes) {
      it(label, async () => {
        expect(await reports(body)).toBe(true);
      });
    }

    it('TypeScript, typed array', async () => {
      const code = `import express, { Request, Response } from 'express';
const app = express();
app.get('/x', (req: Request, res: Response) => {
  const parts: string[] = [];
  const q = String(req.query.q);
  parts.push(q);
  res.send(parts.join(''));
});
`;
      expect((await flowsOf(code, 'xss', 'x.ts')).length).toBeGreaterThan(0);
    });

    it('command and path sinks, which this filter does not judge, still report', async () => {
      expect(await reports("  const parts = ['ls'];\n  const q = req.query.q;\n  parts.push(q);\n  exec(parts.join(' '));\n  res.end();", 'command_injection')).toBe(true);
      expect(await reports("  const parts = ['/data'];\n  const q = req.query.q;\n  parts.push(q);\n  fs.readFileSync(parts.join('/'));\n  res.end();", 'path_traversal')).toBe(true);
    });
  });

  describe('stays unreported', () => {
    const shapes: Array<[string, string]> = [
      ['only literals pushed', "  const parts = [];\n  const q = req.query.q;\n  parts.push('a');\n  parts.push('b');\n  console.log(q);\n  res.send(parts.join(''));"],
      ['only numbers pushed', "  const parts = [];\n  const q = req.query.q;\n  parts.push(1, 2);\n  parts.push(q.length);\n  res.send(parts.join(','));"],
      ['an escaped value pushed', "  const parts = [];\n  const q = req.query.q;\n  parts.push(escapeHtml(q));\n  res.send(parts.join(''));"],
      ['an escaped local pushed', "  const parts = [];\n  const q = escapeHtml(req.query.q);\n  parts.push(q);\n  res.send(parts.join(''));"],
      ['escaped values pushed in a loop', "  const parts = [];\n  const items = String(req.query.q).split(',');\n  for (const p of items) parts.push(escapeHtml(p));\n  res.send(parts.join(''));"],
      ['a constant array never changed', "  const parts = ['a', 'b'];\n  const q = req.query.q;\n  console.log(q);\n  res.send(parts.join(''));"],
      ['the value pushed into another array', "  const parts = [];\n  const other = [];\n  const q = req.query.q;\n  other.push(q);\n  parts.push('x');\n  res.send(parts.join(''));"],
    ];
    for (const [label, body] of shapes) {
      it(label, async () => {
        expect(await reports(body)).toBe(false);
      });
    }
  });
});
