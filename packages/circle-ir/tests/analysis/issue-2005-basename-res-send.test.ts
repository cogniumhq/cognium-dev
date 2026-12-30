/**
 * cognium-dev#2005: path.basename inside res.send(fs.readFileSync(…)) on one
 * line must not report path_traversal; un-sanitized joins still do.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HEADER = `const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
`;

async function sinkTypes(body: string): Promise<string[]> {
  const code = `${HEADER}app.get('/file', (req, res) => { ${body} });\n`;
  const ir = await analyze(code, 'app.js', 'javascript');
  return [...new Set((ir.taint.flows ?? []).map((f) => f.sink_type))];
}

const SAFE = [
  "res.send(fs.readFileSync(path.join('/data', path.basename(req.query.name))));",
  "res.send(fs.readFileSync(path.join('/data', path.basename(req.params.name))));",
  "res.send(fs.readFileSync('/data/' + path.basename(req.query.name)));",
  "res.send(fs.readFileSync(path.join('/data', String(parseInt(req.query.name)))));",
];

describe('#2005: basename inside res.send(readFileSync(…)) on one line', () => {
  it.each(SAFE)('no path_traversal: %s', async (body) => {
    const types = await sinkTypes(body);
    expect(types).not.toContain('path_traversal');
  });

  it('still reports path_traversal without basename', async () => {
    const types = await sinkTypes(
      "res.send(fs.readFileSync(path.join('/data', req.query.name)));",
    );
    expect(types).toContain('path_traversal');
  });

  it('may still report xss on the sanitized row', async () => {
    const types = await sinkTypes(SAFE[0]!);
    expect(types).toContain('xss');
  });
});