/**
 * cognium-dev#2017: after #2005, path_traversal/xss must not be lost when a
 * one-line handler sanitizes once and uses the raw value again on the same row.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HEADER = `const express = require('express');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const app = express();
`;

async function sinkTypes(body: string): Promise<string[]> {
  const code = `${HEADER}app.get('/f', (req, res) => { ${body} });\n`;
  const ir = await analyze(code, 'app.js', 'javascript');
  return [...new Set((ir.taint.flows ?? []).map((f) => f.sink_type))];
}

const ROWS_INLINE = [
  {
    body: "const f = path.basename(req.query.name); res.send(fs.readFileSync('/d/' + req.query.name));",
    types: ['path_traversal', 'xss'],
  },
  {
    body: "res.send(fs.readFileSync(path.basename(req.query.name))); fs.unlinkSync('/d/' + req.query.name);",
    types: ['path_traversal', 'xss'],
  },
  {
    body: "res.send(path.basename(req.query.name) + fs.readFileSync('/d/' + req.query.name));",
    types: ['path_traversal', 'xss'],
  },
  {
    body: "res.sendFile('/d/' + req.query.name); res.send(path.basename(req.query.name));",
    types: ['path_traversal', 'xss'],
  },
  {
    body: "axios.get('http://h/' + encodeURIComponent(req.query.name)); res.send(req.query.name);",
    types: ['xss'],
  },
] as const;

const ROWS_ALIAS = ROWS_INLINE.map(({ body, types }) => ({
  body: body
    .replace(/req\.query\.name/g, 'n')
    .replace(/^/, 'const n = req.query.name; '),
  types,
}));

describe('#2017: sanitize once then raw on the same one-line handler', () => {
  it.each([...ROWS_INLINE, ...ROWS_ALIAS])('$body', async ({ body, types }) => {
    const got = await sinkTypes(body);
    for (const t of types) {
      expect(got).toContain(t);
    }
    if (!types.includes('path_traversal')) {
      expect(got).not.toContain('path_traversal');
    }
  });
});