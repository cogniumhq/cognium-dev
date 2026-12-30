/**
 * cognium-dev#2019: one-line handlers with callbacks must keep sinks when a
 * sanitizer-like conversion runs once but raw value is used in another call.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HEADER = `const express = require('express');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const cp = require('child_process');
const db = require('./db');
const app = express();
`;

async function sinkTypes(body: string): Promise<string[]> {
  const code = `${HEADER}app.get('/f', (req, res) => { ${body} });\n`;
  const ir = await analyze(code, 'app.js', 'javascript');
  return [...new Set((ir.taint.flows ?? []).map((f) => f.sink_type))];
}

const N = 'req.query.name';
const B = "req.query['name']";

describe('#2019: callback one-line handlers', () => {
  it.each([
    { body: `const i = parseInt(${N}); cp.exec('ls ' + ${N}, (e, r) => res.send(r));`, types: ['command_injection'] },
    { body: `const i = parseInt(${B}); cp.exec('ls ' + ${B}, (e, r) => res.send(r));`, types: ['command_injection'] },
    { body: `const i = parseInt(${N}); db.query('select ' + ${N}, (e, r) => res.send(r));`, types: ['sql_injection'] },
    { body: `const i = encodeURIComponent(${N}); axios.get(${N}).then(r => res.send(r.data));`, types: ['ssrf'] },
    { body: `const f = path.basename(${N}); fs.readFile('/d/' + ${N}, (e, d) => res.send(d));`, types: ['path_traversal'] },
    { body: `const f = path.basename(${N}); fs.readFile(path.join('/d', ${N}), (e, d) => res.send(d));`, types: ['path_traversal'] },
  ])('$body', async ({ body, types }) => {
    const got = await sinkTypes(body);
    for (const t of types) {
      expect(got).toContain(t);
    }
  });
});