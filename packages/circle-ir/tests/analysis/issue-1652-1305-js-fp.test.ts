/**
 * cognium-dev#1652 / #1305 — JS/TS false positives.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const flows = async (code: string, file = 'app.ts') =>
  (await analyze(code, file, file.endsWith('.ts') ? 'typescript' : 'javascript')).taint.flows ?? [];

describe('#1652 / #1305 JS/TS false positives', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('#1652: env.get() on a local Map is not a Python os.environ read', async () => {
    const code = `
function merge(a, b) { return Object.assign({}, a, b); }
export class Walker {
  eval(n) { return { n }; }
  run(nodes, last) {
    const env = new Map();
    for (const name of nodes) env.set(name, merge(last ? env.get(name) : null, this.eval(name)));
    return merge(env.get('a'), this.eval('b'));
  }
}
`;
    const r = await analyze(code, 'walker.ts', 'typescript');
    expect(r.taint.sources.filter((s) => s.type === 'env_input')).toEqual([]);
    expect((r.taint.flows ?? []).filter((f) => f.sink_type === 'code_injection' || f.sink_type === 'prototype_pollution')).toEqual([]);
  });

  it('#1652: os.environ.get stays a Python env source', async () => {
    const r = await analyze(`import os\nv = os.environ.get("X")\n`, 'a.py', 'python');
    expect(r.taint.sources.some((s) => s.type === 'env_input')).toBe(true);
  });

  it('#1305 E2: a handler callback is not a request read on its call line', async () => {
    const got = await flows(`
import express from 'express';
const app = express();
app.post('/run', async (req, res) => {
  const started = Date.now();
  const body = req.body;
  console.log(\`done in \${Date.now() - started} ms\`);
  console.log('size', Number(body.size));
  try {
    await work(body.task);
  } catch (e) {
    console.error('failed:', e instanceof Error ? e.message : 'unknown');
  }
  res.end();
});
app.post('/raw', (req, res) => {
  console.log('name:', req.body.name);
  res.end();
});
async function work(t: string) { if (!t) throw new Error('no task'); }
`);
    const logs = got.filter((f) => f.sink_type === 'log_injection');
    expect([...new Set(logs.map((f) => f.sink_line))]).toEqual([17]);
  });

  it('#1305 E1: argv spawn of a fixed program is not command injection; shell: true is', async () => {
    const got = await flows(`
import { spawn } from 'node:child_process';
import express from 'express';
const app = express();
app.get('/log', (req, res) => {
  const ref = String(req.query.ref);
  spawn('git', ['log', '--oneline', ref]).stdout.pipe(res);
});
app.get('/shell', (req, res) => {
  spawn('git', ['log', String(req.query.ref)], { shell: true }).stdout.pipe(res);
});
`);
    const cmd = got.filter((f) => f.sink_type === 'command_injection');
    expect([...new Set(cmd.map((f) => f.sink_line))]).toEqual([10]);
  });

  it('#1305 E3: Map#get on a local named http is not a module side effect', async () => {
    const code = `
const { test } = require('node:test');
const assert = require('node:assert');
const http = new Map([['port', 80]]);
test('reads port', () => {
  assert.equal(http.get('port'), 80);
});
http.get('port');
`;
    const r = await analyze(code, 'registry.test.js', 'javascript');
    expect(r.findings?.filter((f) => f.rule_id === 'module-side-effect') ?? []).toEqual([]);
  });

  it('#1305 E4: resolve + startsWith and absolute + .. guards are credited', async () => {
    const got = await flows(`
import express from 'express';
import path from 'node:path';
import { readFileSync, createReadStream } from 'node:fs';
const app = express();
const BASE = path.resolve('/srv/files');
app.get('/a', (req, res) => {
  const target = path.resolve(BASE, String(req.query.p));
  if (!target.startsWith(BASE + path.sep)) {
    res.status(400).end();
    return;
  }
  res.type('text').send(readFileSync(target, 'utf8'));
});
app.get('/b', (req, res) => {
  const rel = String(req.query.p);
  if (path.isAbsolute(rel) || rel.split(/[\\\\/]/).includes('..')) {
    return res.status(400).end();
  }
  createReadStream(path.join(BASE, rel)).pipe(res);
});
app.get('/bad', (req, res) => {
  createReadStream(path.join(BASE, String(req.query.p))).pipe(res);
});
`);
    expect([...new Set(got.filter((f) => f.sink_type === 'path_traversal').map((f) => f.sink_line))]).toEqual([23]);
  });
});
