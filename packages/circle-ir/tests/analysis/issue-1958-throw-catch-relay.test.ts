/**
 * cognium-dev#1958 — throw/catch relay: `catch (e)` after `throw new Error(cmd)`
 * must let `e.message` carry `cmd` into a helper sink (#1823 reach).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = [
  "const express = require('express');",
  "const { exec } = require('child_process');",
  'const app = express();',
  '',
].join('\n');

async function analyzeHelper(helper: string) {
  const code = `${HEAD}${helper}\napp.get('/x/:cmd', (req, res) => {\n  const cmd = req.params.cmd;\n  h(cmd);\n  res.json({});\n});\n`;
  return analyze(code, 't.js', 'javascript');
}

async function cmdFlows(helper: string): Promise<number> {
  const r = await analyzeHelper(helper);
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').length;
}

describe('#1958 throw new Error(param) into catch binding', () => {
  it('reports command_injection when the sink reads e.message', async () => {
    const helper = `function h(cmd) {
  try { throw new Error(cmd); } catch (e) { exec('ls ' + e.message); }
}`;
    expect(await cmdFlows(helper)).toBeGreaterThan(0);
  });
});