/**
 * cognium-dev#2052 — closed block comments on the same line must not hide sinks.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { isNonExecutableSourceLine } from '../../src/analysis/non-executable-lines.js';

const vulnerable = `const { exec } = require('child_process');
const express = require('express');
const app = express();
function h(req, res) {
  /* c */ exec('ls ' + req.query.d);
}
app.get('/x', h);
`;

describe('issue #2052 block comment prefix on executable line', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('does not treat code after a closed same-line block comment as non-executable', () => {
    expect(isNonExecutableSourceLine(vulnerable, 5, 'javascript')).toBe(false);
    expect(isNonExecutableSourceLine('  /* only */', 1, 'javascript')).toBe(true);
  });

  it('reports command_injection for named handler with /* c */ before exec', async () => {
    const r = await analyze(vulnerable, 'app.js', 'javascript');
    const lines = [
      ...new Set(
        (r.taint.flows ?? [])
          .filter((f) => f.sink_type === 'command_injection')
          .map((f) => f.sink_line),
      ),
    ].sort((a, b) => a - b);
    expect(lines).toEqual([5]);
  });
});