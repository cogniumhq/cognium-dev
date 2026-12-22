/**
 * cognium-dev #1636 — query-driven arrays mapped with per-element escapeHtml
 * into Express `res.send` must not report XSS on the collection.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const xssLines = async (code: string): Promise<number[]> => {
  const ir = await analyze(code, 'app.js', 'javascript');
  return [...new Set(ir.taint.flows.filter((f) => f.sink_type === 'xss').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
};

const MAP_HANDLER = `const express = require('express');
const app = express();
function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
app.get('/names', (req, res) => {
  const names = String(req.query.names || '').split(',');
  res.send('<ul>' + names.map((n) => '<li>' + escapeHtml(n) + '</li>').join('') + '</ul>');
});
`;

const LOOP_HANDLER = `const express = require('express');
const app = express();
function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
app.get('/names', (req, res) => {
  const names = String(req.query.names || '').split(',');
  let html = '<ul>';
  for (const n of names) {
    html += '<li>' + escapeHtml(n) + '</li>';
  }
  html += '</ul>';
  res.send(html);
});
`;

const RAW_MAP = `const express = require('express');
const app = express();
app.get('/names', (req, res) => {
  const names = String(req.query.names || '').split(',');
  res.send('<ul>' + names.map((n) => '<li>' + n + '</li>').join('') + '</ul>');
});
`;

describe('JS map + escapeHtml Express XSS (#1636)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('map with escapeHtml per element is clean', async () => {
    expect(await xssLines(MAP_HANDLER)).toEqual([]);
  });

  it('for-loop with escapeHtml stays clean', async () => {
    expect(await xssLines(LOOP_HANDLER)).toEqual([]);
  });

  it('map without encoding still reports XSS', async () => {
    expect(await xssLines(RAW_MAP)).toEqual([5]);
  });
});