/**
 * cognium-dev#2071: memberOf must not throw when a property path contains brackets.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const TP = `const express = require('express');
const app = express();
function wrap(v) { return String(v); }
app.get('/', (req, res) => {
  const el = req.query;
  res.send(wrap(el.items[el.items.length - 1].name));
});
`;

const SAFE = `const express = require('express');
const app = express();
function wrap(v) { return String(v); }
app.get('/', (req, res) => {
  const el = { items: [{ name: 'fixed' }] };
  res.send(wrap(el.items[el.items.length - 1].name));
});
`;

const DYNAMIC_INDEX = `const express = require('express');
const app = express();
let i = 0;
app.get('/', (req, res) => {
  const q = req.query;
  const el = q;
  el.rows[i] = 'x';
  i++;
  res.send(el.rows[i].name);
});
`;

describe('#2071: memberOf bracket property paths', () => {
  it('analyses last-element read without throwing and reports XSS', async () => {
    const ir = await analyze(TP, 'app.js', 'javascript');
    expect(ir.taint.flows?.some((f) => f.sink_type === 'xss')).toBe(true);
  });

  it('does not report XSS when the list element is a fixed literal', async () => {
    const ir = await analyze(SAFE, 'app.js', 'javascript');
    expect(ir.taint.flows?.some((f) => f.sink_type === 'xss')).toBe(false);
  });

  it('still reports XSS when a literal is written at a moving index', async () => {
    const ir = await analyze(DYNAMIC_INDEX, 'app.js', 'javascript');
    expect(ir.taint.flows?.some((f) => f.sink_type === 'xss')).toBe(true);
  });
});