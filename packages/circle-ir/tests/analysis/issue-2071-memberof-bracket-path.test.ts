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

describe('#2071: memberOf bracket property paths', () => {
  it('analyses last-element read without throwing and reports XSS', async () => {
    const ir = await analyze(TP, 'app.js', 'javascript');
    expect(ir.taint.flows?.some((f) => f.sink_type === 'xss')).toBe(true);
  });

  it('does not report XSS when the list element is a fixed literal', async () => {
    const ir = await analyze(SAFE, 'app.js', 'javascript');
    expect(ir.taint.flows?.some((f) => f.sink_type === 'xss')).toBe(false);
  });
});