/**
 * cognium-dev#1926 — a same-origin literal redirect on one row must not hide a
 * tainted redirect continued on the next row.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const CODE = `const app = require("express")();
app.get("/r", (req, res) => {
  res.redirect("/a/");
  res
  .redirect(req.query.next);
});
`;

describe('cognium-dev #1926 chained redirect rows', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports open_redirect for the continued tainted redirect', async () => {
    const r = await analyze(CODE, 'app.js', 'javascript');
    const flows = (r.taint.flows ?? []).filter(f => f.sink_type === 'open_redirect');
    expect(flows.length).toBeGreaterThan(0);
  });
});