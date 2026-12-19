/**
 * precision phase 1 — sink scope and CWE metadata fixes.
 *  - the classless browser-DOM `setAttribute` XSS sink is JS/TS only, so Java
 *    `request.setAttribute` (a request-attribute write) is not XSS;
 *  - `Object.assign(target, req.body)` is CWE-915 (mass assignment); deep merges
 *    stay CWE-1321;
 *  - a cookie set without HttpOnly also reports CWE-1004.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { DEFAULT_SINKS } from '../../src/analysis/config-loader.js';

describe('precision phase 1 metadata', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('Java request.setAttribute is not an XSS sink', async () => {
    const code = `
import jakarta.servlet.http.*;
public class A {
  public void doGet(HttpServletRequest req, HttpServletResponse res) {
    String name = req.getParameter("name");
    req.setAttribute("name", name);
  }
}`;
    const ir = await analyze(code, 'A.java', 'java');
    const xss = (ir.taint?.flows ?? []).filter(f => f.sink_type === 'xss');
    expect(xss).toHaveLength(0);
  });

  it('the classless DOM setAttribute XSS sink stays on for JS/TS only', () => {
    const dom = DEFAULT_SINKS.filter(s => s.method === 'setAttribute' && s.type === 'xss' && !s.class);
    expect(dom).toHaveLength(1);
    expect(dom[0].languages).toEqual(['javascript', 'typescript']);
  });

  it('Object.assign(target, req.body) is CWE-915; _.merge stays CWE-1321', async () => {
    const code = `
const express = require('express');
const _ = require('lodash');
const app = express();
app.post('/u', (req, res) => {
  const user = {};
  Object.assign(user, req.body);
  const cfg = {};
  _.merge(cfg, req.body);
  res.json(user);
});
`;
    const ir = await analyze(code, 'u.js', 'javascript');
    const sinks = (ir.taint?.sinks ?? []).filter(s => s.type === 'mass_assignment');
    const byLine = new Map(sinks.map(s => [s.line, s.cwe]));
    expect(byLine.get(7)).toBe('CWE-915');
    expect(byLine.get(9)).toBe('CWE-1321');
  });

  it('cookie without HttpOnly reports CWE-614 and CWE-1004', async () => {
    const code = `
const express = require('express');
const app = express();
app.get('/login', (req, res) => {
  res.cookie('session', req.query.uid);
  res.send('ok');
});
`;
    const ir = await analyze(code, 'c.js', 'javascript');
    const f = (ir.findings ?? []).filter(x => x.line === 5);
    const cwes = new Set(f.map(x => x.cwe));
    expect(cwes.has('CWE-614')).toBe(true);
    expect(cwes.has('CWE-1004')).toBe(true);
  });

  it('cookie with httpOnly but no secure reports CWE-614 only', async () => {
    const code = `
const express = require('express');
const app = express();
app.get('/login', (req, res) => {
  res.cookie('session', req.query.uid, { httpOnly: true });
  res.send('ok');
});
`;
    const ir = await analyze(code, 'd.js', 'javascript');
    const f = (ir.findings ?? []).filter(x => x.line === 5);
    const cwes = new Set(f.map(x => x.cwe));
    expect(cwes.has('CWE-614')).toBe(true);
    expect(cwes.has('CWE-1004')).toBe(false);
  });
});
