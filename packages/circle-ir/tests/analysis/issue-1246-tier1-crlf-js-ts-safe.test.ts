/**
 * cognium-dev #1246 — Tier-1 JavaScript / TypeScript `crlf` safe mirrors
 * (gates-nightly taint-coverage clean→FP rows for crlf/js and crlf/ts).
 * Guards current `main` behavior for allow-listed redirects, URL-encoded
 * header values, and cookie serialization (CWE-113).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const crlfFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'crlf' && !f.sanitized);

const route = (body: string[]) =>
  [
    'const express = require("express");',
    'const ALLOWED = new Set(["/home", "/profile", "/settings"]);',
    'const app = express();',
    'app.get("/hdr", (req, res) => {',
    '  const val = String(req.query.v || "");',
    ...body.map((l) => `  ${l}`),
    '});',
    'module.exports = app;',
  ].join('\n');

const setHasRedirectSafe = route([
  'if (ALLOWED.has(val)) {',
  '  res.redirect(val);',
  '} else {',
  '  res.redirect("/");',
  '}',
]);

const encodeRedirectSafe = route([
  'const safe = encodeURIComponent(val);',
  'res.redirect("https://app.example.com/landing?next=" + safe);',
]);

const cookieSafe = route(['res.cookie("sess", val, { httpOnly: true });']);

const encodedHeaderSafe = route([
  'res.setHeader("X-Custom", encodeURIComponent(val));',
]);

const bareRedirectTp = route(['res.redirect(val);']);

const tsCases = (jsBody: string[]) => {
  const inner = jsBody.join('\n  ');
  return [
    'import express, { type Request, type Response } from "express";',
    'const ALLOWED = new Set(["/home", "/profile", "/settings"]);',
    'const app = express();',
    'app.get("/hdr", (req: Request, res: Response) => {',
    '  const val = String(req.query.v || "");',
    `  ${inner}`,
    '});',
    'export default app;',
  ].join('\n');
};

describe('#1246 tier-1 crlf js/ts safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const jsSafe: Array<[string, string]> = [
    ['Set.has redirect allow-list', setHasRedirectSafe],
    ['encodeURIComponent before redirect', encodeRedirectSafe],
    ['res.cookie serialization', cookieSafe],
    ['encodeURIComponent on setHeader value', encodedHeaderSafe],
  ];

  for (const [label, code] of jsSafe) {
    it(`javascript stays clean: ${label}`, async () => {
      const ir = await analyze(code, 'crlf_safe.js', 'javascript');
      expect(crlfFlows(ir)).toEqual([]);
    });
  }

  it('javascript recall: bare redirect still emits crlf', async () => {
    const ir = await analyze(bareRedirectTp, 'crlf_tp.js', 'javascript');
    expect(crlfFlows(ir).length).toBeGreaterThan(0);
  });

  const tsBodies: Array<[string, string[]]> = [
    ['Set.has redirect allow-list', [
      'if (ALLOWED.has(val)) {',
      '  res.redirect(val);',
      '} else {',
      '  res.redirect("/");',
      '}',
    ]],
    ['encodeURIComponent on setHeader value', [
      'res.setHeader("X-Custom", encodeURIComponent(val));',
    ]],
  ];

  for (const [label, body] of tsBodies) {
    it(`typescript stays clean: ${label}`, async () => {
      const ir = await analyze(tsCases(body), 'crlf_safe.ts', 'typescript');
      expect(crlfFlows(ir)).toEqual([]);
    });
  }

  it('typescript recall: bare redirect still emits crlf', async () => {
    const ir = await analyze(tsCases(['res.redirect(val);']), 'crlf_tp.ts', 'typescript');
    expect(crlfFlows(ir).length).toBeGreaterThan(0);
  });
});