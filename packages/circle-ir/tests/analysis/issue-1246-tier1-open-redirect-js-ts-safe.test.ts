/**
 * cognium-dev #1246 — Tier-1 JavaScript / TypeScript open_redirect safe mirrors
 * (`javascript-vuln-demo` flow/tier1/open_redirect V01 host-guard and V09
 * relative-prefix shapes). Gates-nightly listed these cells as clean→FP on
 * 4.20.0; guard on current main.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const openRedirectFlows = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect' && !f.sanitized);

const openRedirectFindings = (ir: Awaited<ReturnType<typeof analyze>>) =>
  (ir.findings ?? []).filter((f) => f.type === 'open_redirect');

const route = (body: string[]) =>
  [
    'const express = require("express");',
    'const ALLOWED_HOSTS = new Set(["app.example.com"]);',
    'const app = express();',
    'app.get("/go", (req, res) => {',
    '  const nxt = String(req.query.next || "");',
    ...body.map((l) => `  ${l}`),
    '});',
    'module.exports = app;',
  ].join('\n');

const v01HostGuardSafe = route([
  'const host = new URL(nxt, "https://app.example.com").hostname;',
  'if (ALLOWED_HOSTS.has(host)) {',
  '  res.redirect(nxt);',
  '} else {',
  '  res.redirect("/home");',
  '}',
]);

const v09RelativeLocalSafe = route([
  'if (nxt.startsWith("/") && !nxt.startsWith("//") && !nxt.startsWith("/\\\\")) {',
  '  res.redirect(nxt);',
  '} else {',
  '  res.redirect("/");',
  '}',
]);

const v01Tp = route(['res.redirect(nxt);']);

const tsRoute = (body: string[]) =>
  [
    'import express, { type Request, type Response } from "express";',
    'const ALLOWED_HOSTS = new Set(["app.example.com"]);',
    'const app = express();',
    'app.get("/go", (req: Request, res: Response) => {',
    '  const nxt = String(req.query.next || "");',
    ...body.map((l) => `  ${l}`),
    '});',
    'export default app;',
  ].join('\n');

const langs: Array<{
  label: string;
  file: string;
  lang: 'javascript' | 'typescript';
  hostSafe: string;
  relativeSafe: string;
  tp: string;
}> = [
  {
    label: 'javascript',
    file: 'V01BaselineSafe.js',
    lang: 'javascript',
    hostSafe: v01HostGuardSafe,
    relativeSafe: v09RelativeLocalSafe,
    tp: v01Tp,
  },
  {
    label: 'typescript',
    file: 'V01BaselineSafe.ts',
    lang: 'typescript',
    hostSafe: tsRoute([
      'const host = new URL(nxt, "https://app.example.com").hostname;',
      'if (ALLOWED_HOSTS.has(host)) {',
      '  res.redirect(nxt);',
      '} else {',
      '  res.redirect("/home");',
      '}',
    ]),
    relativeSafe: tsRoute([
      'if (nxt.startsWith("/") && !nxt.startsWith("//") && !nxt.startsWith("/\\\\")) {',
      '  res.redirect(nxt);',
      '} else {',
      '  res.redirect("/");',
      '}',
    ]),
    tp: tsRoute(['res.redirect(nxt);']),
  },
];

describe('#1246 tier-1 JavaScript / TypeScript open_redirect safe mirrors', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  for (const { label, file, lang, hostSafe, relativeSafe, tp } of langs) {
    describe(label, () => {
      it('V01 host allow-list guard stays clean', async () => {
        const ir = await analyze(hostSafe, file, lang);
        expect(openRedirectFlows(ir)).toEqual([]);
        expect(openRedirectFindings(ir)).toEqual([]);
      });

      it('V09 same-origin relative prefix guard stays clean', async () => {
        const ir = await analyze(relativeSafe, file.replace('V01', 'V09'), lang);
        expect(openRedirectFlows(ir)).toEqual([]);
        expect(openRedirectFindings(ir)).toEqual([]);
      });

      it('recall: unguarded res.redirect still reports open_redirect', async () => {
        const ir = await analyze(tp, file.replace('Safe', 'Tp'), lang);
        expect(openRedirectFlows(ir).length + openRedirectFindings(ir).length).toBeGreaterThan(0);
      });
    });
  }
});