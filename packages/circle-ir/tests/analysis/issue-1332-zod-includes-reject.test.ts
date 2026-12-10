/**
 * cognium-dev#1332 — Stage 15f1 reject guards beyond `/^…$/.test(x)`:
 * a zod `z.string().regex(/^…$/).safeParse(x)` + `if (!p.success) return`,
 * and a literal string-array `if (!["a", "b"].includes(x)) return`.
 * BenchProctor express_ts safe cmdi / xpathi shapes.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

describe('cognium-dev #1332 zod safeParse and array-includes reject guards', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const flowsOf = (r: Awaited<ReturnType<typeof analyze>>, type: string) =>
    (r.taint.flows ?? []).filter(f => f.sink_type === type);

  it('safe cmdi: zod anchored regex safeParse + return, sink uses parsed.data', async () => {
    const code = `
import * as childProcess from 'child_process';
import * as zod from 'zod';
export function handlerZodSafe(req, res) {
  const userInput = req.query.name || '';
  const value = userInput != null ? userInput : '';
  const result = zod.z.string().regex(/^[a-zA-Z0-9 _.%\\-]+$/).safeParse(value);
  if (!result.success) { res.status(400).json({ error: 'invalid' }); return; }
  const cleaned = result.data;
  childProcess.execSync('echo ' + cleaned);
}`;
    const r = await analyze(code, 'cmdi-zod-safe.ts', 'typescript');
    expect(flowsOf(r, 'command_injection')).toHaveLength(0);
  });

  it('safe xpathi: zod anchored regex safeParse + return', async () => {
    const code = `
import xpath from 'xpath';
import { z } from 'zod';
export function handlerZodXpathSafe(req, res, xmlDoc) {
  const value = String(req.cookies.token).replace(/\\u0000/g, '');
  const result = z.string().regex(/^[a-zA-Z0-9_\\-]+$/).safeParse(value);
  if (!result.success) {
    res.status(400).json({ error: 'invalid' });
    return;
  }
  const cleaned = result.data;
  xpath.select("//user[name='" + cleaned + "']", xmlDoc);
}`;
    const r = await analyze(code, 'xpath-zod-safe.ts', 'typescript');
    expect(flowsOf(r, 'xpath_injection')).toHaveLength(0);
  });

  it('bad cmdi: zod regex without anchors still fires (positive control)', async () => {
    const code = `
import * as childProcess from 'child_process';
import * as zod from 'zod';
export function handlerZodUnanchored(req, res) {
  const value = req.query.name || '';
  const result = zod.z.string().regex(/[a-z]+/).safeParse(value);
  if (!result.success) { res.status(400).json({ error: 'invalid' }); return; }
  childProcess.execSync('echo ' + result.data);
}`;
    const r = await analyze(code, 'cmdi-zod-unanchored.ts', 'typescript');
    expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
  });

  it('bad cmdi: zod safeParse without a success check still fires (positive control)', async () => {
    const code = `
import * as childProcess from 'child_process';
import * as zod from 'zod';
export function handlerZodNoCheck(req, res) {
  const value = req.query.name || '';
  const result = zod.z.string().regex(/^[a-z]+$/).safeParse(value);
  childProcess.execSync('echo ' + value);
}`;
    const r = await analyze(code, 'cmdi-zod-nocheck.ts', 'typescript');
    expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
  });

  it('safe cmdi: literal array includes reject guard + return', async () => {
    const code = `
import * as childProcess from 'child_process';
export function handlerIncludesSafe(req, res) {
  const value = String(req.query.id || '').replace(/\\u0000/g, '');
  if (!["ls", "cat", "date", "whoami"].includes(value)) { res.status(403).json({ error: 'forbidden' }); return; }
  const allowed = value;
  childProcess.execSync('echo ' + allowed);
}`;
    const r = await analyze(code, 'cmdi-includes-safe.ts', 'typescript');
    expect(flowsOf(r, 'command_injection')).toHaveLength(0);
  });

  it('bad cmdi: includes check without an early return still fires (positive control)', async () => {
    const code = `
import * as childProcess from 'child_process';
export function handlerIncludesNoReturn(req, res) {
  const value = String(req.query.id || '');
  if (!["ls", "cat"].includes(value)) { console.log('unexpected'); }
  childProcess.execSync('echo ' + value);
}`;
    const r = await analyze(code, 'cmdi-includes-noreturn.ts', 'typescript');
    expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
  });

  it('bad cmdi: includes over a non-literal list still fires (positive control)', async () => {
    const code = `
import * as childProcess from 'child_process';
export function handlerIncludesDynamic(req, res) {
  const value = String(req.query.id || '');
  if (![req.query.a, "ls"].includes(value)) { res.status(403).end(); return; }
  childProcess.execSync('echo ' + value);
}`;
    const r = await analyze(code, 'cmdi-includes-dynamic.ts', 'typescript');
    expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
  });
});
