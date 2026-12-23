/**
 * cognium-dev#1663: C# — a `ProcessStartInfo` object initializer with a fixed
 * non-shell `FileName` is the same argv shape as the constructor form, and
 * member assignments inside the initializer are not unused local variables.
 *
 * SAST regression fixtures — the shell-in-initializer case is deliberately
 * vulnerable.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const wrap = (body: string, params = 'string file') => `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class ConvertController : Controller
{
    [HttpGet("convert")]
    public IActionResult Convert([FromQuery] ${params})
    {
${body}
        return Ok();
    }
}
`;

async function analyzeCs(body: string, params?: string) {
  return analyze(wrap(body, params), 'ConvertController.cs', 'csharp');
}

function cmdiSinks(r: Awaited<ReturnType<typeof analyze>>): number[] {
  return [...new Set((r.taint.sinks ?? []).filter((s) => s.type === 'command_injection').map((s) => s.line))].sort((a, b) => a - b);
}

function cmdiFlows(r: Awaited<ReturnType<typeof analyze>>): number[] {
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort((a, b) => a - b);
}

function unusedVars(r: Awaited<ReturnType<typeof analyze>>): string[] {
  return (r.findings ?? [])
    .filter((f) => f.rule_id === 'unused-variable')
    .map((f) => String(f.evidence?.variable ?? ''))
    .sort();
}

const initializerFp = `        var psi = new ProcessStartInfo
        {
            FileName = "/usr/bin/gs",
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("-sDEVICE=png16m");
        psi.ArgumentList.Add(file);
        Process.Start(psi);`;

const statementForm = `        var psi = new ProcessStartInfo("/usr/bin/gs");
        psi.UseShellExecute = false;
        psi.ArgumentList.Add("-sDEVICE=png16m");
        psi.ArgumentList.Add(file);
        Process.Start(psi);`;

const shellInitializer = `        var psi = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(file);
        Process.Start(psi);`;

describe('cognium-dev#1663 ProcessStartInfo object initializer', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('object initializer with a constant non-shell FileName is not command_injection', async () => {
    const r = await analyzeCs(initializerFp);
    expect(cmdiSinks(r)).toEqual([]);
    expect(cmdiFlows(r)).toEqual([]);
  });

  it('the constructor statement form stays clean', async () => {
    const r = await analyzeCs(statementForm);
    expect(cmdiSinks(r)).toEqual([]);
    expect(cmdiFlows(r)).toEqual([]);
  });

  it('object initializer members are not unused-variable findings', async () => {
    const r = await analyzeCs(initializerFp);
    expect(unusedVars(r)).toEqual([]);
    const localNames = (r.dfg.defs ?? []).filter((d) => d.kind === 'local').map((d) => d.variable);
    expect(localNames).toContain('psi');
    expect(localNames).not.toContain('FileName');
    expect(localNames).not.toContain('UseShellExecute');
  });

  it('FileName = "/bin/sh" in an initializer with -c and a tainted Add still reports', async () => {
    const r = await analyzeCs(shellInitializer);
    const startLine = wrap(shellInitializer).split('\n').findIndex((l) => /\bStart\s*\(/.test(l)) + 1;
    expect(cmdiFlows(r)).toEqual([startLine]);
    expect(cmdiSinks(r)).toEqual([startLine]);
  });

  it('shell initializer severity matches the constructor form (cognium-dev#1677)', async () => {
    const ctor = `        Process.Start(new ProcessStartInfo("/bin/sh", "-c " + file));`;
    const initCode = wrap(shellInitializer);
    const ctorCode = wrap(ctor);
    const initIr = await analyzeCs(shellInitializer);
    const ctorIr = await analyzeCs(ctor);
    const initFinding = generateFindings(
      initIr.taint.sources,
      initIr.taint.sinks,
      initIr.dfg,
      'ConvertController.cs',
      initCode,
      'csharp',
      initIr.taint.sanitizers ?? [],
      initIr.types,
      initIr.taint.flows,
    ).find((f) => f.type === 'command_injection');
    const ctorFinding = generateFindings(
      ctorIr.taint.sources,
      ctorIr.taint.sinks,
      ctorIr.dfg,
      'ConvertController.cs',
      ctorCode,
      'csharp',
      ctorIr.taint.sanitizers ?? [],
      ctorIr.types,
      ctorIr.taint.flows,
    ).find((f) => f.type === 'command_injection');
    expect(initFinding?.severity).toBe('critical');
    expect(ctorFinding?.severity).toBe('critical');
    expect(initFinding?.exploitable).toBe(true);
    expect(initIr.taint.flows[0]?.source_type).toBe('http_param');
    // The HTTP source's confidence does not replace the flow's own.
    expect(initIr.taint.flows[0]?.confidence).toBeLessThan(1);
  });

  it('a tainted FileName in the initializer still reports', async () => {
    const r = await analyzeCs(`        var psi = new ProcessStartInfo
        {
            FileName = file,
            UseShellExecute = false,
        };
        Process.Start(psi);`);
    expect(cmdiFlows(r).length).toBeGreaterThan(0);
  });

  it('an inline object initializer with a constant non-shell FileName is not a sink', async () => {
    const r = await analyzeCs(`        Process.Start(new ProcessStartInfo { FileName = "/usr/bin/gs", UseShellExecute = false });`);
    expect(cmdiSinks(r)).toEqual([]);
  });

  it('an initializer FileName overrides a constructor program', async () => {
    const safe = await analyzeCs(`        var psi = new ProcessStartInfo(file) { FileName = "/usr/bin/gs" };
        psi.ArgumentList.Add(file);
        Process.Start(psi);`);
    expect(cmdiSinks(safe)).toEqual([]);

    const shell = await analyzeCs(`        var psi = new ProcessStartInfo("/usr/bin/gs") { FileName = "/bin/sh" };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(file);
        Process.Start(psi);`);
    expect(cmdiSinks(shell).length).toBeGreaterThan(0);
  });

  it('a same-named psi in another action does not clear a shell Process.Start', async () => {
    const code = `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class ToolsController : Controller
{
    [HttpGet("thumb")]
    public IActionResult Thumb([FromQuery] string file)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "/usr/bin/gs",
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(file);
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("run")]
    public IActionResult Run([FromQuery] string cmd)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            Arguments = "-c " + cmd,
        };
        Process.Start(psi);
        return Ok();
    }
}
`;
    const r = await analyze(code, 'ToolsController.cs', 'csharp');
    const starts = code.split('\n').flatMap((l, i) => (/\bProcess\.Start\s*\(/.test(l) ? [i + 1] : []));
    expect(starts).toHaveLength(2);
    expect(cmdiSinks(r)).toEqual([starts[1]]);
    expect(cmdiFlows(r)).toEqual([starts[1]]);
  });

  it('HTTP reattribute does not steal another action\'s FromQuery parameter (review #1680)', async () => {
    const code = `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class SplitController : Controller
{
    [HttpGet("a")]
    public IActionResult A([FromQuery] string file) { return Ok(file); }

    public void Helper(string x)
    {
        Process.Start("/bin/sh", "-c " + x);
    }
}
`;
    const r = await analyze(code, 'SplitController.cs', 'csharp');
    const helperStart = code.split('\n').findIndex((l) => l.includes('Process.Start')) + 1;
    const flow = (r.taint.flows ?? []).find((f) => f.sink_line === helperStart);
    expect(flow?.source_type).toBe('interprocedural_param');
    const findings = generateFindings(
      r.taint.sources,
      r.taint.sinks,
      r.dfg,
      'SplitController.cs',
      code,
      'csharp',
      r.taint.sanitizers ?? [],
      r.types,
      r.taint.flows,
    ).filter((f) => f.type === 'command_injection');
    expect(findings.every((f) => f.severity !== 'critical')).toBe(true);
  });

  it('a FileName written after the initializer keeps the sink', async () => {
    const body = `        var psi = new ProcessStartInfo
        {
            FileName = "/usr/bin/gs",
        };
        psi.FileName = "/bin/sh";
        psi.Arguments = "-c " + file;
        Process.Start(psi);`;
    const r = await analyzeCs(body);
    const startLine = wrap(body).split('\n').findIndex((l) => /\bStart\s*\(/.test(l)) + 1;
    expect(cmdiSinks(r)).toEqual([startLine]);
    expect(cmdiFlows(r)).toEqual([startLine]);
  });
});
