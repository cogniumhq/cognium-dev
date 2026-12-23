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

async function cmdiFinding(code: string) {
  const r = await analyze(code, 'ConvertController.cs', 'csharp');
  const finding = generateFindings(
    r.taint.sources,
    r.taint.sinks,
    r.dfg,
    'ConvertController.cs',
    code,
    'csharp',
    r.taint.sanitizers ?? [],
    r.types,
    r.taint.flows,
  ).find((f) => f.type === 'command_injection');
  return { r, finding };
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

  it('a shell initializer is critical, like the constructor form (cognium-dev#1677)', async () => {
    const init = await cmdiFinding(wrap(shellInitializer));
    const ctor = await cmdiFinding(wrap(`        Process.Start(new ProcessStartInfo("/bin/sh", "-c " + file));`));
    expect(ctor.finding?.severity).toBe('critical');
    expect(init.finding?.severity).toBe('critical');
    // The seed on `psi` keeps the request source, not the generic parameter seed.
    expect(init.r.taint.flows.find((f) => f.sink_type === 'command_injection')?.source_type).toBe('http_param');
  });

  it('ArgumentList shell initializer is exploitable at http_param confidence (cognium-dev#1705)', async () => {
    const code = `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class ShellController : ControllerBase
{
    [HttpGet("run")]
    public IActionResult Run([FromQuery] string cmd)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(cmd);
        Process.Start(psi);
        return Ok();
    }
}
`;
    const { r, finding } = await cmdiFinding(code);
    const flow = r.taint.flows.find((f) => f.sink_type === 'command_injection');
    expect(flow?.source_type).toBe('http_param');
    expect(flow?.confidence).toBeGreaterThan(0.7);
    expect(flow?.source_line).toBe(8);
    expect(finding?.severity).toBe('critical');
    expect(finding?.exploitable).toBe(true);
  });

  it('a helper parameter is not credited with another action\'s request input (cognium-dev#1677)', async () => {
    const code = `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class ConvertController : Controller
{
    [HttpGet("a")]
    public IActionResult A([FromQuery] string file) { return Ok(file); }

    public void Helper(string x)
    {
        Process.Start("/bin/sh", "-c " + x);
    }
}
`;
    const { r, finding } = await cmdiFinding(code);
    const flow = r.taint.flows.find((f) => f.sink_type === 'command_injection');
    expect(flow?.source_type).toBe('interprocedural_param');
    expect(finding?.severity).toBe('high');
    expect(finding?.source.line).toBe(8);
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
