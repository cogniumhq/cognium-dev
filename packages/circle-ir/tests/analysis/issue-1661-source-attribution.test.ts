/**
 * cognium-dev#1661 — true positives must cite the attacker input:
 * C# ASP.NET action parameters as HTTP sources, each action's own
 * parameter line, and TS path_traversal as the request rather than
 * the file-read result.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const HTTP_SOURCE = new Set(['http_param', 'http_path', 'http_body']);

type Ir = Awaited<ReturnType<typeof analyze>>;

function findingsOf(ir: Ir, file: string, language: string, code: string) {
  return generateFindings(
    ir.taint.sources,
    ir.taint.sinks,
    ir.dfg,
    file,
    code,
    language,
    ir.taint.sanitizers ?? [],
    ir.types,
    ir.taint.flows,
  );
}

function findingAt(ir: Ir, file: string, language: string, code: string, type: string, line: number) {
  return findingsOf(ir, file, language, code).find((f) => f.type === type && f.line === line);
}

describe('#1661 source attribution', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('[FromRoute] Process.Start cites an HTTP source', async () => {
    const code = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ExecController : ControllerBase
{
    [HttpGet("exec/{cmd}")]
    public IActionResult Exec([FromRoute] string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }
}
`;
    const ir = await analyze(code, 'ExecController.cs', 'csharp');
    const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', sink!.line);
    expect(f).toBeDefined();
    expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
  });

  it('implicit route-bound string cmd cites an HTTP source', async () => {
    const code = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ExecController : ControllerBase
{
    [HttpGet("exec/{cmd}")]
    public IActionResult Exec(string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }
}
`;
    const ir = await analyze(code, 'ExecController.cs', 'csharp');
    const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', sink!.line);
    expect(f).toBeDefined();
    expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
  });

  it('Controller action binFile bound from the route cites an HTTP source at Start()', async () => {
    const code = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class RunController : Controller
{
    [HttpGet("run/{binFile}")]
    public IActionResult Run(string binFile)
    {
        var p = new Process();
        p.StartInfo.FileName = binFile;
        p.Start();
        return Ok();
    }
}
`;
    const ir = await analyze(code, 'RunController.cs', 'csharp');
    const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'RunController.cs', 'csharp', code, 'command_injection', sink!.line);
    expect(f).toBeDefined();
    expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
  });

  it('[FromBody] xml reaching LoadXml cites an HTTP source', async () => {
    const code = `
using System.Xml;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class XmlController : ControllerBase
{
    [HttpPost]
    public IActionResult Parse([FromBody] string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml);
        return Ok();
    }
}
`;
    const ir = await analyze(code, 'XmlController.cs', 'csharp');
    const sink = ir.taint.sinks.find((s) => s.type === 'xxe');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'XmlController.cs', 'csharp', code, 'xxe', sink!.line);
    expect(f).toBeDefined();
    expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
  });

  it('[FromQuery] and [FromBody] Process.Start still cite HTTP sources', async () => {
    const query = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ExecController : ControllerBase
{
    [HttpGet("exec")]
    public IActionResult Exec([FromQuery] string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }
}
`;
    const body = query.replace('[FromQuery]', '[FromBody]').replace('[HttpGet("exec")]', '[HttpPost]');
    for (const code of [query, body]) {
      const ir = await analyze(code, 'ExecController.cs', 'csharp');
      const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
      const f = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', sink!.line);
      expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
    }
  });

  it('[FromForm] and [FromHeader] Process.Start cite HTTP sources', async () => {
    const form = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ExecController : ControllerBase
{
    [HttpPost]
    public IActionResult Exec([FromForm] string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }
}
`;
    const header = form.replace('[FromForm]', '[FromHeader]').replace('[HttpPost]', '[HttpGet]');
    for (const code of [form, header]) {
      const ir = await analyze(code, 'ExecController.cs', 'csharp');
      const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
      const f = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', sink!.line);
      expect(HTTP_SOURCE.has(f!.source.type ?? '')).toBe(true);
    }
  });

  it('a plain public method parameter outside a controller stays interprocedural_param', async () => {
    const code = `
using System.Diagnostics;
public class Helper
{
    public void Exec(string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
    }
}
`;
    const ir = await analyze(code, 'Helper.cs', 'csharp');
    const sink = ir.taint.sinks.find((s) => s.type === 'command_injection');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'Helper.cs', 'csharp', code, 'command_injection', sink!.line);
    expect(f).toBeDefined();
    expect(f!.source.type).toBe('interprocedural_param');
    expect(ir.taint.sources.some((s) => s.type.startsWith('http_'))).toBe(false);
  });

  it('Exec2 cites its own parameter line, not Exec3', async () => {
    const code = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class ExecController : ControllerBase
{
    [HttpGet("exec2/{cmd}")]
    public IActionResult Exec2(string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }

    [HttpPost]
    public IActionResult Exec3([FromForm] string cmd)
    {
        Process.Start("/bin/sh", "-c " + cmd);
        return Ok();
    }
}
`;
    const ir = await analyze(code, 'ExecController.cs', 'csharp');
    const exec2 = ir.types[0].methods.find((m) => m.name === 'Exec2');
    const exec3 = ir.types[0].methods.find((m) => m.name === 'Exec3');
    expect(exec2).toBeDefined();
    expect(exec3).toBeDefined();
    const exec2Sink = ir.taint.sinks.find(
      (s) => s.type === 'command_injection' && s.line >= exec2!.start_line && s.line <= exec2!.end_line,
    );
    const exec3Sink = ir.taint.sinks.find(
      (s) => s.type === 'command_injection' && s.line >= exec3!.start_line && s.line <= exec3!.end_line,
    );
    expect(exec2Sink).toBeDefined();
    expect(exec3Sink).toBeDefined();
    const f2 = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', exec2Sink!.line);
    const f3 = findingAt(ir, 'ExecController.cs', 'csharp', code, 'command_injection', exec3Sink!.line);
    expect(f2).toBeDefined();
    expect(f3).toBeDefined();
    expect(f2!.source.line).toBe(exec2!.parameters[0].line);
    expect(f2!.source.line).not.toBe(exec3!.parameters[0].line);
    expect(HTTP_SOURCE.has(f2!.source.type ?? '')).toBe(true);
    expect(f3!.source.line).toBe(exec3!.parameters[0].line);
  });

  it('TS path_traversal cites http_param from req.query.file, not the read result', async () => {
    const code = `
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Request, Response } from 'express';

export function download(req: Request, res: Response): void {
  const name = String(req.query.file);
  res.type('text/plain').send(fs.readFileSync(path.join('/srv/files', name), 'utf8'));
}
`;
    const ir = await analyze(code, 'download.ts', 'typescript');
    const sink = ir.taint.sinks.find((s) => s.type === 'path_traversal');
    expect(sink).toBeDefined();
    const f = findingAt(ir, 'download.ts', 'typescript', code, 'path_traversal', sink!.line);
    expect(f).toBeDefined();
    const httpLine = code.split('\n').findIndex((l) => l.includes('req.query.file')) + 1;
    const citedHttp =
      (f!.source.type === 'http_param' && f!.source.line === httpLine) ||
      (f!.evidence?.sources as Array<{ line: number }> | undefined)?.some((s) => s.line === httpLine);
    expect(f!.source.type).not.toBe('file_input');
    expect(citedHttp).toBe(true);
    expect(f!.source.type).toBe('http_param');
    expect(f!.source.line).toBe(httpLine);
  });

  it('a private helper parameter named like a route value is not an HTTP source', async () => {
    const code = `
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/tools/{name}")]
public class ToolsController : ControllerBase
{
    [HttpGet]
    public IActionResult Get(int id)
    {
        Run("ls");
        return Ok();
    }

    private void Run(string name)
    {
        Process.Start("/bin/sh", "-c " + name);
    }

    [NonAction]
    public void Exec(string name)
    {
        Process.Start("/bin/sh", "-c " + name);
    }

    public static void Spawn(string name)
    {
        Process.Start("/bin/sh", "-c " + name);
    }
}
`;
    const ir = await analyze(code, 'ToolsController.cs', 'csharp');
    expect(ir.taint.sources.filter((s) => s.type === 'http_path')).toEqual([]);
    expect(ir.taint.flows.filter((f) => f.source_type === 'http_path')).toEqual([]);
  });
});
