/**
 * #2148 — C#: a request value in a text in the call of a method of the file is
 * followed into that method, and a value for another parameter is not.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { csharpTextArgumentCode } from '../../src/analysis/csharp-text-arguments.js';

beforeAll(async () => {
  await initAnalyzer();
});

const file = (body: string): string => `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class M { public string Name { get; set; } }
public class A : Controller
{
    private void Early(string cmd) { Process.Start("sh", cmd); }

    [HttpPost]
    public IActionResult Get([FromBody] M m, [FromQuery] string id)
    {
        var q = Request.Query["q"].ToString();
        ${body}
        return Ok();
    }

    private void Run(string cmd)
    {
        Process.Start("sh", cmd);
    }

    private static void Two(string label, string cmd)
    {
        Process.Start("sh", cmd);
    }

    private void Many(int count)
    {
        Process.Start("sh", "-c " + count);
    }

    private void Pass(string t)
    {
        Run(t);
    }
}
`;

/** The flows into the command, each as the text of its source line and its type. */
async function commands(body: string): Promise<string[]> {
  const code = file(body);
  const lines = code.split('\n');
  const flows = (await analyze(code, 'A.cs', 'csharp')).taint.flows ?? [];
  return flows.filter(f => f.sink_type === 'command_injection').map(f => `${f.source_type} ${lines[f.source_line - 1]!.trim()}`);
}

const READ = 'http_param var q = Request.Query["q"].ToString();';
const HEAD = 'public IActionResult Get([FromBody] M m, [FromQuery] string id)';

describe('#2148: C#, a request value in a text in the call of a method of the file', () => {
  it.each([
    ['an interpolated text', 'Run($"-c {q}");'],
    ['a verbatim interpolated text', 'Run($@"c:\\{q}\\");'],
    ['a raw interpolated text', 'Run($"""-c "{q}" """);'],
    ['a joined text', 'Run("-c " + q);'],
    ['string.Format', 'Run(string.Format("-c {0}", q));'],
    ['String.Concat', 'Run(String.Concat("-c ", q));'],
    ['a trimmed text', 'Run(q.Trim());'],
    ['a fallback', 'Run(q ?? "date");'],
    ['one branch', 'Run(all ? "date" : q);'],
    ['a StringBuilder', 'Run(new StringBuilder("-c ").Append(q).ToString());'],
    ['a named argument', 'Two(cmd: q, label: "a");'],
    ['the second parameter', 'Two("a", $"-c {q}");'],
    ['this', 'this.Run("-c " + q);'],
    ['a one-line method above', 'Early("-c " + q);'],
    ['a second method', 'Pass("-c " + q);'],
  ])('%s', async (_name, body) => {
    expect(await commands(body)).toEqual([READ]);
  });

  it.each([
    ['in the call', 'Run(Request.Query["k"]);', 'http_param Run(Request.Query["k"]);'],
    ['in a text in the call', 'Run($"-c {Request.Form["k"]}");', 'http_param Run($"-c {Request.Form["k"]}");'],
    ['of the body', 'Run(m.Name);', `http_body ${HEAD}`],
    ['of the body, in a text', 'Run($"-c {m.Name}");', `http_body ${HEAD}`],
    ['of a bound parameter', 'Run("-c " + id);', `http_param ${HEAD}`],
  ])('a value %s', async (_name, body, source) => {
    expect(await commands(body)).toEqual([source]);
  });
});

describe('#2148: C#, what carries no text stays quiet', () => {
  it.each([
    ['a value for another parameter', 'Two(q, "date");'],
    ['a value for another parameter, by name', 'Two(label: q, cmd: "date");'],
    ['a text about another value', 'Run($"-c {other}");'],
    ['the name in a text', 'Run("q " + "{q}");'],
    ['a length', 'Run("-c " + q.Length);'],
    ['a comparison', 'Run($"-c {q == "a"}");'],
    ['a condition', 'Run(q == "a" ? "ls" : "date");'],
    ['a parsed number', 'Run(int.Parse(q).ToString());'],
    ['a number as the parameter', 'Many(int.Parse(q));'],
    ['the result of another function', 'Run("-c " + Clean(q));'],
    ['a name of it', 'Run(nameof(q));'],
    ['an index', 'Run(names[q]);'],
  ])('%s', async (_name, body) => {
    expect(await commands(body)).toEqual([]);
  });
});

describe('csharpTextArgumentCode', () => {
  const names = (expression: string): string[] | null => csharpTextArgumentCode(expression)?.match(/(?<![\w.])[a-z]\b/g)?.slice() ?? null;

  it('reads holes without their width and format', () => {
    expect(names('$"{a,5} {b:yy} {{c}} {d:D4}"')).toEqual(['a', 'b']);
    expect(names('$"{(a ? "x" : b)} {$"{c}"}"')).toEqual(['b', 'c']);
  });

  it('gives up on what it cannot read', () => {
    for (const text of ['x => a', 'new { a }', '"a', '$"{a', 'f(a', '!a', 'a)']) expect(csharpTextArgumentCode(text), text).toBeNull();
    expect(csharpTextArgumentCode('$"{'.repeat(5000))).toBeNull();
  });
});
