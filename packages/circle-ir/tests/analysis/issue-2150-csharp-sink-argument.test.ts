/**
 * #2150 — C#: a sink inside a method is reached through an argument that it
 * names, and `string.Format` names the argument after a culture.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const analysed = (action: string, method = '') => analyze(`using System.Data.SqlClient;
using System.Diagnostics;
using System.Globalization;
using Microsoft.AspNetCore.Mvc;
public class A : Controller
{
    private SqlConnection conn;
    public IActionResult Get(CultureInfo culture)
    {
        var q = Request.Query["q"].ToString();
        ${action}
        return Ok();
    }

    ${method}
}
`, 'A.cs', 'csharp');

async function reported(action: string, method = ''): Promise<string[]> {
  const flows = (await analysed(action, method)).taint.flows ?? [];
  return [...new Set(flows.map(f => f.sink_type).filter(t => t !== 'external_taint_escape'))];
}

/** A method of several lines around `body`, called with the request value. */
const inMethod = (body: string): Promise<string[]> => reported('Say(q);', `private string Say(string name)
    {
        ${body}
        return "";
    }`);

describe('#2150: C#, the argument a sink inside a method names', () => {
  it.each([
    ['a format from the translations', 'var s = string.Format(_loc.GetString("Hello"), name);'],
    ['the same after a culture', 'var s = string.Format(CultureInfo.InvariantCulture, Strings.Hello, name);'],
    ['the same over several lines', 'var s = string.Format(\n            CultureInfo.InvariantCulture,\n            Strings.Hello,\n            name);'],
    ['a value next to another one', 'var s = string.Format(Strings.Hello, 1, name.Trim());'],
  ])('%s is quiet', async (_name, body) => {
    expect(await inMethod(body)).toEqual([]);
  });

  it.each([
    ['the format', 'var s = string.Format(name, 1);', 'format_string'],
    ['the format after a culture', 'var s = string.Format(CultureInfo.InvariantCulture, name, 1);', 'format_string'],
    ['a local made of it', 'var f = "a " + name;\n        var s = string.Format(f, 1);', 'format_string'],
    ['a text in the argument', 'var s = string.Format($"{name} {{0}}", 1);', 'format_string'],
    ['two statements on a line', 'var f = "a " + name; var s = string.Format(f, 1);', 'format_string'],
    ['the arguments of a process', 'Process.Start("sh", name);', 'command_injection'],
    ['an initializer', 'Process.Start(new ProcessStartInfo("sh") { Arguments = name });', 'command_injection'],
    ['the text of a command', 'var cmd = new SqlCommand("SELECT " + name, conn);\n        cmd.ExecuteReader();', 'sql_injection'],
  ])('%s is reported', async (_name, body, type) => {
    expect(await inMethod(body)).toContain(type);
  });

  it('reports a method on one line', async () => {
    expect(await reported('Say(q);', 'private string Say(string name) { var f = "a " + name; return string.Format(f, 1); }')).toEqual(['format_string']);
  });
});

describe('#2150: C#, a format after a format provider', () => {
  it.each([
    'string.Format(CultureInfo.InvariantCulture, q, 1)',
    'string.Format(System.Globalization.CultureInfo.CurrentCulture, q, 1)',
    'String.Format(new CultureInfo("de"), q, 1)',
    'string.Format(NumberFormatInfo.InvariantInfo, q, 1)',
    'string.Format(culture, q, 1)',
    'string.Format(this._formatProvider, q, 1)',
    'string.Format(null, q, 1)',
    'string.Format(provider: culture, format: q, arg0: 1)',
    'string.Format(format: q, provider: culture, arg0: 1)',
    'string.Format(q, 1)',
    'string.Format(q, culture)',
  ])('comes from the request in %s', async expression => {
    expect(await reported(`var s = ${expression};`)).toEqual(['format_string']);
  });

  it.each([
    'string.Format(CultureInfo.InvariantCulture, "a {0}", q)',
    'string.Format(culture, Strings.Hello, q)',
    'string.Format(null, "a {0}", q)',
    'string.Format(Strings.Hello, q)',
    'string.Format(provider: culture, format: Strings.Hello, arg0: q)',
  ])('does not in %s', async expression => {
    expect(await reported(`var s = ${expression};`)).toEqual([]);
  });

  it('goes by the type of a name that sounds like a provider', async () => {
    expect(await reported('string culture = "a " + q;\n        var s = string.Format(culture, 1);')).toEqual(['format_string']);
  });
});
