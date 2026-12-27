/**
 * Python: a command built in one branch of an `if` while the other sets a
 * fixed text, and a text whose value stands on the next row.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

async function commands(...body: string[]): Promise<number> {
  const code = ['import os, re, shlex', 'from flask import request', 'KNOWN = ["a", "b"]', 'def view():', '    x = request.args.get("x")', ...body.map(l => `    ${l}`), ''].join('\n');
  const r = await analyze(code, 'app.py', 'python');
  return (r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection').length;
}
const RUN = 'return os.popen(c).read()';

describe('a fixed text in the other branch', () => {
  it.each([
    ['else', ['if x:', '    c = "up -" + x', 'else:', '    c = "up"', RUN]],
    ['elif', ['if x:', '    c = "up -" + x', 'elif DEBUG:', '    c = "up"', 'else:', '    c = "down"', RUN]],
    ['a longer block', ['if x:', '    c = "up -" + x', '    log(1)', '', '# none given', 'else:', '    log(2)', '    c = "up"', RUN]],
  ])('%s does not replace the value', async (_, body) => {
    expect(await commands(...body)).toBe(1);
  });

  it('nor in a file with a lone brace in a text above', async () => {
    expect(await commands('brace = "{"', 'if x:', '    c = "up -" + x', 'else:', '    c = "up"', RUN)).toBe(1);
  });

  it.each([
    ['for a use in its own block', ['if x:', '    c = "up -" + x', '    log(1)', 'else:', '    c = "up"', '    return os.popen(c).read()']],
    ['in the same block', ['if x:', '    c = "up -" + x', '    c = "up"', RUN]],
    ['after the statement', ['if x:', '    c = "up -" + x', 'else:', '    c = "up"', 'c = "down"', RUN]],
    ['for a value that is not in the list', ['if x in KNOWN:', '    c = "up -" + x', 'else:', '    c = "up"', RUN]],
    ['for a value that does not match', ['if re.fullmatch("[a-z]+", x):', '    c = "up -" + x', 'else:', '    c = "up"', RUN]],
    ['for a value set before the statement', ['c = x', 'if DEBUG:', '    log(1)', 'else:', '    c = "up"', RUN]],
  ])('%s replaces it', async (_, body) => {
    expect(await commands(...body)).toBe(0);
  });
});

describe('a value on the next row', () => {
  it.each([
    ['of a % format', ['c = "up %s" % (', '    str(x))', RUN]],
    ['of format()', ['c = "up {} {}".format(', '    "-a",', '    x,', ')', RUN]],
    ['of a text in brackets', ['c = (', '    "up "', '    + x', ')', RUN]],
    ['after a backslash', ['c = "up " + \\', '    x', RUN]],
  ])('%s is reported', async (_, body) => {
    expect(await commands(...body)).toBe(1);
  });

  it.each([
    ['a name in a text only', ['c = (', '    "up x"', ')', RUN]],
    ['a number', ['c = "up %d" % (', '    int(x))', RUN]],
    ['a length', ['c = "up {}".format(', '    len(x),', ')', RUN]],
    ['a quoted value', ['c = "up %s" % (', '    shlex.quote(x))', RUN]],
    ['a name in a comment only', ['c = (', '    "up"  # x', ')', RUN]],
  ])('%s is not', async (_, body) => {
    expect(await commands(...body)).toBe(0);
  });
});
