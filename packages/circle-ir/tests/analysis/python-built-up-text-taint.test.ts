/**
 * Python text built up in steps: a starting literal does not hide what is
 * added after it, and a sanitised part cleans only itself.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { buildPythonTaintedVars } from '../../src/analysis/passes/language-sources-pass.js';

const handler = (...body: string[]) => `import os, shlex, sqlite3
from flask import request

@app.route('/x')
def x(flag):
    cur = sqlite3.connect('d').cursor()
    id = request.args.get('id')
    c = request.args.get('c')
${body.map(l => `    ${l}`).join('\n')}
`;

async function types(code: string): Promise<string[]> {
  return ((await analyze(code, 'a.py', 'python')).taint.flows ?? []).map(f => f.sink_type);
}

describe('Python text built up in steps', () => {
  beforeAll(() => initAnalyzer());

  it.each([
    ['+= after a literal', ['q = "S "', 'q += id']],
    ['+= in the middle', ['q = "S "', 'q += "WHERE a=" + id', 'q += " LIMIT 1"']],
    ['rebound after a literal', ['q = "S "', 'q = id']],
    ['joined to itself', ['q = "S "', 'q = q + id']],
    ['an f-string', ['q = "S "', 'q += f"{id}"']],
    ['a % format', ['q = "S "', 'q += "a=%s" % id']],
    ['inside an if', ['q = "S "', 'if id:', '    q += " a=" + id', 'q += " LIMIT 1"']],
    ['in a loop', ['q = "S "', 'for v in request.args.getlist("a"):', '    q += v']],
    ['a read in place', ['q = "S "', 'q += request.args.get("z")']],
    ['a number added after a raw value', ['q = "S " + id', 'q += str(int(c))']],
  ])('reports sql_injection: %s', async (_name, body) => {
    expect(await types(handler(...body, 'cur.execute(q)'))).toContain('sql_injection');
  });

  it.each([
    ['only literals', ['q = "S "', 'q += " LIMIT 1"', 'cur.execute(q)']],
    ['overwritten by a literal', ['q = "S " + id', 'q = "a"', 'q += " LIMIT 1"', 'cur.execute(q)']],
    ['a number', ['q = "S "', 'q += str(int(id))', 'cur.execute(q)']],
    ['a column named like the variable', ['q = "S "', 'q += " WHERE id = ?"', 'cur.execute(q, (id,))']],
    ['the same in one literal', ['q = "S WHERE id = ?"', 'cur.execute(q, (id,))']],
    ['an allowlist with a default', ['q = id', 'if q not in COLS: q = "name"', 'cur.execute(q)']],
  ])('stays silent on sql_injection: %s', async (_name, body) => {
    expect(await types(handler(...body))).not.toContain('sql_injection');
  });

  it.each([
    ['raw after quoted', ['q = "ls "', 'q += shlex.quote(id)', 'q += " " + c']],
    ['quoted after raw', ['q = "ls " + c', 'q += shlex.quote(id)']],
    ['raw beside quoted on one line', ['q = "ls " + shlex.quote(id) + c']],
    ['a copy taken before the value was quoted', ['q = "ls " + id', 'id = shlex.quote(id)']],
    ['a quoted value on one path only', ['q = "ls " + id', 'if flag:', '    q = "ls " + shlex.quote(c)']],
  ])('reports command_injection: %s', async (_name, body) => {
    expect(await types(handler(...body, 'os.system(q)'))).toContain('command_injection');
  });

  it.each([
    ['quoted', ['q = "ls "', 'q += shlex.quote(id)']],
    ['two quoted values', ['q = "ls "', 'q += shlex.quote(id)', 'q += " " + shlex.quote(c)']],
    ['a quoted copy joined to text', ['a = shlex.quote(id)', 'q = "ls " + a']],
    ['a quoted copy added', ['a = shlex.quote(id)', 'q = "ls "', 'q += " " + a']],
    ['a condition on the raw value', ['q = "ls " + (shlex.quote(id) if id else "")']],
  ])('stays silent on command_injection: %s', async (_name, body) => {
    expect(await types(handler(...body, 'os.system(q)'))).not.toContain('command_injection');
  });

  it('judges a name by its own function, not by a later one that reuses it', async () => {
    const code = `import os, shlex
from flask import request

@app.route('/a')
def a():
    h = request.args.get('q') + "x"
    os.system(h)

@app.route('/b')
def b():
    h = "x"
    h += shlex.quote(request.args.get('q'))
    os.system(h)
`;
    const flows = (await analyze(code, 'a.py', 'python')).taint.flows ?? [];
    expect(flows.filter(f => f.sink_type === 'command_injection').map(f => f.sink_line)).toEqual([7]);
  });

  it('a tainted name inside a literal does not taint the assigned name', () => {
    const t = buildPythonTaintedVars('id = request.args.get("id")\nq = "WHERE id = ?"\nk = f"a {id}"\n');
    expect([...t.keys()]).toEqual(['id', 'k']);
  });
});
