/** Python: values of the request bound by `for key, value in …`, and `setattr` with a name the caller picks. */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { pythonTupleLoopTargets } from '../../src/analysis/python-loop-targets.js';

const view = (...rows: string[]) => ['import os', 'from flask import request', '', '@app.route("/x", methods=["POST"])', 'def save():', ...rows.map(r => `    ${r}`), ''].join('\n');
async function lines(code: string, type: string): Promise<number[]> {
  const ir = await analyze(code, 'web/views.py', 'python');
  return [...new Set((ir.taint.flows ?? []).filter(f => f.sink_type === type).map(f => f.sink_line))];
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('names of a tuple loop', () => {
  it.each([
    ['for k, v in data.items():', [['k', 'data.items()'], ['v', 'data.items()']]],
    ['for i, row in enumerate(rows, 1):', [['row', 'rows']]],
    ['for i, (k, v) in enumerate(data.items()):', [['k', 'data.items()'], ['v', 'data.items()']]],
    ['for a, b in zip(names, data["x"]):', [['a', 'names'], ['b', 'data["x"]']]],
    ['for a, b in pairs:  # all', [['a', 'pairs'], ['b', 'pairs']]],
    ['for a, b in split(data):', []],
    ['for row in rows:', []],
    ['x = [k for k, v in data.items()]', []],
  ])('%s', (line, expected) => {
    expect(pythonTupleLoopTargets(line).map(t => [t.name, t.from])).toEqual(expected);
  });
});

describe('request values in a tuple loop', () => {
  it.each([
    ['a parsed body', ['data = request.get_json()', 'for key, value in data.items():', '    os.system(value)']],
    ['the request itself', ['', 'for key, value in request.args.items():', '    os.system("x " + key)']],
    ['a numbered list', ['data = request.get_json()', 'for i, value in enumerate(data["x"]):', '    os.system(value)']],
  ])('reports %s', async (_name, rows) => {
    expect(await lines(view(...rows), 'command_injection')).toEqual([8]);
  });

  it.each([
    ['the count of a numbered list', ['data = request.get_json()', 'for i, value in enumerate(data["x"]):', '    os.system("x %d" % i)']],
    ['the other list', ['data = request.get_json()', 'for name, value in zip(NAMES, data["x"]):', '    os.system(name)']],
  ])('is quiet for %s', async (_name, rows) => {
    expect(await lines(view(...rows), 'command_injection')).toEqual([]);
  });
});

describe('setattr with a name of the request', () => {
  it.each([
    ['each field of the body', ['data = request.get_json()', 'for key, value in data.items():', '    setattr(user, key, value)']],
    ['a check that every column passes', ['for key in request.get_json():', '    if hasattr(user, key):', '        setattr(user, key, 1)']],
  ])('reports %s', async (_name, rows) => {
    expect(await lines(view(...rows), 'mass_assignment')).toEqual([8]);
  });

  it('is quiet for a name that a caller gives', async () => {
    const code = 'from flask import request\n\ndef set_flag(topic, action, value):\n    setattr(topic, action, value)\n\n@app.route("/x")\ndef save():\n    set_flag(topic, "locked" if "lock" in request.form else request.form["x"], True)\n';
    expect(await lines(code, 'mass_assignment')).toEqual([]);
  });

  it.each([
    ['a fixed name', ['data = request.get_json()', 'setattr(user, "name", data["name"])']],
    ['a list of names around it', ['data = request.get_json()', 'for key, value in data.items():', '    if key in ("name", "city"):', '        setattr(user, key, value)']],
    ['a list of names above it', ['data = request.get_json()', 'for key, value in data.items():', '    if key not in FIELDS:', '        continue', '    setattr(user, key, value)']],
    ['a loop over names of the program', ['data = request.get_json()', 'for key in FIELDS:', '    setattr(user, key, data[key])']],
    ['a declared model', ['data = UserIn(**request.get_json()).dict()', 'for key, value in data.items():', '    setattr(user, key, value)']],
  ])('is quiet for %s', async (_name, rows) => {
    expect(await lines(view(...rows), 'mass_assignment')).toEqual([]);
  });
});
