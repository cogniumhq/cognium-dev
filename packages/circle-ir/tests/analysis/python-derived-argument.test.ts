/**
 * A value a Python function takes out of the request, handed to a helper in
 * the same file (`host = data.get('host')`, then `ping(host)`).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HELPER = [
  'import os, shlex, json, re',
  'from flask import Flask, abort, request',
  'app, KNOWN = Flask(__name__), {"a": "a.example"}',
  'def ping(host):',
  '    return os.popen("ping " + host).read()',
  '@app.route("/ping", methods=["POST"])',
  'def view():',
];

async function commands(...body: string[]): Promise<string[]> {
  const code = [...HELPER, ...body.map(l => `    ${l}`), ''].join('\n');
  const r = await analyze(code, 'app.py', 'python');
  return (r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection').map(f => `${f.source_line}>${f.sink_line}`);
}

describe('a value taken out of the request and handed to a helper', () => {
  it.each([
    ['a field of the body', ['data = request.get_json()', 'host = data["host"]', 'return ping(host)']],
    ['a field read with a default', ['data = request.get_json()', 'host = data.get("host", "localhost")', 'return ping(host)']],
    ['a trimmed value', ['raw = request.args.get("host")', 'host = raw.strip()', 'return ping(host)']],
    ['two steps', ['raw = request.args.get("host")', 'name = raw.lower()', 'host = f"{name}.example"', 'return ping(host)']],
    ['only checked for being there', ['raw = request.args.get("host")', 'if not raw:', '    abort(400)', 'host = raw.strip()', 'return ping(host)']],
    ['one side of a choice', ['raw = request.args.get("host")', 'host = raw.strip() if raw else "localhost"', 'return ping(host)']],
    ['decoded JSON', ['data = json.loads(request.data)', 'host = data["host"]', 'return ping(host)']],
    ['beside a field that is checked', ['data = request.get_json()', 'if data["mode"] not in KNOWN:', '    abort(400)', 'host = data["host"]', 'return ping(host)']],
    ['beside a field that must be a number', ['data = request.get_json()', 'if not data["port"].isdigit():', '    abort(400)', 'host = data["host"]', 'return ping(host)']],
    ['a field that must be there', ['data = request.get_json()', 'if "host" not in data:', '    abort(400)', 'host = data["host"]', 'return ping(host)']],
    ['in the block for a value that is not all letters', ['raw = request.args.get("host")', 'host = raw.strip()', 'if not host.isalnum():', '    return ping(host)', 'return ""']],
    ['in the list, or in any other case', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host in KNOWN or DEBUG:', '    return ping(host)', 'return ""']],
    ['equal to a text, or in any other case', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host == "a" or DEBUG:', '    return ping(host)', 'return ""']],
    ['asserted with a way out', ['raw = request.args.get("host")', 'host = raw.strip()', 'assert host in KNOWN or DEBUG', 'return ping(host)']],
    ['replaced only sometimes', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host not in KNOWN and STRICT:', '    host = "a"', 'return ping(host)']],
    ['inside a text', ['data = request.get_json()', 'host = data["host"]', 'return {"out": f"{ping(host)}"}']],
  ])('%s is reported', async (_, body) => {
    expect(await commands(...body)).toContain('4>5');
  });

  it.each([
    ['a number', ['raw = request.args.get("host")', 'host = int(raw)', 'return ping(host)']],
    ['a number set in a text', ['raw = request.args.get("host")', 'n = int(raw)', 'host = f"node-{n}"', 'return ping(host)']],
    ['a quoted value', ['raw = request.args.get("host")', 'host = shlex.quote(raw)', 'return ping(host)']],
    ['a value of a list, checked after the change', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host not in KNOWN:', '    abort(404)', 'return ping(host)']],
    ['a value of a list, checked before the change', ['raw = request.args.get("host")', 'if raw not in KNOWN:', '    abort(404)', 'host = raw.strip()', 'return ping(host)']],
    ['a value of a list, in the block of the check', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host in KNOWN:', '    return ping(host)', 'abort(404)']],
    ['a value that matches a pattern', ['raw = request.args.get("host")', 'host = raw.strip()', 'if not re.fullmatch(r"[a-z]+", host):', '    abort(404)', 'return ping(host)']],
    ['a field that is itself checked', ['data = request.get_json()', 'if data.get("host") not in KNOWN:', '    abort(400)', 'host = data.get("host")', 'return ping(host)']],
    ['a field of a body that is checked as a whole', ['data = request.get_json()', 'if not schema.validate(data):', '    abort(400)', 'host = data["host"]', 'return ping(host)']],
    ['a number read as one', ['n = int(request.args.get("n"))', 'host = f"node-{n:02d}"', 'return ping(host)']],
    ['a number the framework reads', ['n = request.args.get("n", type=int)', 'host = f"node-{n}"', 'return ping(host)']],
    ['a value equal to a fixed text', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host == "a":', '    return ping(host)', 'return ""']],
    ['a value equal to one of two texts', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host == "a" or host == "b":  # one or two', '    return ping(host)', 'return ""']],
    ['a value of a list, with a further condition', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host in ("a or b", "c") and OK:  # this or that', '    return ping(host)', 'return ""']],
    ['letters and digits, in the block of the check', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host.isalnum():', '    return ping(host)', 'return ""']],
    ['a value that matches, in the block of the check', ['raw = request.args.get("host")', 'host = raw.strip()', 'if re.fullmatch("[a-z]+", host):', '    return ping(host)', 'return ""']],
    ['an asserted value', ['raw = request.args.get("host")', 'host = raw.strip()', 'assert host in KNOWN', 'return ping(host)']],
    ['a value replaced when it is not in the list', ['raw = request.args.get("host")', 'host = raw.strip()', 'if host not in KNOWN:', '    host = "a"', 'return ping(host)']],
    ['what a table holds for it', ['raw = request.args.get("host")', 'host = KNOWN[raw]', 'return ping(host)']],
    ['a choice made by it', ['raw = request.args.get("host")', 'host = "a" if raw else "b"', 'return ping(host)']],
    ['a comparison', ['raw = request.args.get("host")', 'host = raw == "x"', 'return ping(host)']],
    ['the result of an unknown function', ['raw = request.args.get("host")', 'host = Host.query.get(raw)', 'return ping(host)']],
    ['a fixed text', ['raw = request.args.get("host")', 'host = "localhost"', 'return ping(host)']],
    ['a value read only after the call', ['host = "localhost"', 'out = ping(host)', 'raw = request.args.get("host")', 'host = raw.strip()', 'return out + host']],
    ['a value of a function that reads no request', ['return "ok"', '', 'def other(conf):', '    host = conf.strip()', '    return ping(host)']],
  ])('%s is not', async (_, body) => {
    expect(await commands(...body)).toEqual([]);
  });

  it('reads a function once, however many calls it makes', async () => {
    const fields = (n: number): string => [...HELPER, '    data = request.get_json()',
      ...Array.from({ length: n }, (_, i) => `    f${i} = data["k${i}"]\n    ping(f${i})`), ''].join('\n');
    const time = async (n: number): Promise<number> => {
      const start = performance.now();
      await analyze(fields(n), 'app.py', 'python');
      return performance.now() - start;
    };
    await time(50);
    const small = await time(150);
    // Reading it again at each call took 65 times as long, reading it once about 4.
    expect(await time(600)).toBeLessThan(20 * small);
  });
});
