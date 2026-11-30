/**
 * Python aliases and their sanitisers are scoped to the function that derives
 * them, told apart by start line rather than name: two class-based views each
 * have a `get`, and a sanitiser in one says nothing about the other.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

type Result = Awaited<ReturnType<typeof analyze>>;

const commandFlows = (r: Result): Array<[number, number]> =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection')
    .map((f): [number, number] => [f.source_line, f.sink_line]).sort((a, b) => a[1] - b[1]);

const HEAD = [
  'import os',
  'import shlex',
  'from flask import request',
  'from flask.views import MethodView',
  '',
];

const SAFE = [
  'class SafePing(MethodView):',
  '    def get(self):',
  '        host = request.args.get("host", "")',
  '        cmd = "ping -c 1 " + shlex.quote(host)',
  '        os.system(cmd)',
  '',
];

const UNSAFE = [
  'class UnsafePing(MethodView):',
  '    def get(self):',
  '        host = request.args.get("host", "")',
  '        cmd = "ping -c 1 " + host',
  '        os.system(cmd)',
  '',
];

beforeAll(async () => {
  await initAnalyzer();
});

describe('per-function aliases of same-named methods', () => {
  it('the quoted view above the unquoted one: only the unquoted one is reported', async () => {
    const r = await analyze([...HEAD, ...SAFE, ...UNSAFE].join('\n'), 'views.py', 'python');
    // UnsafePing.get: host on 14, sink on 16.
    expect(commandFlows(r)).toEqual([[14, 16]]);
  });

  it('the unquoted view above the quoted one: the same result', async () => {
    const r = await analyze([...HEAD, ...UNSAFE, ...SAFE].join('\n'), 'views.py', 'python');
    // UnsafePing.get: host on 8, sink on 10.
    expect(commandFlows(r)).toEqual([[8, 10]]);
  });

  it('negative: both views quote the host', async () => {
    const r = await analyze([...HEAD, ...SAFE, ...SAFE.map(l => l.replace('SafePing', 'OtherPing'))].join('\n'), 'views.py', 'python');
    expect(commandFlows(r)).toEqual([]);
  });

  it('negative: a quoted alias copied to another name keeps its coverage, in each view', async () => {
    const quotedCopy = (cls: string) => [
      `class ${cls}(MethodView):`,
      '    def get(self):',
      '        host = request.args.get("host", "")',
      '        quoted = shlex.quote(host)',
      '        cmd = quoted',
      '        os.system("ping -c 1 " + cmd)',
      '',
    ];
    const r = await analyze([...HEAD, ...UNSAFE, ...quotedCopy('CopyPing')].join('\n'), 'views.py', 'python');
    expect(commandFlows(r)).toEqual([[8, 10]]);
  });
});
