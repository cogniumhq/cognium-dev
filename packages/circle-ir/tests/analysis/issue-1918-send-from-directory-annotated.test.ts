import { describe, expect, it } from 'vitest';
import { analyze } from '../../src/analyzer.js';

function hasFlow(flows: { sink_type?: string }[] | undefined, type: string): boolean {
  return (flows ?? []).some((f) => f.sink_type === type);
}

describe('issue #1918 — send_from_directory whole-directory annotated constants', () => {
  it('reports path_traversal when ROOT: str = "/" is passed by name', async () => {
    const code = `from flask import send_from_directory, request
ROOT: str = "/"
def download():
    name = request.args.get("name")
    return send_from_directory(ROOT, name)
`;
    const r = await analyze(code, 'issue-1918.py', 'python');
    expect(hasFlow(r.taint.flows, 'path_traversal')).toBe(true);
  });

  it('reports path_traversal when ROOT: Final = "/" is passed by name', async () => {
    const code = `from typing import Final
from flask import send_from_directory, request
ROOT: Final = "/"
def download():
    name = request.args.get("name")
    return send_from_directory(ROOT, name)
`;
    const r = await analyze(code, 'issue-1918-final.py', 'python');
    expect(hasFlow(r.taint.flows, 'path_traversal')).toBe(true);
  });
});
