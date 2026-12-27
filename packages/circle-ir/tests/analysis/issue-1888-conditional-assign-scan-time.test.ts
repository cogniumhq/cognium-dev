/**
 * cognium-dev#1888 — scan time of a function that assigns one variable under
 * many conditions. Every conditional assignment keeps the earlier definitions
 * alive, so the data-flow graph itself grows with the square of the repeats;
 * the work around it must not grow faster. Two causes are fixed: the nearest
 * enclosing function was found by walking `parent` up (each step a walk down
 * from the root), and the defs and uses of a nested `else if` were copied up
 * level by level. Results stay the same.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { Node } from 'web-tree-sitter';
import { analyze, initAnalyzer } from '../../src/index.js';
import { initParser, parse } from '../../src/core/parser.js';
import { JS_FUNCTION_NODES, jsEnclosingFunction } from '../../src/core/extractors/js-sync-callbacks.js';

beforeAll(async () => {
  await initAnalyzer();
  await initParser();
});

const handler = (lines: string[]): string => [
  "const express = require('express');",
  'const app = express();',
  "app.get('/x', (req, res) => {",
  '  const q = req.query;',
  "  let v = '';",
  ...lines,
  '  res.send(v);',
  '});',
].join('\n');

const elseIfChain = (n: number): string[] =>
  ['  if (q.a0) v = v + "0";', ...Array.from({ length: n - 1 }, (_, i) => `  else if (q.a${i + 1}) v = v + "${i + 1}";`)];

describe('#1888 repeated conditional assignments to one variable', () => {
  it('finds the same enclosing function as a walk up through the parents', async () => {
    const tree = await parse([
      'function outer(a) {',
      '  const f = (b) => { if (b) { return function inner() { return a + b; }; } };',
      '  class K { m() { return [1].map((x) => x + a); } }',
      '  return f;',
      '}',
      'const top = 1;',
      'app.get("/x", async function (req, res) { res.on("end", () => done((e) => e)); });',
      'export default { run() { return function* () { yield () => 1 } } }',
      '(function () {})();((a) => a)(b=>c=>b+c)',
    ].join('\n'), 'javascript');
    const naive = (node: Node): Node | null => {
      for (let p = node.parent; p; p = p.parent) if (JS_FUNCTION_NODES.has(p.type)) return p;
      return null;
    };
    const all: Node[] = [];
    const stack: Node[] = [tree.rootNode];
    while (stack.length > 0) {
      const at = stack.pop()!;
      all.push(at);
      for (const child of at.children) if (child) stack.push(child);
    }
    expect(all.length).toBeGreaterThan(50);
    for (const node of all) {
      const want = naive(node);
      const got = jsEnclosingFunction(node);
      expect(got?.id ?? null).toBe(want?.id ?? null);
    }
  });

  it('keeps every reaching definition of an `else if` chain', async () => {
    const r = await analyze(handler(elseIfChain(30)), 'h.js', 'javascript');
    const reads = r.dfg.uses.filter((u) => u.variable === 'v' && u.def_id !== null);
    // Arm i reads v from the `let` and from each of the i arms before it; `res.send(v)` from all 31.
    expect(reads.length).toBe(30 * 31 / 2 + 31);
  });

  it('scans a 400-arm braceless `else if` chain about as fast as 400 braced `if`s', async () => {
    const time = async (lines: string[]): Promise<number> => {
      const t = performance.now();
      const r = await analyze(handler(lines), 'h.js', 'javascript');
      expect(r.dfg.defs.filter((d) => d.variable === 'v').length).toBe(401);
      return performance.now() - t;
    };
    const braced = Array.from({ length: 400 }, (_, i) => `  if (q.a${i}) { v = v + "${i}"; }`);
    await time(braced); // warms up
    const base = await time(braced);
    // Relative to the same run, so it does not depend on the machine. It was more than 10 times.
    expect(await time(elseIfChain(400))).toBeLessThan(4 * base + 2000);
  }, 120000);
});

describe('#1921 an `else if` chain that assigns nothing', () => {
  it('takes time in proportion to its length', async () => {
    const chain = (n: number): string =>
      `function f(a) {\n  ${Array.from({ length: n }, (_, i) => `if (a === ${i}) { log(${i}); }`).join('\n  else ')}\n}\n`;
    const time = async (code: string): Promise<number> => {
      const t = performance.now();
      const r = await analyze(code, 'h.js', 'javascript');
      expect(r.calls.filter((c) => c.in_method === 'f')).toHaveLength(600);
      return performance.now() - t;
    };
    const flat = (n: number): string => `function f(a) {\n${Array.from({ length: n }, (_, i) => `  if (a === ${i}) { log(${i}); }`).join('\n')}\n}\n`;
    await time(flat(600)); // warms up
    const base = await time(flat(600));
    // 600 arms took more than 20 s before.
    expect(await time(chain(600))).toBeLessThan(5 * base + 2000);
  }, 120000);
});
