/**
 * `fp@0` function fingerprints: the properties the hashes must hold.
 * (a) renaming every identifier keeps both hashes; (b) reordering independent
 * statements keeps `fp_exact`; (c) a changed constant or operator changes it;
 * (d) recursive and iterative forms differ; (e) Java and TS with the same
 * library-free body (reported, not required).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initParser, parse, disposeTree } from '../../src/core/parser.js';
import {
  deriveFunctionFingerprints,
  fingerprintTree,
  fingerprintSupport,
  wlSimilarity,
  eraseType,
  FINGERPRINT_SCHEME,
  type FunctionFingerprint,
} from '../../src/fingerprint/index.js';
import { literalLabel } from '../../src/fingerprint/labels.js';

beforeAll(async () => {
  await initParser();
});

async function fns(code: string, lang: 'java' | 'typescript' | 'javascript', file?: string): Promise<FunctionFingerprint[]> {
  const f = file ?? (lang === 'java' ? 'src/A.java' : lang === 'typescript' ? 'src/a.ts' : 'src/a.js');
  return (await deriveFunctionFingerprints(code, f, lang)).functions;
}

async function one(code: string, lang: 'java' | 'typescript' | 'javascript', name: string): Promise<FunctionFingerprint> {
  const all = await fns(code, lang);
  const f = all.find(x => x.name === name);
  if (!f) throw new Error(`no function ${name} in ${all.map(x => x.name).join(',')}`);
  return f;
}

const wl = (f: FunctionFingerprint): string[] => f.fp_wl.map(w => w.digest);

describe('fp@0 basics', () => {
  it('covers Java, TypeScript and JavaScript only', () => {
    expect(fingerprintSupport('java')).toBe(true);
    expect(fingerprintSupport('typescript')).toBe(true);
    expect(fingerprintSupport('javascript')).toBe(true);
    expect(fingerprintSupport('tsx')).toBe(true);
    expect(fingerprintSupport('python')).toBe(false);
    expect(fingerprintSupport('go')).toBe(false);
  });

  it('rejects an uncovered language', async () => {
    await expect(deriveFunctionFingerprints('def f(): pass', 'a.py', 'python')).rejects.toThrow(/not covered/);
  });

  it('returns one record per function with WL bags at depths 1-3 and stable ids', async () => {
    const r = await deriveFunctionFingerprints(
      'class A { int f(int x) { return x + 1; } A() { } }',
      'src/A.java', 'java');
    expect(r.scheme).toBe(FINGERPRINT_SCHEME);
    expect(r.functions.map(f => f.kind)).toEqual(['method_declaration', 'constructor_declaration']);
    const f = r.functions[0];
    expect(f.fp_exact).toMatch(/^[a-z2-7]{26}$/);
    expect(f.fp_wl.map(w => w.depth)).toEqual([1, 2, 3]);
    expect(f.decl).toMatch(/^[a-z2-7]{26}$/);
    expect(f.body).toMatch(/^[a-z2-7]{26}\.[a-z2-7]+$/);
  });

  it('skips ids when stableIds is false', async () => {
    const r = await deriveFunctionFingerprints('function f(a: number) { return a; }', 'a.ts', 'typescript', { stableIds: false });
    expect(r.functions[0].decl).toBeNull();
  });

  it('is deterministic across runs', async () => {
    const code = 'export function g(xs: number[]): number { let s = 0; for (const x of xs) { if (x > 0) s += x; } return s; }';
    const a = await one(code, 'typescript', 'g');
    const b = await one(code, 'typescript', 'g');
    expect(a.fp_exact).toBe(b.fp_exact);
    expect(wl(a)).toEqual(wl(b));
  });

  it('erases types to the fixed vocabulary', () => {
    expect(eraseType('int')).toBe('num');
    expect(eraseType(': number')).toBe('num');
    expect(eraseType('List<String>')).toBe('list');
    expect(eraseType('string[]')).toBe('list');
    expect(eraseType('Map<String, Integer>')).toBe('map');
    expect(eraseType('Promise<void>')).toBe('async');
    expect(eraseType('Customer')).toBe('obj');
    expect(eraseType(null)).toBe('any');
  });
});

describe('(a) renaming every identifier keeps both hashes', () => {
  it('Java: locals, params, method, field and class names', async () => {
    const a = `class Cart {
      private int total;
      int addAll(int[] prices, int limit) {
        int sum = 0;
        for (int i = 0; i < prices.length; i++) {
          if (prices[i] > limit) { continue; }
          sum += prices[i];
        }
        this.total = sum;
        return helper(sum);
      }
      int helper(int v) { return v * 2; }
    }`;
    const b = `class Basket {
      private int amount;
      int collect(int[] q, int cap) {
        int acc = 0;
        for (int k = 0; k < q.length; k++) {
          if (q[k] > cap) { continue; }
          acc += q[k];
        }
        this.amount = acc;
        return twice(acc);
      }
      int twice(int w) { return w * 2; }
    }`;
    const fa = await one(a, 'java', 'addAll');
    const fb = await one(b, 'java', 'collect');
    expect(fb.fp_exact).toBe(fa.fp_exact);
    expect(wl(fb)).toEqual(wl(fa));
  });

  it('TypeScript: locals, params, functions, imports from the repo and properties declared in the file', async () => {
    const a = `import { clamp } from './util';
    interface Item { price: number }
    export function totalOf(items: Item[], max: number): number {
      let t = 0;
      for (const it of items) { t = t + clamp(it.price, max); }
      const log = (m: string) => console.log(m, t);
      log('done');
      return t;
    }`;
    const b = `import { bound } from './helpers';
    interface Row { cost: number }
    export function sumRows(rows: Row[], ceiling: number): number {
      let acc = 0;
      for (const r of rows) { acc = acc + bound(r.cost, ceiling); }
      const say = (s: string) => console.log(s, acc);
      say('done');
      return acc;
    }`;
    const fa = await one(a, 'typescript', 'totalOf');
    const fb = await one(b, 'typescript', 'sumRows');
    expect(fb.fp_exact).toBe(fa.fp_exact);
    expect(wl(fb)).toEqual(wl(fa));
  });

  it('recursion is labelled self, so renaming a recursive function keeps it', async () => {
    const fa = await one('function fact(n: number): number { return n <= 1 ? 1 : n * fact(n - 1); }', 'typescript', 'fact');
    const fb = await one('function f9(k: number): number { return k <= 1 ? 1 : k * f9(k - 1); }', 'typescript', 'f9');
    expect(fb.fp_exact).toBe(fa.fp_exact);
  });
});

describe('(b) reordering independent statements keeps fp_exact', () => {
  it('Java', async () => {
    const a = 'class A { int f(int x, int y) { int a = x * 2; int b = y + 3; String s = "k"; return a - b; } }';
    const b = 'class A { int f(int x, int y) { String s = "k"; int b = y + 3; int a = x * 2; return a - b; } }';
    expect((await one(b, 'java', 'f')).fp_exact).toBe((await one(a, 'java', 'f')).fp_exact);
  });

  it('TypeScript, inside a branch', async () => {
    const a = 'function f(o: number, p: number) { if (o > p) { const u = o + 1; const w = p - 1; return u * w; } return 0; }';
    const b = 'function f(o: number, p: number) { if (o > p) { const w = p - 1; const u = o + 1; return u * w; } return 0; }';
    expect((await one(b, 'typescript', 'f')).fp_exact).toBe((await one(a, 'typescript', 'f')).fp_exact);
  });

  it('but reordering dependent statements changes it', async () => {
    const a = 'function f(x: number) { let a = x; a = a + 1; a = a * 2; return a; }';
    const b = 'function f(x: number) { let a = x; a = a * 2; a = a + 1; return a; }';
    expect((await one(b, 'typescript', 'f')).fp_exact).not.toBe((await one(a, 'typescript', 'f')).fp_exact);
  });

  it('and swapping operands of a non-commutative operator changes it', async () => {
    const a = 'function f(x: number, y: number) { return x - y; }';
    const b = 'function f(x: number, y: number) { return y - x; }';
    expect((await one(b, 'typescript', 'f')).fp_exact).not.toBe((await one(a, 'typescript', 'f')).fp_exact);
  });
});

describe('(c) a changed constant or operator changes fp_exact', () => {
  const base = 'class A { int f(int n) { int s = 0; for (int i = 0; i < n; i++) { s += i; } return s; } }';
  const variants: [string, string][] = [
    ['constant', base.replace('int s = 0', 'int s = 1')],
    ['loop bound operator', base.replace('i < n', 'i <= n')],
    ['compound operator', base.replace('s += i', 's -= i')],
    ['update', base.replace('i++', 'i--')],
    ['string constant', 'class A { int f(int n) { int s = 0; for (int i = 0; i < n; i++) { s += i; } log("x"); return s; } }'],
  ];
  it.each(variants)('%s', async (_label, changed) => {
    const a = await one(base, 'java', 'f');
    const b = await one(changed, 'java', 'f');
    expect(b.fp_exact).not.toBe(a.fp_exact);
  });

  it('TypeScript: === vs !==', async () => {
    const a = 'function f(a: string, b: string) { if (a === b) return 1; return 2; }';
    const b = 'function f(a: string, b: string) { if (a !== b) return 1; return 2; }';
    expect((await one(b, 'typescript', 'f')).fp_exact).not.toBe((await one(a, 'typescript', 'f')).fp_exact);
  });

  it('a large constant is bucketed by size, a small one is kept', async () => {
    const a = await one('function f() { return 123456; }', 'typescript', 'f');
    const b = await one('function f() { return 654321; }', 'typescript', 'f');
    const c = await one('function f() { return 7; }', 'typescript', 'f');
    const d = await one('function f() { return 8; }', 'typescript', 'f');
    expect(b.fp_exact).toBe(a.fp_exact);
    expect(d.fp_exact).not.toBe(c.fp_exact);
  });
});

describe('(d) recursive and iterative Fibonacci differ', () => {
  const recJava = 'class F { int fib(int n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } }';
  const itJava = 'class F { int fib(int n) { int a = 0, b = 1; for (int i = 0; i < n; i++) { int t = a + b; a = b; b = t; } return a; } }';
  it('Java', async () => {
    const r = await one(recJava, 'java', 'fib');
    const i = await one(itJava, 'java', 'fib');
    expect(r.fp_exact).not.toBe(i.fp_exact);
    expect(wl(r)).not.toEqual(wl(i));
  });
  it('TypeScript', async () => {
    const r = await one('function fib(n: number): number { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }', 'typescript', 'fib');
    const i = await one('function fib(n: number): number { let a = 0, b = 1; for (let i = 0; i < n; i++) { const t = a + b; a = b; b = t; } return a; }', 'typescript', 'fib');
    expect(r.fp_exact).not.toBe(i.fp_exact);
  });
});

describe('(e) the same body in Java and TS (reported, not required)', () => {
  it('recursive Fibonacci', async () => {
    const j = await one('class F { int fib(int n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } }', 'java', 'fib');
    const t = await one('function fib(n: number): number { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }', 'typescript', 'fib');
    // Reported: the shared statement vocabulary makes these equal today.
    expect(t.fp_exact).toBe(j.fp_exact);
  });
  it('iterative sum: similar by WL even where the exact hash differs', async () => {
    const j = await one('class F { int sum(int[] xs) { int s = 0; for (int i = 0; i < xs.length; i++) { s += xs[i]; } return s; } }', 'java', 'sum');
    const t = await one('function sum(xs: number[]): number { let s = 0; for (let i = 0; i < xs.length; i++) { s += xs[i]; } return s; }', 'typescript', 'sum');
    const sim = wlSimilarity(j.fp_wl[0], t.fp_wl[0]);
    expect(sim).toBeGreaterThan(0.5);
  });
});

describe('similarity and shapes', () => {
  it('wlSimilarity is 1 for equal bags and lower for different bodies', async () => {
    const a = await one('function f(xs: number[]) { let s = 0; for (const x of xs) s += x; return s; }', 'typescript', 'f');
    const b = await one('function f(xs: number[]) { let s = 0; for (const x of xs) s += x * 2; return s; }', 'typescript', 'f');
    const c = await one('function f(u: string) { throw new Error(u); }', 'typescript', 'f');
    expect(wlSimilarity(a.fp_wl[2], a.fp_wl[2])).toBe(1);
    const ab = wlSimilarity(a.fp_wl[0], b.fp_wl[0]);
    const ac = wlSimilarity(a.fp_wl[0], c.fp_wl[0]);
    expect(ab).toBeLessThan(1);
    expect(ab).toBeGreaterThan(ac);
  });

  it('handles while, do-while, switch, try/catch/finally, break, continue and labelled loops without throwing', async () => {
    const java = `class S {
      int g(int x) {
        int r = 0;
        outer:
        while (x > 0) {
          do { x--; if (x == 3) continue; if (x == 1) break; } while (x > 2);
          switch (x) { case 1: r += 1; break; case 2: r += 2; default: r = 0; }
          try { r = Integer.parseInt("1"); } catch (Exception e) { r = -1; } finally { r++; }
          for (String s : java.util.List.of("a")) { if (s.isEmpty()) break outer; }
        }
        synchronized (this) { r *= 2; }
        return r;
      }
      void loop() { while (true) { tick(); } }
      void tick() {}
    }`;
    const all = await fns(java, 'java');
    expect(all.map(f => f.name)).toEqual(['g', 'loop', 'tick']);
    for (const f of all) expect(f.nodes).toBeGreaterThan(1);
    const ts = `export class K {
      private n = 0;
      async run(xs: Record<string, number>): Promise<number> {
        for (const k in xs) { if (!k) continue; this.n += xs[k]; }
        switch (this.n) { case 0: return 0; default: break; }
        try { await Promise.resolve(1); } catch { this.n = -1; }
        const { a, b = 2 } = { a: 1 };
        return [a, b].map(v => v + this.n).reduce((p, q) => p + q, 0);
      }
    }`;
    const tsFns = await fns(ts, 'typescript');
    expect(tsFns.find(f => f.name === 'run')).toBeDefined();
    expect(tsFns.filter(f => f.kind === 'arrow_function').length).toBe(2);
  });

  it('a nested function is its own record and is labelled by its own hash in the outer one', async () => {
    const a = await fns('function outer(xs: number[]) { return xs.map(x => x + 1); }', 'typescript');
    const b = await fns('function outer(xs: number[]) { return xs.map(x => x + 2); }', 'typescript');
    expect(a).toHaveLength(2);
    expect(a[0].fp_exact).not.toBe(b[0].fp_exact);
    expect(a[1].fp_exact).not.toBe(b[1].fp_exact);
  });

  it('library callees keep their names; a different library call changes the hash', async () => {
    const a = await one('function f(s: string) { return s.trim(); }', 'typescript', 'f');
    const b = await one('function f(s: string) { return s.toLowerCase(); }', 'typescript', 'f');
    expect(b.fp_exact).not.toBe(a.fp_exact);
  });

  it('JavaScript and JSX parse', async () => {
    const js = await fns('function f(a) { return a ? 1 : 2; }', 'javascript');
    expect(js).toHaveLength(1);
    const r = await deriveFunctionFingerprints('export function C(p) { return <div>{p.x}</div>; }', 'src/c.jsx', 'javascript');
    expect(r.functions).toHaveLength(1);
  });

  it('keeps the labelled graph on request', async () => {
    const r = await deriveFunctionFingerprints('function f(a: number) { return a; }', 'a.ts', 'typescript', { keepGraph: true });
    expect(r.graphs).toHaveLength(1);
    expect(r.graphs![0].nodes[0].label).toBe('fn(1:num->any)');
  });
});

describe('large bodies and a shared tree', () => {
  const many = (prefix: string, n: number): string => {
    const decls = Array.from({ length: n }, (_x, i) => `let ${prefix}${i} = ${i % 7} + p;`).join('\n');
    const uses = Array.from({ length: n }, (_x, i) => `${prefix}${i}`).join(' + ');
    return `function f(p: number) {\n${decls}\nif (p > 3) { ${prefix}0 = ${prefix}${n - 1} * 2; }\nreturn ${uses};\n}`;
  };

  it('a body with more than 64 definitions terminates and still holds under renaming', async () => {
    const a = await one(many('a', 70), 'typescript', 'f');
    const b = await one(many('zz', 70), 'typescript', 'f');
    expect(a.nodes).toBeGreaterThan(70);
    expect(b.fp_exact).toBe(a.fp_exact);
    expect(wl(b)).toEqual(wl(a));
  });

  it('a body with more than 64 definitions changes when one constant changes', async () => {
    const a = await one(many('a', 70), 'typescript', 'f');
    const b = await one(many('a', 70).replace('let a3 = 3 + p', 'let a3 = 4 + p'), 'typescript', 'f');
    expect(b.fp_exact).not.toBe(a.fp_exact);
  });

  it('fingerprintTree on a tree the caller already holds gives the same result as parsing again', async () => {
    const code = 'class A { int f(int x) { int s = 0; for (int i = 0; i < x; i++) { s += i; } return s; } int g() { return f(2); } }';
    const viaParse = await deriveFunctionFingerprints(code, 'src/A.java', 'java', { stableIds: false });
    const tree = await parse(code, 'java');
    try {
      const shared = fingerprintTree(tree, 'src/A.java', 'java');
      expect(shared.functions.map(f => [f.name, f.fp_exact, f.fp_wl.map(w => w.digest)]))
        .toEqual(viaParse.functions.map(f => [f.name, f.fp_exact, f.fp_wl.map(w => w.digest)]));
    } finally {
      disposeTree(tree);
    }
  });

  it('keeps each function on its own locals when functions nest', async () => {
    const a = await fns('function outer(a: number) { const k = a + 1; return [1].map(x => x + k); }', 'typescript');
    const b = await fns('function outer(q: number) { const z = q + 1; return [1].map(y => y + z); }', 'typescript');
    expect(a.map(f => f.fp_exact)).toEqual(b.map(f => f.fp_exact));
  });
});

describe('hex and suffixed numeric literals', () => {
  const numNode = (text: string, type = 'number') => ({ type, text }) as Parameters<typeof literalLabel>[0];

  it('preserves trailing hex digits f/F/d/D instead of stripping them as float/double suffixes', () => {
    expect(literalLabel(numNode('0xFF', 'hex_integer_literal'))).toBe('n:255');
    expect(literalLabel(numNode('0xD', 'hex_integer_literal'))).toBe('n:13');
    expect(literalLabel(numNode('0xdf', 'number'))).toBe('n:223');
    expect(literalLabel(numNode('0xFFL', 'hex_integer_literal'))).toBe('n:255');
    expect(literalLabel(numNode('0xFFn', 'number'))).toBe('n:255');
    expect(literalLabel(numNode('0x100', 'number'))).toBe('n:256');
    expect(literalLabel(numNode('0x101', 'number'))).toBe('n~5');
    expect(literalLabel(numNode('42L', 'decimal_integer_literal'))).toBe('n:42');
    expect(literalLabel(numNode('42n', 'number'))).toBe('n:42');
    expect(literalLabel(numNode('1.5f', 'decimal_floating_point_literal'))).toBe('n:1.5');
    expect(literalLabel(numNode('2.5D', 'decimal_floating_point_literal'))).toBe('n:2.5');
  });

  it('distinguishes 0xFF from 0xF and matches 255 in both TS and Java fingerprints', async () => {
    const tsFF = await one('function f() { return 0xFF; }', 'typescript', 'f');
    const tsF = await one('function f() { return 0xF; }', 'typescript', 'f');
    const ts255 = await one('function f() { return 255; }', 'typescript', 'f');
    const tsD = await one('function f() { return 0xD; }', 'typescript', 'f');
    const ts13 = await one('function f() { return 13; }', 'typescript', 'f');
    expect(tsFF.fp_exact).not.toBe(tsF.fp_exact);
    expect(tsFF.fp_exact).toBe(ts255.fp_exact);
    expect(tsD.fp_exact).toBe(ts13.fp_exact);

    const javaFF = await one('class A { int f() { return 0xFF; } }', 'java', 'f');
    const javaF = await one('class A { int f() { return 0xF; } }', 'java', 'f');
    const java255 = await one('class A { int f() { return 255; } }', 'java', 'f');
    const javaFFL = await one('class A { long f() { return 0xFFL; } }', 'java', 'f');
    expect(javaFF.fp_exact).not.toBe(javaF.fp_exact);
    expect(javaFF.fp_exact).toBe(java255.fp_exact);
    expect(javaFFL.fp_exact).toBe(javaFF.fp_exact);
  });
});
