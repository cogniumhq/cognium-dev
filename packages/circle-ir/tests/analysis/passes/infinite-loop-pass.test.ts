/**
 * cognium-dev#2099 — `infinite-loop` (CWE-835) reports a loop that nothing
 * ends: its condition is always true or left out, and nothing in it leaves it.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

type Lang = 'javascript' | 'java' | 'python' | 'go' | 'rust' | 'csharp' | 'bash';
const indent = (loop: string, by: string): string => loop.replace(/\n/g, `\n${by}`);
const IN: Record<Lang, [file: string, wrap: (loop: string) => string]> = {
  javascript: ['a.js', l => `function f(a, n, q) {\n  ${l}\n}\n`],
  java: ['A.java', l => `class A {\n  void f(int n) {\n    ${l}\n  }\n}\n`],
  python: ['a.py', l => `def f(n, q):\n    ${indent(l, '    ')}\n`],
  go: ['a.go', l => `package p\n\nfunc f(n int) {\n\t${l}\n}\n`],
  rust: ['a.rs', l => `fn f(n: i32) {\n    ${l}\n}\n`],
  csharp: ['A.cs', l => `class A {\n  void F(int n) {\n    ${l}\n  }\n}\n`],
  bash: ['a.sh', l => `${l}\n`],
};

const reported = async (code: string, language: Lang): Promise<number[]> =>
  ((await analyze(code, IN[language][0], language)).findings ?? []).filter(f => f.rule_id === 'infinite-loop').map(f => f.line);

describe('infinite-loop: a loop that ends by its condition', () => {
  it.each<[Lang, string]>([
    ['javascript', 'while (i < n) { i++; }'],
    ['javascript', 'while (\n  i < n) { i++; }'],
    ['javascript', 'while (x = a.pop()) { use(x); }'],
    ['javascript', 'for (let i = 0; i < a.b.size; i++) { use(i); }'],
    ['javascript', 'for (const x of a) { use(x); }'],
    ['javascript', 'for (const x in a) { use(x); }'],
    ['javascript', 'do { n--; } while (n > 0);'],
    ['java', 'while (it.hasNext()) { use(it.next()); }'],
    ['java', 'for (int i = 0; i < l.size(); i++) { use(i); }'],
    ['java', 'for (String s : l) { use(s); }'],
    ['python', 'while i < n:\n    i += 1'],
    ['python', 'for x in q:\n    use(x)'],
    ['go', 'for i < n { i++ }'],
    ['go', 'for i := 0; i < n; i++ { use(i) }'],
    ['go', 'for _, x := range q { use(x) }'],
    ['go', 'for range q { n++ }'],
    ['rust', 'while i < n { i += 1; }'],
    ['rust', 'for x in q { use(x); }'],
    ['rust', 'while let Some(x) = q.pop() { use(x); }'],
    ['csharp', 'foreach (var x in xs) { Use(x); }'],
    ['csharp', 'for (var i = 0; i < b.Length; i++) { Use(i); }'],
    ['csharp', 'do { n--; } while (n > 0);'],
    ['csharp', 'while (i < n) { i++; }'],
  ])('%s: %s is not reported', async (language, loop) => {
    expect(await reported(IN[language][1](loop), language)).toEqual([]);
  });
});

describe('infinite-loop: a loop that nothing ends', () => {
  const LINE: Record<Lang, number> = { javascript: 2, java: 3, python: 2, go: 4, rust: 2, csharp: 3, bash: 1 };
  it.each<[Lang, string]>([
    ['javascript', 'while (true) { n++; }'],
    ['javascript', 'while (1) { n++; }'],
    ['javascript', 'while (!false) { n++; }'],
    ['javascript', 'for (;;) { n++; }'],
    ['javascript', 'for (let i = 0; ; i++) { use(i); }'],
    ['javascript', 'do { n++; } while (true);'],
    ['javascript', 'while (true) { switch (n) { case 1: n++; break; } }'],
    ['javascript', 'while (true) { a.forEach(x => { return x; }); }'],
    ['javascript', 'while (true) { while (q) { break; } }'],
    ['javascript', 'outer: while (true) { for (const x of a) { continue outer; } }'],
    ['javascript', 'while (true) { /* return */ n++; }'],
    ['java', 'while (true) { n++; }'],
    ['java', 'for (;;) { n++; }'],
    ['java', 'do { n++; } while (true);'],
    ['python', 'while True:\n    n += 1'],
    ['python', 'while 1:\n    n += 1'],
    ['go', 'for { n++ }'],
    ['go', 'for true { n++ }'],
    ['go', 'for i := 0; ; i++ { use(i) }'],
    ['go', 'for { select { case <-q: break } }'],
    ['rust', 'loop { i += 1; }'],
    ['rust', 'while true { i += 1; }'],
    ['rust', 'loop { println!("x"); }'],
    ['rust', 'loop { let f = async { g()?; }; }'],
    ['csharp', 'while (true) { n++; }'],
    ['csharp', 'for (;;) { n++; }'],
    ['csharp', 'do { n++; } while (true);'],
  ])('%s: %s is reported', async (language, loop) => {
    expect(await reported(IN[language][1](loop), language)).toEqual([LINE[language]]);
  });

  it('is reported also with code behind it', async () => {
    expect(await reported('function f(n) {\n  while (true) {\n    n++;\n  }\n  done();\n}\n', 'javascript')).toEqual([2]);
  });
});

describe('infinite-loop: something in the body leaves it', () => {
  it.each<[Lang, string]>([
    ['javascript', 'while (true) { if (n) break; n++; }'],
    ['javascript', 'while (true) { if (n) return; }'],
    ['javascript', 'while (true) { if (n) throw new Error("x"); }'],
    ['javascript', 'while (true) { process.exit(1); }'],
    ['javascript', 'outer: while (true) { for (;;) { break outer; } }'],
    ['javascript', 'rows: while (n) { while (true) { continue rows; } }'],
    ['java', 'while (true) { if (n > 1) { System.exit(1); } }'],
    ['python', 'while True:\n    if n: break'],
    ['python', 'while True:\n    yield n'],
    ['python', 'while True:\n    raise ValueError()'],
    ['python', 'while True:\n    sys.exit()'],
    ['go', 'for { select { case <-q: return } }'],
    ['go', 'L: for { select { case <-q: break L } }'],
    ['go', 'for { if n > 1 { panic("x") } }'],
    ['go', 'for { log.Fatalf("x") }'],
    ['rust', 'loop { let x = rx.recv()?; }'],
    ['rust', 'loop { if i > 3 { break i; } }'],
    ['rust', "'a: loop { loop { break 'a; } }"],
    ['rust', 'loop { tokio::select! { _ = stop => break, } }'],
    ['csharp', 'while (true) { if (n > 1) break; }'],
    ['csharp', 'while (true) { yield return n; }'],
  ])('%s: %s is not reported', async (language, loop) => {
    expect(await reported(IN[language][1](loop), language)).toEqual([]);
  });
});

it('infinite-loop: Bash is not read', async () => {
  expect(await reported('while true; do echo hi; done', 'bash')).toEqual([]);
});
