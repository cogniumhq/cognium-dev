/**
 * End-to-end cyclomatic complexity across languages (#1655, #1657).
 *
 * Probe: `analyze()`, then `metrics.metrics` entries named
 * `cyclomatic_complexity`. McCabe v(G) is 1 plus decision points.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';
import { countExtraDecisions } from '../../../src/analysis/metrics/extra-decisions.js';

function mccabe(
  metrics: { name: string; value: number; description?: string }[] | undefined,
): Map<string, number> {
  const out = new Map<string, number>();
  for (const m of metrics ?? []) {
    if (m.name === 'cyclomatic_complexity' && m.description) {
      out.set(m.description.replace(/^method:\s*/, ''), m.value);
    }
  }
  return out;
}

describe('cyclomatic_complexity across languages', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('Go: 14 if branches report 15 (#1655)', async () => {
    const branches = Array.from({ length: 14 }, (_, i) => `  if n == ${i + 1} { return ${i + 1} }`).join('\n');
    const code = `package p\nfunc f(n int) int {\n${branches}\n  return 0\n}`;
    const r = await analyze(code, 'x.go', 'go');
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(15);
  });

  it('Go: counts for, switch/select cases, && and ||', async () => {
    const code = `package p
func f(n int, a bool, b bool, ch chan int) int {
  if a && b || a { n++ }
  for i := 0; i < n; i++ { n-- }
  switch n {
  case 1:
    return 1
  case 2:
    return 2
  default:
    return 0
  }
}
func g(ch chan int) {
  select {
  case <-ch:
    return
  default:
    return
  }
}`;
    const r = await analyze(code, 'x.go', 'go');
    const vg = mccabe(r.metrics?.metrics);
    // 1 + if + && + || + for + 2 extra switch arms = 7
    expect(vg.get('f')).toBe(7);
    // 1 + one extra select arm
    expect(vg.get('g')).toBe(2);
  });

  it('Python: 3 sequential ifs report 4 (#1657)', async () => {
    const code = `def f(n):
    if n == 1:
        return 1
    if n == 2:
        return 2
    if n == 3:
        return 3
    return 0
`;
    const r = await analyze(code, 'x.py', 'python');
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(4);
  });

  it('Python: counts elif, loops, except, and/or, conditional expr, comprehension if', async () => {
    const code = `def f(n, xs, a, b):
    if n == 1:
        return 1
    elif n == 2:
        return 2
    for x in xs:
        if x:
            pass
    while n:
        break
    try:
        pass
    except Exception:
        pass
    y = 1 if n else 2
    zs = [x for x in xs if x]
    if a and b or a:
        return y
    return 0
`;
    const r = await analyze(code, 'x.py', 'python');
    // 1 + if + elif + for + nested if + while + except
    //   + conditional expr + comprehension if + and + or + last if
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(12);
  });

  it('Rust: 2 sequential ifs report 3 (#1657)', async () => {
    const code = `fn f(n: i32) -> i32 {
    if n == 1 { return 1; }
    if n == 2 { return 2; }
    0
}`;
    const r = await analyze(code, 'x.rs', 'rust');
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(3);
  });

  it('Rust: counts loops, match arms beyond the first, &&, ||, and ?', async () => {
    const code = `fn f(n: i32, a: bool, b: bool, x: Result<i32, ()>) -> i32 {
    if a && b || a { return 1; }
    while n > 0 { break; }
    for _x in 0..n {}
    loop { break; }
    match n {
        1 => 1,
        2 => 2,
        _ => 0,
    };
    let _ = x?;
    0
}`;
    const r = await analyze(code, 'x.rs', 'rust');
    // 1 + if + && + || + while + for + loop + 2 extra match arms + ?
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(10);
  });

  it('Java: && / || and ternary are counted; sequential ifs stay correct', async () => {
    const code = `class C {
  int f(boolean p, boolean q, int b) {
    if (p && q || p && b > 0) return 1;
    return 0;
  }
  String t(int a) {
    return a > 1 ? "x" : a > 2 ? "y" : "z";
  }
  int g(int n) {
    if (n == 1) return 1;
    if (n == 2) return 2;
    if (n == 3) return 3;
    return 0;
  }
}`;
    const r = await analyze(code, 'C.java', 'java');
    const vg = mccabe(r.metrics?.metrics);
    expect(vg.get('f')).toBe(5);
    expect(vg.get('t')).toBe(3);
    expect(vg.get('g')).toBe(4);
  });

  it('JavaScript: && / || / ternary / ?? are counted', async () => {
    const code = `function f(p, q, b) {
  if (p && q || p && b > 0) return 1;
  return 0;
}
function t(a) {
  return a > 1 ? "x" : a > 2 ? "y" : "z";
}
function n(a) {
  return a ?? 0;
}
function g(n) {
  if (n == 1) return 1;
  if (n == 2) return 2;
  if (n == 3) return 3;
  return 0;
}`;
    const r = await analyze(code, 'x.js', 'javascript');
    const vg = mccabe(r.metrics?.metrics);
    expect(vg.get('f')).toBe(5);
    expect(vg.get('t')).toBe(3);
    expect(vg.get('n')).toBe(2);
    expect(vg.get('g')).toBe(4);
  });

  it('TypeScript: ?? counts and optional `?` in signatures does not', async () => {
    const code = `function f(p: boolean, q: boolean, b: number) {
  if (p && q || p && b > 0) return 1;
  return 0;
}
function h(a?: number | null) {
  return a ?? 0;
}
function t(a: number) {
  return a > 1 ? "x" : a > 2 ? "y" : "z";
}`;
    const r = await analyze(code, 'x.ts', 'typescript');
    const vg = mccabe(r.metrics?.metrics);
    expect(vg.get('f')).toBe(5);
    expect(vg.get('h')).toBe(2);
    expect(vg.get('t')).toBe(3);
  });

  it('HTML: inline <script> functions emit cyclomatic_complexity', async () => {
    const code = `<html><script>
function classify(n) {
  if (n == 1) return 1;
  if (n == 2) return 2;
  if (n == 3) return 3;
  return n > 1 ? "x" : "y";
}
</script></html>`;
    const r = await analyze(code, 'x.html', 'html');
    // 1 + 3 ifs + ternary
    expect(mccabe(r.metrics?.metrics).get('classify')).toBe(5);
  });

  it('Bash: functions emit cyclomatic_complexity for if/elif', async () => {
    const code = `classify() {
  if [ "$1" = 1 ]; then echo 1; fi
  if [ "$1" = 2 ]; then echo 2; fi
  if [ "$1" = 3 ]; then echo 3; fi
}
pick() {
  if [ 1 ]; then echo a; elif [ 2 ]; then echo b; else echo c; fi
}`;
    const r = await analyze(code, 'x.sh', 'bash');
    const vg = mccabe(r.metrics?.metrics);
    expect(vg.get('classify')).toBe(4);
    expect(vg.get('pick')).toBe(3);
  });

  it('does not count operators that appear only inside strings or comments', () => {
    expect(countExtraDecisions('if (s == "a && b || c") { return 1; }', 'java', 1, 1)).toBe(0);
    expect(countExtraDecisions('x = "a and b or c"  # if y', 'python', 1, 1)).toBe(0);
    expect(countExtraDecisions('return a ?? 0; // a && b', 'javascript', 1, 1)).toBe(1);
  });

  it('Java: generic wildcards are not ternaries', () => {
    const src = 'int f(List<? extends Number> xs, Map<String, ?> m, Class<?> c, List<? super T> s) {';
    expect(countExtraDecisions(src, 'java', 1, 1)).toBe(0);
    expect(countExtraDecisions('return a ? b : c;', 'java', 1, 1)).toBe(1);
  });

  it('Rust: zero-argument closures are not logical OR', () => {
    expect(countExtraDecisions('let t = spawn(|| 1); let u = spawn(move || 2);', 'rust', 1, 1)).toBe(0);
    expect(countExtraDecisions('x.unwrap_or_else(|| 0)', 'rust', 1, 1)).toBe(0);
    expect(countExtraDecisions('if a || b {}', 'rust', 1, 1)).toBe(1);
    expect(countExtraDecisions('if f(a) || v[0] {}', 'rust', 1, 1)).toBe(1);
  });

  it('Python: branches inside a with block are counted', async () => {
    const code = `def f(x):
    with open('a') as fh:
        if x:
            return fh.read()
    return None
`;
    const r = await analyze(code, 'x.py', 'python');
    expect(mccabe(r.metrics?.metrics).get('f')).toBe(2);
  });
});
