/**
 * C analyze() — functions and calls (#1728, cognium-ai#1224).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import type { CircleIR, MethodInfo } from '../../src/types/index.js';

const FIXTURE = `#include <stdio.h>
#include <stdlib.h>

static void openFile(const char *name) {
    FILE *fp = fopen(name, "r");
    if (!fp) exit(1);
    fclose(fp);
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    openFile(argv[1]);
    return 0;
}
`;

function methods(ir: CircleIR): MethodInfo[] {
  return ir.types.flatMap(t => t.methods);
}

function method(ir: CircleIR, name: string): MethodInfo | undefined {
  return methods(ir).find(m => m.name === name);
}

function paramNames(m: MethodInfo | undefined): string[] {
  return (m?.parameters ?? []).map(p => p.name);
}

describe('C analyze (#1728)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('parses complete and emits module methods and libc/local calls', async () => {
    const ir = await analyze(FIXTURE, 'app.c', 'c');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.meta.language).toBe('c');

    expect(methods(ir).map(m => m.name)).toEqual(['openFile', 'main']);
    const openFile = method(ir, 'openFile');
    expect(openFile).toMatchObject({ start_line: 4, end_line: 8, modifiers: ['static'] });
    expect(paramNames(openFile)).toEqual(['name']);
    const main = method(ir, 'main');
    expect(main).toMatchObject({ start_line: 10, end_line: 14, modifiers: [] });
    expect(paramNames(main)).toEqual(['argc', 'argv']);

    const calls = ir.calls.map(c => [c.method_name, c.in_method, c.location.line]);
    expect(calls).toEqual(expect.arrayContaining([
      ['fopen', 'openFile', 5],
      ['exit', 'openFile', 6],
      ['fclose', 'openFile', 7],
      ['openFile', 'main', 12],
    ]));
    expect(ir.calls).toHaveLength(4);
    expect(ir.calls.find(c => c.method_name === 'openFile')?.resolved).toBe(true);
    expect(ir.calls.find(c => c.method_name === 'fopen')?.resolved).toBe(false);
  });

  it('reports no taint for C, even where Java/JS rule names match', async () => {
    const code = `#include <stdio.h>
static char line[256];
static char *readline(const char *prompt) { fputs(prompt, stdout); return fgets(line, sizeof line, stdin); }
static char *readLine(void) { return readline(""); }
static int eval(const char *expr) { return expr != NULL; }
static void print(int value) { printf("%d\\n", value); }
static void exec(const char *cmd) { puts(cmd); }
int main(int argc, char **argv) {
    for (;;) {
        print(eval(readline("> ")));
        exec(readLine());
    }
}
`;
    const ir = await analyze(code, 'repl.c', 'c');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.calls.map(c => c.method_name)).toEqual(expect.arrayContaining(['print', 'eval', 'readline', 'exec', 'readLine']));
    expect(ir.taint.sources).toEqual([]);
    expect(ir.taint.sinks).toEqual([]);
    expect(ir.taint.flows ?? []).toEqual([]);
    expect(ir.findings ?? []).toEqual([]);
    expect(ir.cfg.blocks).toEqual([]);
    expect(ir.metrics?.metrics ?? []).toEqual([]);
  });

  it('records static on static functions', async () => {
    const ir = await analyze('static int helper(void) { return 1; }', 's.c', 'c');
    const helper = method(ir, 'helper');
    expect(helper?.modifiers).toContain('static');
    expect(paramNames(helper)).toEqual([]);
  });

  it('does not emit prototype-only declarations as method definitions', async () => {
    const ir = await analyze('int foo(int x);\nint foo(int x) { return x; }', 'p.c', 'c');
    const foos = methods(ir).filter(m => m.name === 'foo');
    expect(foos).toHaveLength(1);
    expect(foos[0]?.start_line).toBe(2);
  });

  it('emits no methods for a file of prototypes only', async () => {
    const ir = await analyze('int foo(int x);\nstatic char *bar(void);\nextern void baz(int, ...);\n', 'proto.c', 'c');
    expect(ir.parse_status?.state).toBe('complete');
    expect(methods(ir)).toEqual([]);
    expect(ir.calls).toEqual([]);
  });

  it('keeps the parameters of pointer-returning functions', async () => {
    const ir = await analyze(
      'char *dup(const char *s, int n) { return s; }\n'
      + 'void (*signal_like(int sig, void (*h)(int)))(int) { return h; }\n',
      'ptr.c',
      'c',
    );
    expect(paramNames(method(ir, 'dup'))).toEqual(['s', 'n']);
    const signalLike = method(ir, 'signal_like');
    expect(signalLike).toBeDefined();
    expect(paramNames(signalLike)).toEqual(['sig', 'h']);
  });

  it('parses K&R-style function definitions with their parameters', async () => {
    const ir = await analyze(
      'int kandr(a, b)\n  int a;\n  int b;\n{\n  return a + b;\n}\n',
      'kandr.c',
      'c',
    );
    expect(ir.parse_status?.state).toBe('complete');
    const kandr = method(ir, 'kandr');
    expect(kandr).toMatchObject({ start_line: 1, end_line: 6 });
    expect(paramNames(kandr)).toEqual(['a', 'b']);
  });

  it('emits a K&R main with implicit int as a function, not a call', async () => {
    const ir = await analyze(
      'main(argc, argv)\n  int argc;\n  char **argv;\n{\n  puts(argv[0]);\n  return 0;\n}\n',
      'old.c',
      'c',
    );
    expect(ir.parse_status?.state).toBe('complete');
    const main = method(ir, 'main');
    expect(main).toMatchObject({ start_line: 1, end_line: 7 });
    expect(paramNames(main)).toEqual(['argc', 'argv']);
    expect(ir.calls.map(c => [c.method_name, c.in_method])).toEqual([['puts', 'main']]);
  });

  it('emits an implicit-int main() as a function, not a call', async () => {
    const ir = await analyze('int helper(void) { return 0; }\nmain() { helper(); puts("hi"); }\n', 'hi.c', 'c');
    expect(ir.parse_status?.state).toBe('complete');
    expect(methods(ir).map(m => m.name)).toEqual(['helper', 'main']);
    expect(method(ir, 'main')).toMatchObject({ start_line: 2, end_line: 2, parameters: [] });
    expect(ir.calls.map(c => [c.method_name, c.in_method])).toEqual([['helper', 'main'], ['puts', 'main']]);
    expect(ir.calls[0]?.resolved).toBe(true);
  });

  it('emits static functions with implicit int', async () => {
    const ir = await analyze(
      'static foo() { return bar(); }\nstatic inline baz(void) { return 2; }\n',
      'si.c',
      'c',
    );
    expect(ir.parse_status?.state).toBe('complete');
    expect(method(ir, 'foo')).toMatchObject({ start_line: 1, modifiers: ['static'], parameters: [] });
    expect(method(ir, 'baz')).toMatchObject({ start_line: 2, modifiers: ['static'], parameters: [] });
    expect(ir.calls.map(c => [c.method_name, c.in_method])).toEqual([['bar', 'foo']]);
  });

  it('emits no phantom call for a header it cannot rebuild', async () => {
    const ir = await analyze('foo(1) { }\n', 'bad.c', 'c');
    expect(ir.parse_status?.state).toBe('partial');
    expect(ir.calls).toEqual([]);
  });

  it('emits only calls by name, not through a pointer, field, subscript or call result', async () => {
    const ir = await analyze(
      'void f(struct o *o) { o->run(); (*o->run)(); table[0](); g(1)(2); }\n',
      'ind.c',
      'c',
    );
    expect(ir.calls.map(c => c.method_name)).toEqual(['g']);
  });
});
