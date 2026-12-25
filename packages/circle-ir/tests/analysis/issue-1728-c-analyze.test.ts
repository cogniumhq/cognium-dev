/**
 * C analyze() — functions and calls (#1728, cognium-ai#1224).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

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

describe('C analyze (#1728)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('parses complete and emits module methods and libc/local calls', async () => {
    const ir = await analyze(FIXTURE, 'app.c', 'c');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.meta.language).toBe('c');

    const methods = ir.types.flatMap(t => t.methods.map(m => m.name));
    expect(methods).toContain('openFile');
    expect(methods).toContain('main');

    const callNames = ir.calls.map(c => c.method_name);
    expect(callNames).toEqual(expect.arrayContaining(['fopen', 'exit', 'fclose', 'openFile']));
    const openFromMain = ir.calls.find(c => c.method_name === 'openFile' && c.in_method === 'main');
    expect(openFromMain).toBeDefined();
  });

  it('records static on static functions', async () => {
    const ir = await analyze('static int helper(void) { return 1; }', 's.c', 'c');
    const helper = ir.types[0]?.methods.find(m => m.name === 'helper');
    expect(helper?.modifiers).toContain('static');
  });

  it('does not emit prototype-only declarations as method definitions', async () => {
    const ir = await analyze('int foo(int x);\nint foo(int x) { return x; }', 'p.c', 'c');
    const foos = ir.types.flatMap(t => t.methods.filter(m => m.name === 'foo'));
    expect(foos).toHaveLength(1);
    expect(foos[0]?.start_line).toBeGreaterThan(1);
  });

  it('parses K&R-style function definitions', async () => {
    const ir = await analyze(
      'int kandr(a, b)\n  int a;\n  int b;\n{\n  return a + b;\n}\n',
      'kandr.c',
      'c',
    );
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.types[0]?.methods.map(m => m.name)).toContain('kandr');
  });
});